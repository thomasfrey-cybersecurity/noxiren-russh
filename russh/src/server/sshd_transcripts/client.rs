//! A client that sends exactly what a probe tells it to, right or wrong, and
//! writes down what comes back.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use byteorder::{BigEndian, ByteOrder};
use curve25519_dalek::montgomery::MontgomeryPoint;
use flate2::{Compress, Decompress, FlushCompress, FlushDecompress};
use sha2::{Digest, Sha256};
use signature::Verifier;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::TcpStream;

use crate::cipher::{self, OpeningKey, SealingKey};
use crate::mac::{self, MacAlgorithm};

/// The secret of every key exchange of the client: there is nothing to keep
/// confidential, and its public half can stand in a probe.
const SECRET: [u8; 32] = [0x42; 32];

pub(super) fn public_key() -> Vec<u8> {
    MontgomeryPoint::mul_base_clamped(SECRET).0.to_vec()
}

/// What a client learns of the server.
#[derive(Default)]
pub(super) struct Known {
    pub(super) session_id: Vec<u8>,
    /// The host key of the first key exchange.
    pub(super) host_key: Vec<u8>,
    /// The host keys announced after the login.
    pub(super) announced: Vec<Vec<u8>>,
}

pub(super) type Build = Arc<dyn Fn(&Known) -> Vec<u8> + Send + Sync>;

#[derive(Clone)]
pub(super) enum Step {
    /// Bytes as they are.
    Raw(Vec<u8>),
    /// Packets, written to the socket in one piece.
    Send(Vec<Vec<u8>>),
    /// A packet with this padding length field and this much padding.
    Padded(Vec<u8>, u8, usize),
    /// A packet whose last bytes are changed after it was sealed.
    Forged(Vec<u8>),
    /// A packet that depends on the key exchange.
    Built(Build),
    /// Only listen.
    Listen,
    /// Let time pass, for what a program does meanwhile.
    Pause(u64),
    /// Bytes to a connection the server ended: is its socket closed?
    Poke,
}

/// How a probe's connection starts, and what it offers.
#[derive(Debug, Clone)]
pub(super) struct Offer {
    pub(super) ident: &'static [u8],
    pub(super) kex: &'static str,
    pub(super) host_key: &'static str,
    pub(super) cipher: &'static str,
    pub(super) mac: &'static str,
    pub(super) compression: &'static str,
    /// Write down the framing of what comes, too.
    pub(super) framing: bool,
    /// Write down the lists of the server's KEXINIT, too.
    pub(super) lists: bool,
}

pub(super) const STRICT: &str = "curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com";
pub(super) const LOOSE: &str = "curve25519-sha256,ext-info-c";

impl Default for Offer {
    fn default() -> Self {
        Self {
            ident: b"SSH-2.0-OpenSSH_10.0p2 Debian-7",
            kex: STRICT,
            host_key: "ssh-ed25519",
            cipher: "aes128-ctr",
            mac: "hmac-sha2-256",
            compression: "none",
            framing: false,
            lists: false,
        }
    }
}

impl Offer {
    pub(super) fn kexinit(&self) -> Vec<u8> {
        self.kexinit_with(self.kex, 0)
    }

    pub(super) fn kexinit_with(&self, kex: &str, follows: u8) -> Vec<u8> {
        let lists = [
            kex,
            self.host_key,
            self.cipher,
            self.cipher,
            self.mac,
            self.mac,
            self.compression,
            self.compression,
            "",
            "",
        ];
        super::kexinit_of(lists.map(str::as_bytes), follows, b"")
    }
}

#[derive(Debug)]
enum Event {
    Packet(Vec<u8>, String),
    End,
    Reset,
    Unreadable,
}

pub(super) struct Client {
    stream: TcpStream,
    offer: Offer,
    server_ident: Vec<u8>,
    input: Vec<u8>,
    events: VecDeque<Event>,
    ended: bool,
    /// What came before a probe's first step beyond what was waited for.
    pub(super) seen: Vec<String>,

    our_kexinit: Option<Vec<u8>>,
    their_kexinit: Option<Vec<u8>>,
    pub(super) known: Known,
    strict: bool,
    /// The keys of the key exchange under way, each with whether its
    /// direction is compressed.
    next_sealing: Option<(Box<dyn SealingKey + Send>, bool)>,
    next_opening: Option<(Box<dyn OpeningKey + Send>, bool)>,

    sealing: Option<Box<dyn SealingKey + Send>>,
    opening: Option<Box<dyn OpeningKey + Send>>,
    sent: u32,
    received: u32,
    authenticated: bool,
    deflates: bool,
    inflates: bool,
    deflate: Option<Compress>,
    inflate: Option<Decompress>,
}

/// The first name of the client's `list` that the server's has, too.
fn chosen(ours: &[u8], theirs: &[u8], list: usize) -> String {
    let names = |kexinit: &[u8]| {
        let mut at = 17;
        for _ in 0..list {
            at += 4 + BigEndian::read_u32(&kexinit[at..]) as usize;
        }
        let list = String::from_utf8_lossy(super::name_of(&kexinit[at..])).into_owned();
        list.trim_end_matches('\0').to_owned()
    };
    let theirs = names(theirs);
    names(ours)
        .split(',')
        .find(|name| theirs.split(',').any(|other| other == *name))
        .unwrap_or_default()
        .to_owned()
}

fn mac_of(name: &str) -> &'static dyn MacAlgorithm {
    let name = mac::Name::try_from(name).unwrap_or(mac::NONE);
    *mac::MACS.get(&name).unwrap()
}

impl Client {
    pub(super) async fn connect(address: SocketAddr, offer: Offer) -> Self {
        let stream = TcpStream::connect(address).await.unwrap();
        stream.set_nodelay(true).unwrap();
        Self {
            stream,
            offer,
            server_ident: Vec::new(),
            input: Vec::new(),
            events: VecDeque::new(),
            ended: false,
            seen: Vec::new(),
            our_kexinit: None,
            their_kexinit: None,
            known: Known::default(),
            strict: false,
            next_sealing: None,
            next_opening: None,
            sealing: None,
            opening: None,
            sent: 0,
            received: 0,
            authenticated: false,
            deflates: false,
            inflates: false,
            deflate: None,
            inflate: None,
        }
    }

    /// Takes the server's identification line from what it sent.
    pub(super) async fn server_ident(&mut self) {
        loop {
            if let Some(end) = self.input.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.input.drain(..=end).collect();
                self.server_ident = line.strip_suffix(b"\r\n").unwrap().to_vec();
                return;
            }
            assert!(self.fill(Duration::from_secs(10)).await, "no identification");
            assert!(!self.ended, "no identification");
        }
    }

    /// Reads once. Whether anything came, the end included.
    async fn fill(&mut self, patience: Duration) -> bool {
        if self.ended {
            return false;
        }
        let mut buffer = vec![0; 65536];
        match tokio::time::timeout(patience, self.stream.read(&mut buffer)).await {
            Err(_) => false,
            Ok(Ok(0)) => {
                self.ended = true;
                self.events.push_back(Event::End);
                true
            }
            Ok(Ok(read)) => {
                self.input.extend_from_slice(&buffer[..read]);
                true
            }
            Ok(Err(_)) => {
                self.ended = true;
                self.events.push_back(Event::Reset);
                true
            }
        }
    }

    /// The text the server sent without a packet around it, if it did.
    fn take_text(&mut self) -> Option<Vec<u8>> {
        let text = self.opening.is_none() && self.input.first().is_some_and(|byte| *byte != 0);
        (text && !self.input.is_empty()).then(|| std::mem::take(&mut self.input))
    }

    /// Takes one packet out of what was read.
    fn take_packet(&mut self) -> Option<Event> {
        let Some(key) = self.opening.as_mut() else {
            if self.input.len() < 8 {
                return None;
            }
            let length = BigEndian::read_u32(&self.input) as usize;
            if self.input.len() < 4 + length {
                return None;
            }
            let packet: Vec<u8> = self.input.drain(..4 + length).collect();
            self.received = self.received.wrapping_add(1);
            let padding = usize::from(packet[4]);
            let shown = framing(length, &packet[packet.len() - padding..]);
            return Some(Event::Packet(packet[5..packet.len() - padding].to_vec(), shown));
        };
        let probe = key.packet_length_to_read_for_block_length();
        if self.input.len() < probe {
            return None;
        }
        let length = key.decrypt_packet_length(self.received, &self.input[..probe]);
        let length = BigEndian::read_u32(&length) as usize;
        if length > 1 << 20 {
            self.ended = true;
            self.input.clear();
            return Some(Event::Unreadable);
        }
        let whole = 4 + length + key.tag_len();
        if self.input.len() < whole {
            return None;
        }
        let mut packet: Vec<u8> = self.input.drain(..whole).collect();
        let Ok(plain) = key.open(self.received, &mut packet) else {
            self.ended = true;
            self.input.clear();
            return Some(Event::Unreadable);
        };
        self.received = self.received.wrapping_add(1);
        let padding = usize::from(plain[0]);
        let mut shown = framing(length, &plain[plain.len() - padding..]);
        let mut payload = plain[1..plain.len() - padding].to_vec();
        if let Some(inflate) = self.inflate.as_mut() {
            // The header of the stream shows the level; sizes depend on
            // what was compressed before.
            shown = match payload[0] {
                0x78 => format!(" [zlib {:02x}{:02x}]", payload[0], payload[1]),
                _ => " [zlib]".to_owned(),
            };
            let mut inflated = Vec::with_capacity(1 << 20);
            // It may keep back some of what it has, until it is asked again.
            let before = inflate.total_in();
            loop {
                let (taken, given) = ((inflate.total_in() - before) as usize, inflated.len());
                inflate
                    .decompress_vec(&payload[taken..], &mut inflated, FlushDecompress::Sync)
                    .unwrap();
                if inflated.len() == given && taken == payload.len() {
                    break;
                }
            }
            payload = inflated;
        }
        Some(Event::Packet(payload, shown))
    }

    /// What the client itself does about a packet of the server.
    fn handle(&mut self, payload: &[u8]) -> Option<String> {
        match payload[0] {
            20 => self.their_kexinit = Some(payload.to_vec()),
            31 => {
                if self.next_sealing.is_none() && self.our_kexinit.is_some() && self.offers_curve25519() {
                    return Some(self.derive(payload));
                }
            }
            21 => {
                if let Some((opening, inflates)) = self.next_opening.take() {
                    self.opening = Some(opening);
                    self.inflates = inflates;
                    self.inflate =
                        (self.inflates && self.authenticated).then(|| Decompress::new(true));
                    if self.strict {
                        self.received = 0;
                    }
                }
            }
            80 => {
                let name = super::name_of(&payload[1..]);
                if name == b"hostkeys-00@openssh.com" {
                    let mut at = 1 + 4 + name.len() + 1;
                    while at < payload.len() {
                        let key = super::name_of(&payload[at..]).to_vec();
                        at += 4 + key.len();
                        self.known.announced.push(key);
                    }
                }
            }
            52 => {
                self.authenticated = true;
                self.deflate =
                    self.deflates.then(|| Compress::new(flate2::Compression::fast(), true));
                self.inflate = self.inflates.then(|| Decompress::new(true));
            }
            _ => {}
        }
        None
    }

    fn offers_curve25519(&self) -> bool {
        let (Some(ours), Some(theirs)) = (&self.our_kexinit, &self.their_kexinit) else {
            return false;
        };
        chosen(ours, theirs, 0).starts_with("curve25519-sha256")
    }

    /// Computes the keys from the server's reply, and says what was signed.
    fn derive(&mut self, reply: &[u8]) -> String {
        let ours = self.our_kexinit.take().unwrap();
        let theirs = self.their_kexinit.take().unwrap();
        let host_key = super::name_of(&reply[1..]);
        let at = 5 + host_key.len();
        let server_public = super::name_of(&reply[at..]);
        let signature = super::name_of(&reply[at + 4 + server_public.len()..]);

        let point = MontgomeryPoint(server_public.try_into().unwrap());
        let shared = point.mul_clamped(SECRET).0;
        let first = shared.iter().position(|byte| *byte != 0).unwrap();
        let mut secret = Vec::new();
        if shared[first] & 0x80 != 0 {
            secret.push(0);
        }
        secret.extend_from_slice(&shared[first..]);

        let mut hashed = Vec::new();
        for field in [
            self.offer.ident,
            &self.server_ident,
            &ours,
            &theirs,
            host_key,
            &public_key(),
            server_public,
            &secret,
        ] {
            super::encode_string(&mut hashed, field);
        }
        let hash = Sha256::digest(&hashed).to_vec();
        let key = ssh_key::PublicKey::from_bytes(host_key).unwrap();
        let verified = ssh_key::Signature::try_from(signature)
            .ok()
            .is_some_and(|signature| Verifier::verify(&key, &hash, &signature).is_ok());

        if self.known.session_id.is_empty() {
            self.known.session_id = hash.clone();
            self.known.host_key = host_key.to_vec();
            let list = String::from_utf8_lossy(super::name_of(&ours[17..])).into_owned();
            self.strict = list.contains("kex-strict-c-v00@openssh.com");
        }
        let session_id = self.known.session_id.clone();
        let derived = |letter: u8, length: usize| {
            let mut start = Vec::new();
            super::encode_string(&mut start, &secret);
            start.extend_from_slice(&hash);
            let mut key =
                Sha256::digest([&start[..], &[letter], &session_id].concat()).to_vec();
            while key.len() < length {
                key.extend_from_slice(&Sha256::digest([&start[..], &key].concat()));
            }
            key.truncate(length);
            key
        };
        let cipher_of = |list| {
            let name = cipher::Name::try_from(chosen(&ours, &theirs, list).as_str()).unwrap();
            *cipher::CIPHERS.get(&name).unwrap()
        };
        let (out, into) = (cipher_of(2), cipher_of(3));
        let out_mac = mac_of(&chosen(&ours, &theirs, 4));
        let in_mac = mac_of(&chosen(&ours, &theirs, 5));
        let zlib = |list| chosen(&ours, &theirs, list).starts_with("zlib");
        self.next_sealing = Some((
            out.make_sealing_key(
                &derived(b'C', out.key_len()),
                &derived(b'A', out.nonce_len()),
                &derived(b'E', out_mac.key_len()),
                out_mac,
            ),
            zlib(6),
        ));
        self.next_opening = Some((
            into.make_opening_key(
                &derived(b'D', into.key_len()),
                &derived(b'B', into.nonce_len()),
                &derived(b'F', in_mac.key_len()),
                in_mac,
            ),
            zlib(7),
        ));
        format!(
            " {} {}",
            super::text(super::name_of(signature)),
            if verified { "verified" } else { "NOT verified" }
        )
    }

    fn seal(&mut self, payload: &[u8], padding: Option<(u8, usize)>) -> Vec<u8> {
        let compressed = self.deflate.as_mut().map(|deflate| {
            let mut compressed = Vec::with_capacity(payload.len() + 1024);
            deflate
                .compress_vec(payload, &mut compressed, FlushCompress::Partial)
                .unwrap();
            compressed
        });
        let payload = compressed.as_deref().unwrap_or(payload);
        let natural = match &self.sealing {
            Some(key) => key.padding_length(payload),
            None => {
                let short = 8 - (5 + payload.len()) % 8;
                if short < 4 { short + 8 } else { short }
            }
        };
        let (field, padding) = padding.unwrap_or((natural as u8, natural));
        let mut packet = ((1 + payload.len() + padding) as u32).to_be_bytes().to_vec();
        packet.push(field);
        packet.extend_from_slice(payload);
        packet.resize(packet.len() + padding, 0);
        if let Some(key) = self.sealing.as_mut() {
            let mut tag = vec![0; key.tag_len()];
            key.seal(self.sent, &mut packet, &mut tag);
            packet.extend_from_slice(&tag);
        }
        self.sent = self.sent.wrapping_add(1);
        packet
    }

    fn packet(&mut self, payload: &[u8]) -> Vec<u8> {
        let sealed = self.seal(payload, None);
        match payload.first() {
            Some(20) if self.our_kexinit.is_none() => self.our_kexinit = Some(payload.to_vec()),
            Some(21) => {
                if let Some((sealing, deflates)) = self.next_sealing.take() {
                    self.sealing = Some(sealing);
                    self.deflates = deflates;
                    self.deflate = (self.deflates && self.authenticated)
                        .then(|| Compress::new(flate2::Compression::fast(), true));
                    if self.strict {
                        self.sent = 0;
                    }
                }
            }
            _ => {}
        }
        sealed
    }

    async fn write(&mut self, bytes: &[u8]) {
        let write = self.stream.write_all(bytes);
        let _ = tokio::time::timeout(Duration::from_secs(5), write).await;
    }

    async fn take(&mut self, step: &Step) -> Option<String> {
        match step {
            Step::Raw(bytes) => self.write(bytes).await,
            Step::Send(payloads) => {
                let mut bytes = Vec::new();
                for payload in payloads {
                    bytes.extend(self.packet(payload));
                }
                self.write(&bytes).await;
            }
            Step::Padded(payload, field, padding) => {
                let bytes = self.seal(payload, Some((*field, *padding)));
                self.write(&bytes).await;
            }
            Step::Forged(payload) => {
                let mut bytes = self.seal(payload, None);
                for byte in bytes.iter_mut().rev().take(4) {
                    *byte ^= 0xff;
                }
                self.write(&bytes).await;
            }
            Step::Built(build) => {
                let payload = build(&self.known);
                let bytes = self.packet(&payload);
                self.write(&bytes).await;
            }
            Step::Listen => {}
            Step::Pause(millis) => tokio::time::sleep(Duration::from_millis(*millis)).await,
            Step::Poke => {
                self.write(b"x").await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                // A busy machine may need longer to close the connection, and
                // to answer what comes after that.
                let pause = || tokio::time::sleep(Duration::from_millis(20));
                let closed = async {
                    while matches!(self.stream.ready(Interest::READABLE).await,
                        Ok(ready) if !ready.is_read_closed())
                    {
                        pause().await;
                    }
                };
                let closed = tokio::time::timeout(Duration::from_secs(10), closed).await.is_ok();
                let mut gone = self.stream.write_all(b"x").await.is_err();
                for _ in 0..if closed { 100 } else { 1 } {
                    gone = gone || matches!(self.stream.take_error(), Ok(Some(_)) | Err(_));
                    if gone {
                        break;
                    }
                    pause().await;
                }
                return Some(if gone { "closed" } else { "still open" }.to_owned());
            }
        }
        None
    }

    /// Takes a step and writes down what comes after it: until nothing came
    /// for `quiet`, with `patience` for the first of it, or the `expected`
    /// number of lines and then nothing for `quiet`.
    pub(super) async fn step(
        &mut self,
        step: &Step,
        expected: Option<usize>,
        quiet: Duration,
        patience: Duration,
    ) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(line) = self.take(step).await {
            lines.push(line);
        }
        loop {
            while let Some(event) = self.take_packet() {
                self.events.push_back(event);
                // Each packet may change the keys of the next.
                self.show(&mut lines);
            }
            if let Some(text) = self.take_text() {
                add_text(&mut lines, &text);
            }
            self.show(&mut lines);
            let wait = match expected {
                Some(count) if lines.len() < count => patience,
                None if lines.is_empty() => patience,
                _ => quiet,
            };
            if !self.fill(wait).await {
                if !self.input.is_empty() {
                    lines.push(format!("{} bytes of a packet", self.input.len()));
                    self.input.clear();
                }
                settle(&mut lines);
                return lines;
            }
        }
    }

    /// Takes a step and reads on until a line starts with `sign`.
    pub(super) async fn until(&mut self, step: &Step, sign: &str) {
        let mut lines = std::mem::take(&mut self.seen);
        lines.extend(self.take(step).await);
        loop {
            while let Some(event) = self.take_packet() {
                self.events.push_back(event);
                self.show(&mut lines);
            }
            self.show(&mut lines);
            if let Some(at) = lines.iter().position(|line| line.starts_with(sign)) {
                self.seen = lines.split_off(at + 1);
                return;
            }
            assert!(
                !self.ended && self.fill(Duration::from_secs(10)).await,
                "no {sign} but {lines:?}"
            );
        }
    }

    fn show(&mut self, lines: &mut Vec<String>) {
        while let Some(event) = self.events.pop_front() {
            lines.push(match event {
                Event::Packet(payload, framing) => {
                    let signed = self.handle(&payload).unwrap_or_default();
                    if payload[0] == 20 && !self.offer.lists {
                        lines.push("KEXINIT".to_owned());
                        continue;
                    }
                    let framing = if self.offer.framing { framing } else { String::new() };
                    format!("{}{signed}{framing}", super::show::received(&payload))
                }
                Event::End => "end".to_owned(),
                Event::Reset => "reset".to_owned(),
                Event::Unreadable => "unreadable".to_owned(),
            });
        }
    }
}

/// Adds text to the lines, to the last one if that is text: sshd writes a
/// line and its end apart.
fn add_text(lines: &mut Vec<String>, new: &[u8]) {
    let new = super::text(new);
    let joined = lines.last_mut().filter(|line| line.starts_with("text \""));
    match (joined, new.strip_prefix('"')) {
        (Some(line), Some(rest)) if line.ends_with('"') => {
            line.pop();
            line.push_str(rest);
        }
        _ => lines.push(format!("text {new}")),
    }
}

/// sshd learns of a program's end, of the end of its output and of input it
/// no longer takes in any order; the transcripts keep to one.
fn settle(lines: &mut [String]) {
    let rank = |line: &str| {
        let (name, rest) = line.split_once(' ')?;
        let channel = rest.split(' ').next()?.to_owned();
        let rank = match name {
            "CHANNEL_EOF" => 0,
            "CHANNEL_REQUEST" if rest.contains("\"exit-") => 1,
            "CHANNEL_REQUEST" if rest.contains("\"eow@openssh.com\"") => 2,
            _ => return None,
        };
        Some((channel, rank))
    };
    for end in 1..lines.len() {
        for at in (1..=end).rev() {
            match (rank(&lines[at - 1]), rank(&lines[at])) {
                (Some(before), Some(after)) if before.0 == after.0 && before.1 > after.1 => {
                    lines.swap(at - 1, at);
                }
                _ => break,
            }
        }
    }
}

fn framing(length: usize, padding: &[u8]) -> String {
    let zero = padding.iter().all(|byte| *byte == 0);
    format!(
        " [{length}, {} of {}]",
        padding.len(),
        if zero { "zeros" } else { "noise" }
    )
}
