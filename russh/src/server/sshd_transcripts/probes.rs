//! The probes: what each sends, by the part of the protocol it is about.

use std::sync::{Arc, LazyLock};

use signature::Signer;
use ssh_encoding::Encode;
use ssh_key::PrivateKey;

use super::client::{self, LOOSE, Offer, STRICT, Step};
use super::{Probe, Start, encode_string, kexinit_of};

fn s(string: impl AsRef<[u8]>) -> Vec<u8> {
    let mut encoded = Vec::new();
    encode_string(&mut encoded, string.as_ref());
    encoded
}

fn u(number: u32) -> Vec<u8> {
    number.to_be_bytes().to_vec()
}

/// A message: its type and its fields.
fn m(kind: u8, fields: &[&[u8]]) -> Vec<u8> {
    [&[kind][..], &fields.concat()].concat()
}

fn send(payload: Vec<u8>) -> Step {
    Step::Send(vec![payload])
}

pub(super) fn ecdh_init() -> Vec<u8> {
    m(30, &[&s(client::public_key())])
}

pub(super) fn service(name: &[u8]) -> Vec<u8> {
    m(5, &[&s(name)])
}

fn auth(user: &[u8], service: &[u8], method: &[u8], body: &[u8]) -> Vec<u8> {
    m(50, &[&s(user), &s(service), &s(method), body])
}

fn auth_as(user: &[u8], method: &[u8], body: &[u8]) -> Vec<u8> {
    auth(user, b"ssh-connection", method, body)
}

pub(super) fn password(user: &[u8], password: &[u8]) -> Vec<u8> {
    auth_as(user, b"password", &[&[0][..], &s(password)].concat())
}

/// A global request sshd does not know: answered wherever it answers one.
fn ask() -> Vec<u8> {
    m(80, &[&s("probe"), &[1]])
}

/// A key the account `probe` accepts.
static AUTHORIZED: LazyLock<PrivateKey> =
    LazyLock::new(|| PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[7; 32])));
/// A key no account accepts.
static STRANGER: LazyLock<PrivateKey> =
    LazyLock::new(|| PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[8; 32])));

pub(super) fn authorized_key() -> &'static ssh_key::PublicKey {
    AUTHORIZED.public_key()
}

struct Table(Vec<Probe>);

impl Table {
    fn add(&mut self, name: impl Into<String>, start: Start, steps: Vec<Step>) -> &mut Probe {
        self.0.push(Probe {
            name: name.into(),
            offer: Offer::default(),
            start,
            steps,
        });
        self.0.last_mut().unwrap()
    }
}

pub(super) fn all() -> Vec<Probe> {
    let mut table = Table(Vec::new());
    identification(&mut table);
    framing(&mut table);
    lists(&mut table);
    order(&mut table);
    extensions(&mut table);
    authentication(&mut table);
    public_keys(&mut table);
    requests(&mut table);
    channels(&mut table);
    table.0
}

fn identification(table: &mut Table) {
    let long = |length: usize| {
        let mut line = b"SSH-2.0-".to_vec();
        line.resize(length, b'a');
        line
    };
    let lines: Vec<(&str, Vec<u8>)> = vec![
        ("plain", b"SSH-2.0-x\r\n".to_vec()),
        ("line feed only", b"SSH-2.0-x\n".to_vec()),
        ("comment", b"SSH-2.0-x y z\r\n".to_vec()),
        ("minor version", b"SSH-2.1-x\r\n".to_vec()),
        ("minor version 99", b"SSH-2.99-x\r\n".to_vec()),
        ("version 1.99", b"SSH-1.99-x\r\n".to_vec()),
        ("version 1.98", b"SSH-1.98-x\r\n".to_vec()),
        ("version 1.5", b"SSH-1.5-x\r\n".to_vec()),
        ("version 3", b"SSH-3.0-x\r\n".to_vec()),
        ("version 0", b"SSH-0.0-x\r\n".to_vec()),
        ("leading zeros", b"SSH-02.00-x\r\n".to_vec()),
        ("leading spaces", b"SSH- 2. 0-x\r\n".to_vec()),
        ("signs", b"SSH-+2.-0-x\r\n".to_vec()),
        ("space before the dash", b"SSH-2.0 -x\r\n".to_vec()),
        ("overflow", b"SSH-4294967298.0-x\r\n".to_vec()),
        ("no software", b"SSH-2.0-\r\n".to_vec()),
        ("software of a space", b"SSH-2.0- \r\n".to_vec()),
        ("no dash", b"SSH-2.0\r\n".to_vec()),
        ("no version", b"SSH-\r\n".to_vec()),
        ("lower case", b"ssh-2.0-x\r\n".to_vec()),
        ("empty line", b"\r\nSSH-2.0-x\r\n".to_vec()),
        ("another protocol", b"GET / HTTP/1.1\r\n".to_vec()),
        ("line before", b"hello\r\nSSH-2.0-x\r\n".to_vec()),
        ("inner carriage return", b"SSH-2.0-a\rb\r\n".to_vec()),
        ("two carriage returns", b"SSH-2.0-a\r\r\n".to_vec()),
        ("inner zero", b"SSH-2.0-a\0b\r\n".to_vec()),
        ("leading zero", b"\0SSH-2.0-a\r\n".to_vec()),
        ("not UTF-8", b"SSH-2.0-\xff\xfe\r\n".to_vec()),
        ("control characters", b"SSH-2.0-\x01\x7f\r\n".to_vec()),
        ("probe", b"SSH-2.0-Probe-x\r\n".to_vec()),
        ("mapper", b"SSH-2.0-SSH_Version_Mapper\r\n".to_vec()),
        ("mapper within", b"SSH-2.0-a SSH_Version_Mapper b\r\n".to_vec()),
        ("253 bytes", [long(253), b"\r\n".to_vec()].concat()),
        ("254 bytes", [long(254), b"\r\n".to_vec()].concat()),
        ("300 bytes", [long(300), b"\r\n".to_vec()].concat()),
        ("8190 bytes", [long(8190), b"\r\n".to_vec()].concat()),
        ("8191 bytes", [long(8191), b"\r\n".to_vec()].concat()),
        ("8192 bytes", [long(8192), b"\r\n".to_vec()].concat()),
        ("8193 bytes", [long(8193), b"\r\n".to_vec()].concat()),
        ("8191 bytes and no end", long(8191)),
        ("8192 bytes and no end", long(8192)),
        ("8193 bytes and no end", long(8193)),
        ("8193 bytes of another protocol", vec![b'a'; 8193]),
        ("no end", b"SSH-2.0-x".to_vec()),
        ("bare carriage return and no end", b"SSH-2.0-x\r".to_vec()),
        ("inner carriage return and no end", b"SSH-2.0-x\ry".to_vec()),
        ("inner zero and no end", b"SSH-2.0-x\0".to_vec()),
        ("version 3 and no end", b"SSH-3.0-x".to_vec()),
    ];
    for (name, line) in lines {
        let start = Start::Connected;
        table.add(format!("identification, {name}"), start, vec![Step::Raw(line), Step::Poke]);
    }
    table
        .add("the lists of the server", Start::Connected, vec![Step::Raw(b"SSH-2.0-x\r\n".to_vec())])
        .offer
        .lists = true;
}

fn framing(table: &mut Table) {
    let clear: Vec<(&str, Vec<u8>)> = vec![
        ("four zeros", vec![0; 4]),
        ("eight zeros", vec![0; 8]),
        ("four bytes of a length too long", u(0x7fff_fffc)),
        ("eight bytes of a length too long", [u(0x7fff_fffc), u(0)].concat()),
        ("length 262140", [u(262_140), u(0)].concat()),
        ("length 262144", [u(262_144), u(0)].concat()),
        ("length 262148", [u(262_148), u(0)].concat()),
        ("length 262172", [u(262_172), u(0)].concat()),
        ("length 262180", [u(262_180), u(0)].concat()),
        ("length 4", [u(4), u(0)].concat()),
        ("length 13", [u(13), u(0)].concat()),
        ("seven bytes", [u(13), vec![0; 3]].concat()),
    ];
    for (name, bytes) in clear {
        table.add(format!("clear, {name}"), Start::Identified, vec![Step::Raw(bytes)]);
    }
    // The payload, the padding's length as told and as sent.
    let odd: [(&str, Vec<u8>, u8, usize); 9] = [
        ("no payload", vec![], 11, 11),
        ("padding as long as the packet", vec![], 12, 11),
        ("padding longer than the packet", vec![], 13, 11),
        ("padding of 3", vec![2, 0, 0, 0, 0, 0, 0, 0], 3, 3),
        ("padding of 0", vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0, 0),
        ("padding of 251", vec![2, 0, 0, 0, 0, 0, 0, 0], 251, 251),
        ("no payload and padding of 3", vec![], 3, 3),
        ("type 0", vec![0], 10, 10),
        ("type 0 and a body", vec![0, 1, 2, 3], 7, 7),
    ];
    for (name, payload, field, padding) in &odd {
        let step = Step::Padded(payload.clone(), *field, *padding);
        table.add(format!("clear, {name}"), Start::Identified, vec![step, Step::Poke]);
    }

    for (cipher, mac) in [
        ("aes128-ctr", "hmac-sha2-256"),
        ("aes256-ctr", "umac-64-etm@openssh.com"),
        ("aes128-gcm@openssh.com", "none"),
        ("chacha20-poly1305@openssh.com", "none"),
    ] {
        let offer = Offer {
            cipher,
            mac,
            ..Offer::default()
        };
        let etm = mac.contains("etm");
        // Whole blocks count the length field where it is encrypted with
        // the packet.
        let apart = etm || mac == "none";
        let mut add = |name: &str, step: Step| {
            table
                .add(format!("{cipher} {mac}, {name}"), Start::Keyed, vec![step, Step::Poke])
                .offer = offer.clone();
        };
        add("a packet as it should be", send(ask()));
        add("a changed packet", Step::Forged(ask()));
        for (payload, name) in [(vec![], "no payload"), (vec![0], "type 0")] {
            let fill = if cipher.starts_with("chacha") { 8 } else { 16 };
            let used = 1 + payload.len() + if apart { 0 } else { 4 };
            let padding = fill - used;
            add(name, Step::Padded(payload, padding as u8, padding));
            let packet = padding + used;
            if name == "no payload" {
                let length = (packet - if apart { 0 } else { 4 }) as u8;
                add("padding as long as the packet", Step::Padded(vec![], length, padding));
                add("padding longer than the packet", Step::Padded(vec![], length + 1, padding));
            }
        }
        let used = if apart { 1 } else { 5 };
        let payload = [vec![2], vec![0; 15 - used + 16 - 3]].concat();
        add("padding of 3", Step::Padded(payload, 3, 3));
        if apart && !cipher.starts_with("chacha") {
            for length in [0_u32, 4, 16, 17, 262_128, 262_144, 262_160, 262_176, 262_192, u32::MAX] {
                add(&format!("four bytes of length {length}"), Step::Raw(u(length)));
            }
        }
        // The sizes of small answers, and what their padding holds.
        let probe = table.add(
            format!("{cipher} {mac}, the framing of the answers"),
            Start::Keyed,
            vec![
                send(service(b"ssh-userauth")),
                send(password(b"probe", b"probe")),
                send(ask()),
                send(m(90, &[&s("session"), &u(0), &u(1 << 21), &u(32768)])),
                send(m(98, &[&u(0), &s("foo"), &[1]])),
                send(m(98, &[&u(0), &s("exec"), &[1], &s("printf 1; sleep 0.2; printf 22; sleep 0.2; printf 333")])),
            ],
        );
        probe.offer = Offer {
            framing: true,
            ..offer.clone()
        };
        probe.offer.kex = if etm { LOOSE } else { STRICT };
    }

    let zlib = Offer {
        compression: "zlib@openssh.com",
        framing: true,
        ..Offer::default()
    };
    let steps = vec![
        send(ask()),
        send(m(2, &[&s(vec![b'a'; 200_000])])),
        send(ask()),
        send(m(2, &[&s(vec![b'a'; 262_000])])),
        send(m(2, &[&s(vec![b'a'; 300_000])])),
        send(ask()),
    ];
    table.add("compressed, large messages", Start::LoggedIn, steps).offer = zlib.clone();
    let steps = vec![send(vec![]), Step::Poke];
    table.add("compressed, no payload", Start::LoggedIn, steps).offer = zlib.clone();
    let steps = vec![send(service(b"ssh-userauth")), send(password(b"probe", b"probe")), send(ask())];
    table.add("compressed, from the login on", Start::Keyed, steps).offer = zlib;
}

fn lists(table: &mut Table) {
    let offer = Offer::default();
    let with = |kex: &str| offer.kexinit_with(kex, 0);
    let list = |index: usize, value: &[u8], follows: u8, tail: &[u8]| {
        let mut lists = [
            STRICT, "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256",
            "none", "none", "", "",
        ]
        .map(str::as_bytes);
        lists[index] = value;
        kexinit_of(lists, follows, tail)
    };
    let kexinits: Vec<(&str, Vec<u8>)> = vec![
        ("zero at the end of a list", list(0, b"curve25519-sha256\0", 0, b"")),
        ("zero inside a list", list(0, b"curve25519-sha256\0,a", 0, b"")),
        ("two zeros at the end of a list", list(0, b"curve25519-sha256\0\0", 0, b"")),
        ("zero for the languages", list(9, b"\0", 0, b"")),
        ("zero at the end of the ciphers", list(2, b"aes128-ctr\0", 0, b"")),
        ("a byte behind it", list(9, b"", 0, b"\0")),
        ("guess marked with 2", list(9, b"", 2, b"")),
        ("the server's extension marker first", with("ext-info-s,curve25519-sha256")),
        ("the server's extension marker last", with("curve25519-sha256,ext-info-s")),
        ("the server's strict marker first", with("kex-strict-s-v00@openssh.com,curve25519-sha256")),
        ("the client's markers only", with("ext-info-c,kex-strict-c-v00@openssh.com")),
        ("the client's markers first", with("ext-info-c,kex-strict-c-v00@openssh.com,curve25519-sha256")),
        ("no algorithm in common", with("x")),
        ("no host key in common", list(1, b"x", 0, b"")),
        ("no cipher in common", list(2, b"x", 0, b"")),
        ("no MAC in common", list(4, b"x", 0, b"")),
        ("no compression in common", list(6, b"x", 0, b"")),
        ("no MAC with a cipher that needs none", {
            let gcm = "aes128-gcm@openssh.com";
            let lists = ["curve25519-sha256", "ssh-ed25519", gcm, gcm, "x", "x", "none", "none", "", ""];
            kexinit_of(lists.map(str::as_bytes), 0, b"")
        }),
        ("cut short", vec![20; 12]),
        ("without the reserved field", {
            let mut kexinit = offer.kexinit();
            kexinit.truncate(kexinit.len() - 4);
            kexinit
        }),
    ];
    for (name, kexinit) in kexinits {
        let start = Start::Identified;
        let steps = vec![send(kexinit), send(ecdh_init()), send(vec![21])];
        table.add(format!("KEXINIT, {name}"), start, steps);
    }

    // The client's guess: whether it is right, and what a wrong one drops.
    let first = "mlkem768x25519-sha256";
    for (name, kex, host_key) in [
        ("right", format!("{first},ext-info-c"), "rsa-sha2-512"),
        ("another method", "curve25519-sha256,ext-info-c".to_owned(), "rsa-sha2-512"),
        ("another host key", format!("{first},ext-info-c"), "ssh-ed25519"),
        ("marker before it", format!("ext-info-c,{first}"), "rsa-sha2-512"),
        ("strict, another method", "curve25519-sha256,kex-strict-c-v00@openssh.com".to_owned(), "rsa-sha2-512"),
    ] {
        let offer = Offer {
            host_key,
            ..Offer::default()
        };
        // The wrong half of a KEX_ECDH_INIT: an answer shows that it was
        // looked at.
        for (dropped, payload) in [
            ("KEX_ECDH_INIT", ecdh_init()),
            ("IGNORE", m(2, &[&s("x")])),
            ("DEBUG", m(4, &[&[0], &s("x"), &s("")])),
            ("UNIMPLEMENTED", m(3, &[&u(0)])),
            ("DISCONNECT", m(1, &[&u(11), &s("x"), &s("")])),
            ("SERVICE_REQUEST", service(b"ssh-userauth")),
            ("NEWKEYS", vec![21]),
            ("KEXINIT", offer.kexinit()),
            ("type 0", vec![0]),
            ("type 34", m(34, &[&u(2048), &u(2048), &u(2048)])),
            ("type 49", vec![49]),
            ("type 50", vec![50]),
            ("PING", m(192, &[&s("x")])),
            ("type 200", vec![200]),
        ] {
            if !name.contains("another method") && dropped != "KEX_ECDH_INIT" {
                continue;
            }
            let steps = vec![
                send(offer.kexinit_with(&kex, 1)),
                send(payload),
                send(ecdh_init()),
                send(vec![21]),
                send(service(b"ssh-userauth")),
            ];
            table.add(format!("guess, {name}, {dropped}"), Start::Identified, steps).offer = offer.clone();
        }
    }

    // Points of the NIST curves.
    for (curve, length) in [("nistp256", 32), ("nistp384", 48), ("nistp521", 66)] {
        let offer = Offer {
            kex: match length {
                32 => "ecdh-sha2-nistp256",
                48 => "ecdh-sha2-nistp384",
                _ => "ecdh-sha2-nistp521",
            },
            ..Offer::default()
        };
        // The generator of each curve, whole and compressed.
        let (x, y, sign) = generator(length);
        let points = [
            ("whole", [vec![4], x.clone(), y].concat()),
            ("compressed", [vec![sign], x.clone()].concat()),
            ("compact", [vec![5], x].concat()),
            ("at infinity", vec![0]),
            ("empty", vec![]),
            ("off the curve", vec![4; 1 + 2 * length]),
        ];
        for (name, point) in points {
            let steps = vec![Step::Send(vec![offer.kexinit(), m(30, &[&s(point)])])];
            table.add(format!("{curve}, a point {name}"), Start::Identified, steps).offer = offer.clone();
        }
    }
    let low = [0; 32];
    for (name, point) in [("of low order", &low[..]), ("too short", &low[1..])] {
        let steps = vec![Step::Send(vec![offer.kexinit(), m(30, &[&s(point)])])];
        table.add(format!("curve25519, a point {name}"), Start::Identified, steps);
    }
    let trailing = [ecdh_init(), vec![0]].concat();
    let steps = vec![Step::Send(vec![offer.kexinit(), trailing])];
    table.add("curve25519, a byte behind the point", Start::Identified, steps);
}

/// The generator of a NIST curve, and the first byte of its compressed form.
fn generator(length: usize) -> (Vec<u8>, Vec<u8>, u8) {
    use elliptic_curve::sec1::ToSec1Point;
    let point = match length {
        32 => p256::ProjectivePoint::GENERATOR.to_affine().to_sec1_point(false).to_bytes().to_vec(),
        48 => p384::ProjectivePoint::GENERATOR.to_affine().to_sec1_point(false).to_bytes().to_vec(),
        _ => p521::ProjectivePoint::GENERATOR.to_affine().to_sec1_point(false).to_bytes().to_vec(),
    };
    let (x, y) = point[1..].split_at(length);
    (x.to_vec(), y.to_vec(), 2 + (y[length - 1] & 1))
}

/// Every kind of message in every state: which of them sshd takes, ignores,
/// answers with UNIMPLEMENTED, or ends the connection for.
fn order(table: &mut Table) {
    let offer = Offer::default();
    let signals: Vec<(&str, Vec<u8>)> = vec![
        ("type 0", vec![0]),
        ("DISCONNECT", m(1, &[&u(11), &s("bye"), &s("")])),
        ("DISCONNECT, empty", vec![1]),
        ("IGNORE", m(2, &[&s("x")])),
        ("IGNORE, empty", vec![2]),
        ("UNIMPLEMENTED", m(3, &[&u(1)])),
        ("UNIMPLEMENTED, empty", vec![3]),
        ("UNIMPLEMENTED, a byte behind it", m(3, &[&u(1), &[0]])),
        ("DEBUG", m(4, &[&[1], &s("x"), &s("")])),
        ("DEBUG, empty", vec![4]),
        ("DEBUG, no language", m(4, &[&[1], &s("x")])),
        ("DEBUG, zero inside", m(4, &[&[1], &s("a\0b"), &s("")])),
        ("DEBUG, a byte behind it", m(4, &[&[1], &s("x"), &s(""), &[0]])),
        ("SERVICE_REQUEST", service(b"ssh-userauth")),
        ("SERVICE_REQUEST, empty", vec![5]),
        ("SERVICE_REQUEST, a byte behind it", [service(b"ssh-userauth"), vec![0]].concat()),
        ("SERVICE_REQUEST, another", service(b"ssh-connection")),
        ("SERVICE_ACCEPT", m(6, &[&s("ssh-userauth")])),
        ("EXT_INFO", m(7, &[&u(0)])),
        ("EXT_INFO, empty", vec![7]),
        ("EXT_INFO, a byte behind it", m(7, &[&u(0), &[0]])),
        ("EXT_INFO, short of an entry", m(7, &[&u(2), &s("a"), &s("b")])),
        ("EXT_INFO, 1023 entries announced", m(7, &[&u(1023)])),
        ("EXT_INFO, 1024 entries announced", m(7, &[&u(1024)])),
        ("type 8", vec![8]),
        ("type 19", vec![19]),
        ("KEXINIT", offer.kexinit()),
        ("KEXINIT, empty", vec![20]),
        ("NEWKEYS", vec![21]),
        ("NEWKEYS, a byte behind it", vec![21, 0]),
        ("type 22", vec![22]),
        ("KEX_ECDH_INIT", ecdh_init()),
        ("KEX_ECDH_INIT, empty", vec![30]),
        ("type 31", vec![31]),
        ("type 34", vec![34]),
        ("type 49", vec![49]),
        ("USERAUTH_REQUEST, empty", vec![50]),
        ("type 51", vec![51]),
        ("type 52", vec![52]),
        ("type 53", vec![53]),
        ("type 60", vec![60]),
        ("type 61", vec![61]),
        ("type 63", vec![63]),
        ("type 64", vec![64]),
        ("type 65", vec![65]),
        ("type 66", vec![66]),
        ("type 79", vec![79]),
        ("GLOBAL_REQUEST", ask()),
        ("REQUEST_SUCCESS", vec![81]),
        ("REQUEST_SUCCESS, a body", vec![81, 0]),
        ("REQUEST_FAILURE", vec![82]),
        ("REQUEST_FAILURE, a body", vec![82, 0]),
        ("CHANNEL_OPEN", m(90, &[&s("session"), &u(0), &u(1 << 21), &u(32768)])),
        ("CHANNEL_OPEN_CONFIRMATION", m(91, &[&u(0), &u(0), &u(0), &u(0)])),
        ("CHANNEL_OPEN_FAILURE", m(92, &[&u(0), &u(1), &s(""), &s("")])),
        ("CHANNEL_WINDOW_ADJUST", m(93, &[&u(0), &u(1)])),
        ("CHANNEL_DATA", m(94, &[&u(0), &s("x")])),
        ("CHANNEL_SUCCESS", m(99, &[&u(0)])),
        ("CHANNEL_SUCCESS, empty", vec![99]),
        ("CHANNEL_FAILURE", m(100, &[&u(0)])),
        ("CHANNEL_FAILURE, a byte behind it", m(100, &[&u(0), &[0]])),
        ("type 101", vec![101]),
        ("type 191", vec![191]),
        ("PING", m(192, &[&s("x")])),
        ("PING, empty", vec![192]),
        ("PING, a byte behind it", m(192, &[&s("x"), &[0]])),
        ("PONG", m(193, &[&s("x")])),
        ("PONG, empty", vec![193]),
        ("type 194", vec![194]),
        ("type 255", vec![255]),
    ];
    let exchange = || send(ecdh_init());
    let accept = || send(service(b"ssh-userauth"));
    for (name, signal) in &signals {
        let signal = || send(signal.clone());
        for (mode, kex) in [("strict", STRICT), ("loose", LOOSE)] {
            let offer = Offer {
                kex,
                ..Offer::default()
            };
            let kexinit = send(offer.kexinit());
            let start = Start::Identified;
            let mut add = |state: &str, steps: Vec<Step>| {
                table.add(format!("order, {mode}, {state}: {name}"), start, steps).offer = offer.clone();
            };
            add("before KEXINIT", vec![signal(), kexinit.clone(), exchange()]);
            add("after KEXINIT", vec![kexinit.clone(), signal(), exchange(), send(vec![21]), accept()]);
            add("before NEWKEYS", vec![kexinit, exchange(), signal(), send(vec![21]), accept()]);
        }
        let mut add = |state: &str, start: Start, kex: &'static str, steps: Vec<Step>| {
            table.add(format!("order, {state}: {name}"), start, steps).offer.kex = kex;
        };
        add("after NEWKEYS", Start::Keyed, STRICT, vec![signal(), accept()]);
        let wrong = || send(password(b"probe", b"wrong"));
        let login = || send(password(b"probe", b"probe"));
        add("before a request", Start::Service, LOOSE, vec![signal(), login()]);
        add("after a refusal", Start::Service, STRICT, vec![wrong(), signal(), login()]);
        add("after the login", Start::LoggedIn, STRICT, vec![signal(), send(ask())]);
        let offer = Offer::default();
        let kexinit = || send(offer.kexinit());
        let after = || Step::Send(vec![vec![21], ask()]);
        add("in a re-key after KEXINIT", Start::LoggedIn, STRICT, vec![kexinit(), signal(), exchange(), after()]);
        add("in a re-key before NEWKEYS", Start::LoggedIn, LOOSE, vec![kexinit(), exchange(), signal(), after()]);
    }
}

fn extensions(table: &mut Table) {
    let in_auth = "ext-info-in-auth@openssh.com";
    let info = |entries: &[(&str, &[u8])]| {
        let mut message = m(7, &[&u(entries.len() as u32)]);
        for (name, value) in entries {
            message.extend([s(name), s(value)].concat());
        }
        message
    };
    let wrong = || send(password(b"probe", b"wrong"));
    for (name, message) in [
        ("in-auth 0", info(&[(in_auth, b"0")])),
        ("in-auth 1", info(&[(in_auth, b"1")])),
        ("in-auth 0 with a zero", info(&[(in_auth, b"0\0")])),
        ("in-auth empty", info(&[(in_auth, b"")])),
        ("others and in-auth", info(&[("x", b"\xff\0"), (in_auth, b"0"), ("y", b"")])),
        ("name not UTF-8", info(&[("x", b"")]).iter().map(|byte| if *byte == b'x' { 0xff } else { *byte }).collect()),
        ("in-auth twice", info(&[(in_auth, b"0"), (in_auth, b"1")])),
    ] {
        let steps = vec![Step::Send(vec![message, service(b"ssh-userauth")]), wrong(), wrong()];
        table.add(format!("EXT_INFO, {name}"), Start::Keyed, steps);
    }
    let both = vec![info(&[]), info(&[(in_auth, b"0")]), service(b"ssh-userauth")];
    table.add("EXT_INFO, twice", Start::Keyed, vec![Step::Send(both), wrong()]);
    let steps = vec![send(info(&[(in_auth, b"0")])), wrong()];
    table.add("EXT_INFO, after the service", Start::Service, steps);
    let steps = vec![send(info(&[(in_auth, b"0")])), send(service(b"ssh-userauth")), wrong()];
    table.add("EXT_INFO, not announced", Start::Keyed, steps).offer.kex = "curve25519-sha256";
    let steps = vec![
        Step::Send(vec![info(&[(in_auth, b"0")]), service(b"ssh-userauth")]),
        send(password(b"probe", b"probe")),
    ];
    table.add("EXT_INFO, in-auth and a login at once", Start::Keyed, steps);
    let steps = vec![
        Step::Send(vec![info(&[(in_auth, b"0")]), service(b"ssh-userauth")]),
        send(auth(b"probe", b"foo", b"none", b"")),
        wrong(),
    ];
    table.add("EXT_INFO, in-auth and another service", Start::Keyed, steps);

    // The server's lists, and the markers that are for the first exchange.
    let offer = Offer::default();
    let exchange = vec![offer.kexinit(), ecdh_init()];
    let probe = table.add(
        "the lists of a re-key",
        Start::LoggedIn,
        vec![Step::Send(exchange), Step::Send(vec![vec![21], ask()])],
    );
    probe.offer.lists = true;
    let steps = vec![
        Step::Send(vec![offer.kexinit(), ecdh_init()]),
        Step::Send(vec![vec![21], ask(), vec![200]]),
        send(ask()),
    ];
    table.add("strict marker in a re-key only", Start::LoggedIn, steps.clone()).offer.kex = LOOSE;
    table.add("strict marker in both", Start::LoggedIn, steps).offer.kex = STRICT;
    let steps = vec![
        Step::Send(vec![offer.kexinit_with("curve25519-sha256", 0), ecdh_init()]),
        Step::Send(vec![vec![21], ask(), vec![200]]),
        send(ask()),
    ];
    table.add("strict marker in the first exchange only", Start::LoggedIn, steps);

    // The server's NEWKEYS and what follows it, before the client's.
    for (name, kex) in [("strict", STRICT), ("loose", LOOSE)] {
        let steps = vec![
            send(Offer { kex, ..Offer::default() }.kexinit()),
            send(ecdh_init()),
            Step::Listen,
            Step::Send(vec![vec![21], vec![200], service(b"ssh-userauth")]),
        ];
        table.add(format!("{name}, the client's NEWKEYS comes late"), Start::Identified, steps).offer.kex = kex;
    }
    let steps = vec![
        send(offer.kexinit()),
        send(ask()),
        Step::Send(vec![ask(), vec![200], m(192, &[&s("x")]), m(90, &[&s("session"), &u(7), &u(9), &u(9)])]),
        send(ecdh_init()),
        Step::Send(vec![vec![9], ask()]),
        Step::Send(vec![vec![21], ask()]),
    ];
    table.add("re-key, requests before KEX_ECDH_INIT", Start::LoggedIn, steps);
    let zlib = Offer {
        compression: "zlib@openssh.com",
        ..Offer::default()
    };
    let steps = vec![
        Step::Send(vec![zlib.kexinit(), ecdh_init()]),
        send(ask()),
        Step::Send(vec![vec![21], ask()]),
        send(ask()),
    ];
    table.add("re-key, to zlib", Start::LoggedIn, steps.clone()).offer.framing = true;
    let steps = vec![
        Step::Send(vec![offer.kexinit(), ecdh_init()]),
        send(ask()),
        Step::Send(vec![vec![21], ask()]),
        send(ask()),
    ];
    let probe = table.add("re-key, from zlib", Start::LoggedIn, steps);
    probe.offer = zlib;
    probe.offer.framing = true;
}

fn authentication(table: &mut Table) {
    let login = || send(password(b"probe", b"probe"));
    let wrong = || send(password(b"probe", b"wrong"));
    let long = vec![b'a'; 2000];
    let first: Vec<(&str, Vec<u8>)> = vec![
        ("long", service(&long)),
        ("not UTF-8", service(b"\xff")),
        ("zero at the end", service(b"ssh-userauth\0")),
        ("zero inside", service(b"ssh-user\0auth")),
        ("empty", service(b"")),
        ("control characters", service(b"a\nb\x01")),
    ];
    for (name, request) in first {
        table.add(format!("service, {name}"), Start::Keyed, vec![send(request), Step::Poke]);
    }
    let right = [&[0][..], &s("probe")].concat();
    let one: Vec<(&str, Vec<u8>)> = vec![
        ("user with a role", password(b"probe/role", b"probe")),
        ("user with a style", password(b"probe:style", b"probe")),
        ("user with a role and a style", password(b"probe/role:style", b"probe")),
        ("user with a style and a role", password(b"probe:style/role", b"probe")),
        ("user of a role only", password(b"/role", b"probe")),
        ("user empty", password(b"", b"probe")),
        ("user zero at the end", password(b"probe\0", b"probe")),
        ("user zero inside", password(b"pro\0be", b"probe")),
        ("user not UTF-8", password(b"\xff\xfe", b"probe")),
        ("user unknown", password(b"nobody-here", b"probe")),
        ("user long", password(&long, b"probe")),
        ("service another", auth(b"probe", b"foo", b"password", &right)),
        ("service empty", auth(b"probe", b"", b"password", &right)),
        ("service not UTF-8", auth(b"probe", b"\xff", b"password", &right)),
        ("service zero at the end", auth(b"probe", b"ssh-connection\0", b"password", &right)),
        ("service zero inside", auth(b"probe", b"ssh\0connection", b"password", &right)),
        ("method empty", auth_as(b"probe", b"", b"")),
        ("method unknown", auth_as(b"probe", b"foo", b"bar")),
        ("method not UTF-8", auth_as(b"probe", b"\xff", b"")),
        ("method zero at the end", auth_as(b"probe", b"password\0", &right)),
        ("method zero inside", auth_as(b"probe", b"pass\0word", &right)),
        ("none", auth_as(b"probe", b"none", b"")),
        ("none, a byte behind it", auth_as(b"probe", b"none", b"x")),
        ("password empty", password(b"probe", b"")),
        ("password of 1024", password(b"probe", &long[..1024])),
        ("password of 1025", password(b"probe", &long[..1025])),
        ("password zero at the end", password(b"probe", b"probe\0")),
        ("password zero inside", password(b"probe", b"pro\0be")),
        ("password not UTF-8", password(b"probe", b"\xff")),
        ("password, no body", auth_as(b"probe", b"password", b"")),
        ("password, no string", auth_as(b"probe", b"password", b"\0")),
        ("password, a byte behind it", [password(b"probe", b"probe"), vec![0]].concat()),
        ("password, change", auth_as(b"probe", b"password", &[&[1][..], &s("probe"), &s("new")].concat())),
        ("password, change of one", auth_as(b"probe", b"password", &[&[1][..], &s("probe")].concat())),
        ("password, change and a byte behind it", auth_as(b"probe", b"password", &[&[1][..], &s("probe"), &s("new"), b"x"].concat())),
        ("keyboard-interactive", auth_as(b"probe", b"keyboard-interactive", &[s(""), s("")].concat())),
        ("keyboard-interactive, no body", auth_as(b"probe", b"keyboard-interactive", b"")),
        ("keyboard-interactive, a byte behind it", auth_as(b"probe", b"keyboard-interactive", &[s(""), s(""), vec![0]].concat())),
        ("keyboard-interactive, not UTF-8", auth_as(b"probe", b"keyboard-interactive", &[s(""), s(b"\xff")].concat())),
        ("hostbased, no body", auth_as(b"probe", b"hostbased", b"")),
        ("gssapi-with-mic, no body", auth_as(b"probe", b"gssapi-with-mic", b"")),
        ("no method", m(50, &[&s("probe"), &s("ssh-connection")])),
        ("no service", m(50, &[&s("probe")])),
    ];
    for (name, request) in one {
        // A connection that goes on is told by the login after it, which
        // another user or service would not be allowed.
        table.add(format!("request, {name}"), Start::Service, vec![send(request), login()]);
    }
    let twice: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        ("another user", password(b"root", b"x"), password(b"admin", b"x")),
        ("another role", password(b"probe/a", b"x"), password(b"probe/b", b"probe")),
        ("another style", password(b"probe:a", b"x"), password(b"probe:b", b"probe")),
        ("a style later", password(b"probe", b"x"), password(b"probe:b", b"probe")),
        ("another service", password(b"probe", b"x"), auth(b"probe", b"foo", b"none", b"")),
        ("another service first", auth(b"probe", b"foo", b"none", b""), auth(b"probe", b"foo", b"password", &right)),
        ("long names", password(&long, b"x"), auth(&long[..1500], b"foo", b"none", b"")),
        ("names not UTF-8", password(b"\xff", b"x"), password(b"\xfe", b"x")),
        ("another user and no method", password(b"root", b"x"), m(50, &[&s("admin"), &s("ssh-connection")])),
        ("none twice", auth_as(b"probe", b"none", b""), auth_as(b"probe", b"none", b"")),
        ("none again with a byte behind it", auth_as(b"probe", b"none", b""), auth_as(b"probe", b"none", b"x")),
    ];
    for (name, first, second) in twice {
        table.add(format!("requests, {name}"), Start::Service, vec![send(first), send(second), Step::Poke]);
    }
    table.add("requests, at once", Start::Service, vec![Step::Send(vec![password(b"probe", b"wrong"), password(b"probe", b"probe"), ask()])]);
    table.add("requests, six refused", Start::Service, vec![wrong(), wrong(), wrong(), wrong(), wrong(), wrong(), Step::Poke]);
    table.add(
        "requests, a login and more of them",
        Start::LoggedIn,
        vec![login(), send(auth_as(b"root", b"none", b"")), send(service(b"ssh-userauth")), send(ask())],
    );
}

/// Where a public key request of a probe differs from a right one.
#[derive(Clone)]
struct KeyRequest {
    user: &'static [u8],
    method: &'static [u8],
    key: &'static LazyLock<PrivateKey>,
    algorithm: &'static [u8],
    blob: Option<Vec<u8>>,
    /// The signature, or a function of the right one.
    signature: Option<fn(Vec<u8>) -> Vec<u8>>,
    flag: Option<u8>,
    host_key: Option<fn(&[u8]) -> Vec<u8>>,
    tail: &'static [u8],
}

impl KeyRequest {
    fn query() -> Self {
        Self {
            user: b"probe",
            method: b"publickey",
            key: &AUTHORIZED,
            algorithm: b"ssh-ed25519",
            blob: None,
            signature: None,
            flag: None,
            host_key: None,
            tail: b"",
        }
    }

    fn signed() -> Self {
        Self {
            signature: Some(|signature| signature),
            ..Self::query()
        }
    }

    fn bound(self) -> Self {
        Self {
            method: b"publickey-hostbound-v00@openssh.com",
            host_key: Some(<[u8]>::to_vec),
            ..self
        }
    }

    fn step(self) -> Step {
        Step::Built(Arc::new(move |known| {
            let flag = self.flag.unwrap_or(u8::from(self.signature.is_some()));
            let blob = self.blob.clone().unwrap_or_else(|| self.key.public_key().to_bytes().unwrap());
            let mut body = [&[flag][..], &s(self.algorithm), &s(blob)].concat();
            if let Some(change) = self.host_key {
                body.extend(s(change(&known.host_key)));
            }
            let mut message = auth_as(self.user, self.method, &body);
            if let Some(change) = self.signature {
                let signed = [s(&known.session_id), message.clone()].concat();
                let signature: ssh_key::Signature = self.key.try_sign(&signed).unwrap();
                message.extend(s(change(signature.encode_vec().unwrap())));
            }
            message.extend_from_slice(self.tail);
            message
        }))
    }
}

fn public_keys(table: &mut Table) {
    static RSA: LazyLock<PrivateKey> = LazyLock::new(super::server::rsa_key);
    let query = KeyRequest::query;
    let signed = KeyRequest::signed;
    let mut add = |name: &str, request: KeyRequest| {
        let steps = vec![request.step(), send(password(b"probe", b"probe"))];
        table.add(format!("key, {name}"), Start::Service, steps);
    };
    let bodies = [("no body", &b""[..]), ("no algorithm", b"\0"), ("flag only", b"\x01")];
    add("query", query());
    add("query, a byte behind it", KeyRequest { tail: b"x", ..query() });
    add("query, flag 2", KeyRequest { flag: Some(2), ..query() });
    add("signed", signed());
    add("signed, a byte behind it", KeyRequest { tail: b"x", ..signed() });
    add("signed, no signature", KeyRequest { flag: Some(1), ..query() });
    for (who, key) in [("", &AUTHORIZED), ("a stranger's, ", &STRANGER)] {
        let signed = || KeyRequest { key, ..signed() };
        let query = || KeyRequest { key, ..query() };
        add(&format!("{who}signature x"), KeyRequest { signature: Some(|_| b"x".to_vec()), ..signed() });
        add(&format!("{who}signature empty"), KeyRequest { signature: Some(|_| Vec::new()), ..signed() });
        add(&format!("{who}signature short"), KeyRequest {
            signature: Some(|_| [s("ssh-ed25519"), s([0; 10])].concat()),
            ..signed()
        });
        add(&format!("{who}signature with a byte behind it"), KeyRequest {
            signature: Some(|signature| [signature, vec![0]].concat()),
            ..signed()
        });
        add(&format!("{who}signature of another algorithm"), KeyRequest {
            signature: Some(|_| [s("rsa-sha2-256"), s([1; 256])].concat()),
            ..signed()
        });
        add(&format!("{who}signature of an unknown algorithm"), KeyRequest {
            signature: Some(|_| [s("foo"), s([1; 64])].concat()),
            ..signed()
        });
        add(&format!("{who}signature wrong"), KeyRequest {
            signature: Some(|_| [s("ssh-ed25519"), s([1; 64])].concat()),
            ..signed()
        });
        add(&format!("{who}query and a byte"), KeyRequest { tail: b"x", ..query() });
        add(&format!("{who}signed and a byte"), KeyRequest { tail: b"x", ..signed() });
        add(&format!("{who}bound, query"), query().bound());
        add(&format!("{who}bound, query and a byte"), KeyRequest { tail: b"x", ..query().bound() });
        add(&format!("{who}bound, signed"), signed().bound());
        add(&format!("{who}bound, another host key"), KeyRequest {
            host_key: Some(|_| STRANGER.public_key().to_bytes().unwrap()),
            ..signed().bound()
        });
        add(&format!("{who}bound, host key x"), KeyRequest {
            host_key: Some(|_| b"x".to_vec()),
            ..signed().bound()
        });
        add(&format!("{who}bound, no host key"), KeyRequest {
            method: b"publickey-hostbound-v00@openssh.com",
            ..signed()
        });
    }
    add("stranger's query", KeyRequest { key: &STRANGER, ..query() });
    add("stranger's, signed", KeyRequest { key: &STRANGER, ..signed() });
    let rsa = || KeyRequest { key: &RSA, ..query() };
    for (name, algorithm) in [
        ("unknown", &b"foo"[..]),
        ("empty", b""),
        ("not UTF-8", b"\xff"),
        ("zero at the end", b"ssh-ed25519\0"),
        ("zero inside", b"ssh\0ed25519"),
        ("of another key", b"ecdsa-sha2-nistp256"),
        ("of a certificate", b"ssh-ed25519-cert-v01@openssh.com"),
        ("of a security key", b"sk-ssh-ed25519@openssh.com"),
        ("ssh-dss", b"ssh-dss"),
        ("ssh-rsa", b"ssh-rsa"),
    ] {
        add(&format!("algorithm {name}"), KeyRequest { algorithm, ..query() });
        add(&format!("algorithm {name} and a byte"), KeyRequest { algorithm, tail: b"x", ..query() });
        add(&format!("algorithm {name}, signature x"), KeyRequest {
            algorithm,
            signature: Some(|_| b"x".to_vec()),
            ..signed()
        });
    }
    for (name, algorithm) in [
        ("ssh-rsa", &b"ssh-rsa"[..]),
        ("rsa-sha2-256", b"rsa-sha2-256"),
        ("rsa-sha2-512", b"rsa-sha2-512"),
    ] {
        add(&format!("RSA as {name}"), KeyRequest { algorithm, ..rsa() });
        add(&format!("RSA as {name} and a byte"), KeyRequest { algorithm, tail: b"x", ..rsa() });
    }
    for (name, blob) in [
        ("empty", vec![]),
        ("x", b"x".to_vec()),
        ("with a byte behind it", [AUTHORIZED.public_key().to_bytes().unwrap(), vec![0]].concat()),
        ("cut short", AUTHORIZED.public_key().to_bytes().unwrap()[..40].to_vec()),
        ("of an unknown type", s("foo")),
    ] {
        add(&format!("blob {name}"), KeyRequest { blob: Some(blob.clone()), ..query() });
        add(&format!("blob {name} and a byte"), KeyRequest { blob: Some(blob), tail: b"x", ..query() });
    }
    for (who, user) in [("nobody", &b"nobody-here"[..]), ("not UTF-8", b"\xff")] {
        let query = || KeyRequest { user, ..query() };
        let signed = || KeyRequest { user, ..signed() };
        add(&format!("user {who}, query"), query());
        add(&format!("user {who}, query and a byte"), KeyRequest { tail: b"x", ..query() });
        add(&format!("user {who}, signed"), signed());
        add(&format!("user {who}, signed and a byte"), KeyRequest { tail: b"x", ..signed() });
        add(&format!("user {who}, signature x"), KeyRequest { signature: Some(|_| b"x".to_vec()), ..signed() });
        add(&format!("user {who}, algorithm unknown and a byte"), KeyRequest { algorithm: b"foo", tail: b"x", ..query() });
        add(&format!("user {who}, algorithm not UTF-8"), KeyRequest { algorithm: b"\xff", ..query() });
        add(&format!("user {who}, blob x"), KeyRequest { blob: Some(b"x".to_vec()), ..query() });
        add(&format!("user {who}, bound to another host key"), KeyRequest {
            host_key: Some(|_| b"x".to_vec()),
            ..signed().bound()
        });
    }
    for method in ["publickey", "publickey-hostbound-v00@openssh.com"] {
        for (name, body) in bodies {
            let steps = vec![send(auth_as(b"probe", method.as_bytes(), body)), send(password(b"probe", b"probe"))];
            table.add(format!("{method}, {name}"), Start::Service, steps);
        }
    }
}

const OPEN: [u32; 3] = [0, 1 << 21, 32768];

fn open(kind: impl AsRef<[u8]>, body: &[u8]) -> Vec<u8> {
    m(90, &[&s(kind), &OPEN.map(u).concat(), body])
}

fn session(sender: u32) -> Vec<u8> {
    session_with(sender, 1 << 21, 32768)
}

fn session_with(sender: u32, window: u32, packet: u32) -> Vec<u8> {
    m(90, &[&s("session"), &u(sender), &u(window), &u(packet)])
}

fn request(channel: u32, name: impl AsRef<[u8]>, want_reply: u8, body: &[u8]) -> Vec<u8> {
    m(98, &[&u(channel), &s(name), &[want_reply], body])
}

fn exec(channel: u32, command: impl AsRef<[u8]>) -> Vec<u8> {
    request(channel, "exec", 1, &s(command))
}

fn pty(term: &[u8]) -> Vec<u8> {
    request(0, "pty-req", 1, &[s(term), [80, 24, 0, 0].map(u).concat(), s([0])].concat())
}

fn data(channel: u32, bytes: impl AsRef<[u8]>) -> Vec<u8> {
    m(94, &[&u(channel), &s(bytes)])
}

fn extended(channel: u32, kind: u32, bytes: impl AsRef<[u8]>) -> Vec<u8> {
    m(95, &[&u(channel), &u(kind), &s(bytes)])
}

fn adjust(channel: u32, bytes: u32) -> Vec<u8> {
    m(93, &[&u(channel), &u(bytes)])
}

const EOF: u8 = 96;
const CLOSE: u8 = 97;

fn on(kind: u8, channel: u32) -> Vec<u8> {
    m(kind, &[&u(channel)])
}

/// Requests and their strings.
fn requests(table: &mut Table) {
    let global = |name: &[u8], want_reply: u8, body: &[u8]| m(80, &[&s(name), &[want_reply], body]);
    let address = |host: &[u8], port: u32| [s(host), u(port)].concat();
    let globals: Vec<(&str, Vec<u8>)> = vec![
        ("forward", global(b"tcpip-forward", 1, &address(b"127.0.0.1", 0))),
        ("forward, no reply", global(b"tcpip-forward", 0, &address(b"127.0.0.1", 0))),
        ("forward, low port", global(b"tcpip-forward", 1, &address(b"", 1))),
        ("forward, port 70000", global(b"tcpip-forward", 1, &address(b"", 70000))),
        ("forward, a byte behind it", global(b"tcpip-forward", 1, &[address(b"", 1), vec![0]].concat())),
        ("forward, no body", global(b"tcpip-forward", 1, b"")),
        ("forward, host not UTF-8", global(b"tcpip-forward", 1, &address(b"\xff", 1))),
        ("forward, zero in the host", global(b"tcpip-forward", 1, &address(b"a\0b", 1))),
        ("cancel", global(b"cancel-tcpip-forward", 1, &address(b"", 1))),
        ("cancel, a byte behind it", global(b"cancel-tcpip-forward", 1, &[address(b"", 1), vec![0]].concat())),
        ("cancel, no body", global(b"cancel-tcpip-forward", 1, b"")),
        ("cancel, host not UTF-8", global(b"cancel-tcpip-forward", 1, &address(b"\xff", 1))),
        ("socket forward, a byte behind it", global(b"streamlocal-forward@openssh.com", 1, &[s("/nowhere/x"), vec![0]].concat())),
        ("socket forward, no body", global(b"streamlocal-forward@openssh.com", 1, b"")),
        ("socket forward, not UTF-8", global(b"streamlocal-forward@openssh.com", 1, &s(b"/nowhere/\xff"))),
        ("socket cancel, a byte behind it", global(b"cancel-streamlocal-forward@openssh.com", 1, &[s("/nowhere/x"), vec![0]].concat())),
        ("socket cancel, no body", global(b"cancel-streamlocal-forward@openssh.com", 1, b"")),
        ("no-more-sessions, a byte behind it", global(b"no-more-sessions@openssh.com", 1, b"x")),
        ("keepalive", global(b"keepalive@openssh.com", 1, b"x")),
        ("no want_reply", m(80, &[&s("x")])),
        ("want_reply 2", global(b"x", 2, b"")),
        ("empty name", global(b"", 1, b"")),
        ("zero at the end of the name", global(b"no-more-sessions@openssh.com\0", 1, b"")),
        ("zero inside the name", global(b"a\0b", 1, b"")),
        ("prove, no keys", global(b"hostkeys-prove-00@openssh.com", 1, b"")),
        ("prove, x", global(b"hostkeys-prove-00@openssh.com", 1, &s("x"))),
        ("prove, cut short", global(b"hostkeys-prove-00@openssh.com", 1, b"\0\0\0\x05a")),
        ("prove, unknown key", global(b"hostkeys-prove-00@openssh.com", 1, &s(STRANGER.public_key().to_bytes().unwrap()))),
    ];
    for (name, request) in globals {
        table.add(format!("global, {name}"), Start::LoggedIn, vec![send(request), send(ask())]);
    }
    // Proofs of host keys: of the one of the key exchange, whose blob the
    // client knows.
    let prove = |blobs: fn(&[u8]) -> Vec<Vec<u8>>| {
        Step::Built(Arc::new(move |known| {
            let blobs: Vec<u8> = blobs(&known.host_key).iter().flat_map(s).collect();
            m(80, &[&s("hostkeys-prove-00@openssh.com"), &[1], &blobs])
        }))
    };
    for (name, host_key) in [
        ("ssh-ed25519", "ssh-ed25519"),
        ("rsa-sha2-256", "rsa-sha2-256"),
        ("rsa-sha2-512", "rsa-sha2-512"),
        ("ecdsa", "ecdsa-sha2-nistp256"),
    ] {
        let mut add = |what: &str, blobs: fn(&[u8]) -> Vec<Vec<u8>>| {
            let steps = vec![prove(blobs), send(ask())];
            table.add(format!("prove {name}, {what}"), Start::LoggedIn, steps).offer.host_key = host_key;
        };
        add("once", |key| vec![key.to_vec()]);
        add("three times", |key| vec![key.to_vec(); 3]);
        add("four times", |key| vec![key.to_vec(); 4]);
        add("a byte behind the key", |key| vec![[key, b"x"].concat()]);
        add("known and unknown", |key| vec![key.to_vec(), STRANGER.public_key().to_bytes().unwrap()]);
    }
    // An RSA key is proved with what the client's first lists named.
    let rsa = || {
        Step::Built(Arc::new(|known| {
            let key = known.announced.iter().find(|key| key[4..].starts_with(b"ssh-rsa"));
            m(80, &[&s("hostkeys-prove-00@openssh.com"), &[1], &s(key.unwrap())])
        }))
    };
    for (name, host_key) in [
        ("neither hash", "ssh-ed25519"),
        ("SHA-256", "ssh-ed25519,rsa-sha2-256"),
        ("SHA-512", "ssh-ed25519,rsa-sha2-512"),
        ("both hashes", "ssh-ed25519,rsa-sha2-256,rsa-sha2-512"),
        ("a certificate with SHA-256", "ssh-ed25519,rsa-sha2-256-cert-v01@openssh.com"),
    ] {
        let probe = table.add(format!("prove RSA, {name} named"), Start::LoggedIn, vec![rsa()]);
        probe.offer.host_key = host_key;
    }

    let opens: Vec<(&str, Vec<u8>)> = vec![
        ("x11, no body", open("x11", b"")),
        ("forwarded-tcpip, no body", open("forwarded-tcpip", b"")),
        ("forwarded-streamlocal, no body", open("forwarded-streamlocal@openssh.com", b"")),
        ("auth-agent, a byte behind it", open("auth-agent@openssh.com", b"x")),
        ("unknown", open("foo", b"x")),
        ("type not UTF-8", open(b"\xff", b"")),
        ("type empty", open("", b"")),
        ("type zero at the end", open("session\0", b"")),
        ("type zero inside", open("a\0b", b"")),
        ("no numbers", m(90, &[&s("session")])),
        ("session, a byte behind it", open("session", b"x")),
        ("direct-tcpip, no body", open("direct-tcpip", b"")),
        ("direct-tcpip, host not UTF-8", open("direct-tcpip", &[address(b"\xff", 1), address(b"1.2.3.4", 5)].concat())),
        ("direct-tcpip, zero in the host", open("direct-tcpip", &[address(b"a\0b", 1), address(b"1.2.3.4", 5)].concat())),
        ("direct-tcpip, zero at the end of the host", open("direct-tcpip", &[address(b"127.0.0.1\0", 9), address(b"1.2.3.4", 5)].concat())),
        ("direct-tcpip, originator not UTF-8", open("direct-tcpip", &[address(b"127.0.0.1", 9), address(b"\xff", 5)].concat())),
        ("direct-tcpip, a byte behind it", open("direct-tcpip", &[address(b"127.0.0.1", 9), address(b"1.2.3.4", 5), vec![0]].concat())),
        ("direct-tcpip, closed port", open("direct-tcpip", &[address(b"127.0.0.1", 9), address(b"1.2.3.4", 5)].concat())),
        ("direct-streamlocal, no body", open("direct-streamlocal@openssh.com", b"")),
        ("direct-streamlocal, not UTF-8", open("direct-streamlocal@openssh.com", &[s(b"/nowhere/\xff"), s(""), u(0)].concat())),
        ("direct-streamlocal, a byte behind it", open("direct-streamlocal@openssh.com", &[s("/nowhere/x"), s(""), u(0), vec![0]].concat())),
        ("tun, no body", open("tun@openssh.com", b"")),
        ("tun, mode 1", open("tun@openssh.com", &u(1))),
        ("tun, mode 1 and a unit", open("tun@openssh.com", &[u(1), u(0)].concat())),
        ("tun, mode 5", open("tun@openssh.com", &u(5))),
    ];
    for (name, request) in opens {
        table.add(format!("open, {name}"), Start::LoggedIn, vec![send(request), send(ask())]);
    }
    for ident in [
        &b"SSH-2.0-Twisted"[..],
        b"SSH-2.0-Twisted_24.3",
        b"SSH-2.0-TwistedConch",
        b"SSH-2.0-3.0.1",
        b"SSH-2.0-3.0.5p1",
        b"SSH-2.0-libssh2_1.11",
        b"SSH-2.0-OpenSSH_5.3",
    ] {
        let name = text_of(ident);
        for (mode, number) in [("mode 1", 1), ("mode 5", 5)] {
            let steps = vec![send(open("tun@openssh.com", &u(number)))];
            table.add(format!("open, tun, {mode} for {name}"), Start::LoggedIn, steps).offer.ident = ident;
        }
    }

    let shell = |name: &[u8], body: &[u8]| request(0, name, 1, body);
    let strings: Vec<(&str, Vec<u8>)> = vec![
        ("exec, zero inside", exec(0, b"echo a\0b")),
        ("exec, zero at the end", exec(0, b"echo a\0")),
        ("exec, not UTF-8", exec(0, b"printf '\xff'")),
        ("exec, empty", exec(0, b"")),
        ("exec, no command", shell(b"exec", b"")),
        ("exec, a byte behind it", [exec(0, b"true"), vec![0]].concat()),
        ("shell, a byte behind it", shell(b"shell", b"x")),
        ("pty-req, not UTF-8", pty(b"\xff")),
        ("pty-req, zero inside", pty(b"a\0b")),
        ("pty-req, zero at the end", pty(b"xterm\0")),
        ("pty-req, empty", pty(b"")),
        ("pty-req, no body", shell(b"pty-req", b"")),
        ("pty-req, a byte behind it", [pty(b"xterm"), vec![0]].concat()),
        ("pty-req, no modes", shell(b"pty-req", &[s("xterm"), [80, 24, 0, 0].map(u).concat()].concat())),
        ("env, zero inside the name", shell(b"env", &[s("LA\0NG"), s("C")].concat())),
        ("env, zero inside the value", shell(b"env", &[s("LANG"), s("C\0D")].concat())),
        ("env, zero at the end", shell(b"env", &[s("LANG\0"), s("C\0")].concat())),
        ("env, not UTF-8", shell(b"env", &[s("LANG"), s(b"\xff")].concat())),
        ("env, not accepted", shell(b"env", &[s("FOO"), s("C")].concat())),
        ("env, no value", shell(b"env", &s("LANG"))),
        ("env, a byte behind it", shell(b"env", &[s("LANG"), s("C"), vec![0]].concat())),
        ("subsystem, unknown", shell(b"subsystem", &s("foo"))),
        ("subsystem, not UTF-8", shell(b"subsystem", &s(b"\xff"))),
        ("subsystem, zero inside", shell(b"subsystem", &s(b"a\0b"))),
        ("subsystem, no name", shell(b"subsystem", b"")),
        ("subsystem, a byte behind it", shell(b"subsystem", &[s("foo"), vec![0]].concat())),
        ("x11-req, not UTF-8", shell(b"x11-req", &[vec![0], s(b"\xff"), s("00"), u(0)].concat())),
        ("x11-req, zero inside", shell(b"x11-req", &[vec![0], s(b"a\0b"), s("00"), u(0)].concat())),
        ("x11-req, no body", shell(b"x11-req", b"")),
        ("x11-req, a byte behind it", shell(b"x11-req", &[vec![0], s("MIT-MAGIC-COOKIE-1"), s("00"), u(0), vec![0]].concat())),
        ("auth-agent-req", shell(b"auth-agent-req@openssh.com", b"")),
        ("auth-agent-req, a byte behind it", shell(b"auth-agent-req@openssh.com", b"x")),
        ("signal", shell(b"signal", &s("TERM"))),
        ("signal, unknown", shell(b"signal", &s("FOO"))),
        ("signal, not UTF-8", shell(b"signal", &s(b"\xff"))),
        ("signal, zero inside", shell(b"signal", &s(b"a\0b"))),
        ("signal, no name", shell(b"signal", b"")),
        ("signal, a byte behind it", shell(b"signal", &[s("TERM"), vec![0]].concat())),
        ("window-change", shell(b"window-change", &[80, 24, 0, 0].map(u).concat())),
        ("window-change, no body", shell(b"window-change", b"")),
        ("window-change, a byte behind it", shell(b"window-change", &[[80, 24, 0, 0].map(u).concat(), vec![0]].concat())),
        ("break", shell(b"break", &u(0))),
        ("break, no body", shell(b"break", b"")),
        ("break, a byte behind it", shell(b"break", &[u(0), vec![0]].concat())),
        ("eow", shell(b"eow@openssh.com", b"")),
        ("eow, a byte behind it", shell(b"eow@openssh.com", b"x")),
        ("unknown", shell(b"foo", b"x")),
        ("exit-status", shell(b"exit-status", &u(0))),
        ("no want_reply", m(98, &[&u(0), &s("shell")])),
        ("name zero inside", shell(b"she\0ll", b"")),
        ("name zero at the end", shell(b"window-change\0", &[80, 24, 0, 0].map(u).concat())),
    ];
    for (name, request) in strings {
        let start = Start::LoggedIn;
        table.add(format!("request, {name}, before a program"), start, vec![send(session(0)), send(request.clone()), send(ask())]);
        let running = Step::Send(vec![session(0), exec(0, "sleep 5")]);
        table.add(format!("request, {name}, to a program"), start, vec![running, send(request.clone()), send(ask())]);
        // A program that ended behind a shut window.
        let ended = vec![Step::Send(vec![session_with(0, 0, 32768), exec(0, "echo x")]), send(request), send(ask())];
        table.add(format!("request, {name}, after a program"), start, ended);
    }
    let at_terminal = |request: Vec<u8>| {
        vec![Step::Send(vec![session(0), pty(b"dumb"), exec(0, "sleep 5")]), send(request), send(ask())]
    };
    let shells = Start::LoggedIn;
    table.add("request, break at a terminal", shells, at_terminal(request(0, "break", 1, &u(0))));
    let steps = vec![Step::Send(vec![session(0), pty(b"dumb")]), send(request(0, "break", 1, &u(0)))];
    table.add("request, break before the program at a terminal", shells, steps);
}

fn text_of(ident: &[u8]) -> String {
    String::from_utf8_lossy(&ident[8..]).into_owned()
}

/// Data, windows, and the end of channels.
fn channels(table: &mut Table) {
    let mut add = |name: &str, steps: Vec<Step>| {
        table.add(format!("channel, {name}"), Start::LoggedIn, steps);
    };
    let begin = |command: &str| Step::Send(vec![session(0), exec(0, command)]);

    // Malformed data in each state.
    let malformed: Vec<(&str, Vec<u8>)> = vec![
        ("data, no string", on(94, 0)),
        ("data, a byte behind it", [data(0, "x"), vec![0]].concat()),
        ("extended data", extended(0, 1, "x")),
        ("extended data, no type", on(95, 0)),
        ("extended data, no string", m(95, &[&u(0), &u(1)])),
        ("extended data, a byte behind it", [extended(0, 1, "x"), vec![0]].concat()),
        ("extended data, type 2", extended(0, 2, "x")),
        ("window adjustment, no number", on(93, 0)),
        ("window adjustment, a byte behind it", [adjust(0, 1), vec![0]].concat()),
        ("end of file, a byte behind it", [on(EOF, 0), vec![0]].concat()),
        ("close, a byte behind it", [on(CLOSE, 0), vec![0]].concat()),
    ];
    for (name, message) in malformed {
        let message = || send(message.clone());
        add(&format!("{name}, before a program"), vec![send(session(0)), message(), send(ask())]);
        add(&format!("{name}, to a program"), vec![begin("sleep 5"), message(), send(ask())]);
        let eof = || send(on(EOF, 0));
        add(&format!("{name}, after the end of file"), vec![begin("sleep 5"), eof(), message(), send(ask())]);
        let close = Step::Send(vec![on(EOF, 0), on(CLOSE, 0)]);
        add(&format!("{name}, after the client's close"), vec![begin("sleep 5"), close, message(), send(ask())]);
        add(&format!("{name}, after the server's close"), vec![begin("true"), message(), send(ask())]);
        add(&format!("{name}, after both's close"), vec![begin("true"), send(on(CLOSE, 0)), message(), send(ask())]);
    }

    // What comes in one piece is taken before the channels are looked at.
    let close = || on(CLOSE, 0);
    let pieces: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("close and open", vec![close(), session(5)]),
        ("close twice", vec![close(), close()]),
        ("close and a request", vec![close(), request(0, "foo", 1, b"")]),
        ("close and data", vec![close(), data(0, "x")]),
        ("close, a global request and open", vec![close(), ask(), session(5)]),
        ("open and an unknown message", vec![session(5), vec![200], session(6)]),
        ("open and a fatal message", vec![session(5), vec![4]]),
        ("a request and a fatal message", vec![request(0, "foo", 1, b""), vec![4]]),
        ("a global request and a fatal message", vec![ask(), vec![4]]),
        ("open and a disconnect", vec![session(5), vec![5]]),
        ("open and type 0", vec![session(5), vec![0]]),
        ("a PING and a fatal message", vec![m(192, &[&s("x")]), vec![4]]),
        ("a request, an unknown message and a fatal message", vec![
            request(0, "x", 1, b""),
            vec![250],
            vec![4],
        ]),
        ("a request and a disconnect", vec![
            request(0, "x", 1, b""),
            m(1, &[&[0, 0, 0, 11], &s("bye"), &s("")]),
        ]),
        ("a request and a message for no channel", vec![
            request(0, "x", 1, b""),
            on(CLOSE, 7),
        ]),
    ];
    for (name, piece) in pieces {
        add(&format!("in one piece, {name}"), vec![send(session(0)), Step::Send(piece), send(ask())]);
    }

    let wait = |millis| Step::Pause(millis);
    add("a program behind a shut window", vec![
        Step::Send(vec![session_with(0, 0, 32768), exec(0, "echo x")]),
        Step::Send(vec![session(1), exec(1, "echo y")]),
        send(adjust(0, 10)),
        send(close()),
    ]);
    add("two programs, one behind a shut window", vec![
        Step::Send(vec![session_with(0, 1, 32768), exec(0, "echo xyz; sleep 0.6; exit 3")]),
        Step::Send(vec![session(1), exec(1, "echo y; echo z >&2")]),
        wait(700),
        send(adjust(0, 10)),
    ]);
    add("output gathers behind a shut window", vec![
        Step::Send(vec![session_with(0, 0, 32768), exec(0, "echo a; sleep 0.2; echo b; sleep 0.2; echo c")]),
        wait(600),
        send(adjust(0, 100)),
    ]);
    add("output gathers behind a small window", vec![
        Step::Send(vec![session_with(0, 3, 32768), exec(0, "echo a; sleep 0.2; echo b; sleep 0.2; echo c")]),
        wait(600),
        send(adjust(0, 2)),
        send(adjust(0, 100)),
    ]);
    add("output that fills the window", vec![
        Step::Send(vec![session_with(0, 2, 32768), exec(0, "echo x")]),
        wait(300),
        send(adjust(0, 1)),
    ]);
    add("a program without output behind a shut window", vec![
        Step::Send(vec![session_with(0, 0, 32768), exec(0, "exit 3")]),
        wait(300),
        send(adjust(0, 1)),
    ]);
    add("close of a program without output behind a shut window", vec![
        Step::Send(vec![session_with(0, 0, 32768), exec(0, "exit 3")]),
        wait(300),
        send(close()),
    ]);
    add("eow before errors behind a shut window", vec![
        Step::Send(vec![session_with(0, 0, 32768), exec(0, "echo x; echo y >&2; exit 3")]),
        wait(300),
        send(request(0, "eow@openssh.com", 0, b"")),
        send(adjust(0, 100)),
    ]);
    add("both streams gather behind a shut window", vec![
        Step::Send(vec![session_with(0, 0, 32768), exec(0, "echo a; sleep 0.2; echo b >&2; sleep 0.2; echo c")]),
        wait(600),
        send(adjust(0, 100)),
    ]);
    add("packets of 0", vec![
        Step::Send(vec![session_with(0, 1 << 21, 0), exec(0, "echo x")]),
        wait(300),
        send(close()),
    ]);
    add("packets of 0 and a program that goes on", vec![
        Step::Send(vec![session_with(0, 1 << 21, 0), exec(0, "echo x; sleep 1; exit 4")]),
        wait(300),
        send(close()),
        wait(800),
    ]);
    add("close behind a shut window", vec![
        Step::Send(vec![session_with(0, 0, 32768), exec(0, "echo x")]),
        wait(300),
        send(close()),
    ]);
    add("input past a program's end", vec![
        Step::Send(vec![session_with(0, 0, 32768), exec(0, "echo x")]),
        wait(300),
        Step::Send(vec![data(0, vec![b'a'; 32768]); 4]),
        Step::Send(vec![data(0, vec![b'a'; 32768]); 4]),
        send(ask()),
    ]);
    let much: Vec<_> = std::iter::repeat_n(data(0, vec![b'a'; 32768]), 32).collect();
    add("input a program does not read, and its end", vec![
        begin("sleep 1.5"),
        Step::Send([much.clone(), vec![on(EOF, 0)]].concat()),
        wait(1200),
    ]);
    add("input a program does not read", vec![begin("sleep 1.5"), Step::Send(much.clone()), wait(1200)]);
    add("input a program does not read, and a close", vec![
        begin("sleep 1.5"),
        Step::Send([much, vec![close()]].concat()),
        wait(1200),
    ]);
    add("input a program reads, and its end", vec![
        begin("cat >/dev/null"),
        Step::Send(vec![data(0, "x"), on(EOF, 0)]),
    ]);
    add("end of file to a program that does not read", vec![begin("sleep 1.5"), send(on(EOF, 0)), wait(1200)]);
    add("eow to a program", vec![
        begin("sleep 1.5; echo x; echo y >&2; exit 5"),
        send(request(0, "eow@openssh.com", 0, b"")),
        wait(1200),
    ]);
    add("eow behind a shut window", vec![
        Step::Send(vec![session_with(0, 0, 32768), exec(0, "echo x; exit 5")]),
        send(request(0, "eow@openssh.com", 0, b"")),
        send(adjust(0, 10)),
    ]);
    let mut steps: Vec<_> = (0..10).map(|i| Step::Send(vec![session(i), exec(i, "true")])).collect();
    steps.extend([send(session(10)), send(on(CLOSE, 3)), send(session(11))]);
    add("ten sessions not closed", steps);
    add("window adjustment past the limit", vec![send(session(0)), send(adjust(0, u32::MAX)), send(ask())]);
    add("data past the window", vec![
        Step::Send(vec![session(0), exec(0, "sleep 5")]),
        Step::Send(vec![data(0, vec![b'a'; 32768]); 80]),
        send(ask()),
    ]);
    add("data above the packet", vec![begin("cat"), send(data(0, vec![b'a'; 32769])), send(ask())]);
}
