//! When each side of a key exchange changes its keys, and that no key ever
//! seals two packets with the same nonce.
//!
//! The two sessions exchange their packets one at a time here, so that a
//! test can stop between any two of them.

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use crate::cipher::SealingKey;

/// A packet as it was sealed.
#[derive(Debug, Clone, PartialEq)]
struct Sealed {
    /// The key material, a new one for each NEWKEYS of each side.
    key: Vec<u8>,
    mac_key: Vec<u8>,
    seqn: u32,
    /// Plaintext and ciphertext combined. Where a cipher repeats a nonce
    /// under the same key, it repeats this, however it counts its nonces.
    keystream: Vec<[u8; 8]>,
}

type Record = Arc<Mutex<Vec<Sealed>>>;

thread_local! {
    static RECORD: RefCell<Option<Record>> = const { RefCell::new(None) };
}

struct RecordingKey {
    inner: Box<dyn SealingKey + Send>,
    key: Vec<u8>,
    mac_key: Vec<u8>,
    record: Record,
}

/// The key as it is, or, in a test that asked for it, one that writes down
/// what it seals.
pub(crate) fn recorded(
    inner: Box<dyn SealingKey + Send>,
    key: &[u8],
    mac_key: &[u8],
) -> Box<dyn SealingKey + Send> {
    match RECORD.with(|record| record.borrow().clone()) {
        Some(record) => Box::new(RecordingKey {
            inner,
            key: key.to_vec(),
            mac_key: mac_key.to_vec(),
            record,
        }),
        None => inner,
    }
}

impl SealingKey for RecordingKey {
    fn padding_length(&self, plaintext: &[u8]) -> usize {
        self.inner.padding_length(plaintext)
    }

    fn fill_padding(&self, padding_out: &mut [u8]) {
        self.inner.fill_padding(padding_out);
    }

    fn frame_as_openssh(&mut self) {
        self.inner.frame_as_openssh();
    }

    fn tag_len(&self) -> usize {
        self.inner.tag_len()
    }

    fn seal(&mut self, seqn: u32, packet: &mut [u8], tag: &mut [u8]) {
        let plaintext = packet.to_vec();
        self.inner.seal(seqn, packet, tag);
        let keystream = plaintext[4..]
            .chunks_exact(8)
            .zip(packet[4..].chunks_exact(8))
            .map(|(plain, sealed)| std::array::from_fn(|at| plain[at] ^ sealed[at]))
            .collect();
        self.record.lock().unwrap().push(Sealed {
            key: self.key.clone(),
            mac_key: self.mac_key.clone(),
            seqn,
            keystream,
        });
    }
}

mod tests {
    use std::borrow::Cow;
    use std::collections::HashSet;
    use std::num::Wrapping;

    use ssh_key::{Algorithm, PrivateKey};

    use super::*;
    use crate::session::EncryptedState;
    use crate::sshbuffer::{IncomingSshPacket, SSHBuffer};
    use crate::{Disconnect, Error, Preferred, cipher, client, compression, mac, msg, server};

    /// A message that takes the sequence number the test gives it, as if it
    /// had come from the peer.
    const UNKNOWN: [u8; 2] = [9, b'x'];

    const KEX: Cow<'static, [crate::kex::Name]> = Cow::Borrowed(&[
        crate::kex::CURVE25519,
        crate::kex::EXTENSION_SUPPORT_AS_CLIENT,
        crate::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        crate::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
    ]);

    struct Anyone;

    impl server::Handler for Anyone {
        type Error = Error;
    }

    impl client::Handler for Anyone {
        type Error = Error;

        async fn check_server_key(
            &mut self,
            _: &crate::cert::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// What one side has sent and the other has not read.
    #[derive(Default)]
    struct Wire {
        bytes: Vec<u8>,
        reader: SSHBuffer,
    }

    struct Pair {
        server: server::Session,
        client: client::Session,
        to_server: Wire,
        to_client: Wire,
        record: Record,
    }

    macro_rules! deliver {
        ($pair:ident, $session:ident, $wire:ident, $reply:path, $($argument:expr),*) => {{
            let Pair { $session: session, $wire: wire, .. } = &mut *$pair;
            let mut bytes = &wire.bytes[..];
            let key = &mut *session.common.remote_to_local;
            cipher::read(&mut bytes, &mut wire.reader, key).await?;
            wire.bytes = bytes.to_vec();
            let mut packet = session.maybe_decompress(&mut wire.reader)?;
            let message = packet.buffer[0];
            $reply(session, $($argument,)* &mut packet).await?;
            wire.reader.seqn = packet.seqn;
            $pair.written().await;
            message
        }};
    }

    impl Pair {
        fn new(preferred: &Preferred, strict: bool) -> Self {
            let record = Record::default();
            RECORD.with(|slot| *slot.borrow_mut() = Some(record.clone()));

            let mut server = server::authenticated_session();
            server.common.encrypted = None;
            server.common.config = Arc::new(server::Config {
                keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
                preferred: preferred.clone(),
                ..Default::default()
            });
            let (mut client, _, _) = crate::client::tests::keyboard_interactive_session();
            client.common.encrypted = None;
            let mut preferred = preferred.clone();
            if !strict {
                preferred.kex = Cow::Borrowed(&[
                    crate::kex::CURVE25519,
                    crate::kex::EXTENSION_SUPPORT_AS_CLIENT,
                ]);
            }
            client.common.config = Arc::new(client::Config {
                preferred,
                ..Default::default()
            });
            let id = |id: &crate::SshId| id.as_kex_hash_bytes().to_vec();
            server.common.remote_sshid = id(&client.common.config.client_id);
            client.common.remote_sshid = id(&server.common.config.server_id);
            Self {
                server,
                client,
                to_server: Wire::default(),
                to_client: Wire::default(),
                record,
            }
        }

        /// Takes what the sessions have written since.
        async fn written(&mut self) {
            let writer = &mut self.server.common.packet_writer;
            writer.flush_into(&mut self.to_client.bytes).await.unwrap();
            let writer = &mut self.client.common.packet_writer;
            writer.flush_into(&mut self.to_server.bytes).await.unwrap();
        }

        /// The server reads one packet.
        async fn to_server(&mut self) -> Result<u8, Error> {
            Ok(deliver!(self, server, to_server, server::reply, &mut Anyone))
        }

        /// The client reads one packet.
        async fn to_client(&mut self) -> Result<u8, Error> {
            Ok(deliver!(self, client, to_client, client::reply, &mut Anyone, &mut None))
        }

        /// Both get a message they do not know. It did not cross the wire,
        /// as the peer has no right to send it between these two packets.
        async fn unknown(&mut self) -> Result<(), Error> {
            let packet = || IncomingSshPacket {
                buffer: UNKNOWN.to_vec(),
                seqn: Wrapping(7),
            };
            server::reply(&mut self.server, &mut Anyone, &mut packet()).await?;
            client::reply(&mut self.client, &mut Anyone, &mut None, &mut packet()).await?;
            self.written().await;
            Ok(())
        }

        /// Hands over every packet but the two NEWKEYS.
        async fn up_to_newkeys(&mut self) {
            // The client's KEXINIT and the server's, if both are not on the
            // way yet, then the client's half of the exchange.
            loop {
                let before = self.sealed();
                while !self.to_server.bytes.is_empty() && !self.newkeys_next(true) {
                    self.to_server().await.unwrap();
                }
                while !self.to_client.bytes.is_empty() && !self.newkeys_next(false) {
                    self.to_client().await.unwrap();
                }
                if self.newkeys_next(true) && self.newkeys_next(false) {
                    return;
                }
                assert_ne!(self.sealed(), before, "the key exchange stands still");
            }
        }

        /// Whether the next packet to a side is the NEWKEYS of the other:
        /// it waits for that one only, and has computed the new keys.
        fn newkeys_next(&self, to_server: bool) -> bool {
            use crate::kex::SessionKexState::InProgress;
            match to_server {
                true => matches!(&self.server.kex, InProgress(kex) if kex.new_keys().is_some()),
                false => matches!(&self.client.kex, InProgress(kex) if kex.new_keys().is_some()),
            }
        }

        /// How far both have written, in any key.
        fn sealed(&self) -> (usize, usize, usize) {
            (
                self.record.lock().unwrap().len(),
                self.to_server.bytes.len(),
                self.to_client.bytes.len(),
            )
        }

        /// Hands over what is left.
        async fn rest(&mut self) -> (Vec<u8>, Vec<u8>) {
            let (mut to_server, mut to_client) = (Vec::new(), Vec::new());
            while !(self.to_server.bytes.is_empty() && self.to_client.bytes.is_empty()) {
                if !self.to_server.bytes.is_empty() {
                    to_server.push(self.to_server().await.unwrap());
                }
                if !self.to_client.bytes.is_empty() {
                    to_client.push(self.to_client().await.unwrap());
                }
            }
            (to_server, to_client)
        }

        fn login(&mut self) {
            for enc in [&mut self.server.common.encrypted, &mut self.client.common.encrypted] {
                enc.as_mut().unwrap().state = EncryptedState::Authenticated;
            }
        }

        /// Puts a message of the connection layer behind both key exchanges.
        fn traffic(&mut self) {
            for enc in [&mut self.server.common.encrypted, &mut self.client.common.encrypted] {
                let write = &mut enc.as_mut().unwrap().write;
                // A request "x" that wants no answer.
                write.extend_from_slice(&[0, 0, 0, 7, msg::GLOBAL_REQUEST, 0, 0, 0, 1, b'x', 0]);
            }
        }
    }

    /// The ciphers there are, those without a tag of their own with every MAC.
    fn suites() -> Vec<(cipher::Name, mac::Name)> {
        let mut suites = Vec::new();
        for cipher in cipher::ALL_CIPHERS {
            if [cipher::CLEAR, cipher::NONE].contains(cipher) {
                continue;
            }
            if cipher::CIPHERS.get(cipher).unwrap().needs_mac() {
                for mac in mac::ALL_MAC_ALGORITHMS {
                    if **mac != mac::NONE {
                        suites.push((**cipher, **mac));
                    }
                }
            } else {
                suites.push((**cipher, mac::HMAC_SHA256));
            }
        }
        suites
    }

    /// No key sealed two packets with one nonce or one sequence number, and
    /// behind its NEWKEYS a key sealed nothing.
    fn check(record: &[Sealed], strict: bool) {
        let mut numbers = HashSet::new();
        let mut mac_numbers = HashSet::new();
        let mut keystream = HashSet::new();
        for packet in record {
            assert!(numbers.insert((&packet.key, packet.seqn)), "{packet:?}");
            if !packet.mac_key.is_empty() {
                assert!(mac_numbers.insert((&packet.mac_key, packet.seqn)), "{packet:?}");
            }
            for block in &packet.keystream {
                assert!(keystream.insert(block), "{packet:?}");
            }
        }
        let keys: HashSet<_> = record.iter().map(|packet| &packet.key).collect();
        for key in keys {
            let of_key: Vec<_> = record.iter().filter(|packet| &packet.key == key).collect();
            for pair in of_key.windows(2) {
                assert_eq!(pair[1].seqn, pair[0].seqn + 1);
            }
            assert_eq!(of_key[0].seqn == 0, strict);
        }
    }

    /// Runs a first key exchange and several after the login, started by
    /// either side or both, with what either side may send between the two
    /// NEWKEYS, and ends with a DISCONNECT there.
    async fn exchanges(preferred: &Preferred, strict: bool) {
        let mut pair = Pair::new(preferred, strict);
        pair.server.begin_rekey().unwrap();
        pair.client.begin_rekey().unwrap();
        pair.written().await;
        pair.up_to_newkeys().await;
        // The server does not wait for the client's NEWKEYS.
        assert_eq!(pair.record.lock().unwrap().len(), 1);
        assert_eq!(pair.rest().await, (vec![msg::NEWKEYS], vec![msg::NEWKEYS, msg::EXT_INFO]));
        assert_eq!(pair.server.common.strict_kex, strict);
        pair.login();

        for round in 0..4 {
            match round {
                0 => pair.server.begin_rekey().unwrap(),
                1 => pair.client.begin_rekey().unwrap(),
                _ => {
                    pair.server.begin_rekey().unwrap();
                    pair.client.begin_rekey().unwrap();
                }
            }
            pair.traffic();
            pair.written().await;
            pair.up_to_newkeys().await;
            pair.unknown().await.unwrap();
            pair.unknown().await.unwrap();

            if round == 3 {
                break;
            }
            // Each side changed its key with its own NEWKEYS, or the other
            // could not read this. The server's held message is out then,
            // the client's once it has the server's NEWKEYS.
            let (unknown, held) = (msg::UNIMPLEMENTED, msg::GLOBAL_REQUEST);
            let (to_server, to_client) = pair.rest().await;
            assert_eq!(to_server, [msg::NEWKEYS, unknown, unknown, held]);
            assert_eq!(to_client, [msg::NEWKEYS, held, unknown, unknown]);
            assert!(!pair.server.kex.active() && !pair.client.kex.active());
        }
        let before = pair.record.lock().unwrap().len();
        pair.server.disconnect(Disconnect::ByApplication, "", "").unwrap();
        pair.client.disconnect(Disconnect::ByApplication, "", "").unwrap();
        pair.traffic();
        pair.server.flush().unwrap();
        pair.client.flush().unwrap();
        pair.written().await;
        let record = pair.record.lock().unwrap().clone();
        // Each under its new key. What the client holds back stays, while
        // the server holds nothing back any more.
        assert!(record[before..].len() == 3, "{:?}", &record[before..]);
        check(&record, strict);
    }

    /// The check above notices a nonce a cipher repeats.
    #[test]
    fn a_repeated_nonce_is_noticed() {
        let ciphers: HashSet<_> = suites().into_iter().map(|(cipher, _)| cipher).collect();
        assert!(!ciphers.is_empty());
        for cipher in ciphers {
            let record = Record::default();
            RECORD.with(|slot| *slot.borrow_mut() = Some(record.clone()));
            let cipher = *cipher::CIPHERS.get(&cipher).unwrap();
            let key = vec![1; cipher.key_len()];
            let nonce = vec![2; cipher.nonce_len()];
            let mac = *mac::MACS.get(&mac::HMAC_SHA256).unwrap();
            let seal = |label: u8, first| {
                let sealing = cipher.make_sealing_key(&key, &nonce, &[3; 32], mac);
                let mut sealing = recorded(sealing, &[label], &[label]);
                for seqn in first..first + 2 {
                    let mut packet = [vec![0, 0, 0, 28, 10], vec![seqn as u8; 27]].concat();
                    sealing.seal(seqn, &mut packet, &mut vec![0; sealing.tag_len()]);
                }
            };
            seal(1, 0);
            check(&record.lock().unwrap(), true);
            // Another name for the same key does not hide it.
            seal(2, 0);
            let record = record.lock().unwrap().clone();
            assert!(std::panic::catch_unwind(|| check(&record, true)).is_err());
        }
    }

    fn one_suite() -> Preferred {
        Preferred {
            kex: KEX,
            key: Cow::Borrowed(&[Algorithm::Ed25519]),
            compression: Cow::Borrowed(&[compression::NONE]),
            ..Preferred::DEFAULT
        }
    }

    /// A KEXINIT may be as large as a packet. The connection does not keep
    /// those of an exchange that is over, of the first one only the host key,
    /// which the client may name when it authenticates.
    #[tokio::test]
    async fn kexinits_are_not_kept() {
        let mut pair = Pair::new(&one_suite(), true);
        pair.server.begin_rekey().unwrap();
        pair.client.begin_rekey().unwrap();
        pair.written().await;
        pair.up_to_newkeys().await;
        pair.rest().await;
        let exchange = pair.server.common.encrypted.as_ref().unwrap().exchange.as_ref().unwrap();
        assert!(!exchange.server_host_key.is_empty());
        assert!(exchange.client_kex_init.is_empty());
        assert!(exchange.server_kex_init.is_empty());

        // Nor those of a later one.
        pair.login();
        pair.client.begin_rekey().unwrap();
        pair.written().await;
        pair.up_to_newkeys().await;
        pair.rest().await;
        assert!(!pair.server.kex.active() && !pair.client.kex.active());
        for enc in [&pair.server.common.encrypted, &pair.client.common.encrypted] {
            let exchange = enc.as_ref().unwrap().exchange.as_ref().unwrap();
            assert!(exchange.client_kex_init.is_empty() && exchange.server_kex_init.is_empty());
        }
    }

    /// Where NEWKEYS cannot be written, the key stays as it is and the
    /// session ends with nothing behind what it wrote before.
    #[tokio::test]
    async fn nothing_is_sealed_where_newkeys_cannot_be_written() {
        for of_server in [true, false] {
            let mut pair = Pair::new(&one_suite(), true);
            pair.server.begin_rekey().unwrap();
            pair.client.begin_rekey().unwrap();
            pair.written().await;
            assert_eq!(pair.to_server().await.unwrap(), msg::KEXINIT);
            assert_eq!(pair.to_client().await.unwrap(), msg::KEXINIT);
            let ended = if of_server {
                // Its reply is the last packet the key may seal.
                pair.server.common.packet_writer.wear_out_key(1);
                pair.to_server().await
            } else {
                pair.to_server().await.unwrap();
                pair.client.common.packet_writer.wear_out_key(0);
                pair.to_client().await
            };
            assert!(matches!(ended, Err(Error::Inconsistent)), "{ended:?}");
            let refused = if of_server {
                pair.server.disconnect(Disconnect::ByApplication, "", "")
            } else {
                pair.client.disconnect(Disconnect::ByApplication, "", "")
            };
            assert!(refused.is_err());
            pair.written().await;
            if of_server {
                let wire = &mut pair.to_client;
                let mut bytes = &wire.bytes[..];
                let key = &mut cipher::clear::Key;
                cipher::read(&mut bytes, &mut wire.reader, key).await.unwrap();
                assert_eq!(wire.reader.buffer[5], msg::KEX_ECDH_REPLY);
                assert!(bytes.is_empty(), "{bytes:?}");
            } else {
                assert!(pair.to_server.bytes.is_empty());
            }
            let sealed = pair.record.lock().unwrap().len();
            assert_eq!(sealed, usize::from(!of_server));
        }
    }

    #[tokio::test]
    async fn no_key_seals_twice_with_one_nonce() {
        let suites = suites();
        assert!(!suites.is_empty());
        for (at, (cipher, mac)) in suites.into_iter().enumerate() {
            for strict in [true, false] {
                let delayed = (at % 2 == 0) == strict;
                exchanges(
                    &Preferred {
                        cipher: Cow::Owned(vec![cipher]),
                        mac: Cow::Owned(vec![mac]),
                        compression: Cow::Borrowed(match delayed {
                            #[cfg(feature = "flate2")]
                            true => &[compression::ZLIB_LEGACY],
                            _ => &[compression::NONE],
                        }),
                        ..one_suite()
                    },
                    strict,
                )
                .await;
            }
        }
    }
}
