#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `server::Handler::kex_init_received`: the handler sees every
//! `SSH_MSG_KEXINIT` of the client before the negotiation, the first one
//! and those of a re-key, also one without an algorithm in common and one
//! that does not parse; an error of the handler ends the connection
//! before authentication. `server::Handler::kex_negotiated` follows with the
//! algorithms, if there are some in common.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::*;
use ssh_key::PrivateKey;
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;

/// The message number of `SSH_MSG_KEXINIT` (RFC 4253, section 12).
const KEXINIT: u8 = 20;
/// The message number and the cookie that precede the name-lists.
const NAME_LISTS: usize = 17;
const WAIT: Duration = Duration::from_secs(10);

type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// The key exchange and the host key algorithm of each negotiation.
type Negotiated = Arc<Mutex<Vec<(kex::Name, ssh_key::Algorithm)>>>;

struct Server {
    seen: Seen,
    negotiated: Negotiated,
    refuse: bool,
    delay: Duration,
    authenticated: Arc<AtomicBool>,
}

impl server::Handler for Server {
    type Error = russh::Error;

    async fn kex_init_received(&mut self, payload: &[u8]) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().push(payload.to_vec());
        tokio::time::sleep(self.delay).await;
        if self.refuse {
            return Err(russh::Error::Disconnect);
        }
        Ok(())
    }

    async fn kex_negotiated(&mut self, names: &Names) -> Result<(), Self::Error> {
        let seen = self.seen.lock().unwrap().len();
        let mut negotiated = self.negotiated.lock().unwrap();
        negotiated.push((names.kex, names.key.clone()));
        assert_eq!(negotiated.len(), seen, "each right after its KEXINIT");
        Ok(())
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _public_key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        self.authenticated.store(true, Ordering::SeqCst);
        Ok(server::Auth::Accept)
    }
}

struct Fixture {
    addr: SocketAddr,
    seen: Seen,
    negotiated: Negotiated,
    authenticated: Arc<AtomicBool>,
    /// Whether the server's session ended without an error.
    server: JoinHandle<bool>,
}

fn server_config(kex: Option<&'static [kex::Name]>) -> server::Config {
    let mut config = server::Config::default();
    config.inactivity_timeout = None;
    config.auth_rejection_time = Duration::from_millis(10);
    config
        .keys
        .push(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    if let Some(kex) = kex {
        config.preferred = Preferred {
            kex: Cow::Borrowed(kex),
            ..Preferred::default()
        };
    }
    config
}

async fn serve(config: server::Config, refuse: bool) -> Fixture {
    serve_with(config, refuse, Duration::ZERO).await
}

async fn serve_with(config: server::Config, refuse: bool, delay: Duration) -> Fixture {
    let _ = env_logger::try_init();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Seen::default();
    let negotiated = Negotiated::default();
    let authenticated = Arc::new(AtomicBool::new(false));
    let handler = Server {
        seen: seen.clone(),
        negotiated: negotiated.clone(),
        refuse,
        delay,
        authenticated: authenticated.clone(),
    };
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        match server::run_stream(Arc::new(config), socket, handler).await {
            Ok(session) => session.await.is_ok(),
            Err(_) => false,
        }
    });
    Fixture {
        addr,
        seen,
        negotiated,
        authenticated,
        server,
    }
}

fn client_config(kex: Option<&'static [kex::Name]>) -> Arc<client::Config> {
    let mut config = client::Config::default();
    if let Some(kex) = kex {
        config.preferred = Preferred {
            kex: Cow::Borrowed(kex),
            ..Preferred::default()
        };
    }
    Arc::new(config)
}

async fn log_in(session: &mut client::Handle<Client>) {
    let key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
    let result = session
        .authenticate_publickey("user", PrivateKeyWithHashAlg::new(Arc::new(key), None))
        .await
        .unwrap();
    assert!(result.success());
}

/// Whether the name-lists of `payload` hold `name`.
fn offers(payload: &[u8], name: &str) -> bool {
    payload.len() > NAME_LISTS
        && payload[NAME_LISTS..]
            .windows(name.len())
            .any(|window| window == name.as_bytes())
}

async fn wait_for(seen: &Seen, count: usize) {
    tokio::time::timeout(WAIT, async {
        loop {
            if seen.lock().unwrap().len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the handler sees the KEXINIT");
}

#[tokio::test]
async fn the_handler_sees_the_first_kexinit_of_the_client() {
    let fixture = serve(server_config(None), false).await;
    let mut session = client::connect(client_config(None), fixture.addr, Client)
        .await
        .unwrap();
    log_in(&mut session).await;
    {
        let seen = fixture.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "one key exchange, one KEXINIT");
        assert_eq!(seen[0].first(), Some(&KEXINIT));
        assert!(offers(&seen[0], kex::CURVE25519.as_ref()));
    }
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

#[tokio::test]
async fn the_handler_sees_the_kexinit_of_each_rekey() {
    let fixture = serve(server_config(None), false).await;
    let mut session = client::connect(client_config(None), fixture.addr, Client)
        .await
        .unwrap();
    log_in(&mut session).await;
    session.rekey_soon().await.unwrap();
    wait_for(&fixture.seen, 2).await;
    session.rekey_soon().await.unwrap();
    wait_for(&fixture.seen, 3).await;
    {
        let seen = fixture.seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|payload| payload.first() == Some(&KEXINIT)));
        // Each KEXINIT carries a cookie of its own.
        assert_ne!(seen[1][1..NAME_LISTS], seen[2][1..NAME_LISTS]);
    }
    // The connection still answers after the re-keys: the default handler
    // refuses a session channel, which needs the server to read and reply.
    let channel = session.channel_open_session().await;
    assert!(
        matches!(channel, Err(russh::Error::ChannelOpenFailure(_))),
        "{:?}",
        channel.err()
    );
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

#[tokio::test]
async fn the_handler_sees_a_kexinit_without_an_algorithm_in_common() {
    let fixture = serve(server_config(Some(&[kex::CURVE25519])), false).await;
    let connected = client::connect(
        client_config(Some(&[kex::CURVE25519_PRE_RFC_8731])),
        fixture.addr,
        Client,
    )
    .await;
    assert!(connected.is_err(), "no key exchange in common");
    let ended_cleanly = tokio::time::timeout(WAIT, fixture.server)
        .await
        .expect("the server ends the connection")
        .unwrap();
    assert!(!ended_cleanly);
    let seen = fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(offers(&seen[0], kex::CURVE25519_PRE_RFC_8731.as_ref()));
    assert!(fixture.negotiated.lock().unwrap().is_empty());
    assert!(!fixture.authenticated.load(Ordering::SeqCst));
}

#[tokio::test]
async fn an_error_of_the_handler_ends_the_connection_before_authentication() {
    let fixture = serve(server_config(None), true).await;
    let connected = client::connect(client_config(None), fixture.addr, Client).await;
    assert!(connected.is_err(), "the handler refused the KEXINIT");
    let ended_cleanly = tokio::time::timeout(WAIT, fixture.server)
        .await
        .expect("the server ends the connection")
        .unwrap();
    assert!(!ended_cleanly);
    assert_eq!(fixture.seen.lock().unwrap().len(), 1);
    assert!(!fixture.authenticated.load(Ordering::SeqCst));
}

/// The handler is told what was negotiated, for the first key exchange and
/// for a re-key: the key exchange and the host key that signs.
#[tokio::test]
async fn the_handler_is_told_the_algorithms_of_each_key_exchange() {
    const BOTH: &[kex::Name] = &[kex::ECDH_SHA2_NISTP256];
    let fixture = serve(server_config(Some(BOTH)), false).await;
    let mut session = client::connect(client_config(Some(BOTH)), fixture.addr, Client)
        .await
        .unwrap();
    log_in(&mut session).await;
    session.rekey_soon().await.unwrap();
    wait_for(&fixture.seen, 2).await;
    let told = async {
        while fixture.negotiated.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(WAIT, told).await.expect("told");
    let each = (kex::ECDH_SHA2_NISTP256, ssh_key::Algorithm::Ed25519);
    assert_eq!(*fixture.negotiated.lock().unwrap(), [each.clone(), each]);
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

/// The key exchange waits for the handler, so a server can pace a peer.
#[tokio::test]
async fn the_key_exchange_waits_for_the_handler() {
    let delay = Duration::from_millis(400);
    let fixture = serve_with(server_config(None), false, delay).await;
    let started = tokio::time::Instant::now();
    let session = client::connect(client_config(None), fixture.addr, Client)
        .await
        .unwrap();
    assert!(started.elapsed() >= delay, "{:?}", started.elapsed());
    assert_eq!(fixture.seen.lock().unwrap().len(), 1);
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

/// The transport checks only the message number before the handler: a
/// KEXINIT whose first name-list claims more bytes than the message holds
/// reaches the handler as sent, and the negotiation then refuses it.
#[tokio::test]
async fn a_kexinit_that_does_not_parse_reaches_the_handler_as_sent() {
    let fixture = serve(server_config(None), false).await;
    let mut stream = tokio::net::TcpStream::connect(fixture.addr).await.unwrap();
    stream.write_all(b"SSH-2.0-test\r\n").await.unwrap();

    let mut payload = vec![KEXINIT];
    payload.extend_from_slice(&[7; 16]);
    payload.extend_from_slice(&u32::MAX.to_be_bytes());
    payload.extend_from_slice(b"curve25519-sha256");
    // RFC 4253, section 6: at least 4 bytes of padding, and the length
    // field, padding length, payload and padding a multiple of 8.
    let mut padding = 8 - (4 + 1 + payload.len()) % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut packet = u32::try_from(1 + payload.len() + padding)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    packet.push(u8::try_from(padding).unwrap());
    packet.extend_from_slice(&payload);
    packet.extend(std::iter::repeat_n(0, padding));
    stream.write_all(&packet).await.unwrap();

    let ended_cleanly = tokio::time::timeout(WAIT, fixture.server)
        .await
        .expect("the server ends the connection")
        .unwrap();
    assert!(!ended_cleanly);
    let seen = fixture.seen.lock().unwrap();
    assert_eq!(seen.as_slice(), &[payload]);
    drop(stream);
}
