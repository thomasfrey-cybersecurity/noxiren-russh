//! This server, set up as the sshd that was recorded, with programs that do
//! what the shell of the account did.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use ssh_key::{Algorithm, EcdsaCurve, PrivateKey};
use tokio::sync::Notify;

use super::probes;
use crate::auth::{MethodKind, MethodSet};
use crate::keys::key::safe_rng;
use crate::server::*;
use crate::{ChannelId, Sig, cipher, compression, kex, mac};

pub(super) fn rsa_key() -> PrivateKey {
    PrivateKey::from_openssh(crate::keys::test::RSA_KEY).unwrap()
}

static HOST_KEYS: LazyLock<Vec<PrivateKey>> = LazyLock::new(|| {
    let ecdsa = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };
    let random = |algorithm| PrivateKey::random(&mut safe_rng(), algorithm).unwrap();
    vec![rsa_key(), random(ecdsa), random(Algorithm::Ed25519)]
});

fn methods() -> MethodSet {
    MethodSet::from(&[MethodKind::PublicKey, MethodKind::Password][..])
}

fn refusal() -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(methods()),
        partial_success: false,
    }
}

fn config() -> Config {
    Config {
        server_id: SshId::Standard(Cow::Borrowed("SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4")),
        methods: methods(),
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        max_auth_attempts: 6,
        keys: HOST_KEYS.clone(),
        manual_window: true,
        openssh_connection: true,
        inactivity_timeout: None,
        preferred: Preferred {
            kex: Cow::Borrowed(&[
                kex::MLKEM768X25519_SHA256,
                kex::SNTRUP761X25519_SHA512,
                kex::SNTRUP761X25519_SHA512_OPENSSH,
                kex::CURVE25519,
                kex::CURVE25519_PRE_RFC_8731,
                kex::ECDH_SHA2_NISTP256,
                kex::ECDH_SHA2_NISTP384,
                kex::ECDH_SHA2_NISTP521,
                kex::EXTENSION_SUPPORT_AS_SERVER,
                kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
            ]),
            key: Cow::Borrowed(&[
                Algorithm::Ed25519,
                Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
                Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 },
                Algorithm::Ecdsa { curve: EcdsaCurve::NistP521 },
                Algorithm::Rsa { hash: Some(ssh_key::HashAlg::Sha512) },
                Algorithm::Rsa { hash: Some(ssh_key::HashAlg::Sha256) },
            ]),
            cipher: Cow::Borrowed(&[
                cipher::CHACHA20_POLY1305,
                cipher::AES_128_GCM,
                cipher::AES_256_GCM,
                cipher::AES_128_CTR,
                cipher::AES_192_CTR,
                cipher::AES_256_CTR,
            ]),
            mac: Cow::Borrowed(&[
                mac::UMAC_64_ETM,
                mac::UMAC_128_ETM,
                mac::HMAC_SHA256_ETM,
                mac::HMAC_SHA512_ETM,
                mac::HMAC_SHA1_ETM,
                mac::UMAC_64,
                mac::UMAC_128,
                mac::HMAC_SHA256,
                mac::HMAC_SHA512,
                mac::HMAC_SHA1,
            ]),
            compression: Cow::Borrowed(&[compression::NONE, compression::ZLIB_LEGACY]),
            ..Preferred::default()
        },
        ..Config::default()
    }
}

/// Serves one connection.
pub(super) async fn start() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let config = Arc::new(config());
        if let Ok(running) = run_stream(config, socket, Account::default()).await {
            let _ = running.await;
        }
    });
    address
}

/// The input of a program: what it has not read yet.
#[derive(Default)]
struct Input {
    unread: Mutex<usize>,
    ended: Mutex<bool>,
    changed: Notify,
}

/// What the kernel's pipe to a program holds.
const PIPE: usize = 65536;

#[derive(Default)]
struct Running {
    input: Arc<Input>,
    reads: bool,
    /// Taken by the program and not granted again yet.
    taken: u32,
}

#[derive(Default)]
struct Account {
    terminals: Vec<ChannelId>,
    programs: HashMap<ChannelId, Running>,
    sessions: Arc<Mutex<Vec<ChannelId>>>,
}

impl Account {
    fn accepts(user: &str, key: &ssh_key::PublicKey) -> Auth {
        if user == "probe" && key.key_data() == probes::authorized_key().key_data() {
            Auth::Accept
        } else {
            refusal()
        }
    }
}

/// The words of the shell the probes use.
async fn program(handle: Handle, channel: ChannelId, command: String, input: Arc<Input>) {
    let mut status = 0;
    for part in command.split(';').map(str::trim) {
        let words: Vec<&str> = part.split(' ').collect();
        match words[0] {
            "sleep" => {
                tokio::time::sleep(Duration::from_secs_f64(words[1].parse().unwrap())).await;
            }
            "echo" => {
                let line = format!("{}\n", words[1]);
                if words.last() == Some(&">&2") {
                    let _ = handle.extended_data(channel, 1, line).await;
                } else {
                    let _ = handle.data(channel, line).await;
                }
            }
            "printf" => {
                let _ = handle.data(channel, words[1].to_owned()).await;
            }
            "cat" => {
                while !*input.ended.lock().unwrap() {
                    input.changed.notified().await;
                }
            }
            "exit" => status = words[1].parse().unwrap(),
            _ => {}
        }
    }
    let _ = handle.eof(channel).await;
    let _ = handle.exit_status_request(channel, status).await;
    let _ = handle.end_of_write(channel).await;
    let _ = handle.close(channel).await;
}

impl Handler for Account {
    type Error = crate::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(refusal())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if (user, password) == ("probe", "probe") {
            Ok(Auth::Accept)
        } else {
            Ok(refusal())
        }
    }

    async fn auth_rejected(
        &mut self,
        _: &[u8],
        _: &[u8],
        _: AuthRejection,
    ) -> Result<AuthRejectionReply, Self::Error> {
        Ok(AuthRejectionReply {
            proceed_with_methods: Some(methods()),
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Self::accepts(user, offer.public_key))
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Self::accepts(user, key.public_key))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        let full = {
            let mut sessions = self.sessions.lock().unwrap();
            let full = sessions.len() >= 10;
            if !full {
                sessions.push(channel.id());
            }
            full
        };
        if full {
            reply.reject(crate::ChannelOpenFailure::ConnectFailed).await;
        } else {
            reply.accept_with_window(0).await;
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _: Channel<Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.reject(crate::ChannelOpenFailure::ConnectFailed).await;
        Ok(())
    }

    async fn channel_close(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        self.sessions.lock().unwrap().retain(|open| *open != channel);
        if self.programs.remove(&channel).is_none() {
            session.close(channel)?;
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(crate::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.terminals.push(channel);
        session.channel_success(channel)
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        _: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "LANG" {
            session.channel_success(channel)
        } else {
            session.channel_failure(channel)
        }
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.programs.contains_key(&channel) {
            return session.channel_failure(channel);
        }
        let command = String::from_utf8_lossy(command).into_owned();
        let running = Running {
            reads: command.starts_with("cat"),
            ..Running::default()
        };
        let input = running.input.clone();
        self.programs.insert(channel, running);
        session.grant_window(channel, 1 << 21)?;
        session.channel_success(channel)?;
        tokio::spawn(program(session.handle(), channel, command, input));
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn signal(&mut self, _: ChannelId, _: Sig, _: &mut Session) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(running) = self.programs.get_mut(&channel) else {
            return Ok(());
        };
        let taken = if running.reads {
            data.len()
        } else {
            let mut unread = running.input.unread.lock().unwrap();
            let taken = data.len().min(PIPE - *unread);
            *unread += taken;
            taken
        };
        running.taken += taken as u32;
        // `channel_check_window`
        if running.taken > 3 * 32768 {
            session.grant_window(channel, std::mem::take(&mut running.taken))?;
        }
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        if let Some(running) = self.programs.get(&channel) {
            *running.input.ended.lock().unwrap() = true;
            running.input.changed.notify_one();
        }
        Ok(())
    }
}
