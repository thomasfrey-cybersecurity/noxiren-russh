//! This server, set up as the sshd that was recorded, with programs that do
//! what the shell of the account did.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use ssh_key::{Algorithm, EcdsaCurve, PrivateKey};
use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use super::probes;
use crate::auth::{MethodKind, MethodSet};
use crate::keys::key::safe_rng;
use crate::server::*;
use crate::{ChannelId, Sig, cipher, compression, kex, mac};

pub(super) fn rsa_key() -> PrivateKey {
    PrivateKey::from_openssh(crate::keys::test::RSA_KEY).unwrap()
}

/// An RSA key of the size `ssh-keygen -A` makes, for these tests only.
const RSA_HOST_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
hFZoRbcv4IMQAAAAABAgME
-----END OPENSSH PRIVATE KEY-----
";

static HOST_KEYS: LazyLock<Vec<PrivateKey>> = LazyLock::new(|| {
    let ecdsa = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };
    let random = |algorithm| PrivateKey::random(&mut safe_rng(), algorithm).unwrap();
    let rsa = PrivateKey::from_openssh(RSA_HOST_KEY).unwrap();
    vec![rsa, random(ecdsa), random(Algorithm::Ed25519)]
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

pub(super) fn config() -> Config {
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

/// A socket read in the pieces sshd reads it in, the identification byte by
/// byte: what is left unread where the connection ends makes that a reset.
struct ReadAsSshd {
    socket: BufReader<TcpStream>,
    identified: bool,
}

impl AsyncRead for ReadAsSshd {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.identified {
            return Pin::new(&mut self.socket).poll_read(cx, buf);
        }
        let read = Pin::new(self.socket.get_mut()).poll_read(cx, buf);
        self.identified = buf.filled().ends_with(b"\n");
        read
    }
}

impl AsyncWrite for ReadAsSshd {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

/// Serves one connection.
pub(super) async fn start() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let config = Arc::new(config());
        let socket = ReadAsSshd {
            socket: BufReader::with_capacity(8192, socket),
            identified: false,
        };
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
    /// What the program is to be killed with.
    kill: Mutex<Option<Sig>>,
    killed: Notify,
    /// Nobody reads its output any more.
    deaf: Mutex<bool>,
}

/// What the kernel's pipe to a program holds.
const PIPE: usize = 65536;

/// The window of a program.
const WINDOW: u32 = 1 << 21;

#[derive(Default)]
struct Running {
    input: Arc<Input>,
    reads: bool,
    /// Taken by the program and not granted again yet.
    taken: u32,
    over: Arc<Mutex<bool>>,
}

impl Running {
    /// `channel_check_window`
    fn grant(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), crate::Error> {
        let window = session.window_size(&channel);
        if self.taken > 0 && (WINDOW - window > 3 * 32768 || window < WINDOW / 2) {
            session.grant_window(channel, std::mem::take(&mut self.taken))?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Account {
    terminals: Vec<ChannelId>,
    programs: HashMap<ChannelId, Running>,
    sessions: Arc<Mutex<Vec<ChannelId>>>,
    key_found: bool,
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

async fn program(
    handle: Handle,
    channel: ChannelId,
    command: String,
    input: Arc<Input>,
    over: Arc<Mutex<bool>>,
) {
    let ended = tokio::select! {
        ended = words(&handle, channel, command, &input) => ended,
        () = input.killed.notified() => Err(input.kill.lock().unwrap().take().unwrap()),
    };
    *over.lock().unwrap() = true;
    let _ = handle.eof(channel).await;
    match ended {
        Ok(status) => {
            let _ = handle.exit_status_request(channel, status).await;
        }
        Err(signal) => {
            let none = String::new;
            let _ = handle.exit_signal_request(channel, signal, false, none(), none()).await;
        }
    }
    let left = *input.unread.lock().unwrap() > 0;
    let _ = handle.end_of_write(channel, left).await;
    let _ = handle.close(channel).await;
}

/// The words of the shell the probes use, and how it ends.
async fn words(
    handle: &Handle,
    channel: ChannelId,
    command: String,
    input: &Input,
) -> Result<u32, Sig> {
    let mut status = 0;
    for part in command.split(';').map(str::trim) {
        let words: Vec<&str> = part.split(' ').collect();
        if matches!(words[0], "echo" | "printf") && *input.deaf.lock().unwrap() {
            return Err(Sig::PIPE);
        }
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
                let text = words[1].trim_matches('\'');
                let bytes: Vec<u8> = text.chars().map(|byte| byte as u8).collect();
                let _ = handle.data(channel, bytes).await;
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
    Ok(status)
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
        let answer = Self::accepts(user, offer.public_key);
        self.key_found |= answer == Auth::Accept;
        Ok(answer)
    }

    async fn host_keys_prove(
        &mut self,
        _: &[HostKeyProof<'_>],
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        // What sshd tells about the line it found in authorized_keys.
        if self.key_found {
            session.debug(
                false,
                "/home/probe/.ssh/authorized_keys:1: key options: agent-forwarding \
                 port-forwarding pty user-rc x11-forwarding",
                "",
            )?;
        }
        Ok(())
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
        host: &str,
        port: u32,
        _: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        let refusal = if port > 0xffff || originator_port > 0xffff {
            crate::ChannelOpenFailure::AdministrativelyProhibited
        } else {
            let text = if host.is_ascii() {
                "Connection refused"
            } else {
                "Name or service not known"
            };
            crate::ChannelOpenFailure::Other {
                code: 2,
                reason: text.to_owned(),
            }
        };
        reply.reject(refusal).await;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _: Channel<Msg>,
        _: &str,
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
        // Each byte as the character of its number.
        let command: String = command.iter().copied().map(char::from).collect();
        let running = Running {
            reads: command.starts_with("cat"),
            ..Running::default()
        };
        let input = running.input.clone();
        let over = running.over.clone();
        self.programs.insert(channel, running);
        session.grant_window(channel, WINDOW)?;
        session.channel_success(channel)?;
        tokio::spawn(program(session.handle(), channel, command, input, over));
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

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // `name2sig`
        let known = matches!(
            signal,
            Sig::HUP | Sig::INT | Sig::KILL | Sig::QUIT | Sig::TERM | Sig::USR1
        ) || matches!(&signal, Sig::Custom(name) if name == "USR2");
        match self.programs.get(&channel) {
            Some(running) if known && !*running.over.lock().unwrap() => {
                *running.input.kill.lock().unwrap() = Some(signal);
                running.input.killed.notify_one();
                session.channel_success(channel)
            }
            _ => session.channel_failure(channel),
        }
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn agent_request(
        &mut self,
        _: ChannelId,
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn request_other(
        &mut self,
        channel: Option<ChannelId>,
        name: &[u8],
        data: &[u8],
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        let Some(channel) = channel else {
            return Ok(false);
        };
        Ok(match name {
            b"env" => data.starts_with(b"\0\0\0\x04LANG"),
            b"break" => {
                self.terminals.contains(&channel) && self.programs.contains_key(&channel)
            }
            b"eow@openssh.com" => {
                if let Some(running) = self.programs.get(&channel) {
                    *running.input.deaf.lock().unwrap() = true;
                }
                false
            }
            _ => false,
        })
    }

    async fn global_request(
        &mut self,
        name: &str,
        _: &[u8],
        _: &mut Session,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        Ok((name == "no-more-sessions@openssh.com").then(Vec::new))
    }

    async fn tcpip_forward(
        &mut self,
        host: &str,
        port: &mut u32,
        _: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(host.is_ascii() && !(1..1024).contains(port))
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
        running.grant(channel, session)
    }

    async fn channel_message_ignored(
        &mut self,
        channel: u32,
        message: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut programs = self.programs.iter_mut();
        let Some((id, running)) = programs.find(|(id, _)| id.number() == channel) else {
            return Ok(());
        };
        if message[0] == crate::msg::CHANNEL_DATA {
            running.taken += message.len() as u32 - 9;
        }
        running.grant(*id, session)
    }

    async fn channel_eof(&mut self, channel: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        if let Some(running) = self.programs.get(&channel) {
            *running.input.ended.lock().unwrap() = true;
            running.input.changed.notify_one();
        }
        Ok(())
    }
}
