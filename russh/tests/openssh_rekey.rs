#![cfg(all(
    unix,
    feature = "cipher-aes-ctr",
    feature = "cipher-aes-gcm",
    feature = "flate2"
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Many key exchanges with the `ssh` and the `sshd` of the system while data
//! flows in both directions, with every cipher, every MAC and compression.

use std::borrow::Cow;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{
    Channel, ChannelId, ChannelMsg, Limits, Preferred, cipher, client, compression, mac, server,
};
use ssh_key::LineEnding;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};

const DATA: usize = 1 << 20;
/// What either side sends under one key.
const LIMIT: usize = 64 << 10;

struct Suite {
    cipher: cipher::Name,
    mac: mac::Name,
    compressed: bool,
}

impl Suite {
    fn preferred(&self) -> Preferred {
        Preferred {
            cipher: Cow::Owned(vec![self.cipher]),
            mac: Cow::Owned(vec![self.mac]),
            compression: Cow::Borrowed(if self.compressed {
                &[compression::ZLIB_LEGACY]
            } else {
                &[compression::NONE]
            }),
            ..Preferred::default()
        }
    }

    fn name(&self) -> String {
        let compression = if self.compressed { ", compressed" } else { "" };
        format!(
            "{}, {}{compression}",
            self.cipher.as_ref(),
            self.mac.as_ref()
        )
    }
}

fn suites() -> Vec<Suite> {
    let macs = [
        mac::HMAC_SHA256,
        mac::HMAC_SHA512,
        mac::HMAC_SHA256_ETM,
        mac::HMAC_SHA512_ETM,
        #[cfg(feature = "hash-sha1")]
        mac::HMAC_SHA1,
        #[cfg(feature = "hash-sha1")]
        mac::HMAC_SHA1_ETM,
        #[cfg(feature = "mac-umac")]
        mac::UMAC_64,
        #[cfg(feature = "mac-umac")]
        mac::UMAC_128,
        #[cfg(feature = "mac-umac")]
        mac::UMAC_64_ETM,
        #[cfg(feature = "mac-umac")]
        mac::UMAC_128_ETM,
    ];
    let ciphers = [
        cipher::AES_128_CTR,
        cipher::AES_192_CTR,
        cipher::AES_256_CTR,
        cipher::AES_128_GCM,
        cipher::AES_256_GCM,
        cipher::CHACHA20_POLY1305,
    ];
    let of_cipher = ciphers.map(|cipher| (cipher, mac::HMAC_SHA256));
    let of_mac = macs.map(|mac| (cipher::AES_128_CTR, mac));
    let suites = of_cipher.into_iter().chain(of_mac);
    suites
        .flat_map(|(cipher, mac)| {
            [false, true].map(|compressed| Suite {
                cipher,
                mac,
                compressed,
            })
        })
        .collect()
}

fn limits() -> Limits {
    Limits::new(LIMIT, LIMIT, Duration::from_secs(3600))
}

/// What does not compress to nothing.
fn data() -> Vec<u8> {
    let mut state = 1u32;
    let mut noise = || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (state >> 26) as u8
    };
    (0..DATA).map(|_| noise()).collect()
}

struct Counter(Arc<AtomicUsize>);

impl server::Handler for Counter {
    type Error = russh::Error;

    async fn kex_init_received(&mut self, _: &[u8]) -> Result<(), Self::Error> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn auth_none(&mut self, _: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.exit_status_request(channel, 7)?;
        session.eof(channel)?;
        session.close(channel)
    }
}

impl client::Handler for Counter {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn kex_done(
        &mut self,
        _: Option<&[u8]>,
        _: &russh::Names,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// Each side may send `LIMIT` bytes under one key, and sent `DATA`; what is
/// on the way when a limit is reached goes beyond it.
fn assert_many(exchanges: &AtomicUsize, name: &str) {
    let exchanges = exchanges.load(Ordering::Relaxed);
    assert!(exchanges >= 5, "{name}: {exchanges} key exchanges");
}

#[tokio::test]
async fn the_ssh_of_the_system_changes_keys_with_our_server() {
    let sent = data();
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    for suite in suites() {
        for (theirs, openssh) in [(true, true), (true, false), (false, true), (false, false)] {
            let name = format!("{}, openssh_connection {openssh}", suite.name());
            let mut config = server::Config {
                openssh_connection: openssh,
                keys: vec![key.clone()],
                preferred: suite.preferred(),
                ..Default::default()
            };
            if !theirs {
                config.limits = limits();
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port().to_string();
            let exchanges = Arc::new(AtomicUsize::new(0));
            let counter = Counter(exchanges.clone());
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                socket.set_nodelay(true).unwrap();
                let session = server::run_stream(Arc::new(config), socket, counter);
                session.await.unwrap().await
            });

            let mut ssh = Command::new("ssh");
            ssh.args(["-F", "none", "-T", "-p", &port]);
            for option in [
                "BatchMode=yes",
                "StrictHostKeyChecking=no",
                "UserKnownHostsFile=/dev/null",
                "GlobalKnownHostsFile=/dev/null",
                "UpdateHostKeys=no",
                "IdentityAgent=none",
                "IdentityFile=none",
                "MACs=+hmac-sha1,hmac-sha1-etm@openssh.com",
                if suite.compressed {
                    "Compression=yes"
                } else {
                    "Compression=no"
                },
                if theirs {
                    "RekeyLimit=64K"
                } else {
                    "RekeyLimit=1G"
                },
            ] {
                ssh.args(["-o", option]);
            }
            ssh.args(["test@127.0.0.1", "echo"]);
            let ssh = ssh
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .expect("these tests need OpenSSH's client");
            let (received, errors, status) = echo(ssh, &sent, &name).await;
            assert_eq!(status, Some(7), "{name}: {errors}");
            assert!(
                received == sent,
                "{name}: {} bytes, {errors}",
                received.len()
            );
            assert_many(&exchanges, &name);
            let _ = server.await.unwrap();
        }
    }
}

async fn echo(mut ssh: Child, sent: &[u8], name: &str) -> (Vec<u8>, String, Option<i32>) {
    let mut stdin = ssh.stdin.take().unwrap();
    let write = async move {
        let _ = stdin.write_all(sent).await;
        drop(stdin);
    };
    let ((), output) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(write, ssh.wait_with_output())
    })
    .await
    .unwrap_or_else(|_| panic!("{name}: the client does not end"));
    let output = output.unwrap();
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.stdout, errors, output.status.code())
}

#[tokio::test]
async fn our_client_changes_keys_with_the_sshd_of_the_system() {
    let sent = data();
    let folder = tempfile::tempdir().unwrap();
    let path = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    host_key
        .write_openssh_file(Path::new(&path("host")), LineEnding::LF)
        .unwrap();
    let key = Arc::new(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap());
    let public = key.public_key().to_openssh().unwrap();
    std::fs::write(path("authorized"), public).unwrap();
    let user = Command::new("id").arg("-un").output().await.unwrap().stdout;
    let user = String::from_utf8(user).unwrap().trim().to_owned();

    for suite in suites() {
        for theirs in [true, false] {
            let name = suite.name();
            let config = [
                format!("HostKey {}", path("host")),
                format!("AuthorizedKeysFile {}", path("authorized")),
                format!("RekeyLimit {}", if theirs { "64K" } else { "1G" }),
                "StrictModes no\nUsePAM no\nPidFile none".to_owned(),
                "PasswordAuthentication no\nKbdInteractiveAuthentication no".to_owned(),
                "MACs +hmac-sha1,hmac-sha1-etm@openssh.com".to_owned(),
                "ForceCommand exec cat\nLogLevel ERROR\n".to_owned(),
            ];
            std::fs::write(path("config"), config.join("\n")).unwrap();
            // It serves one connection on its standard input and output and
            // listens nowhere.
            let mut sshd = Command::new("/usr/sbin/sshd")
                .args(["-i", "-e", "-f", &path("config")])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .expect("these tests need OpenSSH's server");
            let stream = tokio::io::join(sshd.stdout.take().unwrap(), sshd.stdin.take().unwrap());

            let mut config = client::Config {
                preferred: suite.preferred(),
                ..Default::default()
            };
            if !theirs {
                config.limits = limits();
            }
            let exchanges = Arc::new(AtomicUsize::new(0));
            let counter = Counter(exchanges.clone());
            let session = tokio::time::timeout(Duration::from_secs(60), async {
                let mut session = client::connect_stream(Arc::new(config), stream, counter)
                    .await
                    .unwrap();
                let key = PrivateKeyWithHashAlg::new(key.clone(), None);
                let login = session.authenticate_publickey(&user, key).await.unwrap();
                assert!(login.success(), "{name}");
                let channel = session.channel_open_session().await.unwrap();
                channel.exec(false, "").await.unwrap();
                let (mut read, write) = channel.split();
                let send = async {
                    write.data(&sent[..]).await.unwrap();
                    write.eof().await.unwrap();
                };
                let receive = async {
                    let (mut received, mut status) = (Vec::new(), None);
                    while let Some(message) = read.wait().await {
                        match message {
                            ChannelMsg::Data { data } => received.extend_from_slice(&data),
                            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                            _ => {}
                        }
                    }
                    (received, status)
                };
                let ((), (received, status)) = tokio::join!(send, receive);
                assert_eq!(status, Some(0), "{name}");
                assert!(received == sent, "{name}: {} bytes", received.len());
                session
            });
            let session = session.await.unwrap_or_else(|_| panic!("{name}: no end"));
            assert_many(&exchanges, &name);
            drop(session);
        }
    }
}
