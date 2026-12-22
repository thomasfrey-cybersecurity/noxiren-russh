// Copyright 2016 Pierre-Étienne Meunier
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
use core::str;
use std::cell::RefCell;
use std::time::SystemTime;

use auth::*;
use bytes::Bytes;
use cert::PublicKeyOrCertificate;
use log::{debug, error, trace, warn};
use msg;
use signature::Verifier;
use ssh_encoding::{Decode, Decoder, Encode, Reader};
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, HashAlg, Signature};
use tokio::time::Instant;

use super::*;
use crate::helpers::{AlgorithmExt, NameList, sign_with_hash_alg};
use crate::keys::PrivateKeyWithHashAlg;
use crate::keys::key::check_cert_nesting;
use crate::map_err;
use crate::parsing::{
    ChannelOpenConfirmation, ChannelType, OpenChannelMessage, PeerNames, TextReader, c_string,
    ensure_end,
};
use crate::session::InputUse;
use super::compat::extended_data_after_eof;

/// What [`Config::openssh_connection`](super::Config::openssh_connection)
/// makes of a message before it is handled.
enum Screened {
    Pass,
    /// Ignored, for the channel of this number.
    Ignore(u32),
    /// A request refused without a look at it, for the channel of this number,
    /// and whether the client wants a reply.
    RefuseRequest(u32, bool),
    Refuse(String),
}

/// The requests sshd looks at only before a session's program starts.
const BEFORE_A_PROGRAM: [&[u8]; 7] = [
    b"shell",
    b"exec",
    b"pty-req",
    b"x11-req",
    b"auth-agent-req@openssh.com",
    b"subsystem",
    b"env",
];

/// How sshd takes a request for an open channel before its program gets it
/// (`server_input_channel_req` and `session_input_channel_req`). An error is an
/// end without a message.
fn screen_request(
    id: u32,
    channel: &crate::ChannelParams,
    name: &[u8],
    wants_reply: bool,
    mut r: Decoder<&[u8]>,
) -> Result<Screened, crate::Error> {
    if name == b"eow@openssh.com" {
        ensure_end(&r)?;
        return Ok(Screened::Pass);
    }
    let started = matches!(
        channel.program,
        crate::Program::Started | crate::Program::Ended
    );
    // sshd forgets the channel only after everything the client sent with its
    // close.
    if channel.peer_close_received && channel.pending_close {
        return Ok(Screened::RefuseRequest(id, wants_reply));
    }
    if !channel.session || (started && BEFORE_A_PROGRAM.contains(&name)) {
        return Ok(Screened::RefuseRequest(id, wants_reply));
    }
    match name {
        b"break" => {
            u32::decode(&mut r)?;
            ensure_end(&r)?;
        }
        // The one request whose defects sshd does not end the connection for.
        b"signal" => {
            if TextReader::new(true).bytes(&mut r).is_err() || ensure_end(&r).is_err() {
                return Ok(Screened::RefuseRequest(id, wants_reply));
            }
        }
        _ => {}
    }
    Ok(Screened::Pass)
}

/// The string `r` reads next, as a part of `packet`, whose tail `r` reads.
/// What a client sends before it is authenticated is held for as long as a
/// refusal is delayed, so it is not copied.
pub(super) fn read_string<'a>(packet: &'a [u8], r: &mut Decoder<&[u8]>) -> Result<&'a [u8], crate::Error> {
    let len = r.drain_prefixed()?;
    let end = packet.len().checked_sub(r.remaining_len());
    end.and_then(|end| packet.get(end.checked_sub(len)?..end))
        .ok_or(crate::Error::Inconsistent)
}

/// A string a person or a program is to read. OpenSSH reads it as a C string
/// ([`c_string`]), the library by default as any bytes.
fn read_text<'a>(
    packet: &'a [u8],
    r: &mut Decoder<&[u8]>,
    as_openssh: bool,
) -> Result<&'a [u8], crate::Error> {
    let text = read_string(packet, r)?;
    if as_openssh { c_string(text) } else { Ok(text) }
}

/// What `r` has not read yet of `message`, whose tail it reads.
fn rest_of<'a>(message: &'a [u8], r: &Decoder<&[u8]>) -> &'a [u8] {
    let read = message.len().saturating_sub(r.remaining_len());
    message.get(read..).unwrap_or_default()
}

/// Split a big-endian `u32` off `body`.
fn split_u32(body: &[u8]) -> Option<(u32, &[u8])> {
    let (number, rest) = body.split_first_chunk::<4>()?;
    Some((u32::from_be_bytes(*number), rest))
}

/// The encoded terminal modes of a `pty-req` (RFC 4254 section 8), read as
/// OpenSSH's `ssh_tty_parse_modes`: a mode given twice keeps its last value,
/// an unknown one is skipped, one from 160 ends the list, and a list with
/// bytes behind its end sets no mode. Holds each mode at most once.
pub(super) fn decode_terminal_modes(mut encoded: &[u8]) -> Result<Vec<(Pty, u32)>, crate::Error> {
    let mut modes: Vec<(Pty, u32)> = Vec::new();
    while let Some((&opcode, rest)) = encoded.split_first() {
        encoded = rest;
        if opcode == 0 || opcode >= 160 {
            break;
        }
        let (value, rest) = split_u32(encoded).ok_or(crate::Error::Inconsistent)?;
        encoded = rest;
        let Some(mode) = Pty::from_u8(opcode) else {
            debug!("pty-req: unknown mode {opcode}");
            continue;
        };
        match modes.iter_mut().find(|(known, _)| *known == mode) {
            Some(known) => known.1 = value,
            None => modes.push((mode, value)),
        }
    }
    if !encoded.is_empty() {
        debug!("pty-req: {} bytes behind the modes", encoded.len());
        modes.clear();
    }
    Ok(modes)
}

/// The encoded terminal modes of a `pty-req`, read strictly: the list ends
/// with its end marker or its last byte, every mode has its value, and at most
/// 130 modes come. A mode russh does not know takes its place in the list as
/// `TTY_OP_END`.
fn decode_terminal_modes_strict(mut encoded: &[u8]) -> Result<Vec<(Pty, u32)>, crate::Error> {
    let mut modes = Vec::new();
    while let Some((&opcode, rest)) = encoded.split_first() {
        if opcode == 0 {
            if !rest.is_empty() {
                return Err(crate::Error::Inconsistent);
            }
            break;
        }
        let (value, rest) = split_u32(rest).ok_or(crate::Error::Inconsistent)?;
        if modes.len() >= 130 {
            error!("pty-req: too many pty codes");
            return Err(crate::Error::Inconsistent);
        }
        match Pty::from_u8(opcode) {
            Some(mode) => modes.push((mode, value)),
            None => {
                debug!("pty-req: unknown pty code {opcode:?}");
                modes.push((Pty::TTY_OP_END, 0));
            }
        }
        encoded = rest;
    }
    Ok(modes)
}

/// The server's keys a `hostkeys-prove-00@openssh.com` request names, as
/// their places in `keys`, and why it is refused, if it is, with the keys
/// read before that.
fn hostkeys_requested(
    keys: &[PrivateKey],
    r: &mut Decoder<impl Reader>,
) -> (Vec<usize>, Result<(), HostKeysProveRefusal>) {
    let read = |r: &mut Decoder<_>| -> Result<KeyData, Error> {
        let blob = Bytes::decode(r)?;
        check_cert_nesting(&blob)?;
        let mut blob = Decoder::new(&blob[..])?;
        let key = KeyData::decode(&mut blob)?;
        ensure_end(&blob)?;
        Ok(key)
    };
    let mut requested = Vec::new();
    while !r.is_finished() {
        let Ok(wanted) = read(r) else {
            return (requested, Err(HostKeysProveRefusal::Malformed));
        };
        let place = keys
            .iter()
            .position(|key| *key.public_key().key_data() == wanted);
        let Some(place) = place else {
            return (requested, Err(HostKeysProveRefusal::UnknownKey));
        };
        requested.push(place);
    }
    (requested, Ok(()))
}

/// The proofs of host keys made on a connection whose signature would come
/// out the same again (Ed25519, RSA), by the key's place in [`Config::keys`]
/// and the hash of an RSA signature. What is signed does not change while the
/// connection lasts.
pub(crate) type HostKeyProofs = std::collections::HashMap<(usize, Option<HashAlg>), Vec<u8>>;

/// Whether two signatures of `key` over the same data are the same.
fn signs_alike(key: &PrivateKey) -> bool {
    matches!(key.algorithm(), Algorithm::Ed25519 | Algorithm::Rsa { .. })
}

/// The hash an RSA host key signs its proof with, where the key exchange did
/// not settle it: the stronger one of those the client named for the host key
/// in its first KEXINIT. With neither, `None`, sshd signs with SHA-1; that
/// the client has no say in what is signed but through the hash of the key
/// exchange leaves it nothing to make a collision with.
pub(super) fn proof_hash_named(client_kex_init: &[u8]) -> Option<HashAlg> {
    let mut input = client_kex_init.get(17..).unwrap_or_default();
    let _methods = PeerNames::read(&mut input).ok()?;
    let names = PeerNames::read(&mut input).ok()?;
    [
        ("rsa-sha2-512", HashAlg::Sha512),
        ("rsa-sha2-256", HashAlg::Sha256),
    ]
    .into_iter()
    .find(|(name, _)| {
        names.contains(name) || names.contains(&format!("{name}-cert-v01@openssh.com"))
    })
    .map(|(_, hash)| hash)
}

/// The signature that proves `key`, over the key as this side encodes it.
fn hostkey_proof(
    key: &PrivateKey,
    session_id: &[u8],
    rsa_hash: Option<HashAlg>,
) -> Result<Vec<u8>, crate::Error> {
    let mut signed = CryptoVec::new();
    "hostkeys-prove-00@openssh.com".encode(&mut signed)?;
    session_id.encode(&mut signed)?;
    key.public_key().to_bytes()?.encode(&mut signed)?;
    let mut proof = Vec::new();
    sign_with_hash_alg(
        &PrivateKeyWithHashAlg::new(Arc::new(key.clone()), rsa_hash),
        &signed,
    )?
    .encode(&mut proof)?;
    Ok(proof)
}

impl Session {
    /// Returns false iff a request was rejected.
    pub(crate) async fn server_read_encrypted<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        pkt: &mut IncomingSshPacket,
    ) -> Result<(), H::Error> {
        self.process_packet(handler, &pkt.buffer).await
    }

    /// The success is staged.
    async fn authenticated<H: Handler + Send>(&mut self, handler: &mut H) -> Result<(), H::Error> {
        if let Some(ref mut enc) = self.common.encrypted
            && enc.client_compression.is_deferred()
        {
            enc.client_compression.init_decompress(&mut enc.decompress);
        }
        if self.common.config.openssh_connection {
            // sshd announces its host keys before it does anything else.
            self.flush()?;
        }
        handler.auth_succeeded(self).await
    }

    pub(crate) async fn process_packet<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        buf: &[u8],
    ) -> Result<(), H::Error> {
        let rejection_wait_until =
            tokio::time::Instant::now() + self.common.config.auth_rejection_time;
        // Only the request that opens the authentication has a deadline
        // of its own.
        let initial_none_rejection_wait_until = (self.common.auth_attempts == 0).then(|| {
            tokio::time::Instant::now()
                + self
                    .common
                    .config
                    .auth_rejection_time_initial
                    .unwrap_or(self.common.config.auth_rejection_time)
        });

        if self.common.config.max_auth_attempts > 0
            // auth request messages
            && matches!(
                buf.first(),
                Some(&(msg::USERAUTH_REQUEST | msg::USERAUTH_INFO_RESPONSE))
            )
            // with cap exceeded
            && matches!(
                self.common.encrypted.as_ref().map(|e| &e.state),
                Some(EncryptedState::WaitingAuthRequest(a))
                    if a.rejection_count >= self.common.config.max_auth_attempts
            )
        {
            self.common
                .disconnect(Disconnect::ProtocolError, TOO_MANY_FAILURES, "")?;
            return Ok(());
        }

        let Some(enc) = self.common.encrypted.as_mut() else {
            return Err(Error::Inconsistent.into());
        };

        // If we've successfully read a packet.
        match (&mut enc.state, buf.split_first()) {
            // OpenSSH's sshd accepts `ssh-userauth` again until authentication
            // succeeds; the authentication goes on.
            (
                state @ (EncryptedState::WaitingAuthServiceRequest { .. }
                | EncryptedState::WaitingAuthRequest(_)),
                Some((&msg::SERVICE_REQUEST, r)),
            ) => {
                self.ext_info.service_requested();
                let mut r = map_err!(Decoder::new(r))?;
                let service =
                    read_text(buf, &mut r, self.common.config.openssh_connection)?;
                map_err!(ensure_end(&r))?;
                if service != b"ssh-userauth" {
                    let text = [b"bad service request ", service].concat();
                    return self.refuse_connection(handler, text).await;
                }
                push_packet!(enc.write, {
                    enc.write.push(msg::SERVICE_ACCEPT);
                    map_err!(service.encode(&mut enc.write))?;
                });
                if matches!(state, EncryptedState::WaitingAuthServiceRequest { .. }) {
                    *state = EncryptedState::WaitingAuthRequest(AuthRequest::server(
                        self.common.config.methods.clone(),
                        self.common.config.max_auth_attempts,
                    ));
                }
                Ok(())
            }
            // Ignored as before: a client may send it after the key exchange.
            (EncryptedState::WaitingAuthServiceRequest { .. }, Some((&msg::EXT_INFO, _))) => Ok(()),
            // The non-standard `none` key exchange ends before the client's
            // NEWKEYS arrives; it is not an unknown message.
            (_, Some((&msg::NEWKEYS, _)))
                if crate::kex::KexAlgorithmImplementor::skip_exchange(&enc.kex) =>
            {
                Ok(())
            }
            (EncryptedState::WaitingAuthRequest(auth), Some((&msg::USERAUTH_REQUEST, r))) => {
                // sshd's limit on the requests of a connection, whatever
                // the answers to them were.
                if self.common.auth_attempts >= MAX_AUTH_REQUESTS {
                    self.common
                        .disconnect(Disconnect::ProtocolError, TOO_MANY_FAILURES, "")?;
                    return Ok(());
                }
                let mut r = map_err!(Decoder::new(r))?;
                let mut name = || read_string(buf, &mut r);
                let [user, service, method] = [name()?, name()?, name()?];
                debug!(
                    "name: {:?} {:?} {:?}",
                    String::from_utf8_lossy(user),
                    String::from_utf8_lossy(service),
                    String::from_utf8_lossy(method)
                );
                handler.auth_request_received(user, service, method).await?;
                let config = &self.common.config;
                let names = if config.openssh_connection {
                    let names = RequestNames::as_openssh([user, service, method])?;
                    if let Some((user, service)) = auth.principal.as_ref().map(|p| p.names())
                        && (user, service) != (names.user, names.service)
                    {
                        let text = [
                            b"Change of username or service not allowed: (",
                            user,
                            b",",
                            service,
                            b") -> (",
                            names.user,
                            b",",
                            names.service,
                            b")",
                        ]
                        .concat();
                        return self.refuse_connection(handler, text).await;
                    }
                    names
                } else {
                    RequestNames { user, style: None, service, method }
                };

                // OpenSSH's sshd sends the banner on the first auth request.
                // Some clients ignore a banner sent earlier
                if !std::mem::replace(&mut auth.banner_sent, true) {
                    if let Some(banner) = handler.authentication_banner().await? {
                        push_packet!(enc.write, {
                            enc.write.push(msg::USERAUTH_BANNER);
                            map_err!(banner.encode(&mut enc.write))?;
                            map_err!("".encode(&mut enc.write))?;
                        });
                    }
                    self.ext_info.authentication_begins(&mut enc.write)?;
                }
                enc.server_read_auth_request(
                    rejection_wait_until,
                    initial_none_rejection_wait_until,
                    handler,
                    buf,
                    names,
                    &mut r,
                    &mut self.common.auth_user,
                    config,
                )
                .await?;
                self.common.auth_attempts = self.common.auth_attempts.saturating_add(1);
                if exhausted(&enc.state) {
                    self.common
                        .disconnect(Disconnect::ProtocolError, TOO_MANY_FAILURES, "")?;
                    return Ok(());
                }
                if let EncryptedState::InitCompression = enc.state {
                    self.authenticated(handler).await?;
                }
                Ok(())
            }
            (EncryptedState::WaitingAuthRequest(auth), Some((&msg::USERAUTH_INFO_RESPONSE, r))) => {
                if !matches!(auth.current, Some(CurrentRequest::KeyboardInteractive { .. })) {
                    // As OpenSSH's sshd: a response that answers no request
                    // is a protocol error once authentication has begun,
                    // and before that an unknown message.
                    if self.common.auth_attempts == 0 {
                        self.common.unimplemented()?;
                        return Ok(());
                    }
                    return Err(Error::Inconsistent.into());
                }
                let mut r = map_err!(Decoder::new(r))?;
                let resp = read_userauth_info_response(
                    rejection_wait_until,
                    handler,
                    &mut enc.write,
                    auth,
                    &self.common.auth_user,
                    &mut r,
                )
                .await?;
                if exhausted(&enc.state) {
                    self.common
                        .disconnect(Disconnect::ProtocolError, TOO_MANY_FAILURES, "")?;
                    return Ok(());
                }
                if resp {
                    enc.state = EncryptedState::InitCompression;
                    self.authenticated(handler).await
                } else {
                    Ok(())
                }
            }
            (EncryptedState::InitCompression, Some((msg, r))) => {
                let mut r = map_err!(Decoder::new(r))?;
                map_err!(self.finish_authentication())?;
                // `openssh_connection` left this state when it sent the
                // success (`Session::flush`).
                self.read_authenticated(handler, buf, *msg, &mut r).await
            }
            (EncryptedState::Authenticated, Some((msg, r))) => {
                if self.common.config.openssh_connection {
                    match self.screen_message(*msg, r)? {
                        Screened::Pass => {}
                        Screened::Ignore(channel) => {
                            return handler.channel_message_ignored(channel, buf, self).await;
                        }
                        Screened::RefuseRequest(channel, wants_reply) => {
                            handler
                                .channel_message_ignored(channel, buf, self)
                                .await?;
                            if let Some(ref mut enc) = self.common.encrypted
                                && let Some(channel) = enc.channels.get(&ChannelId(channel))
                                && wants_reply
                                && !channel.local_close_sent
                            {
                                push_packet!(enc.write, {
                                    enc.write.push(msg::CHANNEL_FAILURE);
                                    map_err!(channel.recipient_channel.encode(&mut enc.write))?;
                                });
                            }
                            return Ok(());
                        }
                        Screened::Refuse(text) => {
                            return self.refuse_connection(handler, &text).await;
                        }
                    }
                }
                // With `openssh_connection` they were ignored above.
                if let Some((id, told)) = self.common.closed_channel_of(buf) {
                    // Whatever the peer still had to send is for nobody.
                    if told && matches!(
                        buf.first(),
                        Some(&(crate::msg::CHANNEL_DATA | crate::msg::CHANNEL_EXTENDED_DATA))
                    ) {
                        return Ok(());
                    }
                    if let Some(channel) = self.channels.get_mut(&id) {
                        channel.closed = true;
                    }
                }
                let mut r = map_err!(Decoder::new(r))?;
                self.read_authenticated(handler, buf, *msg, &mut r).await
            }
            _ => {
                debug!("unexpected message before authentication: {:?}", buf.first());
                self.common.unimplemented()?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::num::Wrapping;
    use std::sync::Arc;

    use bytes::BytesMut;

    use super::*;
    use crate::compression::{Compression, Decompress};
    use crate::helpers::sign_with_hash_alg;
    use crate::kex::{KEXES, NONE as KEX_NONE, SessionKexState};
    use crate::keys::{PrivateKeyWithHashAlg, PublicKey};
    use crate::tests::raw_no_crypto::{
        MSG_SERVICE_REQUEST, MSG_USERAUTH_FAILURE, MSG_USERAUTH_REQUEST, RawSession,
        assert_rejected, capture_panics, channel_request_payload, encode_string, pty_req_payload,
        raw_auth_request_signal, raw_channel_request_signal, raw_service_request_signal,
        read_packet, timeout,
    };

    fn password_request(password: &[u8]) -> Vec<u8> {
        let mut auth = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut auth, b"test");
        encode_string(&mut auth, b"ssh-connection");
        encode_string(&mut auth, b"password");
        auth.push(0); // change = false
        encode_string(&mut auth, password);
        auth
    }

    fn none_request() -> Vec<u8> {
        let mut auth = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut auth, b"test");
        encode_string(&mut auth, b"ssh-connection");
        encode_string(&mut auth, b"none");
        auth
    }

    /// Asserts that `reply` is the DISCONNECT OpenSSH's sshd sends once
    /// `MaxAuthTries` is reached: reason 2 and its text.
    fn assert_too_many_failures(reply: &[u8]) {
        assert_eq!(reply.first(), Some(&crate::msg::DISCONNECT), "{reply:?}");
        let reason = u32::from_be_bytes(reply[1..5].try_into().unwrap());
        assert_eq!(reason, Disconnect::ProtocolError as u32);
        let len = u32::from_be_bytes(reply[5..9].try_into().unwrap()) as usize;
        assert_eq!(&reply[9..9 + len], TOO_MANY_FAILURES.as_bytes());
    }

    #[tokio::test]
    async fn auth_attempts_capped_at_max() {
        let max = Config::default().max_auth_attempts;

        let mut session = RawSession::connect().await;
        session.service_request().await.unwrap();

        // Each rejected attempt but the last gets a USERAUTH_FAILURE.
        for _ in 1..max {
            session.send_packet(&password_request(b"wrong")).await.unwrap();
            let reply = read_packet(&mut session.stream).await.unwrap();
            assert_eq!(reply.first(), Some(&MSG_USERAUTH_FAILURE));
        }

        // The rejection that reaches the cap is answered with a DISCONNECT
        // instead of a failure, as OpenSSH's sshd ends the connection at
        // MaxAuthTries.
        session.send_packet(&password_request(b"wrong")).await.unwrap();
        let reply = read_packet(&mut session.stream).await.unwrap();
        assert_too_many_failures(&reply);
    }

    #[tokio::test]
    async fn an_initial_none_request_is_not_counted_as_a_failure() {
        struct Refusing;

        impl Handler for Refusing {
            type Error = Error;
        }

        let mut session = test_auth_session();
        session.common.config = Arc::new(Config {
            auth_rejection_time: std::time::Duration::ZERO,
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            max_auth_attempts: 3,
            ..Config::default()
        });
        session.common.encrypted.as_mut().unwrap().state =
            EncryptedState::WaitingAuthRequest(AuthRequest::server(
                MethodSet::server_supported(),
                3,
            ));

        // The `none` request that opens the authentication asks for the
        // methods; OpenSSH does not count it.
        session
            .process_packet(&mut Refusing, &none_request())
            .await
            .unwrap();
        for _ in 0..2 {
            session
                .process_packet(&mut Refusing, &password_request(b"wrong"))
                .await
                .unwrap();
        }
        assert!(!session.common.disconnected);
        // A later `none` request counts: here it reaches the cap, and the
        // server disconnects instead of answering.
        session
            .process_packet(&mut Refusing, &none_request())
            .await
            .unwrap();
        assert!(session.common.disconnected);
    }

    /// A session waiting for authentication that rejects without delay.
    fn quick_auth_session() -> Session {
        let mut session = test_auth_session();
        session.common.config = Arc::new(Config {
            auth_rejection_time: std::time::Duration::ZERO,
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            ..Config::default()
        });
        session
    }

    fn password_packet(user: &[u8], password: &[u8], new_password: Option<&[u8]>) -> Vec<u8> {
        let mut auth = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut auth, user);
        encode_string(&mut auth, b"ssh-connection");
        encode_string(&mut auth, b"password");
        auth.push(u8::from(new_password.is_some()));
        encode_string(&mut auth, password);
        if let Some(new_password) = new_password {
            encode_string(&mut auth, new_password);
        }
        auth
    }

    fn offered_methods(session: &Session) -> MethodSet {
        match &session.common.encrypted.as_ref().unwrap().state {
            EncryptedState::WaitingAuthRequest(a) => a.methods.clone(),
            _ => panic!("not waiting for authentication"),
        }
    }

    /// Records what reaches the handler; rejects everything.
    #[derive(Default)]
    struct Recording {
        passwords: Vec<(String, String)>,
        password_bytes: Vec<(Vec<u8>, Vec<u8>)>,
        raw: bool,
    }

    impl Handler for Recording {
        type Error = Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Error> {
            self.passwords.push((user.to_owned(), password.to_owned()));
            Ok(Auth::reject())
        }

        async fn auth_password_bytes(
            &mut self,
            user: &[u8],
            password: &[u8],
        ) -> Result<Auth, Error> {
            if self.raw {
                self.password_bytes.push((user.to_vec(), password.to_vec()));
                return Ok(Auth::reject());
            }
            match (std::str::from_utf8(user), std::str::from_utf8(password)) {
                (Ok(user), Ok(password)) => self.auth_password(user, password).await,
                _ => Ok(Auth::reject()),
            }
        }
    }

    #[tokio::test]
    async fn a_user_name_or_password_that_is_not_utf8_reaches_the_handler_as_bytes() {
        let mut session = quick_auth_session();
        let mut handler = Recording {
            raw: true,
            ..Recording::default()
        };
        session
            .process_packet(&mut handler, &password_packet(b"r\xf6ot", b"pa\xdf", None))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &password_packet(b"root", b"secret", None))
            .await
            .unwrap();
        assert_eq!(
            handler.password_bytes,
            [
                (b"r\xf6ot".to_vec(), b"pa\xdf".to_vec()),
                (b"root".to_vec(), b"secret".to_vec()),
            ]
        );
    }

    /// With `openssh_connection` the handler checks the name sshd makes of
    /// the user name and still learns the one that came, a request for
    /// another service fails whatever it answers, and one for another user
    /// ends the connection.
    #[tokio::test]
    async fn the_handler_learns_the_names_as_they_came() {
        #[derive(Default)]
        struct Names {
            received: Vec<[Vec<u8>; 3]>,
            checked: Vec<Vec<u8>>,
            rejected: Vec<AuthRejection>,
            errors: Vec<String>,
        }

        impl Handler for Names {
            type Error = Error;

            async fn auth_request_received(
                &mut self,
                user: &[u8],
                service: &[u8],
                method: &[u8],
            ) -> Result<(), Error> {
                self.received
                    .push([user.to_vec(), service.to_vec(), method.to_vec()]);
                Ok(())
            }

            async fn auth_password_bytes(
                &mut self,
                user: &[u8],
                _password: &[u8],
            ) -> Result<Auth, Error> {
                self.checked.push(user.to_vec());
                Ok(Auth::reject())
            }

            async fn auth_rejected(
                &mut self,
                _user: &[u8],
                _method: &[u8],
                reason: AuthRejection,
            ) -> Result<AuthRejectionReply, Error> {
                self.rejected.push(reason);
                Ok(AuthRejectionReply::default())
            }

            async fn protocol_error(&mut self, text: &str, _: &mut Session) -> Result<(), Error> {
                self.errors.push(text.to_owned());
                Ok(())
            }
        }

        let other_service = {
            let mut packet = vec![MSG_USERAUTH_REQUEST];
            for name in [&b"root"[..], b"foo", b"password"] {
                encode_string(&mut packet, name);
            }
            packet.push(0);
            encode_string(&mut packet, b"x");
            packet
        };
        for openssh in [false, true] {
            let mut session = quick_auth_session();
            Arc::get_mut(&mut session.common.config)
                .unwrap()
                .openssh_connection = openssh;
            let mut handler = Names::default();
            for user in [&b"root:style/role"[..], b"root/r:s", b"root"] {
                session
                    .process_packet(&mut handler, &password_packet(user, b"x", None))
                    .await
                    .unwrap();
            }
            assert_eq!(handler.received.len(), 3);
            assert_eq!(handler.received[0][0], b"root:style/role");
            assert_eq!(handler.received[0][1], b"ssh-connection");
            assert_eq!(handler.received[0][2], b"password");
            let names = match openssh {
                true => [&b"root"[..], b"root", b"root"],
                false => [&b"root:style/role"[..], b"root/r:s", b"root"],
            };
            assert_eq!(handler.checked, names);
            assert_eq!(handler.rejected, [AuthRejection::Handler; 3]);

            let result = session.process_packet(&mut handler, &other_service).await;
            assert_eq!(handler.received[3][1], b"foo");
            assert_eq!(result.is_ok(), openssh, "{result:?}");
            let text = "Change of username or service not allowed: \
                        (root,ssh-connection) -> (root,foo)";
            assert_eq!(handler.errors, if openssh { vec![text] } else { vec![] });

            // As the first request it is one that fails.
            let mut session = quick_auth_session();
            Arc::get_mut(&mut session.common.config)
                .unwrap()
                .openssh_connection = openssh;
            let mut handler = Names::default();
            let result = session.process_packet(&mut handler, &other_service).await;
            assert_eq!(result.is_ok(), openssh, "{result:?}");
            if openssh {
                assert_eq!(handler.checked, [b"root"]);
                assert_eq!(handler.rejected, [AuthRejection::Service]);
            }
        }
    }

    /// A session waiting for authentication requests that rejects at once.
    fn unpadded_auth_session() -> Session {
        let mut session = test_auth_session();
        session.common.config = Arc::new(Config {
            auth_rejection_time: std::time::Duration::ZERO,
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            ..Config::default()
        });
        session
    }

    /// Takes the messages the session has written so far.
    fn take_replies(session: &mut Session) -> Vec<Vec<u8>> {
        let write = std::mem::take(&mut session.common.encrypted.as_mut().unwrap().write);
        let mut replies = Vec::new();
        let mut rest = &write[..];
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            replies.push(rest[4..4 + len].to_vec());
            rest = &rest[4 + len..];
        }
        replies
    }

    /// Takes the transport layer messages written straight to the packet
    /// writer, past the connection layer buffer.
    fn take_transport_replies(session: &mut Session) -> Vec<Vec<u8>> {
        let out = std::mem::take(&mut session.common.packet_writer.buffer().buffer);
        let mut replies = Vec::new();
        let mut rest = &out[..];
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let padding = rest[4] as usize;
            replies.push(rest[5..4 + len - padding].to_vec());
            rest = &rest[4 + len..];
        }
        replies
    }

    fn rejection_count(session: &Session) -> usize {
        let EncryptedState::WaitingAuthRequest(ref auth) =
            session.common.encrypted.as_ref().unwrap().state
        else {
            panic!("not waiting for an authentication request");
        };
        auth.rejection_count
    }

    /// Counts the public keys offered to it and accepts them.
    #[derive(Default)]
    struct CountOffers {
        offers: usize,
    }

    impl Handler for CountOffers {
        type Error = Error;

        async fn auth_publickey_offered(
            &mut self,
            _user: &str,
            _public_key: PublicKeyOffer<'_>,
        ) -> Result<Auth, Self::Error> {
            self.offers += 1;
            Ok(Auth::Accept)
        }
    }

    /// As OpenSSH's sshd, a `publickey` request whose algorithm russh does
    /// not know, whose key it cannot decode, or whose key is of another type
    /// than the request names is a failed attempt, and its key never reaches
    /// the handler. It does not end the connection.
    #[tokio::test]
    async fn a_key_russh_cannot_use_is_a_failed_attempt() {
        let private = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let key = private.public_key().clone();
        let request = |is_real: u8, algorithm: &[u8], blob: &[u8]| {
            let mut packet = vec![MSG_USERAUTH_REQUEST];
            encode_string(&mut packet, b"alice");
            encode_string(&mut packet, b"ssh-connection");
            encode_string(&mut packet, b"publickey");
            packet.push(is_real);
            encode_string(&mut packet, algorithm);
            encode_string(&mut packet, blob);
            packet
        };
        let blob = key.to_bytes().unwrap();
        let requests = [
            request(0, b"no-such-algorithm", &blob),
            request(0, b"x@example.com", &blob),
            request(0, b"ssh-rsa", &blob),
            request(0, b"ecdsa-sha2-nistp256", &blob),
            request(0, b"ssh-ed25519-cert-v01@openssh.com", &blob),
            request(0, b"ssh-\xffd25519", &blob),
            request(0, b"ssh-ed25519", b"not a key"),
            // Signed, but the signature is not read: the key already fails.
            request(1, b"no-such-algorithm", &blob),
        ];

        let mut session = unpadded_auth_session();
        let mut handler = CountOffers::default();
        for (n, packet) in requests.iter().enumerate() {
            session.process_packet(&mut handler, packet).await.unwrap();
            let replies = take_replies(&mut session);
            assert_eq!(replies.len(), 1, "request {n}");
            assert_eq!(replies[0].first(), Some(&MSG_USERAUTH_FAILURE), "request {n}");
            assert_eq!(rejection_count(&session), n + 1, "request {n}");
        }
        assert_eq!(handler.offers, 0);
        assert!(!session.common.disconnected);

        // A key of the type the request names still reaches the handler.
        session
            .process_packet(&mut handler, &publickey_probe_packet("alice", &key))
            .await
            .unwrap();
        assert_eq!(handler.offers, 1);
    }

    #[cfg(feature = "key-rsa")]
    #[tokio::test]
    async fn an_rsa_key_may_be_named_by_its_signature_algorithm() {
        let rsa = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        let key = PrivateKey::from(rsa).public_key().clone();
        let mut session = unpadded_auth_session();
        let mut handler = CountOffers::default();
        for name in ["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"] {
            let probe = publickey_probe_packet_as("alice", &key, name);
            session.process_packet(&mut handler, &probe).await.unwrap();
        }
        assert_eq!(handler.offers, 3);
    }

    /// As OpenSSH's sshd, a `keyboard-interactive` response that answers no
    /// request ends the connection once authentication has begun; before,
    /// it is an unknown message, answered with `UNIMPLEMENTED`.
    #[tokio::test]
    async fn a_keyboard_interactive_response_that_answers_no_request_is_a_protocol_error() {
        struct Default;

        impl Handler for Default {
            type Error = Error;
        }

        let response = [msg::USERAUTH_INFO_RESPONSE, 0, 0, 0, 0];
        let mut session = unpadded_auth_session();
        session.common.received_seqn = 7;
        session.process_packet(&mut Default, &response).await.unwrap();
        assert!(take_replies(&mut session).is_empty());
        assert_eq!(
            take_transport_replies(&mut session),
            [vec![msg::UNIMPLEMENTED, 0, 0, 0, 7]]
        );
        assert_eq!(rejection_count(&session), 0);

        let mut none = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut none, b"alice");
        encode_string(&mut none, b"ssh-connection");
        encode_string(&mut none, b"none");
        session.process_packet(&mut Default, &none).await.unwrap();
        take_replies(&mut session);
        assert!(matches!(
            session.process_packet(&mut Default, &response).await,
            Err(Error::Inconsistent)
        ));
        assert!(take_replies(&mut session).is_empty());
    }

    const MSG_USERAUTH_INFO_REQUEST: u8 = 60;

    fn raw_auth_request(method: &[u8], rest: &[u8]) -> Vec<u8> {
        let mut packet = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut packet, b"test");
        encode_string(&mut packet, b"ssh-connection");
        encode_string(&mut packet, method);
        packet.extend_from_slice(rest);
        packet
    }

    /// A `USERAUTH_INFO_RESPONSE` with the given responses.
    fn raw_info_response(count: u32, responses: &[&[u8]]) -> Vec<u8> {
        let mut packet = vec![msg::USERAUTH_INFO_RESPONSE];
        packet.extend_from_slice(&count.to_be_bytes());
        for response in responses {
            encode_string(&mut packet, response);
        }
        packet
    }

    /// Asserts that the server closes the connection without sending any
    /// packet, as OpenSSH's sshd does for these protocol errors.
    async fn assert_closed_without_a_packet(session: &mut RawSession, what: &str) {
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_packet(&mut session.stream),
        )
        .await
        .unwrap_or_else(|_| panic!("{what}: the connection stayed open"));
        match next {
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof, "{what}"),
            Ok(packet) => panic!("{what}: the server sent {packet:?}"),
        }
    }

    /// Asserts that the server ended the connection without a packet. The
    /// bytes of the refused packet it did not read make its end a reset.
    async fn assert_ended_without_a_packet(session: &mut RawSession, what: &str) {
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_packet(&mut session.stream),
        )
        .await
        .unwrap_or_else(|_| panic!("{what}: the connection stayed open"));
        match next {
            Err(e) => assert!(
                matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ),
                "{what}: {e}"
            ),
            Ok(packet) => panic!("{what}: the server sent {packet:?}"),
        }
    }

    /// A channel type that is not opened for a client is refused once, with
    /// the reason RFC 4254 has for it. sshd 10.0p1 (`serverloop.c`,
    /// `server_input_channel_open`) gives reason 2, "open failed", and before
    /// a refused `tun@openssh.com` it sends a debug message.
    #[tokio::test]
    async fn a_refused_channel_type_is_answered_once() {
        refused_channel_types(false).await;
        refused_channel_types(true).await;
    }

    async fn refused_channel_types(openssh: bool) {
        use crate::tests::raw_no_crypto::{MSG_CHANNEL_OPEN, push_u32};
        for (typ, rest, debug) in [
            (
                &b"tun@openssh.com"[..],
                &[0, 0, 0, 1, 0x7f, 0xff, 0xff, 0xff][..],
                Some(&b"Server has rejected tunnel device forwarding"[..]),
            ),
            (
                b"tun@openssh.com",
                &[0, 0, 0, 7, 0, 0, 0, 0],
                Some(b"Unsupported tunnel device mode."),
            ),
            (b"x-unknown@example.org", &[], None),
            (b"auth-agent@openssh.com", &[], None),
        ] {
            let config = server::Config {
                openssh_connection: openssh,
                ..Arc::try_unwrap(crate::tests::raw_no_crypto::no_crypto_server_config()).unwrap()
            };
            let mut session = RawSession::connect_with_config(Arc::new(config)).await;
            session.auth_none().await.unwrap();
            let mut open = vec![MSG_CHANNEL_OPEN];
            encode_string(&mut open, typ);
            push_u32(&mut open, 5);
            push_u32(&mut open, 1024 * 1024);
            push_u32(&mut open, 32 * 1024);
            open.extend_from_slice(rest);
            session.send_packet(&open).await.unwrap();

            let what = String::from_utf8_lossy(typ);
            if let Some(text) = debug.filter(|_| openssh) {
                let mut expected = vec![msg::DEBUG, 0];
                encode_string(&mut expected, text);
                encode_string(&mut expected, b"");
                let mut packet = read_packet(&mut session.stream).await.unwrap();
                // The host keys are announced along the first message after
                // the authentication.
                if packet.first() == Some(&msg::GLOBAL_REQUEST) {
                    packet = read_packet(&mut session.stream).await.unwrap();
                }
                assert_eq!(packet, expected, "{what}");
            }
            let mut expected = vec![msg::CHANNEL_OPEN_FAILURE];
            push_u32(&mut expected, 5);
            let (reason, text) = match openssh {
                true => (2, &b"open failed"[..]),
                false => (3, &b"Unknown channel type"[..]),
            };
            push_u32(&mut expected, reason);
            encode_string(&mut expected, text);
            encode_string(&mut expected, b"");
            let mut packet = read_packet(&mut session.stream).await.unwrap();
            if packet.first() == Some(&msg::GLOBAL_REQUEST) {
                packet = read_packet(&mut session.stream).await.unwrap();
            }
            assert_eq!(packet, expected, "{what}");
            // No second refusal follows.
            let next = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                read_packet(&mut session.stream),
            )
            .await;
            assert!(next.is_err(), "{what}: {next:?}");
        }
    }

    /// A packet the way a peer frames it, with any padding length and
    /// any length field, so that the framing checks can be reached.
    fn framed(packet_length: u32, padding_length: u8, rest: &[u8]) -> Vec<u8> {
        let mut packet = packet_length.to_be_bytes().to_vec();
        packet.push(padding_length);
        packet.extend_from_slice(rest);
        packet
    }

    /// An `SSH_MSG_IGNORE` of `data`, as a payload.
    fn ignore(data: &[u8]) -> Vec<u8> {
        let mut payload = vec![crate::tests::raw_no_crypto::MSG_IGNORE];
        encode_string(&mut payload, data);
        payload
    }

    /// OpenSSH 10.0p1 (`packet.c`, `ssh_packet_read_poll2`) answers an
    /// authenticated packet with less than four bytes of padding with
    /// `SSH_MSG_DISCONNECT` and waits until it is written: before the key
    /// exchange as after it.
    #[tokio::test]
    async fn too_little_padding_is_answered_like_openssh() {
        for exchanged in [false, true] {
            let mut session = if exchanged {
                RawSession::connect().await
            } else {
                RawSession::connect_without_kex().await
            };
            // 4 + 1 + 8 + 3 = 16 bytes: whole blocks, three of padding.
            let payload = ignore(b"abc");
            assert_eq!(payload.len(), 8);
            let mut rest = payload.clone();
            rest.extend_from_slice(&[0; 3]);
            session.stream.write_all(&framed(12, 3, &rest)).await.unwrap();

            let disconnect = read_packet(&mut session.stream).await.unwrap();
            let mut expected = vec![msg::DISCONNECT];
            expected.extend_from_slice(&(crate::Disconnect::ProtocolError as u32).to_be_bytes());
            encode_string(&mut expected, b"Corrupted padlen 3 on input.");
            encode_string(&mut expected, b"");
            assert_eq!(disconnect, expected, "exchanged: {exchanged}");
            assert_closed_without_a_packet(&mut session, "after the disconnect").await;
            assert!(matches!(
                session.result().await,
                crate::tests::raw_no_crypto::ServerSignal::ProtocolError { .. }
            ));
        }
    }

    /// OpenSSH ends the connection without a packet on a length that does
    /// not fill whole blocks ("padding error") or that leaves no room for
    /// the padding length and four bytes of padding ("Bad packet length"):
    /// its `DISCONNECT` is queued, but the process ends before it is sent.
    #[tokio::test]
    async fn a_length_openssh_refuses_closes_the_connection() {
        // 4 + 10 = 14 bytes: no whole blocks of 8.
        let misaligned = {
            let mut rest = ignore(b"");
            rest.extend_from_slice(&[0; 4]);
            framed(10, 4, &rest)
        };
        // 4 + 4 = 8 bytes: whole blocks, but no room for four of padding.
        let short = framed(4, 0, &[0; 3]);
        for (exchanged, packet, what) in [
            (false, &misaligned, "misaligned before the exchange"),
            (true, &misaligned, "misaligned"),
            (true, &short, "short"),
        ] {
            let mut session = if exchanged {
                RawSession::connect().await
            } else {
                RawSession::connect_without_kex().await
            };
            session.stream.write_all(packet).await.unwrap();
            assert_ended_without_a_packet(&mut session, what).await;
            assert!(matches!(
                session.result().await,
                crate::tests::raw_no_crypto::ServerSignal::ProtocolError { .. }
            ));
        }
    }

    /// The client sees the connection close, with no `USERAUTH_FAILURE` and
    /// no `DISCONNECT` before it.
    #[tokio::test]
    async fn a_stray_keyboard_interactive_response_closes_the_connection() {
        let mut session = RawSession::connect().await;
        session.service_request().await.unwrap();
        let password = {
            let mut rest = vec![0];
            encode_string(&mut rest, b"wrong");
            raw_auth_request(b"password", &rest)
        };
        session.send_packet(&password).await.unwrap();
        let failure = read_packet(&mut session.stream).await.unwrap();
        assert_eq!(failure.first(), Some(&MSG_USERAUTH_FAILURE));

        session.send_packet(&raw_info_response(0, &[])).await.unwrap();
        assert_closed_without_a_packet(&mut session, "stray response").await;
        assert!(matches!(
            session.result().await,
            crate::tests::raw_no_crypto::ServerSignal::ProtocolError { .. }
        ));
    }

    /// Before the first request, a response is an unknown message: it is
    /// answered with `UNIMPLEMENTED`, and the connection goes on.
    #[tokio::test]
    async fn a_keyboard_interactive_response_before_any_request_is_unimplemented() {
        let mut session = RawSession::connect().await;
        session.service_request().await.unwrap();
        // KEXINIT, NEWKEYS and SERVICE_REQUEST took the sequence numbers
        // 0 to 2.
        session.send_packet(&raw_info_response(0, &[])).await.unwrap();
        assert_unimplemented(&mut session, 3, "response").await;
        let mut rest = vec![0];
        encode_string(&mut rest, b"wrong");
        session
            .send_packet(&raw_auth_request(b"password", &rest))
            .await
            .unwrap();
        // The next packet answers the password request.
        let failure = read_packet(&mut session.stream).await.unwrap();
        assert_eq!(failure.first(), Some(&MSG_USERAUTH_FAILURE));
    }

    /// As OpenSSH's sshd, a response must answer each prompt of the request
    /// and be well-formed; otherwise the connection closes before the
    /// handler sees the response.
    #[tokio::test]
    async fn a_keyboard_interactive_response_must_answer_each_prompt() {
        let cases: [(&str, Vec<u8>); 6] = [
            ("no response", raw_info_response(0, &[])),
            ("a missing response", raw_info_response(1, &[])),
            ("two responses", raw_info_response(2, &[b"a", b"b"])),
            ("a huge count", raw_info_response(u32::MAX, &[b"a"])),
            ("a truncated response", {
                let mut packet = raw_info_response(1, &[]);
                packet.extend_from_slice(&[0, 0, 0, 9, b'a']);
                packet
            }),
            ("trailing data", {
                let mut packet = raw_info_response(1, &[b"a"]);
                packet.push(0);
                packet
            }),
        ];
        let mut keyboard_interactive = Vec::new();
        encode_string(&mut keyboard_interactive, b""); // language tag
        encode_string(&mut keyboard_interactive, b""); // submethods
        let request = raw_auth_request(b"keyboard-interactive", &keyboard_interactive);

        for (what, response) in cases {
            let mut session = RawSession::connect().await;
            session.service_request().await.unwrap();
            session.send_packet(&request).await.unwrap();
            let info_request = read_packet(&mut session.stream).await.unwrap();
            assert_eq!(info_request.first(), Some(&MSG_USERAUTH_INFO_REQUEST));

            session.send_packet(&response).await.unwrap();
            assert_closed_without_a_packet(&mut session, what).await;
            let signal = session.result().await;
            assert!(
                matches!(
                    signal,
                    crate::tests::raw_no_crypto::ServerSignal::ProtocolError { .. }
                ),
                "{what}"
            );
            assert!(
                !signal.events().contains(&"auth_keyboard_interactive_response"),
                "{what}"
            );
        }

        // One response for the one prompt reaches the handler.
        let mut session = RawSession::connect().await;
        session.service_request().await.unwrap();
        session.send_packet(&request).await.unwrap();
        read_packet(&mut session.stream).await.unwrap();
        session
            .send_packet(&raw_info_response(1, &[b"a"]))
            .await
            .unwrap();
        let failure = read_packet(&mut session.stream).await.unwrap();
        assert_eq!(failure.first(), Some(&MSG_USERAUTH_FAILURE));
        assert!(
            session
                .events
                .lock()
                .unwrap()
                .contains(&"auth_keyboard_interactive_response")
        );
    }

    /// Reads the next packet and asserts it is `UNIMPLEMENTED` for `seqn`.
    async fn assert_unimplemented(session: &mut RawSession, seqn: u32, what: &str) {
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_packet(&mut session.stream),
        )
        .await
        .unwrap_or_else(|_| panic!("{what}: no answer"))
        .unwrap();
        // The host keys are announced along the first message after the
        // authentication.
        let reply = if reply.first() == Some(&msg::GLOBAL_REQUEST) {
            read_packet(&mut session.stream).await.unwrap()
        } else {
            reply
        };
        let mut expected = vec![msg::UNIMPLEMENTED];
        expected.extend_from_slice(&seqn.to_be_bytes());
        assert_eq!(reply, expected, "{what}");
    }

    /// As OpenSSH's sshd, a message the server has no handler for in the
    /// current phase is answered with `UNIMPLEMENTED` naming its sequence
    /// number (RFC 4253, section 11.4), before and after authentication,
    /// and the connection goes on.
    #[tokio::test]
    async fn an_unexpected_message_is_answered_with_unimplemented() {
        let unknown = [150, b'x'];
        let global_request = {
            let mut packet = vec![msg::GLOBAL_REQUEST];
            encode_string(&mut packet, b"probe@example.com");
            packet.push(1);
            packet
        };
        // KEXINIT and NEWKEYS took the sequence numbers 0 and 1.
        let mut session = RawSession::connect().await;
        session.send_packet(&unknown).await.unwrap();
        assert_unimplemented(&mut session, 2, "unknown, before the service").await;
        session.send_packet(&global_request).await.unwrap();
        assert_unimplemented(&mut session, 3, "global request, before the service").await;

        session.service_request().await.unwrap(); // 4
        session.send_packet(&unknown).await.unwrap();
        assert_unimplemented(&mut session, 5, "unknown, before authentication").await;
        session
            .send_packet(&[msg::USERAUTH_SUCCESS])
            .await
            .unwrap();
        assert_unimplemented(&mut session, 6, "a server message").await;

        // As in sshd, `ssh-userauth` may be requested again.
        let mut service = vec![MSG_SERVICE_REQUEST];
        encode_string(&mut service, b"ssh-userauth");
        session.send_packet(&service).await.unwrap(); // 7
        let accept = read_packet(&mut session.stream).await.unwrap();
        assert_eq!(accept.first(), Some(&msg::SERVICE_ACCEPT));

        session
            .send_packet(&raw_auth_request(b"none", b""))
            .await
            .unwrap(); // 8, accepted by the test server
        let success = read_packet(&mut session.stream).await.unwrap();
        assert_eq!(success.first(), Some(&msg::USERAUTH_SUCCESS));

        session.send_packet(&unknown).await.unwrap();
        assert_unimplemented(&mut session, 9, "unknown, after authentication").await;
        session
            .send_packet(&raw_auth_request(b"none", b""))
            .await
            .unwrap();
        assert_unimplemented(&mut session, 10, "userauth after authentication").await;
        session.send_packet(&service).await.unwrap();
        assert_unimplemented(&mut session, 11, "service after authentication").await;

        assert!(matches!(
            session.result().await,
            crate::tests::raw_no_crypto::ServerSignal::Survived { .. }
        ));
    }

    /// As OpenSSH's sshd, a request for another service than `ssh-userauth`
    /// ends the connection with `DISCONNECT`, before and after the first
    /// `SERVICE_ACCEPT`.
    #[tokio::test]
    async fn a_request_for_an_unknown_service_ends_the_connection() {
        for accepted_first in [false, true] {
            let mut session = RawSession::connect().await;
            if accepted_first {
                session.service_request().await.unwrap();
            }
            let mut service = vec![MSG_SERVICE_REQUEST];
            encode_string(&mut service, b"no-such-service");
            session.send_packet(&service).await.unwrap();

            let disconnect = read_packet(&mut session.stream).await.unwrap();
            let mut expected = vec![msg::DISCONNECT];
            expected.extend_from_slice(&2u32.to_be_bytes()); // protocol error
            encode_string(&mut expected, b"bad service request no-such-service");
            encode_string(&mut expected, b"");
            assert_eq!(disconnect, expected, "accepted first: {accepted_first}");
            assert_closed_without_a_packet(&mut session, "after the disconnect").await;
        }
    }

    /// As OpenSSH, whose dispatch table ends below it, message type 255 ends
    /// the connection without a packet.
    #[tokio::test]
    async fn message_type_255_ends_the_connection() {
        let mut session = RawSession::connect().await;
        session.send_packet(&[255]).await.unwrap();
        assert_closed_without_a_packet(&mut session, "type 255").await;
    }

    /// A NEWKEYS outside a key exchange is an unexpected message, except
    /// after the non-standard `none` key exchange, which ends before the
    /// client's NEWKEYS arrives.
    #[tokio::test]
    async fn newkeys_outside_a_key_exchange() {
        struct Default;

        impl Handler for Default {
            type Error = Error;
        }

        let mut session = unpadded_auth_session();
        session.process_packet(&mut Default, &[msg::NEWKEYS]).await.unwrap();
        assert!(take_transport_replies(&mut session).is_empty());

        session.common.encrypted.as_mut().unwrap().kex =
            KEXES.get(&crate::kex::CURVE25519).unwrap().make();
        session.common.received_seqn = 3;
        session.process_packet(&mut Default, &[msg::NEWKEYS]).await.unwrap();
        assert_eq!(
            take_transport_replies(&mut session),
            [vec![msg::UNIMPLEMENTED, 0, 0, 0, 3]]
        );
    }

    /// While a rekey we started waits for the peer's KEXINIT, the messages
    /// the peer sent before seeing ours are handled, but bounded in total,
    /// transport messages included: a SERVICE_ACCEPT waits in the connection
    /// layer buffer until NEWKEYS, so a peer that stalls the rekey must not
    /// queue them without limit. UNIMPLEMENTED goes out at once, past that
    /// buffer, with the sequence number of the message it answers.
    #[tokio::test]
    async fn what_the_peer_sends_during_our_rekey_is_bounded() {
        struct Default;

        impl Handler for Default {
            type Error = Error;
        }

        const WINDOW_SIZE: u32 = 1024;
        let mut session = unpadded_auth_session();
        session.common.config = Arc::new(Config {
            window_size: WINDOW_SIZE,
            ..Config::default()
        });
        session.begin_rekey().unwrap();
        let kexinit = take_transport_replies(&mut session);
        assert_eq!(kexinit.len(), 1);
        assert_eq!(kexinit[0].first(), Some(&msg::KEXINIT));

        let mut service_request = vec![msg::SERVICE_REQUEST];
        "ssh-userauth".encode(&mut service_request).unwrap();
        let unknown = vec![9, b'x']; // an unassigned transport message
        let (mut accepted, mut unimplemented, mut total) = (0, Vec::new(), 0);
        let result = loop {
            let seqn = accepted + unimplemented.len() as u32 + 10;
            let payload = if seqn % 2 == 0 { &service_request } else { &unknown };
            let mut pkt = IncomingSshPacket {
                buffer: payload.clone(),
                // `reply` expects it incremented after the read.
                seqn: Wrapping(seqn + 1),
            };
            if let Err(e) = super::super::reply(&mut session, &mut Default, &mut pkt).await {
                break e;
            }
            total += payload.len();
            assert!(total <= 2 * WINDOW_SIZE as usize, "unbounded");
            if seqn % 2 == 0 {
                accepted += 1;
            } else {
                let mut expected = vec![msg::UNIMPLEMENTED];
                expected.extend_from_slice(&seqn.to_be_bytes());
                unimplemented.push(expected);
            }
        };
        assert!(matches!(result, Error::Pending), "{result:?}");
        assert!(total + service_request.len() > 2 * WINDOW_SIZE as usize);

        // The SERVICE_ACCEPTs wait in the connection layer buffer ...
        let held = take_replies(&mut session);
        assert_eq!(held.len(), accepted as usize);
        assert!(held.iter().all(|m| m.first() == Some(&msg::SERVICE_ACCEPT)));
        // ... while each UNIMPLEMENTED was written at once.
        assert_eq!(take_transport_replies(&mut session), unimplemented);
    }

    #[tokio::test]
    async fn by_default_only_utf8_reaches_auth_password_and_the_rest_fails() {
        let mut session = quick_auth_session();
        let mut handler = Recording::default();
        // Not UTF-8: a failed attempt, not a dropped connection.
        session
            .process_packet(&mut handler, &password_packet(b"\xff", b"x", None))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &password_packet(b"root", b"\xff", None))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &password_packet(b"root", b"secret", None))
            .await
            .unwrap();
        assert_eq!(handler.passwords, [("root".to_owned(), "secret".to_owned())]);
        // Other methods refuse a user name that is not UTF-8 the same way.
        let private = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let mut probe = publickey_probe_packet("x", private.public_key());
        probe[5] = 0xff; // the user name "x"
        session.process_packet(&mut handler, &probe).await.unwrap();
        assert!(!session.common.disconnected);
    }

    /// Distinct user names are distinct principals, also when they are not
    /// UTF-8 and would read the same after a lossy conversion: a partial
    /// success for one must not carry over to the other.
    #[tokio::test]
    async fn user_names_that_are_not_utf8_are_told_apart() {
        struct FirstFactor;

        impl Handler for FirstFactor {
            type Error = Error;

            async fn auth_password_bytes(
                &mut self,
                _user: &[u8],
                _password: &[u8],
            ) -> Result<Auth, Error> {
                Ok(Auth::Reject {
                    proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
                    partial_success: true,
                })
            }
        }

        // "r\u{FFFD}ot" is valid UTF-8 and the lossy reading of both others.
        for other in [&b"r\xfcot"[..], "r\u{FFFD}ot".as_bytes()] {
            let mut session = quick_auth_session();
            session
                .process_packet(&mut FirstFactor, &password_packet(b"r\xf6ot", b"x", None))
                .await
                .unwrap();
            assert_eq!(
                offered_methods(&session),
                MethodSet::from(&[MethodKind::PublicKey][..])
            );

            let mut none = vec![MSG_USERAUTH_REQUEST];
            encode_string(&mut none, other);
            encode_string(&mut none, b"ssh-connection");
            encode_string(&mut none, b"none");
            session.process_packet(&mut FirstFactor, &none).await.unwrap();
            // Another principal starts over with all methods.
            assert!(
                offered_methods(&session).contains(&MethodKind::Password),
                "{other:?} took over the partial success of r\\xf6ot"
            );
        }
    }

    #[tokio::test]
    async fn a_password_change_fails_and_keeps_password_offered() {
        let mut session = quick_auth_session();
        let mut handler = Recording {
            raw: true,
            ..Recording::default()
        };
        session
            .process_packet(
                &mut handler,
                &password_packet(b"root", b"old", Some(b"new")),
            )
            .await
            .unwrap();
        assert!(handler.password_bytes.is_empty());
        assert!(offered_methods(&session).contains(&MethodKind::Password));
    }

    fn auth_packet(user: &[u8], method: &[u8], rest: &[u8]) -> Vec<u8> {
        let mut auth = vec![MSG_USERAUTH_REQUEST];
        encode_string(&mut auth, user);
        encode_string(&mut auth, b"ssh-connection");
        encode_string(&mut auth, method);
        auth.extend_from_slice(rest);
        auth
    }

    fn ed25519_key() -> PublicKey {
        PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone()
    }

    /// The rest of a `publickey` query for `key`, announced as `algorithm`.
    fn publickey_query(algorithm: &[u8], key: &PublicKey) -> Vec<u8> {
        let mut rest = vec![0];
        encode_string(&mut rest, algorithm);
        encode_string(&mut rest, &key.to_bytes().unwrap());
        rest
    }

    /// The rest of a `keyboard-interactive` request.
    fn keyboard_interactive() -> Vec<u8> {
        let mut rest = Vec::new();
        encode_string(&mut rest, b""); // language tag
        encode_string(&mut rest, b""); // submethods
        rest
    }

    /// Requests russh rejects without asking the handler, with the
    /// arguments `Handler::auth_rejected` must see for each.
    fn requests_russh_rejects() -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>, AuthRejection)> {
        let request = |user: &[u8], method: &[u8], rest: &[u8], reason| {
            (
                auth_packet(user, method, rest),
                user.to_vec(),
                method.to_vec(),
                reason,
            )
        };
        let key = ed25519_key();
        vec![
            request(b"root", b"hostbased", b"\0\0\0\0", AuthRejection::Method),
            request(b"root", b"gssapi-with-mic", b"\0\0\0\0", AuthRejection::Method),
            request(b"root", b"gssapi-keyex", b"\0\0\0\0", AuthRejection::Method),
            request(b"root", b"no-such-method", b"\0\0\0\0", AuthRejection::Method),
            request(b"root", b"m\xe9thode", b"\0\0\0\0", AuthRejection::Method),
            (
                password_packet(b"root", b"old", Some(b"new")),
                b"root".to_vec(),
                b"password".to_vec(),
                AuthRejection::PasswordChange,
            ),
            request(
                b"r\xf6ot",
                b"publickey",
                &publickey_query(b"ssh-ed25519", &key),
                AuthRejection::UserNotUtf8,
            ),
            request(
                b"r\xf6ot",
                b"keyboard-interactive",
                &keyboard_interactive(),
                AuthRejection::UserNotUtf8,
            ),
            request(b"r\xf6ot", b"none", b"", AuthRejection::UserNotUtf8),
        ]
    }

    /// Records every rejection and answers it with `answer`; accepts public
    /// key offers if `accept_offers`.
    struct Rejections {
        answer: fn() -> AuthRejectionReply,
        delay: std::time::Duration,
        accept_offers: bool,
        seen: Vec<(Vec<u8>, Vec<u8>, AuthRejection)>,
    }

    impl Rejections {
        fn answering(answer: fn() -> AuthRejectionReply) -> Self {
            Rejections {
                answer,
                delay: std::time::Duration::ZERO,
                accept_offers: false,
                seen: Vec::new(),
            }
        }

        fn reasons(&self) -> Vec<AuthRejection> {
            self.seen.iter().map(|(_, _, reason)| *reason).collect()
        }
    }

    impl Handler for Rejections {
        type Error = Error;

        async fn auth_publickey_offered(
            &mut self,
            _user: &str,
            _offer: PublicKeyOffer<'_>,
        ) -> Result<Auth, Error> {
            Ok(if self.accept_offers {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }

        async fn auth_rejected(
            &mut self,
            user: &[u8],
            method: &[u8],
            reason: AuthRejection,
        ) -> Result<AuthRejectionReply, Error> {
            self.seen.push((user.to_vec(), method.to_vec(), reason));
            tokio::time::sleep(self.delay).await;
            Ok((self.answer)())
        }
    }

    /// The methods and the partial-success flag of a `USERAUTH_FAILURE`.
    fn failure(reply: &[u8]) -> (String, bool) {
        assert_eq!(reply.first(), Some(&MSG_USERAUTH_FAILURE), "{reply:?}");
        let len = u32::from_be_bytes(reply[1..5].try_into().unwrap()) as usize;
        let methods = String::from_utf8(reply[5..5 + len].to_vec()).unwrap();
        assert_eq!(reply.len(), 5 + len + 1, "{reply:?}");
        (methods, reply[5 + len] != 0)
    }

    fn server_methods() -> String {
        let methods = MethodSet::server_supported();
        NameList::from(&methods).0.join(",")
    }

    #[tokio::test]
    async fn requests_russh_rejects_reach_the_handler() {
        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        let mut expected = Vec::new();
        for (packet, user, method, reason) in requests_russh_rejects() {
            session.process_packet(&mut handler, &packet).await.unwrap();
            expected.push((user, method, reason));
        }
        assert_eq!(handler.seen, expected);
        assert!(!session.common.disconnected);
    }

    #[tokio::test]
    async fn by_default_requests_russh_rejects_are_rejected_as_before() {
        struct Default;

        impl Handler for Default {
            type Error = Error;
        }

        let mut session = quick_auth_session();
        for (packet, user, method, _) in requests_russh_rejects() {
            session.process_packet(&mut Default, &packet).await.unwrap();
            let replies = take_replies(&mut session);
            assert_eq!(replies.len(), 1, "{user:?} {method:?}");
            assert_eq!(
                failure(&replies[0]),
                (server_methods(), false),
                "{user:?} {method:?}"
            );
        }
        assert!(!session.common.disconnected);
    }

    #[tokio::test]
    async fn each_request_russh_rejects_is_a_failed_attempt() {
        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        for (n, (packet, user, method, _)) in requests_russh_rejects().into_iter().enumerate() {
            session.process_packet(&mut handler, &packet).await.unwrap();
            let replies = take_replies(&mut session);
            assert_eq!(replies.len(), 1, "{user:?} {method:?}");
            assert_eq!(failure(&replies[0]).1, false, "{user:?} {method:?}");
            let EncryptedState::WaitingAuthRequest(ref auth) =
                session.common.encrypted.as_ref().unwrap().state
            else {
                panic!("authenticated by {user:?} {method:?}");
            };
            // Each counts as a failure (the last, a `none` request, would
            // not if it opened the authentication).
            assert_eq!(auth.rejection_count, n + 1, "{user:?} {method:?}");
        }
    }

    /// The handler's own rejections reach `auth_rejected` as well, so it is
    /// the one place for what all rejections share.
    #[tokio::test]
    async fn rejections_by_the_handler_reach_auth_rejected_too() {
        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        let key = ed25519_key();
        for packet in [
            auth_packet(b"root", b"none", b""),
            password_packet(b"root", b"secret", None),
            auth_packet(b"root", b"keyboard-interactive", &keyboard_interactive()),
            publickey_probe_packet("root", &key),
        ] {
            session.process_packet(&mut handler, &packet).await.unwrap();
            assert_eq!(take_replies(&mut session).len(), 1);
        }
        let expected: Vec<_> = ["none", "password", "keyboard-interactive", "publickey"]
            .into_iter()
            .map(|method| {
                (
                    b"root".to_vec(),
                    method.as_bytes().to_vec(),
                    AuthRejection::Handler,
                )
            })
            .collect();
        assert_eq!(handler.seen, expected);
    }

    /// A user name or password that is not UTF-8 reaches `auth_rejected`
    /// with its own reason when the default `auth_password_bytes` rejects
    /// it, which is rejected like any failed password.
    #[tokio::test]
    async fn a_password_request_that_is_not_utf8_says_why_it_is_rejected() {
        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        session
            .process_packet(&mut handler, &password_packet(b"root", b"pa\xdf", None))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &password_packet(b"r\xf6ot", b"x", None))
            .await
            .unwrap();
        assert_eq!(
            handler.seen,
            [
                (
                    b"root".to_vec(),
                    b"password".to_vec(),
                    AuthRejection::PasswordNotUtf8
                ),
                (
                    b"r\xf6ot".to_vec(),
                    b"password".to_vec(),
                    AuthRejection::UserNotUtf8
                ),
            ]
        );
        let replies = take_replies(&mut session);
        assert_eq!(replies.len(), 2);
        for reply in &replies {
            let (methods, partial) = failure(reply);
            assert!(!partial);
            assert!(!methods.split(',').any(|m| m == "password"), "{methods}");
        }
        let EncryptedState::WaitingAuthRequest(ref auth) =
            session.common.encrypted.as_ref().unwrap().state
        else {
            panic!("authenticated");
        };
        assert_eq!(auth.rejection_count, 2);
    }

    #[tokio::test]
    async fn a_signature_that_does_not_verify_is_an_invalid_signature() {
        let private = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let key = private.public_key().clone();
        let mut packet = publickey_signed_packet("root", Arc::new(private), &key);
        *packet.last_mut().unwrap() ^= 1;

        let mut session = test_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        handler.accept_offers = true;
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert_eq!(handler.reasons(), [AuthRejection::InvalidSignature]);
        assert_eq!(handler.seen[0].1, b"publickey");
    }

    #[tokio::test]
    async fn a_certificate_russh_cannot_accept_is_an_invalid_certificate() {
        let ca = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let certificate = |cert_type, valid_after, valid_before| {
            let user =
                PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
            let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
                &mut rand::rng(),
                user.public_key().key_data().clone(),
                valid_after,
                valid_before,
            )
            .unwrap();
            builder.serial(1).unwrap();
            builder.key_id("test").unwrap();
            builder.cert_type(cert_type).unwrap();
            builder.valid_principal("root").unwrap();
            let cert = builder.sign(&ca).unwrap();
            let mut rest = vec![0];
            encode_string(&mut rest, b"ssh-ed25519-cert-v01@openssh.com");
            encode_string(&mut rest, &cert.to_bytes().unwrap());
            auth_packet(b"root", b"publickey", &rest)
        };
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let host = certificate(ssh_key::certificate::CertType::Host, now - 60, now + 60);
        let expired = certificate(ssh_key::certificate::CertType::User, now - 120, now - 60);

        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        handler.accept_offers = true;
        for packet in [host, expired] {
            session.process_packet(&mut handler, &packet).await.unwrap();
            assert_eq!(take_replies(&mut session).len(), 1);
        }
        assert_eq!(
            handler.reasons(),
            [
                AuthRejection::InvalidCertificate,
                AuthRejection::InvalidCertificate
            ]
        );
    }

    /// A request russh rejects for its user name is still read in full: a
    /// malformed one ends the connection, whatever the user name.
    #[tokio::test]
    async fn a_malformed_request_is_an_error_whatever_the_user_name() {
        let key = ed25519_key();
        let mut publickey = publickey_query(b"ssh-ed25519", &key);
        publickey.push(0);
        let mut keyboard = keyboard_interactive();
        keyboard.push(0);
        let malformed = [
            (&b"publickey"[..], publickey),
            (&b"keyboard-interactive"[..], keyboard),
            (&b"none"[..], vec![0]),
        ];
        for user in [&b"root"[..], &b"r\xf6ot"[..]] {
            for (method, rest) in &malformed {
                let mut session = quick_auth_session();
                let mut handler = Rejections::answering(AuthRejectionReply::default);
                let packet = auth_packet(user, method, rest);
                assert!(
                    session.process_packet(&mut handler, &packet).await.is_err(),
                    "{user:?} {method:?}"
                );
                assert!(handler.seen.is_empty(), "{user:?} {method:?}");
            }
        }
    }

    #[tokio::test]
    async fn the_handler_chooses_the_methods_a_rejection_lists() {
        let mut session = session_with_max_auth_attempts(0);
        let mut handler = Rejections::answering(|| AuthRejectionReply {
            proceed_with_methods: Some(MethodSet::from(
                &[MethodKind::PublicKey, MethodKind::Password][..],
            )),
        });
        let mut requests = requests_russh_rejects();
        requests.push((
            password_packet(b"root", b"\xff", None),
            b"root".to_vec(),
            b"password".to_vec(),
            AuthRejection::PasswordNotUtf8,
        ));
        requests.push((
            password_packet(b"root", b"secret", None),
            b"root".to_vec(),
            b"password".to_vec(),
            AuthRejection::Handler,
        ));
        for (packet, user, method, _) in requests {
            session.process_packet(&mut handler, &packet).await.unwrap();
            let replies = take_replies(&mut session);
            assert_eq!(
                failure(&replies[0]),
                ("publickey,password".to_owned(), false),
                "{user:?} {method:?}"
            );
        }
    }

    /// A session that ends the authentication after `max` failures.
    fn session_with_max_auth_attempts(max: usize) -> Session {
        let mut session = test_auth_session();
        session.common.config = Arc::new(Config {
            auth_rejection_time: std::time::Duration::ZERO,
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            max_auth_attempts: max,
            ..Config::default()
        });
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::WaitingAuthRequest(
            AuthRequest::server(MethodSet::server_supported(), max),
        );
        session
    }

    #[tokio::test]
    async fn requests_russh_rejects_count_toward_max_auth_attempts() {
        let mut session = session_with_max_auth_attempts(3);
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        let requests = [
            auth_packet(b"root", b"hostbased", b""),
            password_packet(b"root", b"old", Some(b"new")),
        ];
        for packet in &requests {
            session.process_packet(&mut handler, packet).await.unwrap();
            assert_eq!(failure(&take_replies(&mut session)[0]).1, false);
        }
        assert!(!session.common.disconnected);
        // The third failure reaches the limit: a disconnect, no failure.
        let query = publickey_query(b"ssh-ed25519", &ed25519_key());
        session
            .process_packet(&mut handler, &auth_packet(b"\xff", b"publickey", &query))
            .await
            .unwrap();
        assert!(session.common.disconnected);
        let replies = take_replies(&mut session);
        assert!(
            replies.iter().all(|r| r.first() != Some(&MSG_USERAUTH_FAILURE)),
            "{replies:?}"
        );
        // The handler was asked about the last one too.
        assert_eq!(handler.seen.len(), 3);
    }

    #[tokio::test]
    async fn an_initial_none_request_with_a_user_name_that_is_not_utf8_is_not_counted() {
        let mut session = session_with_max_auth_attempts(2);
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        session
            .process_packet(&mut handler, &auth_packet(b"\xff", b"none", b""))
            .await
            .unwrap();
        session
            .process_packet(&mut handler, &auth_packet(b"root", b"hostbased", b""))
            .await
            .unwrap();
        assert!(!session.common.disconnected);
        // A later `none` request counts.
        session
            .process_packet(&mut handler, &auth_packet(b"\xff", b"none", b""))
            .await
            .unwrap();
        assert!(session.common.disconnected);
    }

    /// With `auth_rejection_time` and `auth_rejection_time_initial` at zero,
    /// a rejection is sent when the handler returns, so the handler alone
    /// decides its time; otherwise russh still pads it.
    #[tokio::test]
    async fn without_a_rejection_time_the_handler_decides_when_a_rejection_is_sent() {
        let handler_delay = std::time::Duration::from_millis(30);
        let padding = std::time::Duration::from_millis(400);
        let query = publickey_query(b"ssh-ed25519", &ed25519_key());
        let packets = [
            auth_packet(b"root", b"none", b""),
            auth_packet(b"root", b"hostbased", b""),
            password_packet(b"root", b"old", Some(b"new")),
            auth_packet(b"\xff", b"publickey", &query),
            password_packet(b"root", b"\xff", None),
            password_packet(b"root", b"secret", None),
            auth_packet(b"root", b"none", b""),
        ];

        let mut session = quick_auth_session();
        let mut handler = Rejections::answering(AuthRejectionReply::default);
        handler.delay = handler_delay;
        for packet in &packets {
            let start = std::time::Instant::now();
            session.process_packet(&mut handler, packet).await.unwrap();
            let elapsed = start.elapsed();
            assert_eq!(take_replies(&mut session).len(), 1);
            // The rejection waits for the handler, but not for any padding.
            assert!(elapsed >= handler_delay, "{elapsed:?} for {packet:?}");
            assert!(elapsed < padding, "{elapsed:?} for {packet:?}");
        }
        assert_eq!(handler.seen.len(), packets.len());

        let mut session = test_auth_session();
        session.common.config = Arc::new(Config {
            auth_rejection_time: padding,
            auth_rejection_time_initial: Some(padding),
            ..Config::default()
        });
        handler.delay = std::time::Duration::ZERO;
        for packet in &packets[1..6] {
            let start = std::time::Instant::now();
            session.process_packet(&mut handler, packet).await.unwrap();
            assert!(start.elapsed() >= padding, "{packet:?}");
        }
    }

    #[tokio::test]
    async fn publickey_probes_do_not_burn_auth_attempts() {
        struct Probe {
            offers: usize,
        }

        impl Handler for Probe {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                _public_key: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                self.offers += 1;
                Ok(Auth::Accept)
            }
        }

        let private = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let public = private.public_key().clone();

        let mut session = test_auth_session();
        let max = session.common.config.max_auth_attempts;
        let mut handler = Probe { offers: 0 };

        // Probes are answered with PK_OK, not USERAUTH_FAILURE, so even max+1 of
        // them must not trip the cap; each one must still reach the handler.
        for _ in 0..=max {
            let probe = publickey_probe_packet("alice", &public);
            session.process_packet(&mut handler, &probe).await.unwrap();
        }
        assert_eq!(
            handler.offers,
            max + 1,
            "publickey probes counted toward max_auth_attempts",
        );
    }

    #[tokio::test]
    async fn malformed_pty_req_truncated_modes_rejected_by_server() {
        let (result, panicked) = capture_panics(async {
            timeout(raw_channel_request_signal(|server_channel| {
                pty_req_payload(server_channel, &[Pty::VINTR as u8, 0, 0, 0])
            }))
            .await
        })
        .await;

        assert!(!panicked, "truncated pty terminal modes caused a panic");
        assert_rejected(result, "truncated pty terminal modes crashed or survived");
    }

    #[tokio::test]
    async fn malformed_pty_req_rejects_bytes_after_mode_end() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            pty_req_payload(server_channel, &[Pty::TTY_OP_END as u8, 0])
        }))
        .await;

        assert_rejected(
            result,
            "server accepted trailing bytes inside pty terminal modes",
        );
    }

    #[tokio::test]
    async fn malformed_pty_req_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            let mut payload = pty_req_payload(server_channel, &[Pty::TTY_OP_END as u8]);
            payload.push(0);
            payload
        }))
        .await;

        assert_rejected(result, "server accepted a pty request with trailing bytes");
    }

    #[tokio::test]
    async fn env_request_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            let mut payload = channel_request_payload(server_channel, b"env");
            encode_string(&mut payload, b"LANG");
            encode_string(&mut payload, b"C");
            payload.push(0);
            payload
        }))
        .await;

        assert_rejected(result, "server accepted an env request with trailing bytes");
    }

    #[tokio::test]
    async fn exec_request_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            let mut payload = channel_request_payload(server_channel, b"exec");
            encode_string(&mut payload, b"true");
            payload.push(0);
            payload
        }))
        .await;

        assert_rejected(
            result,
            "server accepted an exec request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn signal_request_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_channel_request_signal(|server_channel| {
            let mut payload = channel_request_payload(server_channel, b"signal");
            encode_string(&mut payload, b"TERM");
            payload.push(0);
            payload
        }))
        .await;

        assert_rejected(
            result,
            "server accepted a signal request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn service_request_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_service_request_signal(|payload| {
            payload.push(MSG_SERVICE_REQUEST);
            encode_string(payload, b"ssh-userauth");
            payload.push(0);
        }))
        .await;

        assert_rejected(
            result,
            "server accepted a service request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn auth_none_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_auth_request_signal(|payload| {
            payload.push(MSG_USERAUTH_REQUEST);
            encode_string(payload, b"test");
            encode_string(payload, b"ssh-connection");
            encode_string(payload, b"none");
            payload.push(0);
        }))
        .await;

        assert_rejected(
            result,
            "server accepted a none auth request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn auth_password_with_trailing_bytes_rejected_by_server() {
        let result = timeout(raw_auth_request_signal(|payload| {
            payload.push(MSG_USERAUTH_REQUEST);
            encode_string(payload, b"test");
            encode_string(payload, b"ssh-connection");
            encode_string(payload, b"password");
            payload.push(0);
            encode_string(payload, b"secret");
            payload.push(0);
        }))
        .await;

        assert_rejected(
            result,
            "server accepted a password auth request with trailing bytes",
        );
    }

    #[tokio::test]
    async fn password_change_request_is_parsed_and_rejected_by_server() {
        let mut stream = RawSession::connect().await;
        stream.service_request().await.unwrap();

        let mut payload = Vec::new();
        payload.push(MSG_USERAUTH_REQUEST);
        encode_string(&mut payload, b"test");
        encode_string(&mut payload, b"ssh-connection");
        encode_string(&mut payload, b"password");
        payload.push(1);
        encode_string(&mut payload, b"old-password");
        encode_string(&mut payload, b"new-password");
        stream.send_packet(&payload).await.unwrap();

        let failure = read_packet(&mut stream.stream).await.unwrap();
        assert_eq!(failure.first(), Some(&MSG_USERAUTH_FAILURE));
        assert!(
            !stream.events.lock().unwrap().contains(&"auth_password"),
            "password-change requests should not call normal password auth"
        );
        stream.server_task.abort();
    }

    #[tokio::test]
    async fn signed_publickey_request_cannot_reuse_pk_ok_for_a_different_key() {
        struct Probe {
            pk_ok_key: PublicKey,
            signed_key: PublicKey,
            final_auth_reached_for_signed_key: bool,
        }

        impl Handler for Probe {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                offer: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                if offer.public_key == &self.pk_ok_key {
                    return Ok(Auth::Accept);
                }
                Ok(Auth::reject())
            }

            async fn auth_publickey(
                &mut self,
                _user: &str,
                key: VerifiedPublicKey<'_>,
            ) -> Result<Auth, Self::Error> {
                if key.public_key == &self.signed_key {
                    self.final_auth_reached_for_signed_key = true;
                }
                Ok(Auth::reject())
            }
        }

        let pk_ok_private =
            PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let signed_private =
            PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let pk_ok_key = pk_ok_private.public_key().clone();
        let signed_key = signed_private.public_key().clone();

        let mut session = test_auth_session();
        let mut handler = Probe {
            pk_ok_key: pk_ok_key.clone(),
            signed_key: signed_key.clone(),
            final_auth_reached_for_signed_key: false,
        };

        let probe = publickey_probe_packet("alice", &pk_ok_key);
        let mut probe = BytesMut::from(probe.as_slice());
        session
            .process_packet(&mut handler, &mut probe)
            .await
            .unwrap();

        let signed = publickey_signed_packet("alice", Arc::new(signed_private), &signed_key);
        let mut signed = BytesMut::from(signed.as_slice());
        session
            .process_packet(&mut handler, &mut signed)
            .await
            .unwrap();

        assert!(
            !handler.final_auth_reached_for_signed_key,
            "signed publickey request reused PK_OK state from a different public key"
        );
    }

    #[cfg(feature = "key-rsa")]
    #[tokio::test]
    async fn signature_algorithm_must_match_requested_algorithm() {
        #[derive(Default)]
        struct AcceptAnyKey {
            authenticated: bool,
        }

        impl Handler for AcceptAnyKey {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                _public_key: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                Ok(Auth::Accept)
            }

            async fn auth_publickey(
                &mut self,
                _user: &str,
                _public_key: VerifiedPublicKey<'_>,
            ) -> Result<Auth, Self::Error> {
                self.authenticated = true;
                Ok(Auth::Accept)
            }
        }

        let rsa = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        let private = Arc::new(PrivateKey::from(rsa));

        // Announces rsa-sha2-512, but the signature blob is ssh-rsa (SHA-1).
        let mut session = test_auth_session();
        let mut handler = AcceptAnyKey::default();
        let packet = publickey_signed_packet_as("alice", private.clone(), "rsa-sha2-512", None);
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert!(
            !handler.authenticated,
            "an ssh-rsa (SHA-1) signature was accepted for a request announcing rsa-sha2-512"
        );

        // Same announcement, matching signature: still accepted.
        let mut session = test_auth_session();
        let mut handler = AcceptAnyKey::default();
        let packet = publickey_signed_packet_as(
            "alice",
            private,
            "rsa-sha2-512",
            Some(ssh_key::HashAlg::Sha512),
        );
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert!(handler.authenticated);
    }

    #[cfg(feature = "key-rsa")]
    #[tokio::test]
    async fn publickey_algorithm_is_passed_to_handler() {
        use ssh_key::{Algorithm, HashAlg};

        #[derive(Default)]
        struct Recorder {
            calls: Vec<(&'static str, Algorithm)>,
        }

        impl Handler for Recorder {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                offer: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                self.calls.push(("offered", offer.algorithm.clone()));
                Ok(Auth::Accept)
            }

            async fn auth_publickey(
                &mut self,
                _user: &str,
                key: VerifiedPublicKey<'_>,
            ) -> Result<Auth, Self::Error> {
                self.calls.push(("verified", key.algorithm.clone()));
                Ok(Auth::Accept)
            }
        }

        let rsa = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        let private = Arc::new(PrivateKey::from(rsa));
        let public = private.public_key().clone();
        let ssh_rsa = Algorithm::Rsa { hash: None };
        let rsa_sha2_256 = Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        };

        // Same key, signed as ssh-rsa (SHA-1).
        let mut session = test_auth_session();
        let mut handler = Recorder::default();
        let packet = publickey_signed_packet_as("alice", private.clone(), "ssh-rsa", None);
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert_eq!(
            handler.calls,
            vec![("offered", ssh_rsa.clone()), ("verified", ssh_rsa)]
        );

        // Same key, signed as rsa-sha2-256.
        let mut session = test_auth_session();
        let mut handler = Recorder::default();
        let packet = publickey_signed_packet_as(
            "alice",
            private,
            "rsa-sha2-256",
            Some(HashAlg::Sha256),
        );
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert_eq!(
            handler.calls,
            vec![
                ("offered", rsa_sha2_256.clone()),
                ("verified", rsa_sha2_256.clone()),
            ]
        );

        // Query without a signature.
        let mut session = test_auth_session();
        let mut handler = Recorder::default();
        let packet = publickey_probe_packet_as("alice", &public, "rsa-sha2-256");
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert_eq!(handler.calls, vec![("offered", rsa_sha2_256)]);
    }

    #[cfg(feature = "key-rsa")]
    #[tokio::test]
    async fn handler_can_refuse_ssh_rsa_and_accept_rsa_sha2() {
        use ssh_key::{Algorithm, HashAlg};

        /// Accepts any key, except when it is used with SHA-1.
        #[derive(Default)]
        struct NoSha1 {
            authenticated: bool,
        }

        impl Handler for NoSha1 {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                offer: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                if *offer.algorithm == (Algorithm::Rsa { hash: None }) {
                    return Ok(Auth::reject());
                }
                Ok(Auth::Accept)
            }

            async fn auth_publickey(
                &mut self,
                _user: &str,
                _key: VerifiedPublicKey<'_>,
            ) -> Result<Auth, Self::Error> {
                self.authenticated = true;
                Ok(Auth::Accept)
            }
        }

        let rsa = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        let private = Arc::new(PrivateKey::from(rsa));

        let mut session = test_auth_session();
        let mut handler = NoSha1::default();
        let packet = publickey_signed_packet_as("alice", private.clone(), "ssh-rsa", None);
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert!(!handler.authenticated, "ssh-rsa was accepted");

        let mut session = test_auth_session();
        let mut handler = NoSha1::default();
        let packet = publickey_signed_packet_as(
            "alice",
            private,
            "rsa-sha2-256",
            Some(HashAlg::Sha256),
        );
        session.process_packet(&mut handler, &packet).await.unwrap();
        assert!(handler.authenticated, "rsa-sha2-256 was refused");
    }

    #[tokio::test]
    async fn channel_request_for_unconfirmed_server_open_does_not_call_handler() {
        let mut session = test_authenticated_session();
        let channel = insert_unconfirmed_server_open(&mut session);
        let mut handler = ChannelCallbackProbe::default();

        let mut packet = channel_request_payload(channel.0, b"exec");
        encode_string(&mut packet, b"protected");
        session.process_packet(&mut handler, &packet).await.unwrap();

        assert!(
            !handler.exec_called,
            "exec_request was called before server-open channel confirmation"
        );
    }

    #[tokio::test]
    async fn window_adjust_for_unconfirmed_server_open_does_not_call_handler() {
        let mut session = test_authenticated_session();
        let channel = insert_unconfirmed_server_open(&mut session);
        let mut handler = ChannelCallbackProbe::default();

        let mut packet = Vec::new();
        packet.push(msg::CHANNEL_WINDOW_ADJUST);
        channel.encode(&mut packet).unwrap();
        123u32.encode(&mut packet).unwrap();
        session.process_packet(&mut handler, &packet).await.unwrap();

        assert!(
            !handler.window_adjusted_called,
            "window_adjusted was called before server-open channel confirmation"
        );
    }

    #[tokio::test]
    async fn open_replies_for_established_channel_are_rejected() {
        let mut session = test_authenticated_session();
        let channel = insert_unconfirmed_server_open(&mut session);
        let mut handler = ChannelCallbackProbe::default();

        let mut confirmation = vec![msg::CHANNEL_OPEN_CONFIRMATION];
        for x in [channel.0, 100, 1 << 20, 32768] {
            x.encode(&mut confirmation).unwrap();
        }
        session
            .process_packet(&mut handler, &confirmation)
            .await
            .unwrap();
        assert!(session.common.is_established_channel(channel));

        assert!(
            session
                .process_packet(&mut handler, &confirmation)
                .await
                .is_err(),
            "second CHANNEL_OPEN_CONFIRMATION was accepted"
        );

        let mut failure = vec![msg::CHANNEL_OPEN_FAILURE];
        channel.encode(&mut failure).unwrap();
        2u32.encode(&mut failure).unwrap();
        "".encode(&mut failure).unwrap();
        "".encode(&mut failure).unwrap();
        session.process_packet(&mut handler, &failure).await.unwrap();
        assert!(
            session.common.is_established_channel(channel),
            "CHANNEL_OPEN_FAILURE removed an established channel"
        );
    }

    #[tokio::test]
    async fn peer_close_with_queued_output_ends_channel() {
        let mut session = test_authenticated_session();
        let channel = insert_unconfirmed_server_open(&mut session);
        let mut handler = ChannelCallbackProbe::default();

        // Peer window of 0, so anything we write stays queued.
        let mut confirmation = vec![msg::CHANNEL_OPEN_CONFIRMATION];
        for x in [channel.0, 100, 0, 32768] {
            x.encode(&mut confirmation).unwrap();
        }
        session
            .process_packet(&mut handler, &confirmation)
            .await
            .unwrap();
        session.data(channel, Bytes::from_static(b"queued")).unwrap();
        assert!(session.common.has_any_pending_data());

        let mut close = vec![msg::CHANNEL_CLOSE];
        channel.encode(&mut close).unwrap();
        session.process_packet(&mut handler, &close).await.unwrap();
        assert!(
            !session.common.is_established_channel(channel),
            "peer-closed channel with queued output is still established"
        );
        assert!(!session.common.has_any_pending_data());

        let mut exec = vec![msg::CHANNEL_REQUEST];
        channel.encode(&mut exec).unwrap();
        "exec".encode(&mut exec).unwrap();
        exec.push(0);
        "true".encode(&mut exec).unwrap();
        session.process_packet(&mut handler, &exec).await.unwrap();
        assert!(!handler.exec_called, "exec_request fired after channel_close");
    }

    #[tokio::test]
    async fn local_close_keeps_channel_until_peer_close_reply() {
        let mut session = test_authenticated_session();
        let channel = insert_unconfirmed_server_open(&mut session);
        let mut handler = ChannelCallbackProbe::default();

        let mut confirmation = vec![msg::CHANNEL_OPEN_CONFIRMATION];
        for x in [channel.0, 100, 1 << 20, 32768] {
            x.encode(&mut confirmation).unwrap();
        }
        session
            .process_packet(&mut handler, &confirmation)
            .await
            .unwrap();
        assert!(session.common.is_established_channel(channel));

        // Local close emits CHANNEL_CLOSE but keeps the channel registered until
        // the peer's CHANNEL_CLOSE reply arrives (RFC 4254 §5.3).
        session.close(channel).unwrap();
        assert!(session.common.is_established_channel(channel));
        let write_len_after_local_close = session.common.encrypted.as_ref().unwrap().write.len();
        assert!(write_len_after_local_close > 0);

        // Outgoing channel requests/data after local close must be suppressed.
        session.exit_status_request(channel, 0).unwrap();
        session.data(channel, Bytes::from_static(b"ignored")).unwrap();
        assert_eq!(
            session.common.encrypted.as_ref().unwrap().write.len(),
            write_len_after_local_close
        );

        // Peer's CHANNEL_CLOSE reply completes teardown without sending a second
        // CHANNEL_CLOSE, and invokes handler.channel_close.
        let mut close = vec![msg::CHANNEL_CLOSE];
        channel.encode(&mut close).unwrap();
        session.process_packet(&mut handler, &close).await.unwrap();
        assert!(handler.close_called);
        assert!(!session.common.is_established_channel(channel));
        assert_eq!(
            session.common.encrypted.as_ref().unwrap().write.len(),
            write_len_after_local_close
        );
    }

    #[derive(Default)]
    struct ChannelCallbackProbe {
        exec_called: bool,
        window_adjusted_called: bool,
        close_called: bool,
    }

    impl Handler for ChannelCallbackProbe {
        type Error = Error;

        async fn exec_request(
            &mut self,
            _channel: ChannelId,
            _data: &[u8],
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.exec_called = true;
            Ok(())
        }

        async fn window_adjusted(
            &mut self,
            _channel: ChannelId,
            _new_size: u32,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.window_adjusted_called = true;
            Ok(())
        }

        async fn channel_close(
            &mut self,
            _channel: ChannelId,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.close_called = true;
            Ok(())
        }
    }

    #[tokio::test]
    async fn rekey_pending_cap_admits_every_receive_window_being_filled() {
        let mut session = test_authenticated_session();
        let mut handler = ChannelCallbackProbe::default();
        let window = session.common.config.window_size;
        let enc = session.common.encrypted.as_mut().unwrap();
        let channels: Vec<_> = (0..4)
            .map(|_| {
                let id = enc.new_channel(window, 32768);
                enc.channels.get_mut(&id).unwrap().confirmed = true;
                id
            })
            .collect();
        let key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        Arc::get_mut(&mut session.common.config)
            .unwrap()
            .keys
            .push(key);
        session.begin_rekey().unwrap();

        let data_packet = |id: ChannelId, len: usize| {
            let mut buffer = vec![msg::CHANNEL_DATA];
            id.encode(&mut buffer).unwrap();
            encode_string(&mut buffer, &vec![0; len]);
            IncomingSshPacket {
                buffer,
                seqn: Wrapping(1),
            }
        };

        // The peer has not seen our KEXINIT and spends all four windows
        for &id in &channels {
            for _ in 0..window / 1024 {
                super::super::reply(&mut session, &mut handler, &mut data_packet(id, 1024))
                    .await
                    .unwrap();
            }
        }

        // More than twice the granted windows is refused
        let mut flood = data_packet(channels[0], 4 * window as usize + 1);
        assert!(matches!(
            super::super::reply(&mut session, &mut handler, &mut flood).await,
            Err(Error::Pending)
        ));
    }

    fn test_authenticated_session() -> Session {
        let mut session = test_auth_session();
        if let Some(enc) = session.common.encrypted.as_mut() {
            enc.state = EncryptedState::Authenticated;
        }
        session
    }

    fn insert_unconfirmed_server_open(session: &mut Session) -> ChannelId {
        let channel = session
            .common
            .encrypted
            .as_mut()
            .expect("test session has encrypted state")
            .new_channel(
                session.common.config.window_size,
                session.common.config.maximum_packet_size,
            );
        let (sender, _receiver) = crate::channels::queue(1);
        session
            .channels
            .insert(channel, crate::channels::ChannelRef::new(sender));
        channel
    }

    fn publickey_probe_packet(user: &str, public_key: &PublicKey) -> Vec<u8> {
        publickey_probe_packet_as(user, public_key, public_key.algorithm().as_str())
    }

    /// A publickey query without a signature, announcing `announced`.
    fn publickey_probe_packet_as(user: &str, public_key: &PublicKey, announced: &str) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.push(msg::USERAUTH_REQUEST);
        user.encode(&mut packet).unwrap();
        "ssh-connection".encode(&mut packet).unwrap();
        "publickey".encode(&mut packet).unwrap();
        0u8.encode(&mut packet).unwrap();
        announced.encode(&mut packet).unwrap();
        public_key.to_bytes().unwrap().encode(&mut packet).unwrap();
        packet
    }

    fn publickey_signed_packet(
        user: &str,
        private_key: Arc<PrivateKey>,
        public_key: &PublicKey,
    ) -> Vec<u8> {
        publickey_signed_packet_as(user, private_key, public_key.algorithm().as_str(), None)
    }

    /// A signed publickey request announcing `announced` as its algorithm,
    /// signed with `hash` (`None` = the key's plain algorithm, `ssh-rsa` for RSA).
    fn publickey_signed_packet_as(
        user: &str,
        private_key: Arc<PrivateKey>,
        announced: &str,
        hash: Option<ssh_key::HashAlg>,
    ) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.push(msg::USERAUTH_REQUEST);
        user.encode(&mut packet).unwrap();
        "ssh-connection".encode(&mut packet).unwrap();
        "publickey".encode(&mut packet).unwrap();
        1u8.encode(&mut packet).unwrap();
        announced.encode(&mut packet).unwrap();
        private_key
            .public_key()
            .to_bytes()
            .unwrap()
            .encode(&mut packet)
            .unwrap();

        let mut signed = Vec::new();
        CryptoVec::new().as_ref().encode(&mut signed).unwrap();
        signed.extend_from_slice(&packet);
        let signature =
            sign_with_hash_alg(&PrivateKeyWithHashAlg::new(private_key, hash), &signed).unwrap();
        signature.encode(&mut packet).unwrap();
        packet
    }

    /// A handler that keeps every default.
    /// What a refused client still holds is the packet and its user name
    /// once: the handler gets the name and the password from the packet.
    #[tokio::test]
    async fn a_password_request_is_not_copied_for_the_handler() {
        #[derive(Default)]
        struct Places(Vec<(usize, usize)>);

        impl Handler for Places {
            type Error = Error;

            async fn auth_password_bytes(
                &mut self,
                user: &[u8],
                password: &[u8],
            ) -> Result<Auth, Self::Error> {
                self.0
                    .extend([user, password].map(|part| (part.as_ptr().addr(), part.len())));
                Ok(Auth::reject())
            }
        }

        let mut session = test_auth_session();
        let mut handler = Places::default();
        for user in [&[0xff; 1000][..], &[b'u'; 1000]] {
            let packet = password_packet(user, b"secret", None);
            session.process_packet(&mut handler, &packet).await.unwrap();
            let start = packet.as_ptr().addr();
            for (place, len) in handler.0.drain(..) {
                assert!(start <= place && place + len <= start + packet.len());
            }
            assert_eq!(session.common.auth_user.capacity(), 0);
        }
    }

    /// The requests of a connection are limited as sshd limits them, also
    /// those that are no failure.
    #[tokio::test]
    async fn a_connection_makes_no_more_requests_than_sshd_lets_it() {
        struct Offered;

        impl Handler for Offered {
            type Error = Error;

            async fn auth_publickey_offered(
                &mut self,
                _user: &str,
                _public_key: PublicKeyOffer<'_>,
            ) -> Result<Auth, Self::Error> {
                Ok(Auth::Accept)
            }
        }

        let private = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let probe = publickey_probe_packet("alice", private.public_key());
        let mut session = test_auth_session();
        for _ in 0..1024 {
            session.process_packet(&mut Offered, &probe).await.unwrap();
        }
        assert!(!session.common.disconnected);
        session.process_packet(&mut Offered, &probe).await.unwrap();
        assert!(session.common.disconnected);
    }

    struct Defaults;

    impl Handler for Defaults {
        type Error = Error;
    }

    /// By default a request for more host key proofs than the server has
    /// keys is refused, and one for at most as many is allowed.
    #[tokio::test]
    async fn the_default_refuses_more_proofs_than_host_keys() {
        let mut session = test_auth_session();
        Arc::get_mut(&mut session.common.config).unwrap().keys =
            vec![PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap()];
        let mut handler = Defaults;
        let key = session.common.config.keys[0].public_key().clone();
        let proof = HostKeyProof {
            key: &key,
            signs: false,
        };
        assert!(handler.host_keys_prove(&[], &mut session).await.unwrap());
        assert!(handler.host_keys_prove(&[proof], &mut session).await.unwrap());
        assert!(
            !handler
                .host_keys_prove(&[proof, proof], &mut session)
                .await
                .unwrap()
        );
    }

    /// Names every key it is asked about.
    #[derive(Default)]
    struct Prover(Vec<(Algorithm, bool)>);

    impl Handler for Prover {
        type Error = crate::Error;

        async fn host_keys_prove(
            &mut self,
            proofs: &[HostKeyProof<'_>],
            _session: &mut Session,
        ) -> Result<bool, Self::Error> {
            self.0
                .extend(proofs.iter().map(|proof| (proof.key.algorithm(), proof.signs)));
            Ok(true)
        }
    }

    fn prove_request(keys: &[&PrivateKey]) -> Vec<u8> {
        let mut request = vec![msg::GLOBAL_REQUEST];
        "hostkeys-prove-00@openssh.com".encode(&mut request).unwrap();
        request.push(1);
        for key in keys {
            key.public_key()
                .to_bytes()
                .unwrap()
                .encode(&mut request)
                .unwrap();
        }
        request
    }

    /// What russh refuses itself, the handler learns about.
    #[tokio::test]
    async fn the_handler_learns_of_a_proof_russh_refuses() {
        #[derive(Default)]
        struct Refused(Vec<(HostKeysProveRefusal, usize, usize)>);

        impl Handler for Refused {
            type Error = Error;

            async fn host_keys_prove_refused(
                &mut self,
                reason: HostKeysProveRefusal,
                keys: usize,
                len: usize,
                _: &mut Session,
            ) -> Result<(), Error> {
                self.0.push((reason, keys, len));
                Ok(())
            }
        }

        let key = || PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let (ours, other) = (key(), key());
        let mut session = test_auth_session();
        Arc::get_mut(&mut session.common.config).unwrap().keys = vec![ours.clone()];
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::Authenticated;
        let mut handler = Refused::default();
        let mut cut = prove_request(&[&ours, &ours]);
        cut.pop();
        let mut longer = prove_request(&[&ours]);
        let blob = longer.len() - 51; // the key, behind its length
        longer[blob - 1] += 1;
        longer.push(0);
        for request in [cut, prove_request(&[&ours, &other]), longer, prove_request(&[&ours])] {
            session.process_packet(&mut handler, &request).await.unwrap();
        }
        assert_eq!(
            handler.0,
            [
                (HostKeysProveRefusal::Malformed, 1, 109),
                (HostKeysProveRefusal::UnknownKey, 1, 110),
                (HostKeysProveRefusal::Malformed, 0, 56),
            ]
        );
        let replies: Vec<u8> = take_replies(&mut session).iter().map(|r| r[0]).collect();
        let failure = msg::REQUEST_FAILURE;
        assert_eq!(replies, [failure, failure, failure, msg::REQUEST_SUCCESS]);
    }

    /// The proofs of a key whose signatures do not vary are computed once
    /// for the connection, however often the client names the key, and the
    /// handler learns which signatures a request costs.
    #[tokio::test]
    async fn a_host_key_is_proven_with_one_signature() {
        let ed25519 = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let mut session = test_auth_session();
        Arc::get_mut(&mut session.common.config).unwrap().keys = vec![ed25519.clone()];
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::Authenticated;
        let mut handler = Prover::default();
        let mut replies = Vec::new();
        for keys in [&[&ed25519, &ed25519][..], &[&ed25519]] {
            session
                .process_packet(&mut handler, &prove_request(keys))
                .await
                .unwrap();
            let enc = session.common.encrypted.as_mut().unwrap();
            replies.push(std::mem::take(&mut enc.write));
        }
        assert_eq!(
            handler.0,
            [true, false, false].map(|signs| (Algorithm::Ed25519, signs))
        );

        // The signature is over the key as the server encodes it.
        let mut signed = Vec::new();
        "hostkeys-prove-00@openssh.com".encode(&mut signed).unwrap();
        let session_id = session.common.encrypted.as_ref().unwrap().session_id.clone();
        session_id.as_ref().encode(&mut signed).unwrap();
        let blob = ed25519.public_key().to_bytes().unwrap();
        blob.encode(&mut signed).unwrap();
        let proof = &replies[1][5..];
        assert_eq!(replies[0][5..], [proof, proof].concat());
        let signature = Vec::<u8>::decode(&mut Decoder::new(proof).unwrap()).unwrap();
        signature::Verifier::verify(
            ed25519.public_key().key_data(),
            &signed,
            &ssh_key::Signature::try_from(signature.as_slice()).unwrap(),
        )
        .unwrap();

        // What was signed once is not signed again.
        for proof in session.host_key_proofs.values_mut() {
            proof.fill(7);
        }
        session
            .process_packet(&mut handler, &prove_request(&[&ed25519]))
            .await
            .unwrap();
        let enc = session.common.encrypted.as_ref().unwrap();
        assert!(enc.write[5..].iter().all(|byte| *byte == 7));
    }

    fn test_auth_session() -> Session {
        let mut config = Config::default();
        config.preferred = Preferred {
            host_key_certificates: Cow::Borrowed(&[]),
            kex: Cow::Owned(vec![KEX_NONE]),
            key: Cow::Owned(vec![ssh_key::Algorithm::Ed25519]),
            cipher: Cow::Owned(vec![cipher::NONE]),
            mac: Cow::Owned(vec![mac::NONE]),
            compression: Cow::Owned(vec![compression::NONE]),
        };
        let config = Arc::new(config);
        let (priority_sender, priority_receiver) = tokio::sync::mpsc::unbounded_channel();
        let (reads, reads_receiver) = tokio::sync::mpsc::unbounded_channel();
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let (disconnect_sender, disconnect_receiver) = tokio::sync::mpsc::channel(1);
        let handle = Handle {
            reads,
            priority_sender,
            sender,
            disconnect_sender,
            channel_buffer_size: config.channel_buffer_size,
            window_grants: Default::default(),
            rooms: Default::default(),
        };

        Session {
            target_window_size: config.window_size,
            common: CommonSession {
                packet_writer: PacketWriter::clear(),
                auth_user: String::new(),
                auth_method: None,
                auth_attempts: 0,
                remote_to_local: Box::new(clear::Key),
                encrypted: Some(test_auth_encrypted()),
                config,
                wants_reply: false,
                disconnected: false,
                buffer: Vec::new(),
                strict_kex: false,
                output_held: false,
                write_now: false,
                alive_timeouts: 0,
                received_data: false,
                received_seqn: 0,
                remote_sshid: Vec::new(),
            },
            priority_receiver,
            receiver,
            disconnect_receiver,
            leaving: None,
            sender: handle,
            pending_reads: Vec::new(),
            pending_len: 0,
            reserved_channels: Default::default(),
            pending_limit: 0,
            rekey_started: None,
            host_key_proofs: Default::default(),
            proof_hash_named: None,
            reads_receiver,
            pending_channel_opens: 0,
            channels: std::collections::HashMap::new(),
            open_global_requests: std::collections::VecDeque::new(),
            kex: SessionKexState::Idle,
            ext_info: Default::default(),
        }
    }

    fn test_auth_encrypted() -> Encrypted {
        Encrypted {
            state: EncryptedState::WaitingAuthRequest(AuthRequest::server(
                MethodSet::server_supported(),
                0,
            )),
            exchange: Some(Exchange::default()),
            kex: KEXES.get(&KEX_NONE).expect("none kex").make(),
            key: 0,
            host_key_algorithm: ssh_key::Algorithm::Ed25519,
            client_mac: mac::NONE,
            server_mac: mac::NONE,
            session_id: CryptoVec::new(),
            channels: std::collections::HashMap::new(),
            last_channel_id: Wrapping(0),
            write: Vec::new(),
            write_cursor: 0,
            last_rekey: russh_util::time::Instant::now(),
            server_compression: Compression::None,
            client_compression: Compression::None,
            decompress: Decompress::None,
            rekey_wanted: false,
            received_extensions: Vec::new(),
            extension_info_awaiters: std::collections::HashMap::new(),
            output_limit: usize::MAX,
            next_turn: ChannelId(0),
        }
    }
}

/// The text OpenSSH's `sshd` disconnects with once a connection has failed
/// `MaxAuthTries` times.
const TOO_MANY_FAILURES: &str = "Too many authentication failures";

/// How many authentication requests a connection may make, as OpenSSH's
/// `sshd` counts them.
const MAX_AUTH_REQUESTS: usize = 1024;

/// Whether the last rejection reached `max_auth_attempts`.
fn exhausted(state: &EncryptedState) -> bool {
    matches!(state, EncryptedState::WaitingAuthRequest(a) if a.is_exhausted())
}

/// The names an authentication request begins with (RFC 4252, section 5).
struct RequestNames<'a> {
    user: &'a [u8],
    style: Option<&'a [u8]>,
    service: &'a [u8],
    method: &'a [u8],
}

impl<'a> RequestNames<'a> {
    /// As OpenSSH's sshd reads them in `input_userauth_request`: what follows
    /// a `/` in the user name is a role, which Debian's sshd takes off, and
    /// what follows a `:` a style.
    fn as_openssh([user, service, method]: [&'a [u8]; 3]) -> Result<Self, Error> {
        let cut = |name: &'a [u8], at: u8| match name.iter().position(|byte| *byte == at) {
            Some(end) => (name.get(..end).unwrap_or(name), name.get(end + 1..)),
            None => (name, None),
        };
        let (user, role) = cut(c_string(user)?, b'/');
        let (user, style) = cut(user, b':');
        Ok(Self {
            user,
            style: style.or_else(|| role.and_then(|role| cut(role, b':').1)),
            service: c_string(service)?,
            method: c_string(method)?,
        })
    }
}

/// The method a client uses with a server that names it in its EXT_INFO:
/// `publickey`, with the host key signed too (OpenSSH's PROTOCOL, 3.1).
const PUBLICKEY_HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

impl Encrypted {
    /// Returns false iff the request was rejected.
    #[allow(clippy::too_many_arguments)]
    async fn server_read_auth_request<H: Handler + Send>(
        &mut self,
        mut until: Instant,
        initial_auth_until: Option<Instant>,
        handler: &mut H,
        original_packet: &[u8],
        names: RequestNames<'_>,
        r: &mut Decoder<&[u8]>,
        auth_user: &mut String,
        config: &Config,
    ) -> Result<(), H::Error> {
        // https://tools.ietf.org/html/rfc4252#section-5
        // The names are bytes: a user name that is not UTF-8 is a failed
        // attempt, not a reason to drop the connection. Only the "password"
        // method passes it on as it came. A method name that is not UTF-8 is
        // an unknown method.
        let RequestNames { user: user_bytes, method, .. } = names;
        let user = str::from_utf8(user_bytes).ok();
        let as_openssh = config.openssh_connection;
        let connection = names.service == b"ssh-connection";

        if connection || as_openssh {
            {
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };
                if auth_request.bind_or_reset_principal(user_bytes, names.service) {
                    auth_user.clear();
                }
                auth_request.partial_success = false;

                let enabled = |kind| config.methods.contains(&kind);
                let refused = if !as_openssh {
                    None
                } else if match method {
                    b"none" => std::mem::replace(&mut auth_request.none_used, true),
                    b"password" => !enabled(MethodKind::Password),
                    b"publickey" | PUBLICKEY_HOSTBOUND => !enabled(MethodKind::PublicKey),
                    b"keyboard-interactive" => !enabled(MethodKind::KeyboardInteractive),
                    _ => false,
                } {
                    Some(AuthRejection::Method)
                } else if method == b"keyboard-interactive" && !connection {
                    let _language = read_text(original_packet, r, true)?;
                    let _submethods = read_text(original_packet, r, true)?;
                    map_err!(ensure_end(r))?;
                    Some(AuthRejection::Service)
                } else {
                    None
                };
                if let Some(reason) = refused {
                    let rejected = Rejected::counted(user_bytes, method, reason);
                    return reject_request(handler, until, &mut self.write, auth_request, rejected)
                        .await;
                }
            }

            if method == b"password" {
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };
                auth_user.clear();
                let change = map_err!(u8::decode(r))? != 0;
                let password = read_text(original_packet, r, as_openssh)?;
                if change {
                    let _new_password = read_text(original_packet, r, as_openssh)?;
                }
                map_err!(ensure_end(r))?;
                if change {
                    // A password change is not supported: the request fails
                    // and, as in OpenSSH's sshd, "password" stays offered.
                    let rejected = Rejected::counted(user_bytes, method, AuthRejection::PasswordChange);
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                    return Ok(());
                }
                let auth = handler.auth_password_bytes(user_bytes, password).await?;
                if let Auth::Accept = auth {
                    if !connection {
                        // sshd fails over it, "authenticated invalid user".
                        return Err(Error::Inconsistent.into());
                    }
                    auth_user.push_str(&String::from_utf8_lossy(user_bytes));
                    server_auth_request_success(&mut self.write);
                    self.state = EncryptedState::InitCompression;
                } else {
                    if let Auth::Reject {
                        proceed_with_methods,
                        partial_success,
                    } = auth
                    {
                        auth_request.partial_success = partial_success;
                        match proceed_with_methods {
                            Some(methods) => auth_request.methods = methods,
                            None => {
                                auth_request.methods.remove(MethodKind::Password);
                            }
                        }
                    } else {
                        auth_request.methods.remove(MethodKind::Password);
                    }
                    // The default `auth_password_bytes` rejects a user name
                    // or password that is not UTF-8.
                    let reason = if !connection {
                        AuthRejection::Service
                    } else if user.is_none() {
                        AuthRejection::UserNotUtf8
                    } else if str::from_utf8(password).is_err() {
                        AuthRejection::PasswordNotUtf8
                    } else {
                        AuthRejection::Handler
                    };
                    let rejected = Rejected::counted(user_bytes, method, reason);
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                }
                Ok(())
            } else if method == b"publickey" || (as_openssh && method == PUBLICKEY_HOSTBOUND) {
                self.server_read_auth_request_pk(
                    until,
                    handler,
                    original_packet,
                    auth_user,
                    &names,
                    r,
                    config,
                )
                .await
            } else if method == b"none" {
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };

                until = initial_auth_until.unwrap_or(until);
                map_err!(ensure_end(r))?;
                // As OpenSSH, a `none` request that opens the authentication
                // is a query of the methods, no failure.
                let counted = initial_auth_until.is_none();

                let Some(user) = user else {
                    auth_user.clear();
                    let rejected = Rejected {
                        counted,
                        ..Rejected::counted(user_bytes, method, AuthRejection::UserNotUtf8)
                    };
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                    return Ok(());
                };

                let auth = handler.auth_none(user).await?;
                if let Auth::Accept = auth {
                    if !connection {
                        return Err(Error::Inconsistent.into());
                    }
                    server_auth_request_success(&mut self.write);
                    self.state = EncryptedState::InitCompression;
                } else {
                    auth_user.clear();
                    if let Auth::Reject {
                        proceed_with_methods,
                        partial_success,
                    } = auth
                    {
                        auth_request.partial_success = partial_success;
                        match proceed_with_methods {
                            Some(methods) => auth_request.methods = methods,
                            None => {
                                auth_request.methods.remove(MethodKind::None);
                            }
                        }
                    } else {
                        auth_request.methods.remove(MethodKind::None);
                    }
                    let rejected = Rejected {
                        counted,
                        ..Rejected::counted(
                            user_bytes,
                            method,
                            match connection {
                                true => AuthRejection::Handler,
                                false => AuthRejection::Service,
                            },
                        )
                    };
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                }
                Ok(())
            } else if method == b"keyboard-interactive" {
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };
                let language = read_text(original_packet, r, as_openssh)?; // deprecated
                let submethods = read_text(original_packet, r, as_openssh)?;
                if !as_openssh
                    && (str::from_utf8(language).is_err() || str::from_utf8(submethods).is_err())
                {
                    return Err(Error::Inconsistent.into());
                }
                let submethods = String::from_utf8_lossy(submethods);
                map_err!(ensure_end(r))?;
                auth_user.clear();
                let Some(user) = user else {
                    let rejected =
                        Rejected::counted(user_bytes, method, AuthRejection::UserNotUtf8);
                    reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                    return Ok(());
                };
                auth_user.push_str(user);
                debug!("{submethods:?}");
                auth_request.current = Some(CurrentRequest::KeyboardInteractive {
                    submethods: submethods.to_string(),
                    expected_responses: 0,
                });
                let auth = handler
                    .auth_keyboard_interactive(user, &submethods, None)
                    .await?;
                if reply_userauth_info_response(
                    until,
                    handler,
                    auth_request,
                    &mut self.write,
                    user,
                    auth,
                )
                .await?
                {
                    self.state = EncryptedState::InitCompression
                }
                Ok(())
            } else {
                // Other methods of the base specification are insecure or
                // optional: `hostbased`, `gssapi-with-mic`, `gssapi-keyex` and
                // unknown names.
                let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state
                {
                    a
                } else {
                    unreachable!()
                };
                let rejected = Rejected::counted(user_bytes, method, AuthRejection::Method);
                reject_request(handler, until, &mut self.write, auth_request, rejected).await?;
                Ok(())
            }
        } else {
            // Unknown service
            Err(Error::Inconsistent.into())
        }
    }
}

thread_local! {
    static SIGNATURE_BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

impl Encrypted {
    /// Reads and checks a `publickey` request in the order of OpenSSH's
    /// `userauth_pubkey`: what comes first decides whether a request with
    /// more than one fault is refused or ends the connection.
    #[allow(clippy::too_many_arguments)]
    async fn server_read_auth_request_pk<H: Handler + Send>(
        &mut self,
        until: Instant,
        handler: &mut H,
        original_packet: &[u8],
        auth_user: &mut String,
        names: &RequestNames<'_>,
        r: &mut Decoder<&[u8]>,
        config: &Config,
    ) -> Result<(), H::Error> {
        let auth_request = if let EncryptedState::WaitingAuthRequest(ref mut a) = self.state {
            a
        } else {
            unreachable!()
        };
        macro_rules! reject {
            ($reason:expr) => {{
                auth_user.clear();
                let rejected = Rejected::counted(names.user, b"publickey", $reason);
                return reject_request(handler, until, &mut self.write, auth_request, rejected)
                    .await;
            }};
        }
        let as_openssh = config.openssh_connection;
        let user = str::from_utf8(names.user);

        let signed = map_err!(u8::decode(r))?;
        let algorithm_name = read_text(original_packet, r, as_openssh)?;
        let key_blob = read_string(original_packet, r)?;
        let host_key = match names.method {
            PUBLICKEY_HOSTBOUND => {
                // The key of the first exchange, the one before any login.
                let ours = match &self.exchange {
                    Some(exchange) => &exchange.server_host_key[..],
                    None => &[],
                };
                let named = read_string(original_packet, r)?;
                if ours.is_empty() || !named.starts_with(ours) {
                    return Err(Error::Inconsistent.into());
                }
                Some(ours)
            }
            _ => None,
        };
        let signed_len = original_packet.len() - r.remaining_len();

        // A name that is not UTF-8 names no algorithm.
        let offered = str::from_utf8(algorithm_name)
            .map_err(|_| ssh_key::Error::AlgorithmUnknown)
            .and_then(|name| decode_offered_key(name, key_blob));
        let (pk_or_cert, algorithm) = match offered {
            Ok(offered) => offered,
            Err(e) => {
                // As OpenSSH's sshd, a key russh cannot use is a failed
                // attempt, not a reason to drop the connection.
                debug!("public key error: {e}");
                if user.is_err() && !as_openssh {
                    if signed != 0 {
                        read_string(original_packet, r)?;
                    }
                    map_err!(ensure_end(r))?;
                }
                reject!(match e {
                    _ if user.is_err() => AuthRejection::UserNotUtf8,
                    ssh_key::Error::CertificateValidation | ssh_key::Error::Time => {
                        AuthRejection::InvalidCertificate
                    }
                    _ => AuthRejection::PublicKeyAlgorithm,
                })
            }
        };
        let pubkey = pk_or_cert.public_key();
        let offer = PublicKeyOffer {
            public_key: &pubkey,
            algorithm: &algorithm,
        };

        // sshd accepts no signature with SHA-1 unless it is told to, and
        // refuses it before it reads on.
        if as_openssh
            && matches!(algorithm, ssh_key::Algorithm::Rsa { hash: None })
            && !config.preferred.key.contains(&algorithm)
        {
            if let Ok(user) = user {
                handler.auth_publickey_offered(user, offer).await?;
            }
            reject!(AuthRejection::PublicKeyAlgorithm);
        }

        let signature = match signed {
            0 => None,
            _ => Some(decode_signature(read_string(original_packet, r)?)),
        };
        if let Some(Err(_)) = signature
            && !as_openssh
        {
            return Err(Error::Inconsistent.into());
        }
        map_err!(ensure_end(r))?;

        let Ok(user) = user else {
            // No method but `password` takes a user name that is not UTF-8.
            reject!(AuthRejection::UserNotUtf8)
        };
        if let PublicKeyOrCertificate::Certificate(ref cert) = pk_or_cert
            && !usable_certificate(cert)
        {
            reject!(AuthRejection::InvalidCertificate);
        }

        let accepted_probe_matches = matches!(
            &auth_request.current,
            Some(CurrentRequest::PublicKey { key, algo, sent_pk_ok: true })
                if algo == algorithm_name && key == key_blob
        );
        let is_valid = if signature.is_some() && accepted_probe_matches && user == auth_user {
            true
        } else {
            let auth = handler.auth_publickey_offered(user, offer).await?;
            if let Auth::Reject {
                proceed_with_methods,
                partial_success,
            } = &auth
                && signature.is_none()
            {
                auth_request.partial_success = *partial_success;
                if let Some(methods) = proceed_with_methods {
                    auth_request.methods = methods.clone();
                }
            }
            auth == Auth::Accept
        };
        if names.service != b"ssh-connection" {
            auth_request.partial_success = false;
            reject!(AuthRejection::Service);
        }
        if !is_valid {
            reject!(AuthRejection::Handler);
        }
        auth_user.clear();
        auth_user.push_str(user);

        let Some(signature) = signature else {
            push_packet!(self.write, {
                self.write.push(msg::USERAUTH_PK_OK);
                map_err!(algorithm_name.encode(&mut self.write))?;
                map_err!(key_blob.encode(&mut self.write))?;
            });
            auth_request.current = Some(CurrentRequest::PublicKey {
                key: key_blob.to_vec(),
                algo: algorithm_name.to_vec(),
                sent_pk_ok: true,
            });
            return Ok(());
        };

        // RFC 4252 §7 / RFC 8332 §3: the signature must use the algorithm
        // named in the request. Otherwise a client can announce rsa-sha2-512
        // and sign with ssh-rsa (SHA-1).
        let signature = match signature {
            Ok(signature) if signature.algorithm() == algorithm => signature,
            _ => {
                debug!("signature algorithm does not match the requested one");
                reject!(AuthRejection::InvalidSignature)
            }
        };
        let session_id = self.session_id.as_ref();
        let verified = SIGNATURE_BUFFER.with(|buf| {
            let mut buf = buf.borrow_mut();
            buf.clear();
            session_id.encode(&mut *buf)?;
            if as_openssh {
                // sshd signs the request as it read it.
                let style = names.style.map(|style| [b":", style].concat());
                buf.push(msg::USERAUTH_REQUEST);
                [names.user, style.as_deref().unwrap_or_default()]
                    .concat()
                    .encode(&mut *buf)?;
                names.service.encode(&mut *buf)?;
                names.method.encode(&mut *buf)?;
                buf.push(signed);
                algorithm_name.encode(&mut *buf)?;
                key_blob.encode(&mut *buf)?;
                if let Some(host_key) = host_key {
                    host_key.encode(&mut *buf)?;
                }
            } else {
                // `r` had read this much of the packet.
                buf.extend_from_slice(original_packet.get(..signed_len).unwrap_or_default());
            }
            Ok::<_, Error>(Verifier::verify(&pubkey, &buf, &signature).is_ok())
        })?;
        if !verified {
            debug!("signature wrong");
            reject!(AuthRejection::InvalidSignature);
        }
        debug!("signature verified");
        let auth = match pk_or_cert {
            PublicKeyOrCertificate::PublicKey { ref key, .. } => {
                let key = VerifiedPublicKey {
                    public_key: key,
                    algorithm: &algorithm,
                };
                handler.auth_publickey(user, key).await?
            }
            PublicKeyOrCertificate::Certificate(ref cert) => {
                handler.auth_openssh_certificate(user, cert).await?
            }
        };
        if auth == Auth::Accept {
            server_auth_request_success(&mut self.write);
            self.state = EncryptedState::InitCompression;
            return Ok(());
        }
        if let Auth::Reject {
            proceed_with_methods,
            partial_success,
        } = auth
        {
            auth_request.partial_success = partial_success;
            if let Some(methods) = proceed_with_methods {
                auth_request.methods = methods;
            }
        }
        reject!(AuthRejection::Handler)
    }
}

/// The signature in a `publickey` request.
fn decode_signature(encoded: &[u8]) -> Result<Signature, Error> {
    let mut r = Decoder::new(encoded)?;
    let signature = Signature::decode(&mut r)?;
    ensure_end(&r)?;
    Ok(signature)
}

/// Whether a certificate is a user's, valid now, and signed by its CA.
fn usable_certificate(cert: &Certificate) -> bool {
    if !cert.cert_type().is_user() {
        warn!("Certificate is not a user certificate");
        return false;
    }
    // The bounds are None for OpenSSH's "always valid" sentinels
    // (PROTOCOL.certkeys), which skips the corresponding check.
    let now = SystemTime::now();
    if cert.valid_after_time().is_some_and(|t| now < t)
        || cert.valid_before_time().is_some_and(|t| now > t)
    {
        warn!("Certificate is expired or not yet valid");
        return false;
    }
    if cert.verify_signature().is_err() {
        warn!("Certificate signature is invalid");
        return false;
    }
    true
}

/// Decodes the key or certificate of a `publickey` request, which must be of
/// the type the request names (RFC 4252, section 7), as OpenSSH's sshd
/// requires. A name russh does not know fails, as does a key of an unknown
/// algorithm: russh cannot verify its signatures.
///
/// Returns the algorithm it names too, which for a certificate is the one its
/// signatures are made with.
fn decode_offered_key(
    pubkey_algo: &str,
    pubkey_key: &[u8],
) -> Result<(PublicKeyOrCertificate, ssh_key::Algorithm), ssh_key::Error> {
    let key_or_cert = PublicKeyOrCertificate::decode(pubkey_algo, pubkey_key)?;
    let (named, actual) = match key_or_cert {
        PublicKeyOrCertificate::PublicKey { ref key, .. } => {
            (ssh_key::Algorithm::new(pubkey_algo)?, key.algorithm())
        }
        PublicKeyOrCertificate::Certificate(ref cert) => (
            ssh_key::Algorithm::new_certificate_ext(pubkey_algo)?,
            cert.algorithm(),
        ),
    };
    let same_type = match (&named, &actual) {
        // The name of an RSA key also names its signature hash.
        (ssh_key::Algorithm::Rsa { .. }, ssh_key::Algorithm::Rsa { .. }) => true,
        (ssh_key::Algorithm::Other(_), _) => false,
        (named, actual) => named == actual,
    };
    if same_type {
        Ok((key_or_cert, named))
    } else {
        Err(ssh_key::Error::AlgorithmUnknown)
    }
}

/// A rejection: the request's user name and method, why russh rejects it,
/// and whether it counts toward `max_auth_attempts`.
struct Rejected<'a> {
    user: &'a [u8],
    method: &'a [u8],
    reason: AuthRejection,
    counted: bool,
}

impl<'a> Rejected<'a> {
    fn counted(user: &'a [u8], method: &'a [u8], reason: AuthRejection) -> Self {
        Rejected {
            user,
            method,
            reason,
            counted: true,
        }
    }
}

/// Rejects a request after `Handler::auth_rejected`, with the methods its
/// reply sets, if any.
async fn reject_request<H: Handler + Send>(
    handler: &mut H,
    until: Instant,
    write: &mut Vec<u8>,
    auth_request: &mut AuthRequest,
    rejected: Rejected<'_>,
) -> Result<(), H::Error> {
    if rejected.reason != AuthRejection::Handler {
        // Only the handler grants a partial success.
        auth_request.partial_success = false;
    }
    let reply = handler
        .auth_rejected(rejected.user, rejected.method, rejected.reason)
        .await?;
    if let Some(methods) = reply.proceed_with_methods {
        auth_request.methods = methods;
    }
    reject(until, write, auth_request, rejected.counted).await?;
    Ok(())
}

/// Sends `USERAUTH_FAILURE`, or nothing once this rejection reaches
/// `max_auth_attempts`: the caller then disconnects, as OpenSSH's `sshd`
/// ends the connection with the failure that reaches `MaxAuthTries`
/// instead of answering it.
async fn reject(
    until: Instant,
    write: &mut Vec<u8>,
    auth_request: &mut AuthRequest,
    counted: bool,
) -> Result<(), Error> {
    debug!("rejecting {auth_request:?}");
    auth_request.current = None;
    if counted && !auth_request.partial_success {
        auth_request.rejection_count += 1;
    }
    if !auth_request.is_exhausted() {
        push_packet!(write, {
            write.push(msg::USERAUTH_FAILURE);
            NameList::from(&auth_request.methods).encode(write)?;
            write.push(auth_request.partial_success as u8);
        });
        debug!("packet pushed");
    }
    tokio::time::sleep_until(until).await;
    Ok(())
}

fn server_auth_request_success(buffer: &mut Vec<u8>) {
    push_packet!(buffer, {
        buffer.push(msg::USERAUTH_SUCCESS);
    })
}

async fn read_userauth_info_response<H: Handler + Send, R: Reader>(
    until: Instant,
    handler: &mut H,
    write: &mut Vec<u8>,
    auth_request: &mut AuthRequest,
    user: &str,
    r: &mut Decoder<R>,
) -> Result<bool, H::Error> {
    if let Some(CurrentRequest::KeyboardInteractive {
        ref submethods,
        expected_responses,
    }) = auth_request.current
    {
        let n = map_err!(u32::decode(r))?;
        // As OpenSSH's sshd: the response must answer each prompt of the
        // request, and a malformed response is a protocol error.
        if usize::try_from(n).ok() != Some(expected_responses) {
            debug!("{n} responses to {expected_responses} prompts");
            return Err(Error::Inconsistent.into());
        }

        // Bound the allocation by the remaining packet data as well, should
        // the handler have sent a huge number of prompts. Each response
        // needs at least 4 bytes (length prefix).
        let max_responses = r.remaining_len().saturating_add(3) / 4;
        let mut responses = Vec::with_capacity(expected_responses.min(max_responses));
        for _ in 0..expected_responses {
            responses.push(Some(map_err!(Bytes::decode(r))?));
        }
        map_err!(ensure_end(r))?;

        let auth = handler
            .auth_keyboard_interactive(user, submethods, Some(Response(&mut responses.into_iter())))
            .await?;
        reply_userauth_info_response(until, handler, auth_request, write, user, auth).await
    } else {
        // The caller only passes a response to a pending request.
        Err(Error::Inconsistent.into())
    }
}

async fn reply_userauth_info_response<H: Handler + Send>(
    until: Instant,
    handler: &mut H,
    auth_request: &mut AuthRequest,
    write: &mut Vec<u8>,
    user: &str,
    auth: Auth,
) -> Result<bool, H::Error> {
    match auth {
        Auth::Accept => {
            server_auth_request_success(write);
            Ok(true)
        }
        Auth::Reject {
            proceed_with_methods,
            partial_success,
        } => {
            if let Some(proceed_with_methods) = proceed_with_methods {
                auth_request.methods = proceed_with_methods;
            }
            auth_request.partial_success = partial_success;
            let rejected = Rejected::counted(
                user.as_bytes(),
                b"keyboard-interactive",
                AuthRejection::Handler,
            );
            reject_request(handler, until, write, auth_request, rejected).await?;
            Ok(false)
        }
        Auth::Partial {
            name,
            instructions,
            prompts,
        } => {
            push_userauth_info_request(write, &name, &instructions, &prompts)?;
            if let Some(CurrentRequest::KeyboardInteractive {
                ref mut expected_responses,
                ..
            }) = auth_request.current
            {
                *expected_responses = prompts.len();
            }
            Ok(false)
        }
        Auth::UnsupportedMethod => Err(Error::UnsupportedAuthMethod.into()),
    }
}

fn push_userauth_info_request(
    write: &mut Vec<u8>,
    name: &str,
    instructions: &str,
    prompts: &[(Cow<'static, str>, bool)],
) -> Result<(), Error> {
    push_packet!(write, {
        msg::USERAUTH_INFO_REQUEST.encode(write)?;
        name.encode(write)?;
        instructions.encode(write)?;
        "".encode(write)?; // lang, should be empty
        prompts.len().encode(write)?;
        for &(ref a, b) in prompts.iter() {
            a.as_ref().encode(write)?;
            (b as u8).encode(write)?;
        }
        Ok::<(), crate::Error>(())
    })
}

impl Session {
    /// What OpenSSH's sshd checks of a channel message before it looks at the
    /// channel's program (`channel_from_packet_id` and the `channel_input_*`
    /// functions in `channels.c`, `server_input_channel_req` in
    /// `serverloop.c`). An error is an end without a message, sshd's `fatal`.
    fn screen_message(&self, msg: u8, body: &[u8]) -> Result<Screened, Error> {
        let what = match msg {
            msg::CHANNEL_DATA => "data",
            msg::CHANNEL_EXTENDED_DATA => "extended data",
            msg::CHANNEL_EOF => "ieof",
            msg::CHANNEL_CLOSE => "oclose",
            msg::CHANNEL_OPEN_CONFIRMATION => "open confirmation",
            msg::CHANNEL_OPEN_FAILURE => "open failure",
            msg::CHANNEL_WINDOW_ADJUST => "window adjust",
            msg::CHANNEL_REQUEST => "",
            _ => return Ok(Screened::Pass),
        };
        let channel_of = |id: u32| {
            self.common
                .encrypted
                .as_ref()
                .and_then(|enc| enc.channels.get(&ChannelId(id)))
        };
        // The handler has not answered the open yet. sshd ignores data for a
        // channel that is still connecting; here nothing else has an effect
        // either (`Config::openssh_connection`).
        let reserved = |id: u32| self.reserved_channels.contains(&ChannelId(id));

        if msg == msg::CHANNEL_REQUEST {
            let (id, rest) = split_u32(body).ok_or(Error::Inconsistent)?;
            let mut r = Decoder::new(rest)?;
            let name = crate::parsing::decode_name(&mut r)?;
            let wants_reply = u8::decode(&mut r)? != 0;
            return Ok(match channel_of(id) {
                Some(channel) if channel.local_close_sent => Screened::Ignore(id),
                Some(channel) => return screen_request(id, channel, &name, wants_reply, r),
                None if reserved(id) => Screened::Ignore(id),
                None => Screened::Refuse(format!(
                    "server_input_channel_req: unknown channel {}",
                    id.cast_signed()
                )),
            });
        }

        let invalid = || Ok(Screened::Refuse(format!("Invalid {what} message")));
        let Some((id, rest)) = split_u32(body) else {
            return invalid();
        };
        if id > i32::MAX.unsigned_abs() {
            return Ok(Screened::Refuse(format!("Invalid {what} channel id")));
        }
        let Some(channel) = channel_of(id) else {
            if reserved(id) || msg == msg::CHANNEL_WINDOW_ADJUST {
                return Ok(Screened::Ignore(id));
            }
            return Ok(Screened::Refuse(format!(
                "{what} packet referred to nonexistent channel {id}"
            )));
        };
        match msg {
            msg::CHANNEL_EOF | msg::CHANNEL_CLOSE if !rest.is_empty() => invalid(),
            msg::CHANNEL_OPEN_CONFIRMATION | msg::CHANNEL_OPEN_FAILURE if channel.confirmed => {
                Ok(Screened::Refuse(format!(
                    "Received {what} for non-opening channel {id}."
                )))
            }
            msg::CHANNEL_WINDOW_ADJUST => match split_u32(rest) {
                Some((add, [])) => {
                    channel
                        .recipient_window_size
                        .checked_add(add)
                        .ok_or(Error::Inconsistent)?;
                    Ok(Screened::Pass)
                }
                _ => invalid(),
            },
            msg::CHANNEL_DATA | msg::CHANNEL_EXTENDED_DATA
                if channel.program == crate::Program::NotStarted =>
            {
                Ok(Screened::Ignore(id))
            }
            msg::CHANNEL_EXTENDED_DATA
                if channel.peer_eof_received
                    && !extended_data_after_eof(&self.common.remote_sshid) =>
            {
                Ok(Screened::Refuse(format!(
                    "Received extended_data after EOF on channel {id}."
                )))
            }
            msg::CHANNEL_EXTENDED_DATA if split_u32(rest).is_none() => Ok(Screened::Refuse(
                "Invalid extended_data message".to_owned(),
            )),
            // sshd's sessions read no extended data from a client.
            msg::CHANNEL_EXTENDED_DATA if self.common.config.manual_window => {
                Ok(Screened::Ignore(id))
            }
            msg::CHANNEL_DATA | msg::CHANNEL_EXTENDED_DATA | msg::CHANNEL_EOF
                if channel.local_close_sent || channel.peer_close_received =>
            {
                if msg == msg::CHANNEL_DATA {
                    let mut r = Decoder::new(rest)?;
                    r.drain_prefixed()?;
                    ensure_end(&r)?;
                }
                Ok(Screened::Ignore(id))
            }
            _ => Ok(Screened::Pass),
        }
    }

    async fn read_authenticated<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        message: &[u8],
        msg: u8,
        r: &mut Decoder<&[u8]>,
    ) -> Result<(), H::Error> {
        let mut texts = TextReader::new(self.common.config.openssh_connection);
        self.handle_authenticated(handler, message, msg, r, &mut texts)
            .await?;
        if texts.changed {
            handler.inexact_text(message, self).await?;
        }
        Ok(())
    }

    async fn handle_authenticated<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        message: &[u8],
        msg: u8,
        r: &mut Decoder<&[u8]>,
        texts: &mut TextReader,
    ) -> Result<(), H::Error> {
        let openssh = self.common.config.openssh_connection;
        match msg {
            msg::CHANNEL_OPEN => self.server_handle_channel_open(handler, message, r, texts).await,
            msg::CHANNEL_CLOSE => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                map_err!(ensure_end(r))?;
                if !self.common.is_established_channel(channel_num) {
                    return Ok(());
                }
                if let Some(ref mut enc) = self.common.encrypted {
                    if self.common.config.openssh_connection {
                        if !enc.note_close_from_peer(channel_num)? {
                            return Ok(());
                        }
                    } else {
                        // Reply with CHANNEL_CLOSE per RFC 4254 Section 5.3 unless already sent locally.
                        enc.close_from_peer(channel_num)?;
                    }
                }
                // Forward the close to the channel before removing it, so that
                // consumers waiting on `Channel::wait()` receive an explicit
                // `ChannelMsg::Close` instead of just seeing `None`.
                if let Some(chan) = self.channels.get(&channel_num) {
                    chan.send(ChannelMsg::Close).await.unwrap_or(())
                }
                self.channels.remove(&channel_num);
                debug!("handler.channel_close {channel_num:?}");
                handler.channel_close(channel_num, self).await
            }
            msg::CHANNEL_EOF => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                map_err!(ensure_end(r))?;
                if !self.common.is_established_channel(channel_num) {
                    return Ok(());
                }
                if let Some(ref mut enc) = self.common.encrypted {
                    enc.note_eof_from_peer(channel_num);
                }
                if let Some(chan) = self.channels.get(&channel_num) {
                    chan.send(ChannelMsg::Eof).await.unwrap_or(())
                }
                debug!("handler.channel_eof {channel_num:?}");
                handler.channel_eof(channel_num, self).await
            }
            msg::CHANNEL_EXTENDED_DATA | msg::CHANNEL_DATA => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                if !self.common.is_established_channel(channel_num) {
                    return Ok(());
                }

                let ext = if msg == msg::CHANNEL_DATA {
                    None
                } else {
                    Some(map_err!(u32::decode(r))?)
                };
                trace!("handler.data {ext:?} {channel_num:?}");
                let data = map_err!(Bytes::decode(r))?;
                map_err!(ensure_end(r))?;
                let target = self.target_window_size;
                let read = self
                    .channels
                    .get(&channel_num)
                    .is_some_and(|chan| !chan.is_closed());

                let mut taken = InputUse::Deliver;
                if let Some(ref mut enc) = self.common.encrypted {
                    if self.common.config.manual_window && self.common.config.openssh_connection {
                        taken = enc.take_input_openssh(
                            channel_num,
                            data.len(),
                            self.common.config.window_size,
                        );
                    } else if self.common.config.manual_window {
                        enc.consume_window(channel_num, data.len());
                    } else {
                        match enc.data_received(channel_num, &data, target, read)? {
                            DataReceived::Dropped => return Ok(()),
                            DataReceived::Accepted => {}
                            DataReceived::WindowAdjusted => {
                                let window =
                                    handler.adjust_window(channel_num, self.target_window_size);
                                if window > 0 {
                                    self.target_window_size = window
                                }
                            }
                        }
                    }
                }
                match taken {
                    InputUse::Deliver => {}
                    InputUse::Drop => {
                        self.flush()?;
                        return handler
                            .channel_message_ignored(channel_num.0, message, self)
                            .await;
                    }
                    InputUse::Refuse => {
                        let text = format!("channel {channel_num}: peer ignored channel window");
                        return self.refuse_connection(handler, &text).await;
                    }
                }
                self.flush()?;
                if let Some(ext) = ext {
                    if let Some(chan) = self.channels.get(&channel_num) {
                        chan.send(ChannelMsg::ExtendedData {
                            ext,
                            data: data.clone(),
                        })
                        .await
                        .unwrap_or(())
                    }
                    handler.extended_data(channel_num, ext, &data, self).await
                } else {
                    if let Some(chan) = self.channels.get(&channel_num) {
                        chan.send(ChannelMsg::Data { data: data.clone() })
                            .await
                            .unwrap_or(())
                    }
                    handler.data(channel_num, &data, self).await
                }
            }

            msg::CHANNEL_WINDOW_ADJUST => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                let amount = map_err!(u32::decode(r))?;
                map_err!(ensure_end(r))?;
                if !self.common.is_established_channel(channel_num) {
                    return Ok(());
                }
                let mut new_size = 0;
                if let Some(ref mut enc) = self.common.encrypted {
                    let channel = enc
                        .channels
                        .get_mut(&channel_num)
                        .ok_or(Error::Inconsistent)?;
                    new_size = channel.recipient_window_size.saturating_add(amount);
                    channel.recipient_window_size = new_size;
                }
                let is_rekeying = self.output_held();
                let common = &mut self.common;
                // With `openssh_connection`, the data goes out in its turn.
                if let Some(enc) = common.encrypted.as_mut()
                    && !openssh
                {
                    new_size -= enc.flush_pending_with_writer(
                        &mut common.packet_writer,
                        channel_num,
                        is_rekeying,
                    )? as u32;
                }
                if let Some(chan) = self.channels.get(&channel_num) {
                    chan.window_size().grow(amount).await;
                    // Use try_send to avoid blocking the session loop when channel buffer is full.
                    // WindowAdjusted is informational - the critical side effect (updating
                    // WindowSizeRef and notifying ChannelTx) already happens in grow().
                    let _ = chan.try_send(ChannelMsg::WindowAdjusted { new_size });
                }
                debug!("handler.window_adjusted {channel_num:?}");
                handler.window_adjusted(channel_num, new_size, self).await
            }

            msg::CHANNEL_OPEN_CONFIRMATION => {
                debug!("channel_open_confirmation");
                let msg = ChannelOpenConfirmation::parse(r)?;
                map_err!(ensure_end(r))?;
                let local_id = ChannelId(msg.recipient_channel);

                if !self.common.is_pending_channel_open(local_id) {
                    return Err(Error::Inconsistent.into());
                }
                if let Some(ref mut enc) = self.common.encrypted {
                    if !enc.confirm_channel(local_id, &msg)? {
                        // We've not requested this channel, close connection.
                        return Err(Error::Inconsistent.into());
                    }
                } else {
                    return Err(Error::Inconsistent.into());
                };

                if let Some(channel) = self.channels.get(&local_id) {
                    channel
                        .send(ChannelMsg::Open {
                            id: local_id,
                            max_packet_size: msg.maximum_packet_size,
                            window_size: msg.initial_window_size,
                        })
                        .await
                        .unwrap_or(());
                } else {
                    error!("no channel for id {local_id:?}");
                }
                handler
                    .channel_open_confirmation(
                        local_id,
                        msg.maximum_packet_size,
                        msg.initial_window_size,
                        self,
                    )
                    .await
            }

            msg::CHANNEL_REQUEST => {
                let channel_num = map_err!(ChannelId::decode(r))?;
                let raw_type = texts.name(r)?;
                let req_type = crate::parsing::name_text(&raw_type);
                let wants_reply = map_err!(u8::decode(r))?;
                if let Some(ref mut enc) = self.common.encrypted
                    && let Some(channel) = enc.channels.get_mut(&channel_num)
                {
                    channel.wants_reply = wants_reply != 0;
                }
                if !self.common.is_established_channel(channel_num) {
                    // Request for a channel that was never opened (or whose open
                    // was denied): drop it without invoking any handler callback.
                    return Ok(());
                }
                if !self.common.is_session_channel(channel_num) {
                    // RFC 4254 section 6 defines every request below for session channels only
                    debug!("rejecting {req_type} request on non-session channel {channel_num:?}");
                    self.channel_failure(channel_num)?;
                    return Ok(());
                }
                match req_type.as_ref() {
                    "pty-req" => {
                        let term = texts.text(r)?;
                        let col_width = map_err!(u32::decode(r))?;
                        let row_height = map_err!(u32::decode(r))?;
                        let pix_width = map_err!(u32::decode(r))?;
                        let pix_height = map_err!(u32::decode(r))?;
                        let encoded = map_err!(Bytes::decode(r))?;
                        let modes = if self.common.config.openssh_connection {
                            decode_terminal_modes(&encoded)?
                        } else {
                            decode_terminal_modes_strict(&encoded)?
                        };
                        map_err!(ensure_end(r))?;

                        if let Some(chan) = self.reader_of(channel_num) {
                            let terminal_modes = modes.clone();
                            let _ = chan
                                .send(ChannelMsg::RequestPty {
                                    want_reply: true,
                                    term: term.clone(),
                                    col_width,
                                    row_height,
                                    pix_width,
                                    pix_height,
                                    terminal_modes,
                                })
                                .await;
                        }

                        debug!("handler.pty_request {channel_num:?}");
                        handler
                            .pty_request(
                                channel_num,
                                &term,
                                col_width,
                                row_height,
                                pix_width,
                                pix_height,
                                &modes,
                                self,
                            )
                            .await
                    }
                    "x11-req" => {
                        let single_connection = map_err!(u8::decode(r))? != 0;
                        let x11_auth_protocol = texts.text(r)?;
                        let x11_auth_cookie = texts.text(r)?;
                        let x11_screen_number = map_err!(u32::decode(r))?;
                        map_err!(ensure_end(r))?;

                        if let Some(chan) = self.reader_of(channel_num) {
                            let _ = chan
                                .send(ChannelMsg::RequestX11 {
                                    want_reply: true,
                                    single_connection,
                                    x11_authentication_cookie: x11_auth_cookie.clone(),
                                    x11_authentication_protocol: x11_auth_protocol.clone(),
                                    x11_screen_number,
                                })
                                .await;
                        }
                        debug!("handler.x11_request {channel_num:?}");
                        handler
                            .x11_request(
                                channel_num,
                                single_connection,
                                &x11_auth_protocol,
                                &x11_auth_cookie,
                                x11_screen_number,
                                self,
                            )
                            .await
                    }
                    "env" => {
                        let data = rest_of(message, r);
                        let env_variable = texts.bytes(r)?;
                        let env_value = texts.bytes(r)?;
                        map_err!(ensure_end(r))?;
                        let (Ok(env_variable), Ok(env_value)) = (
                            String::from_utf8(env_variable.to_vec()),
                            String::from_utf8(env_value.to_vec()),
                        ) else {
                            // The data is all that came.
                            texts.changed = false;
                            return self
                                .answer_other_request(handler, Some(channel_num), b"env", data)
                                .await;
                        };

                        if let Some(chan) = self.reader_of(channel_num) {
                            let _ = chan
                                .send(ChannelMsg::SetEnv {
                                    want_reply: true,
                                    variable_name: env_variable.clone(),
                                    variable_value: env_value.clone(),
                                })
                                .await;
                        }

                        debug!("handler.env_request {channel_num:?}");
                        handler
                            .env_request(channel_num, &env_variable, &env_value, self)
                            .await
                    }
                    "shell" => {
                        map_err!(ensure_end(r))?;
                        if let Some(chan) = self.reader_of(channel_num) {
                            let _ = chan
                                .send(ChannelMsg::RequestShell { want_reply: true })
                                .await;
                        }
                        debug!("handler.shell_request {channel_num:?}");
                        handler.shell_request(channel_num, self).await
                    }
                    "auth-agent-req@openssh.com" => {
                        map_err!(ensure_end(r))?;
                        if let Some(chan) = self.reader_of(channel_num) {
                            let _ = chan
                                .send(ChannelMsg::AgentForward { want_reply: true })
                                .await;
                        }
                        debug!("handler.agent_request {channel_num:?}");

                        let response = handler.agent_request(channel_num, self).await?;
                        if response {
                            self.channel_success(channel_num)?
                        } else {
                            self.channel_failure(channel_num)?
                        }
                        Ok(())
                    }
                    "exec" => {
                        let req = texts.bytes(r)?;
                        map_err!(ensure_end(r))?;
                        if let Some(chan) = self.reader_of(channel_num) {
                            let _ = chan
                                .send(ChannelMsg::Exec {
                                    want_reply: true,
                                    command: req.to_vec(),
                                })
                                .await;
                        }
                        debug!("handler.exec_request {channel_num:?}");
                        handler.exec_request(channel_num, &req, self).await
                    }
                    "subsystem" => {
                        let name = texts.text(r)?;
                        map_err!(ensure_end(r))?;

                        if let Some(chan) = self.reader_of(channel_num) {
                            let _ = chan
                                .send(ChannelMsg::RequestSubsystem {
                                    want_reply: true,
                                    name: name.clone(),
                                })
                                .await;
                        }
                        debug!("handler.subsystem_request {channel_num:?}");
                        handler.subsystem_request(channel_num, &name, self).await
                    }
                    "window-change" => {
                        let col_width = map_err!(u32::decode(r))?;
                        let row_height = map_err!(u32::decode(r))?;
                        let pix_width = map_err!(u32::decode(r))?;
                        let pix_height = map_err!(u32::decode(r))?;
                        map_err!(ensure_end(r))?;

                        if let Some(chan) = self.reader_of(channel_num) {
                            let _ = chan
                                .send(ChannelMsg::WindowChange {
                                    col_width,
                                    row_height,
                                    pix_width,
                                    pix_height,
                                })
                                .await;
                        }

                        debug!("handler.window_change {channel_num:?}");
                        handler
                            .window_change_request(
                                channel_num,
                                col_width,
                                row_height,
                                pix_width,
                                pix_height,
                                self,
                            )
                            .await
                    }
                    "signal" => {
                        let signal = Sig::from_name(&texts.text(r)?);
                        map_err!(ensure_end(r))?;
                        if let Some(chan) = self.reader_of(channel_num) {
                            chan.send(ChannelMsg::Signal {
                                signal: signal.clone(),
                            })
                            .await
                            .unwrap_or(())
                        }
                        debug!("handler.signal {channel_num:?} {signal:?}");
                        handler.signal(channel_num, signal, self).await
                    }
                    x => {
                        debug!("unknown channel request {x}");
                        let data = rest_of(message, r);
                        self.answer_other_request(handler, Some(channel_num), &raw_type, data)
                            .await
                    }
                }
            }
            msg::GLOBAL_REQUEST => {
                let raw_type = texts.name(r)?;
                let req_type = crate::parsing::name_text(&raw_type).into_owned();
                self.common.wants_reply = map_err!(u8::decode(r))? != 0;
                let body = rest_of(message, r);
                // sshd does not look behind what it reads of a request.
                let ends = |r: &Decoder<&[u8]>| if openssh { Ok(()) } else { ensure_end(r) };
                match req_type.as_str() {
                    "tcpip-forward" => {
                        let address = texts.text(r)?;
                        let port = map_err!(u32::decode(r))?;
                        ends(r)?;
                        if openssh && (port > i32::MAX.unsigned_abs() || (port == 0 && !self.common.wants_reply)) {
                            // sshd refuses these whatever it allows.
                            if handler.request_other(None, &raw_type, body, self).await? {
                                self.request_success();
                            } else {
                                self.debug(false, "Server has disabled port forwarding.", "")?;
                                self.request_failure();
                            }
                            return Ok(());
                        }
                        debug!("handler.tcpip_forward {address:?} {port:?}");
                        let mut returned_port = port;
                        let result = handler
                            .tcpip_forward(&address, &mut returned_port, self)
                            .await?;
                        if result {
                            if self.common.wants_reply
                                && let Some(ref mut enc) = self.common.encrypted
                            {
                                self.common.wants_reply = false;
                                push_packet!(enc.write, {
                                    enc.write.push(msg::REQUEST_SUCCESS);
                                    if port == 0 && returned_port != 0 {
                                        map_err!(returned_port.encode(&mut enc.write))?;
                                    }
                                })
                            }
                        } else {
                            self.request_failure();
                        }
                        Ok(())
                    }
                    "cancel-tcpip-forward" => {
                        let address = texts.text(r)?;
                        let port = map_err!(u32::decode(r))?;
                        ends(r)?;
                        debug!("handler.cancel_tcpip_forward {address:?} {port:?}");
                        let result = handler.cancel_tcpip_forward(&address, port, self).await?;
                        if result {
                            self.request_success();
                        } else {
                            self.request_failure();
                        }
                        Ok(())
                    }
                    "streamlocal-forward@openssh.com" => {
                        let server_socket_path = texts.text(r)?;
                        ends(r)?;
                        debug!("handler.streamlocal_forward {server_socket_path:?}");
                        let result = handler
                            .streamlocal_forward(&server_socket_path, self)
                            .await?;
                        if result {
                            self.request_success();
                        } else {
                            self.request_failure();
                        }
                        Ok(())
                    }
                    "cancel-streamlocal-forward@openssh.com" => {
                        let socket_path = texts.text(r)?;
                        ends(r)?;
                        debug!("handler.cancel_streamlocal_forward {socket_path:?}");
                        let result = handler
                            .cancel_streamlocal_forward(&socket_path, self)
                            .await?;
                        if result {
                            self.request_success();
                        } else {
                            self.request_failure();
                        }
                        Ok(())
                    }
                    "hostkeys-prove-00@openssh.com" => {
                        let config = self.common.config.clone();
                        let len = r.remaining_len();
                        let (requested, read) = hostkeys_requested(&config.keys, r);
                        if let Err(reason) = read {
                            debug!("refusing hostkeys-prove-00@openssh.com: {reason:?}");
                            handler
                                .host_keys_prove_refused(reason, requested.len(), len, self)
                                .await?;
                            self.request_failure();
                            return Ok(());
                        }
                        // Without a reply nobody sees a proof: none is
                        // computed.
                        let replies = self.common.wants_reply;
                        let hash = match self.common.encrypted {
                            Some(ref enc) => match enc.host_key_algorithm {
                                Algorithm::Rsa { hash } => hash,
                                _ if config.openssh_connection => self.proof_hash_named,
                                _ => Some(HashAlg::Sha512),
                            },
                            None => return Ok(()),
                        };
                        let mut made: std::collections::HashSet<usize> = self
                            .host_key_proofs
                            .keys()
                            .filter(|(_, of)| *of == hash)
                            .map(|(index, _)| *index)
                            .collect();
                        let mut proofs: Vec<HostKeyProof<'_>> = Vec::new();
                        for index in &requested {
                            let Some(key) = config.keys.get(*index) else {
                                continue;
                            };
                            let signs = replies && !made.contains(index);
                            if signs_alike(key) {
                                made.insert(*index);
                            }
                            proofs.push(HostKeyProof {
                                key: key.public_key(),
                                signs,
                            });
                        }
                        if !handler.host_keys_prove(&proofs, self).await? {
                            self.request_failure();
                            return Ok(());
                        }
                        if !replies {
                            return Ok(());
                        }
                        match self.prove_host_keys(&config.keys, &requested, hash) {
                            Ok(proof) => {
                                if let Some(ref mut enc) = self.common.encrypted {
                                    self.common.wants_reply = false;
                                    enc.write.make_room(4 + 1 + proof.len());
                                    push_packet!(enc.write, {
                                        enc.write.push(msg::REQUEST_SUCCESS);
                                        enc.write.extend_from_slice(&proof);
                                    })
                                }
                            }
                            Err(e) => {
                                warn!("refusing hostkeys-prove-00@openssh.com: {e:?}");
                                let reason = HostKeysProveRefusal::Signature;
                                handler
                                    .host_keys_prove_refused(reason, requested.len(), len, self)
                                    .await?;
                                self.request_failure();
                            }
                        }
                        Ok(())
                    }
                    _ if std::str::from_utf8(&raw_type).is_err() => {
                        if handler.request_other(None, &raw_type, body, self).await? {
                            self.request_success();
                        } else {
                            self.request_failure();
                        }
                        Ok(())
                    }
                    _ => {
                        debug!("handler.global_request {req_type:?}");
                        match handler.global_request(&req_type, body, self).await? {
                            Some(reply) => {
                                if self.common.wants_reply
                                    && let Some(ref mut enc) = self.common.encrypted
                                {
                                    self.common.wants_reply = false;
                                    enc.write.make_room(4 + 1 + reply.len());
                                    push_packet!(enc.write, {
                                        enc.write.push(msg::REQUEST_SUCCESS);
                                        enc.write.extend(&reply);
                                    })
                                }
                            }
                            None => self.request_failure(),
                        }
                        Ok(())
                    }
                }
            }
            msg::CHANNEL_OPEN_FAILURE => {
                debug!("channel_open_failure");
                let channel_num = map_err!(ChannelId::decode(r))?;
                let reason = ChannelOpenFailure::from_u32(map_err!(u32::decode(r))?)
                    .unwrap_or(ChannelOpenFailure::AdministrativelyProhibited);
                let description = map_err!(String::decode(r))?;
                let language_tag = map_err!(String::decode(r))?;
                map_err!(ensure_end(r))?;

                trace!("Channel open failure description: {description}");
                trace!("Channel open failure language tag: {language_tag}");

                if !self.common.is_pending_channel_open(channel_num) {
                    return Ok(());
                }
                if let Some(ref mut enc) = self.common.encrypted {
                    enc.channels.remove(&channel_num);
                }

                if let Some(channel_sender) = self.channels.remove(&channel_num) {
                    channel_sender
                        .send(ChannelMsg::OpenFailure(reason))
                        .await
                        .map_err(|_| crate::Error::SendError)?;
                }

                Ok(())
            }
            // Answers to a keepalive, as sshd takes them all.
            msg::CHANNEL_SUCCESS | msg::CHANNEL_FAILURE if openssh => Ok(()),
            msg::REQUEST_SUCCESS => {
                trace!("Global Request Success");
                let ensure_end = |r: &Decoder<&[u8]>| if openssh { Ok(()) } else { ensure_end(r) };
                match self.open_global_requests.pop_front() {
                    Some(GlobalRequestResponse::Keepalive) => {
                        map_err!(ensure_end(r))?;
                        // ignore keepalives
                    }
                    Some(GlobalRequestResponse::Ping(return_channel)) => {
                        map_err!(ensure_end(r))?;
                        let _ = return_channel.send(());
                    }
                    Some(GlobalRequestResponse::TcpIpForward(return_channel)) => {
                        let result = if r.is_finished() {
                            // If a specific port was requested, the reply has no data
                            Some(0)
                        } else {
                            match u32::decode(r) {
                                Ok(port) => {
                                    if let Err(e) = ensure_end(r) {
                                        error!(
                                            "Error parsing port for TcpIpForward request: {e:?}"
                                        );
                                        None
                                    } else {
                                        Some(port)
                                    }
                                }
                                Err(e) => {
                                    error!("Error parsing port for TcpIpForward request: {e:?}");
                                    None
                                }
                            }
                        };
                        let _ = return_channel.send(result);
                    }
                    Some(GlobalRequestResponse::CancelTcpIpForward(return_channel)) => {
                        map_err!(ensure_end(r))?;
                        let _ = return_channel.send(true);
                    }
                    _ => {
                        error!("Received global request failure for unknown request!")
                    }
                }
                Ok(())
            }
            msg::REQUEST_FAILURE => {
                trace!("global request failure");
                if !openssh {
                    map_err!(ensure_end(r))?;
                }
                match self.open_global_requests.pop_front() {
                    Some(GlobalRequestResponse::Keepalive) => {
                        // ignore keepalives
                    }
                    Some(GlobalRequestResponse::Ping(return_channel)) => {
                        let _ = return_channel.send(());
                    }
                    Some(GlobalRequestResponse::TcpIpForward(return_channel)) => {
                        let _ = return_channel.send(None);
                    }
                    Some(GlobalRequestResponse::CancelTcpIpForward(return_channel)) => {
                        let _ = return_channel.send(false);
                    }
                    _ => {
                        error!("Received global request failure for unknown request!")
                    }
                }
                Ok(())
            }
            m => {
                debug!("unknown message received: {m:?}");
                self.common.unimplemented()?;
                Ok(())
            }
        }
    }

    /// The proofs of the host keys at the places `requested`.
    fn prove_host_keys(
        &mut self,
        keys: &[PrivateKey],
        requested: &[usize],
        rsa_hash: Option<HashAlg>,
    ) -> Result<Vec<u8>, crate::Error> {
        let mut reply = Vec::new();
        let Some(ref enc) = self.common.encrypted else {
            return Ok(reply);
        };
        for index in requested {
            if let Some(proof) = self.host_key_proofs.get(&(*index, rsa_hash)) {
                reply.extend_from_slice(proof);
                continue;
            }
            let key = keys.get(*index).ok_or(crate::Error::UnknownKey)?;
            let proof = hostkey_proof(key, &enc.session_id, rsa_hash)?;
            reply.extend_from_slice(&proof);
            if signs_alike(key) {
                self.host_key_proofs.insert((*index, rsa_hash), proof);
            }
        }
        Ok(reply)
    }

    async fn server_handle_channel_open<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        message: &[u8],
        r: &mut Decoder<&[u8]>,
        texts: &mut TextReader,
    ) -> Result<(), H::Error> {
        let openssh = self.common.config.openssh_connection;
        let msg = if openssh {
            OpenChannelMessage::parse_with(r, texts)?
        } else {
            OpenChannelMessage::parse(r)?
        };

        let sender_channel = if let Some(ref mut enc) = self.common.encrypted {
            // Nothing is allocated or queued for a refused open
            if enc.channels.len() + self.pending_channel_opens >= self.common.config.max_channels {
                debug!("channel limit reached, refusing channel open");
                let reason = ChannelOpenFailure::ResourceShortage;
                push_packet!(enc.write, {
                    map_err!(msg::CHANNEL_OPEN_FAILURE.encode(&mut enc.write))?;
                    map_err!(msg.recipient_channel.encode(&mut enc.write))?;
                    map_err!(reason.code().encode(&mut enc.write))?;
                    map_err!(reason.description().encode(&mut enc.write))?;
                    map_err!("en".encode(&mut enc.write))?;
                });
                return Ok(());
            }
            if openssh {
                enc.number_next_channel_lowest(&self.reserved_channels);
            }
            enc.new_channel_id()
        } else {
            unreachable!()
        };
        self.pending_channel_opens += 1;
        let mut channel_params = ChannelParams {
            recipient_channel: msg.recipient_channel,

            // "sender" is the local end, i.e. we're the sender, the remote is the recipient.
            sender_channel,

            recipient_window_size: msg.recipient_window_size,
            sender_window_size: self.common.config.window_size,
            unread: 0,
            recipient_maximum_packet_size: msg.recipient_maximum_packet_size,
            sender_maximum_packet_size: self.common.config.maximum_packet_size,
            confirmed: true,
            wants_reply: false,
            session: matches!(msg.typ, ChannelType::Session),
            pending_data: std::collections::VecDeque::new(),
            pending_eof: false,
            pending_close: false,
            pending_exit: Vec::new(),
            local_close_sent: false,
            peer_close_received: false,
            program: crate::Program::Unknown,
            window_exceeded: 0,
            peer_eof_received: false,
            output: None,
        };

        if openssh {
            // Before the handler, which may write as soon as it accepts.
            self.sender.rooms.give(sender_channel, &mut channel_params);
        }

        let (channel, channel_ref) = Channel::new(
            sender_channel,
            self.sender.sender.clone(),
            channel_params.recipient_maximum_packet_size,
            channel_params.recipient_window_size,
            self.common.config.channel_buffer_size,
            self.sender.reads.clone(),
        );

        let pending = PendingChannelOpen {
            recipient_channel: msg.recipient_channel,
            sender_channel,
            window_size: self.common.config.window_size,
            packet_size: self.common.config.maximum_packet_size,
            channel_ref,
            channel_params,
        };
        let reply = ChannelOpenHandle::new(
            self.sender.priority_sender.clone(),
            pending,
            |pending, result| Msg::ChannelOpenReply { pending, result },
        );

        if openssh {
            self.reserved_channels.insert(sender_channel);
        }
        self.dispatch_channel_open(handler, message, r, &msg, channel, reply)
            .await?;
        if openssh && !self.common.disconnected {
            // An answer the handler gave at once comes before the client's
            // next message, which may be for this channel already. A handler
            // that ended the connection instead answers nothing more.
            while let Ok(reply) = self.priority_receiver.try_recv() {
                self.dispatch_msg(reply)?;
            }
        }
        Ok(())
    }

    /// The channel `id`, if somebody still holds its [`Channel`]: what it is
    /// told is copied only then.
    fn reader_of(&self, id: ChannelId) -> Option<&crate::channels::ChannelRef> {
        self.channels.get(&id).filter(|channel| !channel.is_closed())
    }

    /// Answer a channel request that only the handler can know.
    async fn answer_other_request<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        channel: Option<ChannelId>,
        name: &[u8],
        data: &[u8],
    ) -> Result<(), H::Error> {
        debug!("handler.request_other {channel:?}");
        if self.common.config.openssh_connection
            && name == b"eow@openssh.com"
            && let Some(channel) = channel
            && let Some(enc) = self.common.encrypted.as_mut()
        {
            enc.shut_output(channel);
        }
        let success = handler.request_other(channel, name, data, self).await?;
        if let Some(channel) = channel {
            if success {
                self.channel_success(channel)?;
            } else {
                self.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn dispatch_channel_open<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        message: &[u8],
        r: &mut Decoder<&[u8]>,
        msg: &OpenChannelMessage,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
    ) -> Result<(), H::Error> {
        match &msg.typ {
            ChannelType::Session => handler.channel_open_session(channel, reply, self).await,
            ChannelType::X11 {
                originator_address,
                originator_port,
            } => {
                handler
                    .channel_open_x11(channel, originator_address, *originator_port, reply, self)
                    .await
            }
            ChannelType::DirectTcpip(d) => {
                handler
                    .channel_open_direct_tcpip(
                        channel,
                        &d.host_to_connect,
                        d.port_to_connect,
                        &d.originator_address,
                        d.originator_port,
                        reply,
                        self,
                    )
                    .await
            }
            ChannelType::ForwardedTcpIp(d) => {
                handler
                    .channel_open_forwarded_tcpip(
                        channel,
                        &d.host_to_connect,
                        d.port_to_connect,
                        &d.originator_address,
                        d.originator_port,
                        reply,
                        self,
                    )
                    .await
            }
            ChannelType::DirectStreamLocal(d) => {
                handler
                    .channel_open_direct_streamlocal(channel, &d.socket_path, reply, self)
                    .await
            }
            // The reply handle sends the refusal: written here as well, its
            // drop would send a second, on which an OpenSSH client disconnects.
            ChannelType::ForwardedStreamLocal(_) | ChannelType::AgentForward => {
                let data = rest_of(message, r);
                handler
                    .channel_open_refused(&msg.raw_type, data, self)
                    .await?;
                reply.reject(self.refused_type()).await;
                Ok(())
            }
            ChannelType::Unknown { typ } => {
                debug!("unknown channel type: {typ}");
                let data = rest_of(message, r);
                handler
                    .channel_open_refused(&msg.raw_type, data, self)
                    .await?;
                if self.common.config.openssh_connection && typ == "tun@openssh.com" {
                    // `server_request_tun` with `PermitTunnel no`, the
                    // default: a debug message before the refusal, and an
                    // end of the connection without the mode.
                    let mode = map_err!(u32::decode(r))?;
                    let text = match mode {
                        // SSH_TUNMODE_POINTOPOINT, SSH_TUNMODE_ETHERNET
                        1 | 2 => "Server has rejected tunnel device forwarding",
                        _ => "Unsupported tunnel device mode.",
                    };
                    self.debug(false, text, "")?;
                }
                reply.reject(self.refused_type()).await;
                Ok(())
            }
        }
    }

    /// Why a channel of a type that is not opened for a client is refused:
    /// sshd gives the reason of a failed connection
    /// (`server_input_channel_open`), RFC 4254 (section 5.1) one of its own.
    fn refused_type(&self) -> ChannelOpenFailure {
        match self.common.config.openssh_connection {
            true => ChannelOpenFailure::ConnectFailed,
            false => ChannelOpenFailure::UnknownChannelType,
        }
    }
}
