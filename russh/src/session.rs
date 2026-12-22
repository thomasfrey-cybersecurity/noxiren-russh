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

use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::mem::replace;
use std::num::Wrapping;
use std::time::Duration;

use byteorder::{BigEndian, ByteOrder};
use bytes::Bytes;
use log::{debug, trace};
use ssh_encoding::Encode;
use tokio::sync::oneshot;

use crate::cipher::OpeningKey;
use crate::client::GexParams;
use crate::kex::dh::groups::DhGroup;
use crate::kex::{KexAlgorithm, KexAlgorithmImplementor};
use crate::sshbuffer::PacketWriter;
use crate::{
    ChannelId, ChannelParams, CryptoVec, Disconnect, Limits, auth, mac, msg, negotiation,
};

#[derive(Debug)]
pub(crate) struct Encrypted {
    pub state: EncryptedState,

    // It's always Some, except when we std::mem::replace it temporarily.
    pub exchange: Option<Exchange>,
    pub kex: KexAlgorithm,
    pub key: usize,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub host_key_algorithm: ssh_key::Algorithm,
    pub client_mac: mac::Name,
    pub server_mac: mac::Name,
    pub session_id: CryptoVec,
    pub channels: HashMap<ChannelId, ChannelParams>,
    pub last_channel_id: Wrapping<u32>,
    // Non-sensitive packet assembly buffer, analogous to
    // OpenSSH sshbuf (output side).  Not mlocked because it
    // holds only protocol framing and ciphertext.
    pub write: Vec<u8>,
    pub write_cursor: usize,
    pub last_rekey: russh_util::time::Instant,
    pub server_compression: crate::compression::Compression,
    pub client_compression: crate::compression::Compression,
    pub decompress: crate::compression::Decompress,
    pub rekey_wanted: bool,
    pub received_extensions: Vec<String>,
    pub extension_info_awaiters: HashMap<String, Vec<oneshot::Sender<()>>>,
    /// The most bytes of output the session holds to be written before it
    /// leaves channel data in the channel's pending data: `usize::MAX`
    /// unless the side sets one (the server, [`MAX_HELD_OUTPUT`]).
    pub output_limit: usize,
    /// The channel whose output goes first ([`Self::send_output`]).
    pub next_turn: ChannelId,
}

/// How many bytes of connection layer messages, as they go on the wire, a
/// session holds during a key exchange, which lets none of them out. A peer
/// gets there only with requests it sent before it saw our KEXINIT, or with
/// one it leaves unanswered.
pub(crate) const MAX_HELD_REPLIES: usize = 256 * 1024;

/// The most bytes a message of `len` bytes takes up on the wire, with any of
/// the ciphers and compressions: the key it goes out with may not be known
/// yet.
pub(crate) fn sealed_at_most(len: usize) -> usize {
    // What deflate cannot compress grows by an eighth and a few bytes.
    let compressed = len.saturating_add(len / 8).saturating_add(16);
    // Both lengths, padding to a block of 16 bytes, a tag of SHA-512.
    compressed.saturating_add(4 + 1 + 19 + 64)
}

/// The output a server holds to be written before it takes more from its
/// channels: OpenSSH's sshd polls its channels only while less than 128 KiB
/// waits (`ssh_packet_not_very_much_data_to_write`). Without it a peer that
/// sets a channel's maximum packet size to 1 turns each byte of output into
/// a packet of 36 bytes or more, all of a window held at once.
pub(crate) const MAX_HELD_OUTPUT: usize = 128 * 1024;

/// A packet read during a key exchange whose processing waits until the
/// exchange is done, with the sequence number it was received with.
#[derive(Debug)]
pub(crate) struct PendingPacket {
    pub(crate) sequence_number: u32,
    pub(crate) payload: Vec<u8>,
}

pub(crate) struct CommonSession<Config> {
    pub auth_user: String,
    pub remote_sshid: Vec<u8>,
    pub config: Config,
    pub encrypted: Option<Encrypted>,
    pub auth_method: Option<auth::Method>,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) auth_attempts: usize,
    pub packet_writer: PacketWriter,
    pub remote_to_local: Box<dyn OpeningKey + Send>,
    pub wants_reply: bool,
    pub disconnected: bool,
    // Non-sensitive incoming-packet scratch buffer.
    pub buffer: Vec<u8>,
    pub strict_kex: bool,
    /// What is above the transport layer waits: our KEXINIT is written, and
    /// the key exchange has not come to where it may go on.
    pub(crate) output_held: bool,
    /// What is held goes to the peer before the next message is handled:
    /// sshd waits until it has written these messages.
    pub(crate) write_now: bool,
    pub alive_timeouts: usize,
    pub received_data: bool,
    /// The sequence number of the packet being processed, which
    /// `SSH_MSG_UNIMPLEMENTED` names.
    pub(crate) received_seqn: u32,
}

impl<C> Debug for CommonSession<C> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommonSession")
            .field("auth_user", &self.auth_user)
            .field("remote_sshid", &self.remote_sshid)
            .field("encrypted", &self.encrypted)
            .field("auth_method", &self.auth_method)
            .field("auth_attempts", &self.auth_attempts)
            .field("packet_writer", &self.packet_writer)
            .field("wants_reply", &self.wants_reply)
            .field("disconnected", &self.disconnected)
            .field("buffer", &self.buffer)
            .field("strict_kex", &self.strict_kex)
            .field("alive_timeouts", &self.alive_timeouts)
            .field("received_data", &self.received_data)
            .field("received_seqn", &self.received_seqn)
            .finish()
    }
}

#[must_use]
#[derive(Debug, Clone, Copy)]
pub(crate) enum ChannelFlushResult {
    Incomplete {
        wrote: usize,
    },
    Complete {
        wrote: usize,
        pending_eof: bool,
        pending_close: bool,
    },
}
impl ChannelFlushResult {
    pub(crate) fn wrote(&self) -> usize {
        match self {
            ChannelFlushResult::Incomplete { wrote } => *wrote,
            ChannelFlushResult::Complete { wrote, .. } => *wrote,
        }
    }
    pub(crate) fn complete(wrote: usize, channel: &mut ChannelParams) -> Self {
        let (pending_eof, pending_close) = channel.take_pending_controls();
        ChannelFlushResult::Complete {
            wrote,
            pending_eof,
            pending_close,
        }
    }
}

impl<C> CommonSession<C> {
    pub(crate) fn has_any_pending_data(&self) -> bool {
        self.encrypted
            .as_ref()
            .is_some_and(Encrypted::has_any_pending_data)
    }

    /// Whether a channel holds data its peer's window has room for: what
    /// [`Encrypted::output_limit`] left behind.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn has_sendable_data(&self) -> bool {
        self.encrypted
            .as_ref()
            .is_some_and(Encrypted::has_sendable_data)
    }

    /// Whether the session holds as much output as it may before it takes
    /// more from its channels.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn output_full(&self) -> bool {
        self.output_full_with(0)
    }

    /// As [`Self::output_full`], with `more` bytes of output.
    pub(crate) fn output_full_with(&self, more: usize) -> bool {
        self.encrypted.as_ref().is_some_and(|enc| {
            self.packet_writer
                .buffered()
                .saturating_add(enc.write.len() - enc.write_cursor)
                .saturating_add(more)
                >= enc.output_limit
        })
    }

    /// Channel-scoped messages (`CHANNEL_DATA`, `CHANNEL_EOF`, `CHANNEL_CLOSE`,
    /// `CHANNEL_REQUEST`, ...) operate on an already-open channel. An
    /// authenticated peer must not be able to drive channel callbacks
    /// (`data`, `exit_status`, `channel_close`, ...) for a recipient id that
    /// was never opened or whose local open is still waiting for peer
    /// confirmation. The encrypted channel table is authoritative for the SSH
    /// protocol state.
    pub(crate) fn is_established_channel(&self, channel: ChannelId) -> bool {
        self.encrypted
            .as_ref()
            .and_then(|enc| enc.channels.get(&channel))
            .is_some_and(|channel| channel.confirmed)
    }

    /// The channel the channel message `message` is for, if we closed it and
    /// the peer has not yet, and whether the peer was told: our close may
    /// still wait behind data for the peer's window.
    pub(crate) fn closed_channel_of(&self, message: &[u8]) -> Option<(ChannelId, bool)> {
        let (&kind, body) = message.split_first()?;
        if !(msg::CHANNEL_WINDOW_ADJUST..=msg::CHANNEL_FAILURE).contains(&kind) {
            return None;
        }
        let id = ChannelId(u32::from_be_bytes(*body.first_chunk()?));
        let channel = self.encrypted.as_ref()?.channels.get(&id)?;
        let told = channel.local_close_sent;
        (told || channel.pending_close).then_some((id, told))
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn is_session_channel(&self, channel: ChannelId) -> bool {
        self.encrypted
            .as_ref()
            .and_then(|enc| enc.channels.get(&channel))
            .is_some_and(|channel| channel.session)
    }

    /// `CHANNEL_OPEN_CONFIRMATION` and `CHANNEL_OPEN_FAILURE` are only valid
    /// as the reply to a local open that is still waiting for one. Channels
    /// opened by the peer are inserted already confirmed, so they never match.
    pub(crate) fn is_pending_channel_open(&self, channel: ChannelId) -> bool {
        self.encrypted
            .as_ref()
            .and_then(|enc| enc.channels.get(&channel))
            .is_some_and(|channel| !channel.confirmed)
    }

    /// Take the keys and algorithms of a re-exchange into use, on the side
    /// `role`.
    pub(crate) fn newkeys(&mut self, newkeys: NewKeys, role: Role) {
        if let Some(ref mut enc) = self.encrypted {
            // Its KEXINITs, which the peer may have filled, are of no use
            // any more.
            enc.exchange = Some(Exchange::default());
            enc.kex = newkeys.kex;
            enc.key = newkeys.key;
            enc.client_mac = newkeys.names.client_mac;
            enc.server_mac = newkeys.names.server_mac;
            self.remote_to_local = newkeys.opening_key;
            self.strict_kex = self.strict_kex || newkeys.names.strict_kex();
            self.output_held = false;
            enc.host_key_algorithm = newkeys.names.key;

            // Our direction started anew with our NEWKEYS (`keys_sent`).
            let (input, negotiated) = match role {
                Role::Client => {
                    (&mut enc.server_compression, newkeys.names.server_compression)
                }
                Role::Server => {
                    (&mut enc.client_compression, newkeys.names.client_compression)
                }
            };
            *input = negotiated;
            input
                .started(enc.state.authenticated())
                .init_decompress(&mut enc.decompress);
        }
    }

    pub(crate) fn encrypted(&mut self, state: EncryptedState, newkeys: NewKeys, role: Role) {
        let strict_kex = newkeys.names.strict_kex();
        self.encrypted = Some(Encrypted {
            exchange: Some(match role {
                Role::Client => Exchange::default(),
                // The authentication reads the host key. The KEXINITs, which
                // the client may have filled, are of no use any more.
                Role::Server => Exchange {
                    server_host_key: newkeys.exchange.server_host_key,
                    ..Exchange::default()
                },
            }),
            kex: newkeys.kex,
            key: newkeys.key,
            host_key_algorithm: newkeys.names.key,
            client_mac: newkeys.names.client_mac,
            server_mac: newkeys.names.server_mac,
            session_id: newkeys.session_id,
            state,
            channels: HashMap::new(),
            last_channel_id: Wrapping(1),
            write: Vec::new(),
            write_cursor: 0,
            last_rekey: russh_util::time::Instant::now(),
            server_compression: newkeys.names.server_compression,
            client_compression: newkeys.names.client_compression,
            decompress: crate::compression::Decompress::None,
            rekey_wanted: false,
            received_extensions: Vec::new(),
            extension_info_awaiters: HashMap::new(),
            output_limit: usize::MAX,
            next_turn: ChannelId(0),
        });
        self.remote_to_local = newkeys.opening_key;
        self.strict_kex = strict_kex;
        self.output_held = false;

        // For non-deferred compression (RFC 4253 "zlib"), activate immediately
        // after initial key exchange. Deferred compression ("zlib@openssh.com")
        // will be activated later, after authentication succeeds.
        // Our direction did so with our NEWKEYS (`keys_sent`).
        if let Some(ref mut enc) = self.encrypted {
            let input = match role {
                Role::Client => &enc.server_compression,
                Role::Server => &enc.client_compression,
            };
            input.started(false).init_decompress(&mut enc.decompress);
        }
    }

    /// Our NEWKEYS is written, with the key switched behind it: our
    /// direction starts anew, compressed as just negotiated.
    pub(crate) fn keys_sent(&mut self, names: &negotiation::Names, role: Role) {
        let output = match role {
            Role::Client => &names.client_compression,
            Role::Server => &names.server_compression,
        };
        let mut authenticated = false;
        if let Some(ref mut enc) = self.encrypted {
            authenticated = enc.state.authenticated();
            match role {
                Role::Client => enc.client_compression = output.clone(),
                Role::Server => enc.server_compression = output.clone(),
            }
        }
        self.packet_writer
            .start_compression(&output.started(authenticated));
    }

    /// Answers the packet being processed with `SSH_MSG_UNIMPLEMENTED`
    /// (RFC 4253, section 11.4), as OpenSSH answers a message it has no
    /// handler for.
    ///
    /// The answer is a transport layer message: like the key exchange
    /// messages, it is written to the packet writer at once, during a key
    /// exchange too, as OpenSSH sends it. It never waits in `write`, the
    /// connection layer buffer, which is held from KEXINIT to NEWKEYS.
    pub(crate) fn unimplemented(&mut self) -> Result<(), crate::Error> {
        let seqn = self.received_seqn;
        debug!("unimplemented message, seqn {seqn}");
        self.write_now = true;
        self.packet_writer.write_packet(|w| {
            msg::UNIMPLEMENTED.encode(w)?;
            seqn.encode(w)?;
            Ok(())
        })
    }

    /// Send a disconnect message.
    pub fn disconnect(
        &mut self,
        reason: Disconnect,
        description: impl AsRef<[u8]>,
        language_tag: &str,
    ) -> Result<(), crate::Error> {
        let payload = |buf: &mut Vec<u8>| -> Result<(), crate::Error> {
            msg::DISCONNECT.encode(buf)?;
            (reason as u32).encode(buf)?;
            description.as_ref().encode(buf)?;
            language_tag.encode(buf)?;
            Ok(())
        };
        if !self.disconnected {
            self.disconnected = true;
            match self.encrypted {
                Some(ref mut enc) if !self.output_held => {
                    push_packet!(enc.write, payload(&mut enc.write))?;
                }
                // A transport layer message: during a key exchange it goes
                // out at once, sealed with the key in use, and what is held
                // never does. Before the first keys the packet is framed
                // and padded here; written to the output as it is, it would
                // lack its padding length.
                _ => {
                    self.packet_writer.packet(payload)?;
                }
            }
        }
        Ok(())
    }

    /// Send a debug message.
    pub fn debug(
        &mut self,
        always_display: bool,
        message: &str,
        language_tag: &str,
    ) -> Result<(), crate::Error> {
        self.write_now = true;
        let payload = |buf: &mut Vec<u8>| -> Result<(), crate::Error> {
            msg::DEBUG.encode(buf)?;
            (always_display as u8).encode(buf)?;
            message.encode(buf)?;
            language_tag.encode(buf)?;
            Ok(())
        };
        if let Some(ref mut enc) = self.encrypted {
            push_packet!(enc.write, payload(&mut enc.write))
        } else {
            // Framed by the packet writer, as `disconnect` is.
            self.packet_writer.packet(payload).map(|_| ())
        }
    }

}

/// What becomes of channel data a peer sent (`Encrypted::take_input_openssh`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputUse {
    Deliver,
    Drop,
    Refuse,
}

/// The side of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Client,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    Server,
}

/// A read-paced receive window is refilled once this fraction of it is free
const READ_REFILL_STEP: u32 = 16;

/// The outcome of [`Encrypted::data_received`] for incoming channel data
pub(crate) enum DataReceived {
    /// The peer had no window for the data. It must not be passed on
    Dropped,
    Accepted,
    /// The data was accepted and the window was refilled
    WindowAdjusted,
}

impl Encrypted {
    pub fn byte(&mut self, channel: ChannelId, msg: u8) -> Result<(), crate::Error> {
        if let Some(channel) = self.channels.get(&channel)
            && !channel.local_close_sent
        {
            push_packet!(self.write, {
                self.write.push(msg);
                channel.recipient_channel.encode(&mut self.write)?;
            });
        }
        Ok(())
    }

    /// Take the peer's confirmation of a channel we opened, and send the end
    /// of file and the close asked for before it. Returns false if there is
    /// no such channel.
    pub(crate) fn confirm_channel(
        &mut self,
        channel: ChannelId,
        confirmation: &crate::parsing::ChannelOpenConfirmation,
    ) -> Result<bool, crate::Error> {
        let Some(ch) = self.channels.get_mut(&channel) else {
            return Ok(false);
        };
        ch.confirm(confirmation);
        let (eof, close) = ch.take_pending_controls();
        if eof {
            self.eof(channel)?;
        }
        if close {
            self.close(channel)?;
        }
        Ok(true)
    }

    pub fn eof(&mut self, channel: ChannelId) -> Result<(), crate::Error> {
        if let Some(ch) = self.channels.get_mut(&channel) {
            if ch.local_close_sent || ch.pending_close || ch.peer_close_received {
                return Ok(());
            }
            if ch.end_output() {
                return Ok(());
            }
            // Before the peer confirmed the channel we do not know its number.
            if !ch.pending_data.is_empty() || !ch.confirmed {
                ch.pending_eof = true;
                return Ok(());
            }
        }
        self.byte(channel, msg::CHANNEL_EOF)
    }

    /// Initiate a local channel close.
    ///
    /// Per RFC 4254 §5.3, the channel remains registered after sending our
    /// `SSH_MSG_CHANNEL_CLOSE` until the peer's `SSH_MSG_CHANNEL_CLOSE` arrives
    /// (handled by [`Self::close_from_peer`]), so the reply passes
    /// `is_established_channel` and the channel ID is not reused prematurely.
    pub fn close(&mut self, channel: ChannelId) -> Result<(), crate::Error> {
        if let Some(ch) = self.channels.get_mut(&channel) {
            if ch.local_close_sent {
                return Ok(());
            }
            if ch.output.is_some() || !ch.pending_data.is_empty() || !ch.confirmed {
                ch.pending_close = true;
                return Ok(());
            }
            ch.local_close_sent = true;
            let recipient_channel = ch.recipient_channel;
            let done = ch.peer_close_received;
            push_packet!(self.write, {
                self.write.push(msg::CHANNEL_CLOSE);
                recipient_channel.encode(&mut self.write)?;
            });
            if done {
                self.channels.remove(&channel);
            }
        }
        Ok(())
    }

    /// Complete channel teardown on receiving `SSH_MSG_CHANNEL_CLOSE` from the peer.
    ///
    /// Removes the channel (dropping any unsent pending data) and replies with
    /// `SSH_MSG_CHANNEL_CLOSE` unless we have already sent one (RFC 4254 §5.3).
    pub(crate) fn close_from_peer(&mut self, channel: ChannelId) -> Result<(), crate::Error> {
        if let Some(ch) = self.channels.remove(&channel)
            && !ch.local_close_sent
        {
            push_packet!(self.write, {
                self.write.push(msg::CHANNEL_CLOSE);
                ch.recipient_channel.encode(&mut self.write)?;
            });
        }
        Ok(())
    }

    /// Take the peer's `SSH_MSG_CHANNEL_CLOSE` and leave ours to the
    /// application, as OpenSSH's sshd leaves it to the end of the channel's
    /// program: the channel keeps its number until both were exchanged. What
    /// waited to be sent is dropped, and no further data or end of file goes
    /// out. Returns false if the peer had closed the channel already.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn note_close_from_peer(
        &mut self,
        channel: ChannelId,
    ) -> Result<bool, crate::Error> {
        let Some(ch) = self.channels.get_mut(&channel) else {
            return Ok(false);
        };
        if ch.local_close_sent {
            self.channels.remove(&channel);
            return Ok(true);
        }
        if std::mem::replace(&mut ch.peer_close_received, true) {
            return Ok(false);
        }
        let eof_owed = ch.end_of_output_seen();
        ch.drop_output();
        ch.pending_data.clear();
        ch.pending_exit.clear();
        ch.pending_eof = false;
        let close = std::mem::take(&mut ch.pending_close);
        if eof_owed {
            self.byte(channel, msg::CHANNEL_EOF)?;
        }
        if close {
            self.close(channel)?;
        }
        Ok(true)
    }

    /// Make the next channel number the lowest one that is neither in use
    /// nor in `reserved`, as OpenSSH's sshd numbers its channels from 0.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn number_next_channel_lowest(
        &mut self,
        reserved: &std::collections::BTreeSet<ChannelId>,
    ) {
        let mut lowest = 0;
        while self.channels.contains_key(&ChannelId(lowest))
            || reserved.contains(&ChannelId(lowest))
        {
            lowest += 1;
        }
        self.last_channel_id = Wrapping(lowest) - Wrapping(1);
    }

    pub fn sender_window_size(&self, channel: ChannelId) -> usize {
        if let Some(channel) = self.channels.get(&channel)
            && !channel.local_close_sent
        {
            channel.sender_window_size as usize
        } else {
            0
        }
    }

    pub fn adjust_window_size(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        target: u32,
    ) -> Result<bool, crate::Error> {
        if let Some(channel) = self.channels.get_mut(&channel) {
            if channel.local_close_sent {
                return Ok(false);
            }
            trace!(
                "adjust_window_size, channel = {}, size = {},",
                channel.sender_channel, target
            );
            // Ignore extra data.
            // https://tools.ietf.org/html/rfc4254#section-5.2
            if data.len() as u32 <= channel.sender_window_size {
                channel.sender_window_size -= data.len() as u32;
            }
            if channel.sender_window_size < target / 2 {
                debug!(
                    "sender_window_size {:?}, target {:?}",
                    channel.sender_window_size, target
                );
                push_packet!(self.write, {
                    self.write.push(msg::CHANNEL_WINDOW_ADJUST);
                    channel.recipient_channel.encode(&mut self.write)?;
                    (target - channel.sender_window_size).encode(&mut self.write)?;
                });
                channel.sender_window_size = target;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Account for `len` received bytes on `channel` without refilling its
    /// receive window (see [`crate::server::Config::manual_window`]).
    pub fn consume_window(&mut self, channel: ChannelId, len: usize) {
        if let Some(channel) = self.channels.get_mut(&channel) {
            let len = u32::try_from(len).unwrap_or(u32::MAX);
            channel.sender_window_size = channel.sender_window_size.saturating_sub(len);
        }
    }

    /// Take `len` bytes of data for a program that started as OpenSSH's sshd
    /// takes them (`channel_input_data`), where the window is the
    /// application's (`server::Config::manual_window`). `window_max` is the
    /// window granted at once, of which a tenth may be exceeded.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn take_input_openssh(
        &mut self,
        channel: ChannelId,
        len: usize,
        window_max: u32,
    ) -> InputUse {
        let Some(channel) = self.channels.get_mut(&channel) else {
            return InputUse::Drop;
        };
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        if channel.peer_eof_received || channel.program == crate::Program::Ended {
            channel.sender_window_size = channel.sender_window_size.saturating_sub(len);
            return InputUse::Drop;
        }
        if len > channel.sender_maximum_packet_size {
            return InputUse::Drop;
        }
        match channel.sender_window_size.checked_sub(len) {
            Some(left) => {
                channel.sender_window_size = left;
                channel.window_exceeded = 0;
                InputUse::Deliver
            }
            None => {
                let over = len - channel.sender_window_size;
                channel.window_exceeded = channel.window_exceeded.saturating_add(over);
                channel.sender_window_size = 0;
                if channel.window_exceeded > window_max / 10 {
                    InputUse::Refuse
                } else {
                    InputUse::Deliver
                }
            }
        }
    }

    /// Note the peer's `SSH_MSG_CHANNEL_EOF`.
    pub(crate) fn note_eof_from_peer(&mut self, channel: ChannelId) {
        if let Some(channel) = self.channels.get_mut(&channel) {
            channel.peer_eof_received = true;
        }
    }

    /// Whether `eow@openssh.com` may go out on `channel`: sshd sends it while
    /// the client's input to the program is open, and after its end if the
    /// program left some of it unread (`input_left`).
    pub(crate) fn may_end_write(&self, channel: ChannelId, input_left: bool) -> bool {
        self.channels.get(&channel).is_some_and(|channel| {
            channel.confirmed
                && !channel.local_close_sent
                && !channel.pending_close
                && (input_left || !(channel.peer_close_received || channel.peer_eof_received))
        })
    }

    /// Grow `channel`'s receive window by `add` bytes with a
    /// `CHANNEL_WINDOW_ADJUST`. Does nothing for an unknown channel, one the
    /// peer has not confirmed yet, one that is closing, or an empty grant. A
    /// grant that would take the window past `u32::MAX` (RFC 4254 §5.2)
    /// grows it to `u32::MAX`.
    pub fn grant_window(&mut self, channel: ChannelId, add: u32) -> Result<(), crate::Error> {
        if add == 0 {
            return Ok(());
        }
        if let Some(channel) = self.channels.get_mut(&channel) {
            if !channel.confirmed
                // sshd grants until its close is sent.
                || (channel.pending_close && channel.output.is_none())
                || channel.local_close_sent
                || channel.peer_close_received
            {
                return Ok(());
            }
            let add = add.min(u32::MAX - channel.sender_window_size);
            if add == 0 {
                return Ok(());
            }
            push_packet!(self.write, {
                self.write.push(msg::CHANNEL_WINDOW_ADJUST);
                channel.recipient_channel.encode(&mut self.write)?;
                add.encode(&mut self.write)?;
            });
            channel.sender_window_size += add;
            if channel.program == crate::Program::NotStarted {
                channel.program = crate::Program::Started;
            }
        }
        Ok(())
    }

    /// The receive window currently open to the peer, summed over all
    /// channels but those we closed, whose data is dropped.
    pub fn receive_window_total(&self) -> u64 {
        self.channels
            .values()
            .filter(|channel| !channel.local_close_sent)
            .map(|channel| u64::from(channel.sender_window_size))
            .sum()
    }

    /// Receive window accounting for incoming channel data. `read` means that
    /// somebody reads the [`crate::Channel`]. The window is then refilled as
    /// they read and not as data arrives
    pub(crate) fn data_received(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        target: u32,
        read: bool,
    ) -> Result<DataReceived, crate::Error> {
        if !read {
            return Ok(if self.adjust_window_size(channel, data, target)? {
                DataReceived::WindowAdjusted
            } else {
                DataReceived::Accepted
            });
        }
        if !self.data_queued(channel, data.len()) {
            debug!(
                "channel {channel:?}: dropping {} bytes of data beyond the receive window",
                data.len()
            );
            return Ok(DataReceived::Dropped);
        }
        Ok(DataReceived::Accepted)
    }

    /// Receive window accounting for data queued to a [`crate::Channel`]
    /// that is being read. [`Self::data_read`] returns the window.
    /// `false` means that the peer had no window for the data and it must be
    /// dropped. Only the window bounds how much data gets queued.
    /// https://tools.ietf.org/html/rfc4254#section-5.2
    #[must_use]
    fn data_queued(&mut self, channel: ChannelId, len: usize) -> bool {
        let Some(channel) = self.channels.get_mut(&channel) else {
            return false;
        };
        if len as u64 > u64::from(channel.sender_window_size) {
            return false;
        }
        channel.sender_window_size -= len as u32;
        channel.unread = channel.unread.saturating_add(len as u32);
        true
    }

    /// `Some(bytes)` of queued channel data were read. `None` means that nobody
    /// reads the channel any more. Refills the window up to `target - unread`.
    /// Queued data counts against the target. Waiting for half of the target
    /// like [`Self::adjust_window_size`] would leave the peer with no window
    /// while the reader catches up. The refill steps are smaller
    pub(crate) fn data_read(
        &mut self,
        channel: ChannelId,
        bytes: Option<u32>,
        target: u32,
    ) -> Result<bool, crate::Error> {
        // No message may follow our close.
        if let Some(channel) = self.channels.get_mut(&channel)
            && !channel.local_close_sent
        {
            channel.unread = bytes.map_or(0, |bytes| channel.unread.saturating_sub(bytes));
            let held = channel.sender_window_size.saturating_add(channel.unread);
            if target.saturating_sub(held) > (target / READ_REFILL_STEP).max(1) {
                push_packet!(self.write, {
                    self.write.push(msg::CHANNEL_WINDOW_ADJUST);
                    channel.recipient_channel.encode(&mut self.write)?;
                    (target - held).encode(&mut self.write)?;
                });
                channel.sender_window_size += target - held;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn flush_channel(
        write: &mut Vec<u8>,
        channel: &mut ChannelParams,
        limit: usize,
    ) -> Result<ChannelFlushResult, crate::Error> {
        let mut pending_size = 0;
        while let Some((buf, a, from)) = channel.pending_data.pop_front() {
            let size = Self::data_noqueue(write, channel, &buf, a, from, limit)?;
            pending_size += size;
            if from + size < buf.len() {
                channel.pending_data.push_front((buf, a, from + size));
                return Ok(ChannelFlushResult::Incomplete {
                    wrote: pending_size,
                });
            }
        }
        Ok(ChannelFlushResult::complete(pending_size, channel))
    }

    fn flush_channel_with_writer(
        writer: &mut PacketWriter,
        channel: &mut ChannelParams,
        is_rekeying: bool,
        limit: usize,
    ) -> Result<ChannelFlushResult, crate::Error> {
        // RFC 4253 s7.1 allows only transport-layer messages between KEXINIT
        // and NEWKEYS: the data stays in the channel until the kex completes.
        if is_rekeying && !channel.pending_data.is_empty() {
            return Ok(ChannelFlushResult::Incomplete { wrote: 0 });
        }
        let mut pending_size = 0;
        while let Some((buf, a, from)) = channel.pending_data.pop_front() {
            let size = Self::data_noqueue_direct(writer, channel, &buf, a, from, limit)?;
            pending_size += size;
            if from + size < buf.len() {
                channel.pending_data.push_front((buf, a, from + size));
                return Ok(ChannelFlushResult::Incomplete {
                    wrote: pending_size,
                });
            }
        }
        Ok(ChannelFlushResult::complete(pending_size, channel))
    }

    fn handle_flushed_channel(
        &mut self,
        channel: ChannelId,
        flush_result: ChannelFlushResult,
    ) -> Result<(), crate::Error> {
        if let ChannelFlushResult::Complete {
            wrote: _,
            pending_eof,
            pending_close,
        } = flush_result
        {
            let exit = self
                .channels
                .get_mut(&channel)
                .map(|channel| std::mem::take(&mut channel.pending_exit))
                .unwrap_or_default();
            for message in exit {
                push_packet!(self.write, self.write.extend_from_slice(&message));
            }
            if pending_eof {
                self.eof(channel)?;
            }
            if pending_close {
                self.close(channel)?;
            }
        }
        Ok(())
    }

    /// Send the `exit-status` or `exit-signal` request `message` behind the
    /// data that still waits on `channel`.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn exit_behind_data(&mut self, channel: ChannelId, message: Vec<u8>) {
        match self.channels.get_mut(&channel) {
            Some(channel) if !channel.pending_data.is_empty() => channel.pending_exit.push(message),
            _ => push_packet!(self.write, self.write.extend_from_slice(&message)),
        }
    }

    #[allow(dead_code)]
    pub fn flush_pending(&mut self, channel: ChannelId) -> Result<usize, crate::Error> {
        let flush_result = match self.channels.get_mut(&channel) {
            Some(ch) => Self::flush_channel(&mut self.write, ch, self.output_limit)?,
            None => return Ok(0),
        };
        let wrote = flush_result.wrote();
        self.handle_flushed_channel(channel, flush_result)?;
        Ok(wrote)
    }

    pub fn flush_pending_with_writer(
        &mut self,
        writer: &mut PacketWriter,
        channel: ChannelId,
        is_rekeying: bool,
    ) -> Result<usize, crate::Error> {
        if !is_rekeying {
            self.seal_waiting(writer)?;
        }
        let flush_result = match self.channels.get_mut(&channel) {
            Some(ch) => Self::flush_channel_with_writer(
                writer,
                ch,
                is_rekeying,
                self.output_limit,
            )?,
            None => return Ok(0),
        };
        let wrote = flush_result.wrote();
        self.handle_flushed_channel(channel, flush_result)?;
        Ok(wrote)
    }

    #[allow(dead_code)]
    pub fn flush_all_pending(&mut self) -> Result<(), crate::Error> {
        let channel_ids: Vec<ChannelId> = self.channels.keys().copied().collect();
        for channel_id in channel_ids {
            self.flush_pending(channel_id)?;
        }
        Ok(())
    }

    pub fn flush_all_pending_with_writer(
        &mut self,
        writer: &mut PacketWriter,
        is_rekeying: bool,
    ) -> Result<(), crate::Error> {
        let channel_ids: Vec<ChannelId> = self.channels.keys().copied().collect();
        for channel_id in channel_ids {
            self.flush_pending_with_writer(writer, channel_id, is_rekeying)?;
        }
        Ok(())
    }

    pub fn has_pending_data(&self, channel: ChannelId) -> bool {
        if let Some(channel) = self.channels.get(&channel) {
            channel.has_pending_data()
        } else {
            false
        }
    }

    pub(crate) fn has_any_pending_data(&self) -> bool {
        self.channels
            .values()
            .any(crate::ChannelParams::has_pending_data)
    }

    fn has_sendable_data(&self) -> bool {
        self.channels.values().any(|channel| {
            channel.has_sendable_output() || channel.pending_data.front().is_some_and(|(buf, _, from)| {
                *from >= buf.len()
                    || (channel.recipient_window_size > 0
                        && channel.recipient_maximum_packet_size > 0)
            })
        })
    }

    /// Push the largest amount of `&buf0[from..]` that can fit into
    /// the window, dividing it into packets if it is too large, and
    /// return the length that was written. Once `write` holds `limit`
    /// bytes, the packet written is the last.
    fn data_noqueue(
        write: &mut Vec<u8>,
        channel: &mut ChannelParams,
        buf0: &[u8],
        a: Option<u32>,
        from: usize,
        limit: usize,
    ) -> Result<usize, crate::Error> {
        if from >= buf0.len() {
            return Ok(0);
        }
        let window_end = from.saturating_add(channel.recipient_window_size as usize);
        let end = std::cmp::min(buf0.len(), window_end);
        #[allow(clippy::indexing_slicing)] // length checked
        let mut buf = &buf0[from..end];
        let buf_len = buf.len();
        let max_packet_size = channel.recipient_maximum_packet_size as usize;
        if max_packet_size == 0 {
            return Err(crate::Error::Inconsistent);
        }
        let packet_count = buf_len.div_ceil(max_packet_size);
        let packet_overhead = match a {
            None => 4 + 1 + 4 + 4,
            Some(_) => 4 + 1 + 4 + 4 + 4,
        };
        write.reserve(
            buf_len
                .saturating_add(packet_count.saturating_mul(packet_overhead))
                .min(
                    limit
                        .saturating_add(max_packet_size)
                        .saturating_add(packet_overhead),
                ),
        );

        while !buf.is_empty() {
            // Compute the length we're allowed to send.
            let off = std::cmp::min(buf.len(), max_packet_size);
            match a {
                None => push_packet!(write, {
                    write.push(msg::CHANNEL_DATA);
                    channel.recipient_channel.encode(write)?;
                    #[allow(clippy::indexing_slicing)] // length checked
                    buf[..off].encode(write)?;
                }),
                Some(ext) => push_packet!(write, {
                    write.push(msg::CHANNEL_EXTENDED_DATA);
                    channel.recipient_channel.encode(write)?;
                    ext.encode(write)?;
                    #[allow(clippy::indexing_slicing)] // length checked
                    buf[..off].encode(write)?;
                }),
            }
            trace!(
                "buffer: {:?} {:?}",
                write.len(),
                channel.recipient_window_size
            );
            channel.recipient_window_size -= off as u32;
            #[allow(clippy::indexing_slicing)] // length checked
            {
                buf = &buf[off..]
            }
            if write.len() >= limit {
                break;
            }
        }
        trace!("buf.len() = {:?}, buf_len = {:?}", buf.len(), buf_len);
        Ok(buf_len - buf.len())
    }

    /// As [`Self::data_noqueue`], sealing each packet into `writer` at once.
    /// Nothing is written while `writer` holds `limit` bytes or more, so it
    /// never holds more than that and one packet.
    fn data_noqueue_direct(
        writer: &mut PacketWriter,
        channel: &mut ChannelParams,
        buf0: &Bytes,
        a: Option<u32>,
        from: usize,
        limit: usize,
    ) -> Result<usize, crate::Error> {
        if from >= buf0.len() {
            return Ok(0);
        }
        let buf0 = buf0.as_ref();
        let window_end = from.saturating_add(channel.recipient_window_size as usize);
        let end = std::cmp::min(buf0.len(), window_end);
        #[allow(clippy::indexing_slicing)] // length checked
        let mut buf = &buf0[from..end];
        let buf_len = buf.len();
        let max_packet_size = channel.recipient_maximum_packet_size as usize;
        if max_packet_size == 0 {
            return Err(crate::Error::Inconsistent);
        }
        let packet_count = buf_len.div_ceil(max_packet_size);
        let channel_payload_overhead = match a {
            None => 1 + 4 + 4,
            Some(_) => 1 + 4 + 4 + 4,
        };
        // Reserve for what the limit lets out, not for the whole window.
        let room = limit.saturating_sub(writer.buffered());
        if room == 0 {
            return Ok(0);
        }
        writer.reserve_cleartext_packet_output(
            channel_payload_overhead + max_packet_size.min(buf_len),
            packet_count,
            room,
        );

        while !buf.is_empty() && writer.buffered() < limit {
            let off = std::cmp::min(buf.len(), max_packet_size);
            match a {
                None => writer.write_packet(|packet| {
                    packet.push(msg::CHANNEL_DATA);
                    channel.recipient_channel.encode(packet)?;
                    #[allow(clippy::indexing_slicing)] // length checked
                    buf[..off].encode(packet)?;
                    Ok(())
                })?,
                Some(ext) => writer.write_packet(|packet| {
                    packet.push(msg::CHANNEL_EXTENDED_DATA);
                    channel.recipient_channel.encode(packet)?;
                    ext.encode(packet)?;
                    #[allow(clippy::indexing_slicing)] // length checked
                    buf[..off].encode(packet)?;
                    Ok(())
                })?,
            }
            channel.recipient_window_size -= off as u32;
            #[allow(clippy::indexing_slicing)] // length checked
            {
                buf = &buf[off..]
            }
        }
        Ok(buf_len - buf.len())
    }

    #[allow(dead_code)]
    pub fn data(
        &mut self,
        channel: ChannelId,
        buf0: impl Into<Bytes>,
        is_rekeying: bool,
    ) -> Result<(), crate::Error> {
        self.queue_data(None, channel, None, buf0.into(), is_rekeying)
    }

    pub fn data_with_writer(
        &mut self,
        writer: &mut PacketWriter,
        channel: ChannelId,
        buf0: impl Into<Bytes>,
        is_rekeying: bool,
    ) -> Result<(), crate::Error> {
        self.queue_data(Some(writer), channel, None, buf0.into(), is_rekeying)
    }

    #[allow(dead_code)]
    pub fn extended_data(
        &mut self,
        channel: ChannelId,
        ext: u32,
        buf0: impl Into<Bytes>,
        is_rekeying: bool,
    ) -> Result<(), crate::Error> {
        self.queue_data(None, channel, Some(ext), buf0.into(), is_rekeying)
    }

    pub fn extended_data_with_writer(
        &mut self,
        writer: &mut PacketWriter,
        channel: ChannelId,
        ext: u32,
        buf0: impl Into<Bytes>,
        is_rekeying: bool,
    ) -> Result<(), crate::Error> {
        self.queue_data(Some(writer), channel, Some(ext), buf0.into(), is_rekeying)
    }

    /// Send what the window and `output_limit` let out of `buf0`, sealed
    /// into `writer` or, without one, staged in `write`. The rest waits in
    /// the channel, as all of it does behind data that waits already and
    /// during a key exchange.
    fn queue_data(
        &mut self,
        writer: Option<&mut PacketWriter>,
        id: ChannelId,
        ext: Option<u32>,
        buf0: Bytes,
        is_rekeying: bool,
    ) -> Result<(), crate::Error> {
        let Some(channel) = self.channels.get_mut(&id) else {
            debug!("{id:?} not saved for this session");
            return Ok(());
        };
        assert!(channel.confirmed);
        if channel.local_close_sent || channel.pending_close || channel.peer_close_received {
            return Ok(());
        }
        if channel.output.is_some() {
            self.push_output(id, ext, buf0, None);
            return Ok(());
        }
        if !channel.pending_data.is_empty() || is_rekeying {
            channel.pending_data.push_back((buf0, ext, 0));
            return Ok(());
        }
        let limit = self.output_limit;
        let sent = match writer {
            Some(writer) => {
                // What waits in `write` goes first.
                self.seal_waiting(writer)?;
                let Some(channel) = self.channels.get_mut(&id) else {
                    return Ok(());
                };
                Self::data_noqueue_direct(writer, channel, &buf0, ext, 0, limit)?
            }
            None => Self::data_noqueue(&mut self.write, channel, &buf0, ext, 0, limit)?,
        };
        if sent < buf0.len()
            && let Some(channel) = self.channels.get_mut(&id)
        {
            channel.pending_data.push_back((buf0, ext, sent));
        }
        Ok(())
    }

    /// The most bytes the messages waiting in `write` take up once sealed.
    fn waiting_sealed(&self) -> usize {
        let mut waiting = self.write.get(self.write_cursor..).unwrap_or_default();
        let mut sealed = 0usize;
        while let Some((len, rest)) = waiting.split_first_chunk() {
            let len = u32::from_be_bytes(*len) as usize;
            sealed = sealed.saturating_add(sealed_at_most(len));
            waiting = rest.get(len..).unwrap_or_default();
        }
        sealed
    }

    /// Seal the messages waiting in `write`, which must not happen during a
    /// key exchange: `write` holds connection layer messages.
    pub(crate) fn seal_waiting(&mut self, writer: &mut PacketWriter) -> Result<(), crate::Error> {
        if self.write_cursor < self.write.len() {
            writer.grow(self.waiting_sealed());
        }
        while self.write_cursor < self.write.len() {
            // Read a single packet, encrypt and send it.
            #[allow(clippy::indexing_slicing)] // length checked
            let len = BigEndian::read_u32(&self.write[self.write_cursor..]) as usize;
            #[allow(clippy::indexing_slicing)]
            let to_write = &self.write[(self.write_cursor + 4)..(self.write_cursor + 4 + len)];
            trace!(
                "session_write_encrypted, msg type {:?}, len {}",
                to_write.first(),
                to_write.len()
            );

            writer.packet_raw(to_write)?;
            self.write_cursor += 4 + len
        }
        self.write_cursor = 0;
        crate::sshbuffer::empty(&mut self.write);
        Ok(())
    }

    pub fn flush(
        &mut self,
        limits: &Limits,
        writer: &mut PacketWriter,
        is_rekeying: bool,
    ) -> Result<bool, crate::Error> {
        if is_rekeying {
            // Only transport-layer messages may go out between KEXINIT and
            // NEWKEYS (RFC 4253 s7.1); `write` holds connection-layer ones.
            // The post-kex flush drains them.
            if self.waiting_sealed() > MAX_HELD_REPLIES {
                return Err(crate::Error::Pending);
            }
            return Ok(false);
        }

        // If there are pending packets (and we've not started to rekey), flush them.
        self.seal_waiting(writer)?;

        if self.kex.skip_exchange() {
            return Ok(false);
        }

        let now = russh_util::time::Instant::now();
        let dur = now.duration_since(self.last_rekey);
        Ok(replace(&mut self.rekey_wanted, false)
            || writer.buffer().bytes >= limits.rekey_write_limit
            || dur >= limits.rekey_time_limit)
    }

    /// Delay until an automatic rekey is due: zero when the write limit is
    /// already exceeded, otherwise what is left of the time limit.
    pub(crate) fn rekey_time_remaining(
        &self,
        limits: &Limits,
        writer: &PacketWriter,
    ) -> Option<Duration> {
        if self.kex.skip_exchange() {
            return None;
        }
        if writer.bytes_written() >= limits.rekey_write_limit {
            return Some(Duration::ZERO);
        }
        let elapsed = russh_util::time::Instant::now().duration_since(self.last_rekey);
        Some(limits.rekey_time_limit.saturating_sub(elapsed))
    }

    pub fn new_channel_id(&mut self) -> ChannelId {
        self.last_channel_id += Wrapping(1);
        while self
            .channels
            .contains_key(&ChannelId(self.last_channel_id.0))
        {
            self.last_channel_id += Wrapping(1)
        }
        ChannelId(self.last_channel_id.0)
    }
    pub fn new_channel(&mut self, window_size: u32, maxpacket: u32) -> ChannelId {
        loop {
            self.last_channel_id += Wrapping(1);
            if let std::collections::hash_map::Entry::Vacant(vacant_entry) =
                self.channels.entry(ChannelId(self.last_channel_id.0))
            {
                vacant_entry.insert(ChannelParams {
                    recipient_channel: 0,
                    sender_channel: ChannelId(self.last_channel_id.0),
                    sender_window_size: window_size,
                    unread: 0,
                    recipient_window_size: 0,
                    sender_maximum_packet_size: maxpacket,
                    recipient_maximum_packet_size: 0,
                    confirmed: false,
                    wants_reply: false,
                    session: false,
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
                });
                return ChannelId(self.last_channel_id.0);
            }
        }
    }
}

#[derive(Debug)]
pub enum EncryptedState {
    WaitingAuthServiceRequest { sent: bool, accepted: bool },
    WaitingAuthRequest(auth::AuthRequest),
    InitCompression,
    Authenticated,
}

impl EncryptedState {
    fn authenticated(&self) -> bool {
        matches!(
            self,
            EncryptedState::InitCompression | EncryptedState::Authenticated
        )
    }
}

#[derive(Debug, Default, Clone)]
pub struct Exchange {
    // All Exchange fields are public protocol values (identifiers,
    // kex init payloads, ephemeral public keys) visible on the wire.
    // They carry no secret material and do not require mlock.
    pub client_id: Vec<u8>,
    pub server_id: Vec<u8>,
    pub client_kex_init: Bytes,
    pub server_kex_init: Bytes,
    pub client_ephemeral: Vec<u8>,
    pub server_ephemeral: Vec<u8>,
    pub gex: Option<(GexParams, DhGroup)>,
    /// The host key or certificate a server sent.
    pub server_host_key: Bytes,
}

impl Exchange {
    pub fn new(client_id: &[u8], server_id: &[u8]) -> Self {
        Exchange {
            client_id: client_id.into(),
            server_id: server_id.into(),
            ..Default::default()
        }
    }
}

#[derive(Debug)]
pub(crate) struct NewKeys {
    pub exchange: Exchange,
    pub names: negotiation::Names,
    pub kex: KexAlgorithm,
    pub key: usize,
    /// The key of what the peer sends behind its NEWKEYS. The one for our
    /// own is in use since ours ([`PacketWriter::switch_keys`]).
    pub opening_key: Box<dyn OpeningKey + Send>,
    pub session_id: CryptoVec,
}

#[derive(Debug)]
pub(crate) enum GlobalRequestResponse {
    /// request was for Keepalive, ignore result
    Keepalive,
    /// request was for Keepalive but with notification of the result
    Ping(oneshot::Sender<()>),
    /// request was for NoMoreSessions, disallow additional sessions
    NoMoreSessions,
    /// request was for TcpIpForward, sends Some(port) for success or None for failure
    TcpIpForward(oneshot::Sender<Option<u32>>),
    /// request was for CancelTcpIpForward, sends true for success or false for failure
    CancelTcpIpForward(oneshot::Sender<bool>),
    /// request was for StreamLocalForward, sends true for success or false for failure
    StreamLocalForward(oneshot::Sender<bool>),
    CancelStreamLocalForward(oneshot::Sender<bool>),
    /// OpenSSH host-key ownership proof
    HostKeysProve {
        return_channel: oneshot::Sender<Result<(), crate::Error>>,
        keys: Vec<crate::keys::PublicKey>,
    },
    /// request had a custom name; sends `Some` with the response-specific
    /// payload on success or `None` on failure
    Other(oneshot::Sender<Option<CryptoVec>>),
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::num::Wrapping;

    use byteorder::{BigEndian, ByteOrder};
    use bytes::Bytes;

    use super::{Encrypted, EncryptedState, Exchange};
    use crate::compression::{Compression, Decompress};
    use crate::kex::{KEXES, NONE};
    use crate::sshbuffer::PacketWriter;
    use crate::{ChannelId, ChannelParams, CryptoVec, Limits, mac, msg};

    fn test_encrypted() -> Encrypted {
        Encrypted {
            state: EncryptedState::Authenticated,
            exchange: Some(Exchange::default()),
            kex: KEXES.get(&NONE).unwrap().make(),
            key: 0,
            host_key_algorithm: ssh_key::Algorithm::Ed25519,
            client_mac: mac::NONE,
            server_mac: mac::NONE,
            session_id: CryptoVec::new(),
            channels: HashMap::new(),
            last_channel_id: Wrapping(0),
            write: Vec::new(),
            write_cursor: 0,
            last_rekey: russh_util::time::Instant::now(),
            server_compression: Compression::None,
            client_compression: Compression::None,
            decompress: Decompress::None,
            rekey_wanted: false,
            received_extensions: Vec::new(),
            extension_info_awaiters: HashMap::new(),
            output_limit: usize::MAX,
            next_turn: ChannelId(0),
        }
    }

    fn test_channel(
        sender_channel: ChannelId,
        recipient_channel: u32,
        pending_eof: bool,
        pending_close: bool,
    ) -> ChannelParams {
        ChannelParams {
            recipient_channel,
            sender_channel,
            recipient_window_size: 1024,
            sender_window_size: 1024,
            unread: 0,
            recipient_maximum_packet_size: 1024,
            sender_maximum_packet_size: 1024,
            confirmed: true,
            wants_reply: false,
            session: false,
            pending_data: VecDeque::from([(Bytes::from_static(b"hello"), None, 0)]),
            pending_eof,
            pending_close,
            pending_exit: Vec::new(),
            local_close_sent: false,
            peer_close_received: false,
            program: crate::Program::Unknown,
            window_exceeded: 0,
            peer_eof_received: false,
            output: None,
        }
    }

    fn packet_types(buf: &[u8]) -> Vec<u8> {
        let mut packet_types = Vec::new();
        let mut cursor = 0;

        while cursor < buf.len() {
            let packet_len = BigEndian::read_u32(&buf[cursor..cursor + 4]) as usize;
            packet_types.push(buf[cursor + 4]);
            cursor += 4 + packet_len;
        }

        packet_types
    }

    fn clear_packet_types(buf: &[u8]) -> Vec<u8> {
        let mut packet_types = Vec::new();
        let mut cursor = 0;

        while cursor < buf.len() {
            let packet_len = BigEndian::read_u32(&buf[cursor..cursor + 4]) as usize;
            packet_types.push(buf[cursor + 5]);
            cursor += 4 + packet_len;
        }

        packet_types
    }

    fn test_ready_channel(sender_channel: ChannelId, recipient_channel: u32) -> ChannelParams {
        let mut channel = test_channel(sender_channel, recipient_channel, false, false);
        channel.pending_data.clear();
        channel
    }

    fn test_channel_windowed(
        sender_channel: ChannelId,
        recipient_channel: u32,
        window_size: u32,
        pending_eof: bool,
        pending_close: bool,
    ) -> ChannelParams {
        ChannelParams {
            recipient_channel,
            sender_channel,
            recipient_window_size: window_size,
            sender_window_size: 1024,
            unread: 0,
            recipient_maximum_packet_size: 1024,
            sender_maximum_packet_size: 1024,
            confirmed: true,
            wants_reply: false,
            session: false,
            pending_data: VecDeque::from([(Bytes::from_static(b"hello"), None, 0)]),
            pending_eof,
            pending_close,
            pending_exit: Vec::new(),
            local_close_sent: false,
            peer_close_received: false,
            program: crate::Program::Unknown,
            window_exceeded: 0,
            peer_eof_received: false,
            output: None,
        }
    }

    // read-paced receive window

    #[test]
    fn receive_window_returns_as_queued_data_is_read() {
        let id = ChannelId(10);
        let mut enc = test_encrypted();
        enc.channels.insert(id, test_ready_channel(id, 42));
        let window = |enc: &Encrypted| {
            let channel = &enc.channels[&id];
            (channel.sender_window_size, channel.unread)
        };

        // Queued data takes the window and gives nothing back
        assert!(enc.data_queued(id, 1024));
        assert_eq!(window(&enc), (0, 1024));
        assert!(enc.write.is_empty());

        // The peer has no window left for more
        assert!(!enc.data_queued(id, 1));
        assert_eq!(window(&enc), (0, 1024));

        // Too little has been read to be worth an adjust
        assert!(!enc.data_read(id, Some(64), 1024).unwrap());
        assert_eq!(window(&enc), (0, 960));
        assert!(enc.data_read(id, Some(1), 1024).unwrap());
        assert_eq!(window(&enc), (65, 959));
        assert_eq!(packet_types(&enc.write), vec![msg::CHANNEL_WINDOW_ADJUST]);

        // A stale or duplicate report can not grant more than the target
        assert!(enc.data_read(id, Some(u32::MAX), 1024).unwrap());
        assert_eq!(window(&enc), (1024, 0));

        // The reader is gone: everything still queued counts as read
        assert!(enc.data_queued(id, 513));
        assert!(enc.data_read(id, None, 1024).unwrap());
        assert_eq!(window(&enc), (1024, 0));

        // Closed channels are ignored
        assert!(!enc.data_read(ChannelId(11), Some(1), 1024).unwrap());

        // Nothing follows our close, also while the peer's is not there yet
        assert!(enc.data_queued(id, 1024));
        enc.channels.get_mut(&id).unwrap().local_close_sent = true;
        let written = enc.write.len();
        assert!(!enc.data_read(id, None, 1024).unwrap());
        assert_eq!(enc.write.len(), written);
    }

    // flush_pending (single-channel path)

    #[test]
    fn flush_pending_replays_deferred_eof_once() {
        let channel_id = ChannelId(10);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 42, true, false));

        encrypted.flush_pending(channel_id).unwrap();
        assert_eq!(
            packet_types(&encrypted.write),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF]
        );
        assert!(!encrypted.channels[&channel_id].pending_eof);

        // Second flush must not re-emit EOF.
        encrypted.flush_pending(channel_id).unwrap();
        assert_eq!(
            packet_types(&encrypted.write),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF]
        );
    }

    #[test]
    fn flush_pending_replays_deferred_close_and_awaits_peer_close() {
        let channel_id = ChannelId(11);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 43, true, true));

        encrypted.flush_pending(channel_id).unwrap();
        assert_eq!(
            packet_types(&encrypted.write),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF, msg::CHANNEL_CLOSE]
        );
        assert!(encrypted.channels[&channel_id].local_close_sent);

        encrypted.close_from_peer(channel_id).unwrap();
        assert!(!encrypted.channels.contains_key(&channel_id));
        assert_eq!(
            packet_types(&encrypted.write),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF, msg::CHANNEL_CLOSE]
        );
    }

    #[test]
    fn flush_pending_no_controls_when_incomplete() {
        // Window smaller than data: flush is incomplete, EOF/CLOSE must not be sent.
        let channel_id = ChannelId(12);
        let mut encrypted = test_encrypted();
        encrypted.channels.insert(
            channel_id,
            test_channel_windowed(channel_id, 44, 3, true, true),
        );

        encrypted.flush_pending(channel_id).unwrap();
        // Only partial data fits; no EOF or CLOSE yet.
        assert_eq!(packet_types(&encrypted.write), vec![msg::CHANNEL_DATA]);
        assert!(encrypted.channels.contains_key(&channel_id));
        assert!(encrypted.channels[&channel_id].pending_eof);
        assert!(encrypted.channels[&channel_id].pending_close);
    }

    // flush_all_pending (multi-channel path)

    #[test]
    fn flush_all_pending_replays_deferred_eof_once() {
        let channel_id = ChannelId(1);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 42, true, false));

        encrypted.flush_all_pending().unwrap();
        assert_eq!(
            packet_types(&encrypted.write),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF]
        );
        assert!(!encrypted.channels[&channel_id].pending_eof);

        encrypted.flush_all_pending().unwrap();
        assert_eq!(
            packet_types(&encrypted.write),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF]
        );
    }

    #[test]
    fn flush_all_pending_replays_deferred_close_and_awaits_peer_close() {
        let channel_id = ChannelId(2);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 43, true, true));

        encrypted.flush_all_pending().unwrap();
        assert_eq!(
            packet_types(&encrypted.write),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF, msg::CHANNEL_CLOSE]
        );
        assert!(encrypted.channels[&channel_id].local_close_sent);

        encrypted.close_from_peer(channel_id).unwrap();
        assert!(!encrypted.channels.contains_key(&channel_id));
        assert_eq!(
            packet_types(&encrypted.write),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF, msg::CHANNEL_CLOSE]
        );
    }

    #[test]
    fn flush_all_pending_replays_deferred_controls_across_channels() {
        let channel_a = ChannelId(3);
        let channel_b = ChannelId(4);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_a, test_channel(channel_a, 44, true, false));
        encrypted
            .channels
            .insert(channel_b, test_channel(channel_b, 45, false, true));

        encrypted.flush_all_pending().unwrap();

        let packets = packet_types(&encrypted.write);
        assert_eq!(
            packets
                .iter()
                .filter(|&&msg_type| msg_type == msg::CHANNEL_DATA)
                .count(),
            2
        );
        assert_eq!(
            packets
                .iter()
                .filter(|&&msg_type| msg_type == msg::CHANNEL_EOF)
                .count(),
            1
        );
        assert_eq!(
            packets
                .iter()
                .filter(|&&msg_type| msg_type == msg::CHANNEL_CLOSE)
                .count(),
            1
        );
        assert!(encrypted.channels.contains_key(&channel_a));
        assert!(!encrypted.channels[&channel_a].local_close_sent);
        assert!(encrypted.channels[&channel_b].local_close_sent);

        encrypted.close_from_peer(channel_b).unwrap();
        assert!(!encrypted.channels.contains_key(&channel_b));
        assert_eq!(
            packet_types(&encrypted.write)
                .iter()
                .filter(|&&msg_type| msg_type == msg::CHANNEL_CLOSE)
                .count(),
            1
        );
    }

    #[test]
    fn local_close_is_idempotent_and_suppresses_further_outgoing_packets() {
        let channel_id = ChannelId(30);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_ready_channel(channel_id, 77));

        encrypted.close(channel_id).unwrap();
        assert!(encrypted.channels[&channel_id].local_close_sent);
        assert_eq!(packet_types(&encrypted.write), vec![msg::CHANNEL_CLOSE]);

        // Repeated close and subsequent outgoing channel traffic must be no-ops.
        encrypted.close(channel_id).unwrap();
        encrypted.eof(channel_id).unwrap();
        encrypted.byte(channel_id, msg::CHANNEL_EOF).unwrap();
        encrypted
            .data(channel_id, Bytes::from_static(b"after close"), false)
            .unwrap();
        encrypted
            .extended_data(channel_id, 1, Bytes::from_static(b"ext after close"), false)
            .unwrap();
        let mut writer = PacketWriter::clear();
        encrypted
            .data_with_writer(
                &mut writer,
                channel_id,
                Bytes::from_static(b"direct after close"),
                false,
            )
            .unwrap();
        encrypted
            .extended_data_with_writer(
                &mut writer,
                channel_id,
                1,
                Bytes::from_static(b"direct ext after close"),
                false,
            )
            .unwrap();
        assert!(
            !encrypted
                .adjust_window_size(channel_id, &[0u8; 1024], 1024)
                .unwrap()
        );
        assert_eq!(encrypted.sender_window_size(channel_id), 0);
        assert!(writer.buffer().buffer.is_empty());
        assert_eq!(packet_types(&encrypted.write), vec![msg::CHANNEL_CLOSE]);

        // Peer's RFC 4254 §5.3 CHANNEL_CLOSE reply removes the channel without
        // sending a duplicate CHANNEL_CLOSE.
        encrypted.close_from_peer(channel_id).unwrap();
        assert!(!encrypted.channels.contains_key(&channel_id));
        assert_eq!(packet_types(&encrypted.write), vec![msg::CHANNEL_CLOSE]);
    }

    #[test]
    fn peer_close_before_deferred_local_close_replies_once_and_drops_pending_data() {
        let channel_id = ChannelId(31);
        let mut encrypted = test_encrypted();
        encrypted.channels.insert(
            channel_id,
            test_channel_windowed(channel_id, 88, 0, false, false),
        );

        // Local close is deferred while pending data awaits peer window.
        encrypted.close(channel_id).unwrap();
        assert!(encrypted.channels[&channel_id].pending_close);
        assert!(!encrypted.channels[&channel_id].local_close_sent);
        assert!(encrypted.write.is_empty());

        // Subsequent data/eof after a deferred local close are ignored.
        encrypted
            .data(channel_id, Bytes::from_static(b"ignored"), false)
            .unwrap();
        encrypted.eof(channel_id).unwrap();
        assert_eq!(encrypted.channels[&channel_id].pending_data.len(), 1);
        assert!(!encrypted.channels[&channel_id].pending_eof);

        // Peer closes before we ever emitted CHANNEL_CLOSE: drop pending data
        // and send exactly one CHANNEL_CLOSE reply.
        encrypted.close_from_peer(channel_id).unwrap();
        assert!(!encrypted.channels.contains_key(&channel_id));
        assert!(!encrypted.has_any_pending_data());
        assert_eq!(packet_types(&encrypted.write), vec![msg::CHANNEL_CLOSE]);
    }

    #[test]
    fn data_queues_behind_existing_pending_data_when_not_rekeying() {
        let channel_id = ChannelId(5);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 42, false, false));

        let channel = &encrypted.channels[&channel_id];
        let initial_pending = channel.pending_data.len();
        assert!(initial_pending > 0);
        let initial_front = channel.pending_data.front().unwrap();
        let initial_front_data = initial_front.0.to_vec();
        let initial_front_ext = initial_front.1;

        encrypted
            .data(channel_id, Bytes::from_static(b"new"), false)
            .unwrap();

        let channel = &encrypted.channels[&channel_id];
        assert_eq!(channel.pending_data.len(), initial_pending + 1);
        assert_eq!(
            channel.pending_data.front().unwrap().0.as_ref(),
            initial_front_data.as_slice()
        );
        assert_eq!(channel.pending_data.front().unwrap().1, initial_front_ext);
        assert_eq!(channel.pending_data.back().unwrap().0.as_ref(), b"new");
        assert_eq!(channel.pending_data.back().unwrap().1, None);
        assert!(encrypted.write.is_empty());
    }

    #[test]
    fn extended_data_queues_behind_existing_pending_data_when_not_rekeying() {
        let channel_id = ChannelId(6);
        let ext = 1;
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 42, false, false));

        let channel = &encrypted.channels[&channel_id];
        let initial_pending = channel.pending_data.len();
        assert!(initial_pending > 0);
        let initial_front = channel.pending_data.front().unwrap();
        let initial_front_data = initial_front.0.to_vec();
        let initial_front_ext = initial_front.1;

        encrypted
            .extended_data(channel_id, ext, Bytes::from_static(b"new"), false)
            .unwrap();

        let channel = &encrypted.channels[&channel_id];
        assert_eq!(channel.pending_data.len(), initial_pending + 1);
        assert_eq!(
            channel.pending_data.front().unwrap().0.as_ref(),
            initial_front_data.as_slice()
        );
        assert_eq!(channel.pending_data.front().unwrap().1, initial_front_ext);
        assert_eq!(channel.pending_data.back().unwrap().0.as_ref(), b"new");
        assert_eq!(channel.pending_data.back().unwrap().1, Some(ext));
        assert!(encrypted.write.is_empty());
    }

    #[test]
    fn flush_pending_with_writer_matches_staged_channel_data() {
        let channel_id = ChannelId(7);
        let mut staged = test_encrypted();
        let mut direct = test_encrypted();
        staged
            .channels
            .insert(channel_id, test_channel(channel_id, 42, false, false));
        direct
            .channels
            .insert(channel_id, test_channel(channel_id, 42, false, false));

        let mut staged_writer = PacketWriter::clear();
        staged.flush_pending(channel_id).unwrap();
        staged
            .flush(&Limits::default(), &mut staged_writer, false)
            .unwrap();

        let mut direct_writer = PacketWriter::clear();
        direct
            .flush_pending_with_writer(&mut direct_writer, channel_id, false)
            .unwrap();

        assert_eq!(direct_writer.buffer().buffer, staged_writer.buffer().buffer);
        assert_eq!(
            direct.channels[&channel_id].recipient_window_size,
            staged.channels[&channel_id].recipient_window_size
        );
        assert!(direct.channels[&channel_id].pending_data.is_empty());
    }

    #[test]
    fn flush_pending_with_writer_matches_staged_extended_data() {
        let channel_id = ChannelId(8);
        let mut staged = test_encrypted();
        let mut direct = test_encrypted();
        let mut staged_channel = test_channel(channel_id, 42, false, false);
        staged_channel.pending_data = VecDeque::from([(Bytes::from_static(b"hello"), Some(1), 0)]);
        let mut direct_channel = test_channel(channel_id, 42, false, false);
        direct_channel.pending_data = VecDeque::from([(Bytes::from_static(b"hello"), Some(1), 0)]);
        staged.channels.insert(channel_id, staged_channel);
        direct.channels.insert(channel_id, direct_channel);

        let mut staged_writer = PacketWriter::clear();
        staged.flush_pending(channel_id).unwrap();
        staged
            .flush(&Limits::default(), &mut staged_writer, false)
            .unwrap();

        let mut direct_writer = PacketWriter::clear();
        direct
            .flush_pending_with_writer(&mut direct_writer, channel_id, false)
            .unwrap();

        assert_eq!(direct_writer.buffer().buffer, staged_writer.buffer().buffer);
        assert!(direct.channels[&channel_id].pending_data.is_empty());
    }

    #[test]
    fn flush_pending_with_writer_sends_what_waits_first() {
        let channel_id = ChannelId(9);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 42, false, false));
        push_packet!(encrypted.write, encrypted.write.push(msg::REQUEST_SUCCESS));

        let mut writer = PacketWriter::clear();
        encrypted
            .flush_pending_with_writer(&mut writer, channel_id, false)
            .unwrap();

        assert!(encrypted.write.is_empty());
        assert_eq!(
            clear_packet_types(&writer.buffer().buffer),
            vec![msg::REQUEST_SUCCESS, msg::CHANNEL_DATA]
        );
    }

    #[test]
    fn flush_pending_with_writer_preserves_partial_window_remainder() {
        let channel_id = ChannelId(13);
        let payload = Bytes::from_static(b"abcdef");
        let mut encrypted = test_encrypted();
        let mut channel = test_channel_windowed(channel_id, 42, 3, false, false);
        channel.pending_data = VecDeque::from([(payload.clone(), None, 0)]);
        encrypted.channels.insert(channel_id, channel);

        let mut writer = PacketWriter::clear();
        encrypted
            .flush_pending_with_writer(&mut writer, channel_id, false)
            .unwrap();

        let channel = &encrypted.channels[&channel_id];
        assert_eq!(
            clear_packet_types(&writer.buffer().buffer),
            vec![msg::CHANNEL_DATA]
        );
        assert_eq!(channel.recipient_window_size, 0);
        assert_eq!(channel.pending_data.len(), 1);
        let pending = channel.pending_data.back().unwrap();
        assert_eq!(pending.0, payload);
        assert_eq!(pending.1, None);
        assert_eq!(pending.2, 3);
    }

    #[test]
    fn flush_pending_with_writer_emits_controls_after_replayed_data() {
        let channel_id = ChannelId(14);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 42, true, true));

        let mut writer = PacketWriter::clear();
        encrypted
            .flush_pending_with_writer(&mut writer, channel_id, false)
            .unwrap();
        encrypted
            .flush(&Limits::default(), &mut writer, false)
            .unwrap();

        assert_eq!(
            clear_packet_types(&writer.buffer().buffer),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF, msg::CHANNEL_CLOSE]
        );
        assert!(encrypted.channels[&channel_id].local_close_sent);
        encrypted.close_from_peer(channel_id).unwrap();
        assert!(!encrypted.channels.contains_key(&channel_id));
        assert!(encrypted.write.is_empty());
    }

    #[test]
    fn nothing_reaches_the_wire_while_rekeying() {
        // RFC 4253 s7.1: only transport-layer messages may go out between
        // KEXINIT and NEWKEYS. Regression test for #761.
        let channel_id = ChannelId(15);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 42, true, true));

        let mut writer = PacketWriter::clear();
        encrypted
            .flush_pending_with_writer(&mut writer, channel_id, true)
            .unwrap();
        encrypted
            .flush(&Limits::default(), &mut writer, true)
            .unwrap();
        assert!(clear_packet_types(&writer.buffer().buffer).is_empty());
        // The data waits in its channel, not in what is sent after the kex.
        assert!(encrypted.write.is_empty());

        // ...and it all comes out, in order, once the kex is done.
        encrypted
            .flush_all_pending_with_writer(&mut writer, false)
            .unwrap();
        encrypted
            .flush(&Limits::default(), &mut writer, false)
            .unwrap();
        assert_eq!(
            clear_packet_types(&writer.buffer().buffer),
            vec![msg::CHANNEL_DATA, msg::CHANNEL_EOF, msg::CHANNEL_CLOSE]
        );
    }

    /// A peer that sets a channel's maximum packet size to 1 gets its
    /// output a packet a byte, but the session holds at most the limit and
    /// one packet of it; the rest waits in the channel and follows, in
    /// order, once what was held is written.
    #[test]
    fn the_output_held_for_a_one_byte_packet_size_is_bounded() {
        let channel_id = ChannelId(22);
        let payload: Bytes = (0..64 * 1024).map(|i| i as u8).collect::<Vec<u8>>().into();
        let mut encrypted = test_encrypted();
        encrypted.output_limit = super::MAX_HELD_OUTPUT;
        let mut channel = test_channel_windowed(channel_id, 44, u32::MAX, false, false);
        channel.pending_data.clear();
        channel.recipient_maximum_packet_size = 1;
        encrypted.channels.insert(channel_id, channel);
        let mut writer = PacketWriter::clear();
        // The largest a packet of one byte of data can be on the wire.
        let packet = 4 + 1 + 1 + 4 + 4 + 1 + 8 + 32;

        encrypted
            .data_with_writer(&mut writer, channel_id, payload.clone(), false)
            .unwrap();
        let mut sent = Vec::new();
        let mut turns = 0;
        loop {
            assert!(writer.buffered() <= super::MAX_HELD_OUTPUT + packet, "{}", writer.buffered());
            if writer.buffered() == 0 {
                break;
            }
            sent.extend_from_slice(&writer.buffer().buffer);
            writer.buffer().buffer.clear();
            encrypted
                .flush_pending_with_writer(&mut writer, channel_id, false)
                .unwrap();
            turns += 1;
        }
        assert!(turns > 1, "the limit held nothing back");
        assert!(!encrypted.has_pending_data(channel_id));
        // Every byte arrived, in order, one a packet.
        let mut data = Vec::new();
        let mut cursor = 0;
        while cursor < sent.len() {
            let len = BigEndian::read_u32(&sent[cursor..]) as usize;
            let padding = sent[cursor + 4] as usize;
            let body = &sent[cursor + 5..cursor + 4 + len - padding];
            assert_eq!(body[0], msg::CHANNEL_DATA);
            assert_eq!(BigEndian::read_u32(&body[5..]), 1);
            data.push(body[9]);
            cursor += 4 + len;
        }
        assert_eq!(data, payload);
    }

    /// A writer that seals as a connection does after its key exchange.
    fn sealing_writer() -> PacketWriter {
        let cipher = crate::cipher::CIPHERS
            .get(&crate::cipher::CHACHA20_POLY1305)
            .unwrap();
        let mac = mac::MACS.get(&mac::NONE).unwrap();
        let key = vec![7; cipher.key_len()];
        let nonce = vec![7; cipher.nonce_len()];
        PacketWriter::new(
            cipher.make_sealing_key(&key, &nonce, &[], *mac),
            crate::compression::Compress::None,
        )
    }

    /// A writer of each cipher, with the largest tag, that compresses or does
    /// not.
    fn all_writers() -> Vec<PacketWriter> {
        let mut writers = Vec::new();
        for cipher in crate::cipher::CIPHERS.values() {
            for mac in [mac::HMAC_SHA512, mac::HMAC_SHA512_ETM] {
                let mac = &mac::MACS[&mac];
                let compressions = [
                    crate::compression::Compression::None,
                    #[cfg(feature = "flate2")]
                    crate::compression::Compression::Zlib,
                ];
                for (compression, as_openssh) in
                    compressions.iter().flat_map(|c| [(c, false), (c, true)])
                {
                    let key = vec![7; cipher.key_len()];
                    let nonce = vec![7; cipher.nonce_len()];
                    let mac_key = vec![7; mac.key_len()];
                    let key = cipher.make_sealing_key(&key, &nonce, &mac_key, *mac);
                    let mut writer = PacketWriter::new(key, crate::compression::Compress::None);
                    writer.as_openssh = as_openssh;
                    writer.start_compression(compression);
                    writers.push(writer);
                }
            }
        }
        writers
    }

    /// Whatever the sizes of the messages that wait, they take up little more
    /// memory than they are.
    #[test]
    fn waiting_messages_do_not_double_their_buffer() {
        let message = [0; 500];
        for first in 1..message.len() {
            let mut write = Vec::new();
            push_packet!(write, write.extend_from_slice(&message[first..]));
            while write.len() < 230 * 1024 {
                push_packet!(write, write.extend_from_slice(&message));
                let most = (2 * crate::sshbuffer::KEPT).max(write.len() / 4 * 5 + 2048);
                let (size, len) = (write.capacity(), write.len());
                assert!(size <= most, "{size} bytes for {len}, the first {first} shorter");
            }
        }
    }

    #[test]
    fn no_message_is_larger_on_the_wire_than_counted() {
        for mut writer in all_writers() {
            for len in (1..80).chain([1000, 33_000, 70_000]) {
                let mut message = vec![0; len];
                rand::Rng::fill_bytes(&mut rand::rng(), &mut message);
                let before = writer.buffered();
                writer.packet_raw(&message).unwrap();
                let sealed = writer.buffered() - before;
                assert!(sealed <= super::sealed_at_most(len), "{len} {sealed}");
            }
        }
    }

    /// A refusal has one byte and takes up to 84 on the wire: the replies
    /// held during a key exchange are limited by what they take up once the
    /// exchange is done.
    #[test]
    fn the_replies_held_in_a_key_exchange_are_bounded_on_the_wire() {
        for mut writer in all_writers() {
            let mut encrypted = test_encrypted();
            let mut held = 0;
            while encrypted.flush(&Limits::default(), &mut writer, true).is_ok() {
                push_packet!(encrypted.write, encrypted.write.push(msg::REQUEST_FAILURE));
                held += 1;
            }
            assert!(held > 2000, "{held}");
            encrypted.seal_waiting(&mut writer).unwrap();
            let bound = super::MAX_HELD_REPLIES + super::sealed_at_most(1);
            assert!(writer.buffered() <= bound, "{}", writer.buffered());
            let capacity = writer.buffer().buffer.capacity();
            assert!(capacity <= bound, "{capacity}");
        }
    }

    /// The limit on the output held counts what goes on the wire, also
    /// for data sent while another message waits to be sealed.
    #[test]
    fn the_output_held_behind_a_waiting_message_is_bounded_on_the_wire() {
        let channel_id = ChannelId(23);
        for extended in [false, true] {
            let mut encrypted = test_encrypted();
            encrypted.output_limit = super::MAX_HELD_OUTPUT;
            let mut channel = test_channel_windowed(channel_id, 44, u32::MAX, false, false);
            channel.pending_data.clear();
            channel.recipient_maximum_packet_size = 1;
            encrypted.channels.insert(channel_id, channel);
            push_packet!(encrypted.write, encrypted.write.push(msg::REQUEST_SUCCESS));
            let mut writer = sealing_writer();
            let payload = Bytes::from(vec![b'x'; 64 * 1024]);
            if extended {
                encrypted
                    .extended_data_with_writer(&mut writer, channel_id, 1, payload, false)
                    .unwrap();
            } else {
                encrypted
                    .data_with_writer(&mut writer, channel_id, payload, false)
                    .unwrap();
            }
            encrypted
                .flush(&Limits::default(), &mut writer, false)
                .unwrap();
            assert!(encrypted.write.is_empty());
            assert!(encrypted.has_pending_data(channel_id));
            let held = writer.buffered();
            assert!(
                (super::MAX_HELD_OUTPUT..super::MAX_HELD_OUTPUT + 64).contains(&held),
                "{held}"
            );
        }
    }

    /// What is reserved for the packets of a piece stays near what the
    /// limit lets out, whatever the packet size.
    #[test]
    fn the_output_reserved_for_one_byte_packets_is_bounded() {
        let channel_id = ChannelId(24);
        let mut encrypted = test_encrypted();
        encrypted.output_limit = super::MAX_HELD_OUTPUT;
        let mut channel = test_channel_windowed(channel_id, 44, u32::MAX, false, false);
        channel.pending_data.clear();
        channel.recipient_maximum_packet_size = 1;
        encrypted.channels.insert(channel_id, channel);
        let mut writer = sealing_writer();
        encrypted
            .data_with_writer(&mut writer, channel_id, vec![b'x'; 32 * 1024], false)
            .unwrap();
        let reserved = writer.buffer().buffer.capacity();
        assert!(reserved <= 2 * super::MAX_HELD_OUTPUT, "{reserved}");
    }

    #[test]
    fn data_direct_matches_staged_channel_data() {
        let channel_id = ChannelId(20);
        let payload = Bytes::from_static(b"direct channel data");
        let mut staged = test_encrypted();
        let mut direct = test_encrypted();
        staged
            .channels
            .insert(channel_id, test_ready_channel(channel_id, 42));
        direct
            .channels
            .insert(channel_id, test_ready_channel(channel_id, 42));

        let mut staged_writer = PacketWriter::clear();
        staged.data(channel_id, payload.clone(), false).unwrap();
        staged
            .flush(&Limits::default(), &mut staged_writer, false)
            .unwrap();

        let mut direct_writer = PacketWriter::clear();
        direct
            .data_with_writer(&mut direct_writer, channel_id, payload, false)
            .unwrap();

        assert_eq!(direct_writer.buffer().buffer, staged_writer.buffer().buffer);
        assert_eq!(
            direct.channels[&channel_id].recipient_window_size,
            staged.channels[&channel_id].recipient_window_size
        );
        assert!(direct.channels[&channel_id].pending_data.is_empty());
    }

    #[test]
    fn extended_data_direct_matches_staged_channel_data() {
        let channel_id = ChannelId(21);
        let payload = Bytes::from_static(b"direct extended channel data");
        let mut staged = test_encrypted();
        let mut direct = test_encrypted();
        staged
            .channels
            .insert(channel_id, test_ready_channel(channel_id, 43));
        direct
            .channels
            .insert(channel_id, test_ready_channel(channel_id, 43));

        let mut staged_writer = PacketWriter::clear();
        staged
            .extended_data(channel_id, 1, payload.clone(), false)
            .unwrap();
        staged
            .flush(&Limits::default(), &mut staged_writer, false)
            .unwrap();

        let mut direct_writer = PacketWriter::clear();
        direct
            .extended_data_with_writer(&mut direct_writer, channel_id, 1, payload, false)
            .unwrap();

        assert_eq!(direct_writer.buffer().buffer, staged_writer.buffer().buffer);
        assert_eq!(
            direct.channels[&channel_id].recipient_window_size,
            staged.channels[&channel_id].recipient_window_size
        );
        assert!(direct.channels[&channel_id].pending_data.is_empty());
    }

    #[test]
    fn data_direct_follows_what_waits_to_be_sealed() {
        let channel_id = ChannelId(26);
        let mut encrypted = test_encrypted();
        let mut channel = test_ready_channel(channel_id, 48);
        channel.recipient_window_size = 256 * 1024;
        channel.recipient_maximum_packet_size = 32 * 1024;
        encrypted.channels.insert(channel_id, channel);
        push_packet!(encrypted.write, encrypted.write.push(msg::REQUEST_SUCCESS));

        let mut writer = PacketWriter::clear();
        encrypted
            .data_with_writer(&mut writer, channel_id, vec![0x5a; 256 * 1024], false)
            .unwrap();

        assert!(encrypted.write.is_empty());
        let mut expected = vec![msg::REQUEST_SUCCESS];
        expected.extend([msg::CHANNEL_DATA; 8]);
        assert_eq!(clear_packet_types(&writer.buffer().buffer), expected);
        assert!(encrypted.channels[&channel_id].pending_data.is_empty());
        assert_eq!(encrypted.channels[&channel_id].recipient_window_size, 0);
    }

    #[test]
    fn data_staged_rejects_zero_recipient_max_packet_size() {
        let channel_id = ChannelId(27);
        let mut encrypted = test_encrypted();
        let mut channel = test_ready_channel(channel_id, 49);
        channel.recipient_maximum_packet_size = 0;
        encrypted.channels.insert(channel_id, channel);

        let result = encrypted.data(channel_id, Bytes::from_static(b"new"), false);

        assert!(matches!(result, Err(crate::Error::Inconsistent)));
        assert!(encrypted.write.is_empty());
        assert_eq!(encrypted.channels[&channel_id].recipient_window_size, 1024);
    }

    #[test]
    fn data_direct_rejects_zero_recipient_max_packet_size() {
        let channel_id = ChannelId(28);
        let mut encrypted = test_encrypted();
        let mut channel = test_ready_channel(channel_id, 50);
        channel.recipient_maximum_packet_size = 0;
        encrypted.channels.insert(channel_id, channel);

        let mut writer = PacketWriter::clear();
        let result =
            encrypted.data_with_writer(&mut writer, channel_id, Bytes::from_static(b"new"), false);

        assert!(matches!(result, Err(crate::Error::Inconsistent)));
        assert!(writer.buffer().buffer.is_empty());
        assert!(encrypted.write.is_empty());
        assert_eq!(encrypted.channels[&channel_id].recipient_window_size, 1024);
    }

    #[test]
    fn data_direct_is_disabled_while_rekeying() {
        let channel_id = ChannelId(23);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_ready_channel(channel_id, 45));

        let mut writer = PacketWriter::clear();
        encrypted
            .data_with_writer(&mut writer, channel_id, Bytes::from_static(b"new"), true)
            .unwrap();

        let channel = &encrypted.channels[&channel_id];
        assert_eq!(channel.pending_data.len(), 1);
        assert_eq!(channel.pending_data.back().unwrap().0.as_ref(), b"new");
        assert_eq!(channel.pending_data.back().unwrap().1, None);
        assert!(encrypted.write.is_empty());
        assert!(writer.buffer().buffer.is_empty());
    }

    #[test]
    fn data_direct_queues_remainder_when_window_is_partial() {
        let channel_id = ChannelId(24);
        let payload = Bytes::from_static(b"abcdef");
        let mut encrypted = test_encrypted();
        let mut channel = test_ready_channel(channel_id, 46);
        channel.recipient_window_size = 3;
        encrypted.channels.insert(channel_id, channel);

        let mut writer = PacketWriter::clear();
        encrypted
            .data_with_writer(&mut writer, channel_id, payload.clone(), false)
            .unwrap();

        let channel = &encrypted.channels[&channel_id];
        assert_eq!(
            clear_packet_types(&writer.buffer().buffer),
            vec![msg::CHANNEL_DATA]
        );
        assert_eq!(channel.recipient_window_size, 0);
        assert_eq!(channel.pending_data.len(), 1);
        let pending = channel.pending_data.back().unwrap();
        assert_eq!(pending.0, payload);
        assert_eq!(pending.1, None);
        assert_eq!(pending.2, 3);
    }

    #[test]
    fn data_direct_disabled_behind_existing_pending_data() {
        let channel_id = ChannelId(25);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_channel(channel_id, 47, false, false));

        let mut writer = PacketWriter::clear();
        encrypted
            .data_with_writer(&mut writer, channel_id, Bytes::from_static(b"new"), false)
            .unwrap();

        let channel = &encrypted.channels[&channel_id];
        assert_eq!(channel.pending_data.len(), 2);
        assert_eq!(channel.pending_data.front().unwrap().0.as_ref(), b"hello");
        assert_eq!(channel.pending_data.back().unwrap().0.as_ref(), b"new");
        assert!(encrypted.write.is_empty());
        assert!(writer.buffer().buffer.is_empty());
    }

    #[test]
    fn the_lowest_free_number_skips_numbers_in_use_and_reserved() {
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(ChannelId(0), test_ready_channel(ChannelId(0), 1));
        encrypted
            .channels
            .insert(ChannelId(3), test_ready_channel(ChannelId(3), 2));
        let reserved = std::collections::BTreeSet::from([ChannelId(1)]);
        encrypted.number_next_channel_lowest(&reserved);
        assert_eq!(encrypted.new_channel_id(), ChannelId(2));
        let reserved = std::collections::BTreeSet::from([ChannelId(1), ChannelId(2)]);
        encrypted.number_next_channel_lowest(&reserved);
        assert_eq!(encrypted.new_channel_id(), ChannelId(4));
        encrypted.channels.clear();
        encrypted.number_next_channel_lowest(&Default::default());
        assert_eq!(encrypted.new_channel_id(), ChannelId(0));
    }

    // manual receive window (server::Config::manual_window)

    #[test]
    fn consume_window_only_shrinks_the_window() {
        let channel_id = ChannelId(10);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_ready_channel(channel_id, 42));

        encrypted.consume_window(channel_id, 1000);
        assert_eq!(encrypted.channels[&channel_id].sender_window_size, 24);
        // Past the window: saturates instead of wrapping.
        encrypted.consume_window(channel_id, 1000);
        assert_eq!(encrypted.channels[&channel_id].sender_window_size, 0);
        encrypted.consume_window(ChannelId(11), 1000);
        assert!(encrypted.write.is_empty());
    }

    #[test]
    fn grant_window_sends_one_adjust_and_grows_the_window() {
        let channel_id = ChannelId(10);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_ready_channel(channel_id, 42));

        encrypted.grant_window(channel_id, 4096).unwrap();

        assert_eq!(encrypted.channels[&channel_id].sender_window_size, 5120);
        assert_eq!(packet_types(&encrypted.write), vec![msg::CHANNEL_WINDOW_ADJUST]);
        let body = &encrypted.write[5..];
        assert_eq!(BigEndian::read_u32(&body[0..4]), 42);
        assert_eq!(BigEndian::read_u32(&body[4..8]), 4096);
    }

    #[test]
    fn grant_window_caps_at_the_largest_window_and_ignores_unknown_channels() {
        let channel_id = ChannelId(10);
        let mut encrypted = test_encrypted();
        encrypted
            .channels
            .insert(channel_id, test_ready_channel(channel_id, 42));

        encrypted.grant_window(channel_id, 0).unwrap();
        encrypted.grant_window(ChannelId(11), 4096).unwrap();

        assert_eq!(encrypted.channels[&channel_id].sender_window_size, 1024);
        assert!(encrypted.write.is_empty());

        // A grant goes up to the largest window, and none past it.
        encrypted.grant_window(channel_id, u32::MAX).unwrap();
        encrypted.grant_window(channel_id, 1).unwrap();
        assert_eq!(encrypted.channels[&channel_id].sender_window_size, u32::MAX);
        assert_eq!(packet_types(&encrypted.write), vec![msg::CHANNEL_WINDOW_ADJUST]);
        assert_eq!(encrypted.write[9..], (u32::MAX - 1024).to_be_bytes());
    }

    #[test]
    fn grant_window_ignores_unconfirmed_and_closing_channels() {
        let unconfirmed = ChannelId(10);
        let closing = ChannelId(11);
        let mut encrypted = test_encrypted();
        let mut channel = test_ready_channel(unconfirmed, 0);
        channel.confirmed = false;
        encrypted.channels.insert(unconfirmed, channel);
        encrypted
            .channels
            .insert(closing, test_channel(closing, 43, false, true));

        encrypted.grant_window(unconfirmed, 4096).unwrap();
        encrypted.grant_window(closing, 4096).unwrap();

        assert_eq!(encrypted.channels[&unconfirmed].sender_window_size, 1024);
        assert_eq!(encrypted.channels[&closing].sender_window_size, 1024);
        assert!(encrypted.write.is_empty());
    }

    #[test]
    fn receive_window_total_sums_all_channels() {
        let mut encrypted = test_encrypted();
        for id in 0..3 {
            let mut channel = test_ready_channel(ChannelId(id), id);
            channel.sender_window_size = u32::MAX;
            encrypted.channels.insert(ChannelId(id), channel);
        }
        assert_eq!(encrypted.receive_window_total(), 3 * u64::from(u32::MAX));
    }
}
