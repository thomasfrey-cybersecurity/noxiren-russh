//! What sshd does with a message for its type alone, before it looks into it:
//! the packet layer's own messages (`ssh_packet_read_poll_seqnr`) and the
//! dispatch table of the key exchange (`kex_protocol_error`), which hold
//! before the state of the connection above them comes in.

use ssh_encoding::{Decode, Decoder, Encode};

use super::*;
use crate::session::EncryptedState;

impl Session {
    /// Takes a message as sshd does. Returns whether it is one to go on
    /// with; an error is an end without a message, sshd's `fatal`.
    pub(super) fn dispatch(&mut self, pkt: &IncomingSshPacket) -> Result<bool, Error> {
        let (&message, body) = pkt.buffer.split_first().ok_or(Error::Inconsistent)?;
        if message == 0 {
            self.refuse("Invalid ssh2 packet type: 0")?;
            return Ok(false);
        }
        // In a key exchange only the message it waits for goes on.
        let first = self.common.encrypted.is_none();
        let (expected, strict) = match &self.kex {
            SessionKexState::InProgress(kex) => (Some(kex.expects()), first && kex.strict_kex()),
            _ => (None, false),
        };
        // The message the exchange waits for is none of the packet layer, and
        // a strict first exchange has no messages of the packet layer either.
        if !strict && self.packet_layer(message, body)? {
            return Ok(false);
        }
        if message >= msg::USERAUTH_REQUEST {
            return Ok(true);
        }
        if let SessionKexState::InProgress(kex) = &mut self.kex
            && kex.skip_guess()
        {
            return Ok(false);
        }
        if expected == Some(message) {
            return Ok(true);
        }
        if strict {
            let seqn = self.common.received_seqn;
            self.refuse(&format!(
                "strict KEX violation: unexpected packet type {message} (seqnr {seqn})"
            ))?;
            return Ok(false);
        }
        if expected.is_some() {
            self.common.unimplemented()?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Whether the message is one of the packet layer, which is then done
    /// with. sshd reads their fields and does not mind more behind them.
    fn packet_layer(&mut self, message: u8, body: &[u8]) -> Result<bool, Error> {
        if message == msg::IGNORE {
            return Ok(true);
        }
        if ![msg::DEBUG, msg::UNIMPLEMENTED, msg::PING, msg::PONG].contains(&message) {
            return Ok(false);
        }
        let r = &mut Decoder::new(body)?;
        match message {
            msg::DEBUG => {
                u8::decode(r)?;
                Bytes::decode(r)?;
                Bytes::decode(r)?;
            }
            msg::UNIMPLEMENTED => {
                u32::decode(r)?;
            }
            msg::PING => {
                let data = Bytes::decode(r)?;
                if !self.kex.active()
                    && let Some(enc) = self.common.encrypted.as_mut()
                    && matches!(enc.state, EncryptedState::Authenticated)
                {
                    push_packet!(enc.write, {
                        msg::PONG.encode(&mut enc.write)?;
                        data.encode(&mut enc.write)?;
                    });
                }
            }
            _ => {
                Bytes::decode(r)?;
            }
        }
        Ok(true)
    }

    /// Ends the connection, and tells the client why in sshd's words.
    pub(super) fn refuse(&mut self, text: &str) -> Result<(), Error> {
        self.common.disconnect(Disconnect::ProtocolError, text, "")
    }
}
