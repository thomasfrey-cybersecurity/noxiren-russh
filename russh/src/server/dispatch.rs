//! What sshd does with a message for its type alone, before it looks into it:
//! the packet layer's own messages (`ssh_packet_read_poll_seqnr`) and the
//! dispatch table of the key exchange (`kex_protocol_error`), which hold
//! before the state of the connection above them comes in.

use ssh_encoding::{Decode, Decoder, Encode};

use super::*;
use crate::session::EncryptedState;

/// RFC 4462, section 3.4.
const USERAUTH_GSSAPI_EXCHANGE_COMPLETE: u8 = 63;

impl Session {
    /// Takes a message as sshd does. Returns whether it is one to go on
    /// with; an error is an end without a message, sshd's `fatal`.
    pub(super) async fn dispatch<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        pkt: &mut IncomingSshPacket,
    ) -> Result<bool, H::Error> {
        let (&message, body) = pkt.buffer.split_first().ok_or(Error::Inconsistent)?;
        if message == 0 {
            let text = "Invalid ssh2 packet type: 0";
            return self.refuse_connection(handler, text).await.map(|()| false);
        }
        // In a key exchange only the message it waits for goes on.
        let first = self.common.encrypted.is_none();
        let authenticated = self.common.encrypted.as_ref().is_some_and(|enc| {
            !matches!(
                enc.state,
                EncryptedState::WaitingAuthServiceRequest { .. }
                    | EncryptedState::WaitingAuthRequest(_)
            )
        });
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
            // Its place in the table is empty after the first request.
            if message == USERAUTH_GSSAPI_EXCHANGE_COMPLETE
                && !authenticated
                && self.common.auth_attempts > 0
            {
                return Err(Error::Inconsistent.into());
            }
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
            let text = format!(
                "strict KEX violation: unexpected packet type {message} (seqnr {seqn})"
            );
            return self.refuse_connection(handler, text).await.map(|()| false);
        }
        if message == msg::NEWKEYS && self.common.strict_kex {
            // Outside an exchange, too, the number received starts anew while
            // the key stays. That is what sshd does (`ssh_packet_read_poll2`),
            // and what was recorded of it ("order, after the login: NEWKEYS"
            // and the like): where the client counts on, its next packet
            // fails. Only who has the key can send this message.
            pkt.seqn = Wrapping(0);
        }
        // Before the login the table has the messages of the authentication
        // only.
        let known = expected.is_none()
            && match message {
                msg::EXT_INFO if !authenticated => {
                    if self.ext_info.received(body)? {
                        return Ok(false);
                    }
                    false
                }
                msg::SERVICE_REQUEST => true,
                // The non-standard `none` key exchange is over before the
                // client's NEWKEYS arrives.
                msg::NEWKEYS => self
                    .common
                    .encrypted
                    .as_ref()
                    .is_some_and(|enc| enc.kex.skip_exchange()),
                _ => authenticated,
            };
        if !known {
            self.common.unimplemented()?;
        }
        Ok(known)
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
                // Not decoded into a copy: the answer may be as large as a
                // packet can be.
                let len = usize::decode(r)?;
                let data = body.get(4..).and_then(|data| data.get(..len));
                let data = data.ok_or(Error::Inconsistent)?;
                if !self.kex.active()
                    && let Some(enc) = self.common.encrypted.as_mut()
                    && matches!(enc.state, EncryptedState::Authenticated)
                {
                    let writer = &mut self.common.packet_writer;
                    enc.seal_waiting(writer)?;
                    writer.reserve_cleartext_packet_output(1 + 4 + len, 1, usize::MAX);
                    writer.write_packet(|packet| {
                        packet.push(msg::PONG);
                        Ok(data.encode(packet)?)
                    })?;
                }
            }
            _ => {
                Bytes::decode(r)?;
            }
        }
        Ok(true)
    }

    /// Ends the connection as OpenSSH's `ssh_packet_disconnect` does, which
    /// cuts the text.
    pub(super) async fn refuse_connection<H: Handler + Send>(
        &mut self,
        handler: &mut H,
        text: impl AsRef<[u8]>,
    ) -> Result<(), H::Error> {
        let text = text.as_ref();
        let text = text.get(..1023).unwrap_or(text).to_vec();
        if self.common.config.openssh_connection {
            let shown = String::from_utf8_lossy(&text);
            handler.protocol_error(&shown, self).await?;
        }
        self.common.disconnect(Disconnect::ProtocolError, &text, "")?;
        Ok(())
    }
}
