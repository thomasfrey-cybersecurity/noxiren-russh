//! What sshd does with a message for its type alone, before it looks into it:
//! the packet layer's own messages (`ssh_packet_read_poll_seqnr`) and the
//! dispatch table of the key exchange (`kex_protocol_error`), which hold
//! before the state of the connection above them comes in.

use super::*;

impl Session {
    /// Takes a message as sshd does. Returns whether it is one to go on
    /// with; an error is an end without a message, sshd's `fatal`.
    pub(super) fn dispatch(&mut self, pkt: &IncomingSshPacket) -> Result<bool, Error> {
        let Some(&message) = pkt.buffer.first() else {
            return Ok(true);
        };
        if message >= msg::USERAUTH_REQUEST {
            return Ok(true);
        }
        // In a key exchange only the message it waits for goes on.
        let first = self.common.encrypted.is_none();
        let (expected, strict) = match &self.kex {
            SessionKexState::InProgress(kex) => (Some(kex.expects()), first && kex.strict_kex()),
            _ => (None, false),
        };
        if expected == Some(message) {
            return Ok(true);
        }
        if strict {
            let seqn = self.common.received_seqn;
            let text =
                format!("strict KEX violation: unexpected packet type {message} (seqnr {seqn})");
            self.refuse(&text)?;
            return Ok(false);
        }
        if [msg::IGNORE, msg::UNIMPLEMENTED, msg::DEBUG].contains(&message) {
            return Ok(false);
        }
        if expected.is_some() {
            self.common.unimplemented()?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Ends the connection, and tells the client why in sshd's words.
    pub(super) fn refuse(&mut self, text: &str) -> Result<(), Error> {
        self.common.disconnect(Disconnect::ProtocolError, text, "")
    }
}
