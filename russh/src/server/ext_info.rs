//! Extension negotiation (RFC 8308) as OpenSSH's sshd does it.

use ssh_encoding::{Decode, Decoder, Encode};

use super::encrypted::read_string;
use super::*;
use crate::helpers::NameList;
use crate::kex::EXTENSION_SUPPORT_AS_CLIENT;
use crate::parsing::{PeerNames, c_string, ensure_end};

/// The signature algorithms sshd names to every client, whatever its
/// configuration accepts (`sshkey_alg_list`).
const SIGNATURE_ALGORITHMS: &str = "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,\
    ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,\
    rsa-sha2-512,rsa-sha2-256";

/// As many entries of a client's EXT_INFO sshd does not read any more.
const MAX_ENTRIES: u32 = 1024;

/// What the client said about extensions.
#[derive(Debug, Default)]
pub(super) struct ExtInfo {
    /// Its KEXINIT announced an EXT_INFO, which may still come: one, before
    /// the first SERVICE_REQUEST.
    awaited: bool,
    /// It wants the signature algorithms again behind its first
    /// authentication request, `ext-info-in-auth@openssh.com`.
    in_auth: bool,
}

impl ExtInfo {
    /// Our first NEWKEYS is out: sends the EXT_INFO of the server to a
    /// client that announced to read it.
    pub(super) fn keys_sent(
        &mut self,
        config: &Config,
        client_kex_init: &[u8],
        output: &mut PacketWriter,
    ) -> Result<(), Error> {
        let mut input = client_kex_init.get(17..).unwrap_or_default();
        self.awaited = PeerNames::read(&mut input)
            .is_ok_and(|names| names.contains(EXTENSION_SUPPORT_AS_CLIENT.as_ref()));
        if !self.awaited {
            debug!("RFC 8308 Extension Negotiation not supported by client");
            return Ok(());
        }
        output.write_packet(|w| {
            msg::EXT_INFO.encode(w)?;
            if config.openssh_connection {
                3u32.encode(w)?;
                "server-sig-algs".encode(w)?;
                SIGNATURE_ALGORITHMS.encode(w)?;
                "publickey-hostbound@openssh.com".encode(w)?;
                "0".encode(w)?;
                "ping@openssh.com".encode(w)?;
                "0".encode(w)?;
            } else {
                let algorithms = config.preferred.key.iter();
                1u32.encode(w)?;
                "server-sig-algs".encode(w)?;
                NameList(algorithms.map(|x| x.to_string()).collect()).encode(w)?;
            }
            Ok(())
        })
    }

    /// The client asks for a service: its EXT_INFO does not come any more.
    pub(super) fn service_requested(&mut self) {
        self.awaited = false;
    }

    /// The client's first authentication request is read.
    pub(super) fn authentication_begins(&self, write: &mut Vec<u8>) -> Result<(), Error> {
        if self.in_auth {
            push_packet!(write, {
                msg::EXT_INFO.encode(write)?;
                1u32.encode(write)?;
                "server-sig-algs".encode(write)?;
                SIGNATURE_ALGORITHMS.encode(write)?;
            });
        }
        Ok(())
    }

    /// Reads an EXT_INFO of the client (`kex_input_ext_info`). Returns
    /// whether it is one to read at all. It keeps nothing but one flag, and
    /// reads no further than the packet.
    pub(super) fn received(&mut self, body: &[u8]) -> Result<bool, Error> {
        if !std::mem::take(&mut self.awaited) {
            return Ok(false);
        }
        let r = &mut Decoder::new(body)?;
        let entries = u32::decode(r)?;
        if entries >= MAX_ENTRIES {
            return Ok(false);
        }
        for _ in 0..entries {
            let name = read_string(body, r)?;
            let value = read_string(body, r)?;
            if c_string(name)? == b"ext-info-in-auth@openssh.com" {
                if value.contains(&0) {
                    return Err(Error::Inconsistent);
                }
                self.in_auth |= value == b"0";
            }
        }
        ensure_end(r)?;
        Ok(true)
    }
}
