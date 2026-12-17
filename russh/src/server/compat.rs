//! The clients sshd treats apart for the software they name (`compat_banner`
//! in OpenSSH's `compat.c`, whose first matching pattern decides).

use crate::ssh_read::parse_id;

/// The software and version a client's identification names.
fn client_software(client_id: &[u8]) -> &[u8] {
    parse_id(client_id).map(|id| id.2).unwrap_or_default()
}

fn names_one_of(client_id: &[u8], names: &[&[u8]]) -> bool {
    let software = client_software(client_id);
    names.iter().any(|name| software.starts_with(name))
}

/// Whether the software has `name` anywhere in it.
fn software_has(client_id: &[u8], name: &[u8]) -> bool {
    client_software(client_id)
        .windows(name.len())
        .any(|part| part == name)
}

/// Whether sshd counts the client as a recent OpenSSH (`SSH_NEW_OPENSSH`):
/// it alone gets `eow@openssh.com`.
pub(super) fn recent_openssh(client_id: &[u8]) -> bool {
    names_one_of(client_id, &[b"OpenSSH"])
        && !names_one_of(client_id, &[b"OpenSSH_2", b"OpenSSH_3", b"OpenSSH_4"])
}

/// Whether sshd lets the client send extended data after its end of file
/// (`SSH_BUG_EXTEOF`).
pub(super) fn extended_data_after_eof(client_id: &[u8]) -> bool {
    names_one_of(
        client_id,
        &[b"OpenSSH_2.", b"OpenSSH_3.0", b"OpenSSH_3.1", b"Sun_SSH_1.0"],
    )
}

/// The clients sshd does not announce its host keys to, since they cannot
/// cope with it (`SSH_BUG_HOSTKEYS`).
pub(super) fn spared_host_keys(client_id: &[u8]) -> bool {
    names_one_of(
        client_id,
        &[
            b"Cisco-1.",
            b"TeraTerm SSH",
            b"TTSSH/1.5.",
            b"TTSSH/2.1",
            b"TTSSH/2.2",
            b"TTSSH/2.3",
            b"TTSSH/2.4",
            b"TTSSH/2.5",
            b"TTSSH/2.6",
            b"TTSSH/2.70",
            b"TTSSH/2.71",
            b"TTSSH/2.72",
        ],
    )
}

/// The clients sshd sends no DEBUG (`SSH_BUG_DEBUG`).
pub(super) fn no_debug(client_id: &[u8]) -> bool {
    names_one_of(client_id, &[b"3.0.", b"Twisted"])
        && !names_one_of(client_id, &[b"Twisted_"])
        && !software_has(client_id, b"MindTerm")
}

/// The programs that look for servers, which sshd leaves without a word
/// (`SSH_BUG_PROBE` and `SSH_BUG_SCANNER`).
pub(super) fn looks_for_servers(client_id: &[u8]) -> bool {
    let others: &[&[u8]] = &[
        b"OpenSSH",
        b"Sun_SSH_1.0",
        b"3.0.",
        b"3.0 SecureCRT",
        b"1.7 SecureFX",
        b"Cisco-1.",
    ];
    (names_one_of(client_id, &[b"Probe-"]) || software_has(client_id, b"SSH_Version_Mapper"))
        && !software_has(client_id, b"MindTerm")
        && !names_one_of(client_id, others)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_pattern_decides() {
        for (software, debug, closed) in [
            ("OpenSSH_10.0p2", true, false),
            ("Twisted_24.3.0", true, false),
            ("Twisted", false, false),
            ("TwistedX", false, false),
            ("3.0.1", false, false),
            ("3.0.MindTerm", true, false),
            ("3.0 SecureCRT", true, false),
            ("Probe-x", true, true),
            ("a Probe-x", true, false),
            ("SSH_Version_Mapper", true, true),
            ("a SSH_Version_Mapper b", true, true),
            ("OpenSSH SSH_Version_Mapper", true, false),
            ("Probe-MindTerm", true, false),
        ] {
            let client_id = format!("SSH-2.0-{software}");
            assert_eq!(no_debug(client_id.as_bytes()), !debug, "{software}");
            assert_eq!(looks_for_servers(client_id.as_bytes()), closed, "{software}");
        }
    }
}
