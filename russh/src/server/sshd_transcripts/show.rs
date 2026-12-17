//! How a transcript shows the messages.

use byteorder::{BigEndian, ByteOrder};

/// Reads the fields of a message; `None` once it is too short.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn number(&mut self) -> Option<u32> {
        let (number, rest) = self.0.split_at_checked(4)?;
        self.0 = rest;
        Some(BigEndian::read_u32(number))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = self.number()? as usize;
        let (string, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(string)
    }

    fn text(&mut self) -> Option<String> {
        self.string().map(text)
    }
}

/// Bytes as an escaped, shortened string in quotes.
pub(super) fn text(bytes: &[u8]) -> String {
    let shown = bytes.get(..160).unwrap_or(bytes).escape_ascii();
    if bytes.len() > 160 {
        format!("\"{shown}\"... {} bytes", bytes.len())
    } else {
        format!("\"{shown}\"")
    }
}

fn name(kind: u8) -> String {
    let name = match kind {
        1 => "DISCONNECT",
        2 => "IGNORE",
        3 => "UNIMPLEMENTED",
        4 => "DEBUG",
        5 => "SERVICE_REQUEST",
        6 => "SERVICE_ACCEPT",
        7 => "EXT_INFO",
        20 => "KEXINIT",
        21 => "NEWKEYS",
        30 => "KEX_ECDH_INIT",
        31 => "KEX_ECDH_REPLY",
        50 => "USERAUTH_REQUEST",
        51 => "USERAUTH_FAILURE",
        52 => "USERAUTH_SUCCESS",
        53 => "USERAUTH_BANNER",
        60 => "USERAUTH_PK_OK",
        80 => "GLOBAL_REQUEST",
        81 => "REQUEST_SUCCESS",
        82 => "REQUEST_FAILURE",
        90 => "CHANNEL_OPEN",
        91 => "CHANNEL_OPEN_CONFIRMATION",
        92 => "CHANNEL_OPEN_FAILURE",
        93 => "CHANNEL_WINDOW_ADJUST",
        94 => "CHANNEL_DATA",
        95 => "CHANNEL_EXTENDED_DATA",
        96 => "CHANNEL_EOF",
        97 => "CHANNEL_CLOSE",
        98 => "CHANNEL_REQUEST",
        99 => "CHANNEL_SUCCESS",
        100 => "CHANNEL_FAILURE",
        192 => "PING",
        193 => "PONG",
        kind => return format!("type {kind}"),
    };
    name.to_owned()
}

/// A message of the server: its fields, and what they leave.
pub(super) fn received(payload: &[u8]) -> String {
    let Some((kind, body)) = payload.split_first() else {
        return "no payload".to_owned();
    };
    let mut fields = Fields(body);
    let shown = match fields_of(*kind, &mut fields) {
        Some(shown) => shown,
        None => {
            fields.0 = &[];
            format!(" malformed {}", text(body))
        }
    };
    let rest = if fields.0.is_empty() {
        String::new()
    } else {
        format!(" and {}", text(fields.0))
    };
    format!("{}{shown}{rest}", name(*kind))
}

fn fields_of(kind: u8, fields: &mut Fields) -> Option<String> {
    Some(match kind {
        1 => format!(" {} {} {}", fields.number()?, fields.text()?, fields.text()?),
        3 => format!(" {}", fields.number()?),
        4 => format!(" {} {} {}", fields.byte()?, fields.text()?, fields.text()?),
        6 | 53 | 2 | 192 | 193 => format!(" {}", fields.text()?),
        7 => {
            let mut shown = String::new();
            for _ in 0..fields.number()? {
                shown = format!("{shown} {}={}", fields.text()?, fields.text()?);
            }
            shown
        }
        20 => {
            fields.0 = fields.0.get(16..)?;
            let mut shown = String::new();
            for _ in 0..10 {
                shown = format!("{shown} {}", String::from_utf8_lossy(fields.string()?));
            }
            format!("{shown} follows {} reserved {}", fields.byte()?, fields.number()?)
        }
        31 => {
            let key = fields.string()?;
            fields.string()?;
            fields.string()?;
            format!(" {}", Fields(key).text()?)
        }
        51 => format!(" {} {}", fields.text()?, fields.byte()?),
        60 => {
            let algorithm = fields.text()?;
            fields.string()?;
            format!(" {algorithm}")
        }
        80 => {
            let mut shown = format!(" {} {}", fields.text()?, fields.byte()?);
            if shown.contains("hostkeys-00") {
                while !fields.0.is_empty() {
                    shown = format!("{shown} {}", Fields(fields.string()?).text()?);
                }
            }
            shown
        }
        81 => {
            // The proofs of host keys, if it is that.
            let mut shown = String::new();
            while let Some(signature) = fields.string() {
                shown = format!("{shown} {}", Fields(signature).text()?);
            }
            shown
        }
        91 => format!(
            " {} {} window {} packet {}",
            fields.number()?,
            fields.number()?,
            fields.number()?,
            fields.number()?
        ),
        92 => format!(
            " {} {} {} {}",
            fields.number()?,
            fields.number()?,
            fields.text()?,
            fields.text()?
        ),
        93 => format!(" {} {}", fields.number()?, fields.number()?),
        94 => format!(" {} {}", fields.number()?, fields.text()?),
        95 => format!(" {} {} {}", fields.number()?, fields.number()?, fields.text()?),
        96 | 97 | 99 | 100 => format!(" {}", fields.number()?),
        98 => {
            let shown = format!(
                " {} {} {}",
                fields.number()?,
                fields.text()?,
                fields.byte()?
            );
            match shown.contains("exit-status") {
                true => format!("{shown} {}", fields.number()?),
                false => shown,
            }
        }
        _ => {
            let shown = format!(" {}", text(fields.0));
            fields.0 = &[];
            if shown == " \"\"" { String::new() } else { shown }
        }
    })
}
