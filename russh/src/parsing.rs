use ssh_encoding::{Decode, Decoder, Encode, Reader};

use crate::msg;

use crate::map_err;

/// Require a decoded known-message payload to be fully consumed.
///
/// SSH RFCs and implemented OpenSSH extensions define exact field layouts for
/// known message types. Callers use this after decoding those fields so
/// malformed packets with trailing payload bytes are rejected instead of being
/// treated as canonical messages.
pub(crate) fn ensure_end(reader: &Decoder<impl Reader>) -> Result<(), crate::Error> {
    Ok(reader.ensure_finished()?)
}

/// Reads the strings of a message that a person or a program is to read.
///
/// By default each has to be UTF-8. OpenSSH's sshd reads them as C strings
/// ([`c_string`]) of any bytes: what is not UTF-8 gets U+FFFD in its place, and
/// [`Self::changed`] tells that a text is not what came.
#[derive(Debug, Default)]
pub(crate) struct TextReader {
    as_openssh: bool,
    pub(crate) changed: bool,
}

impl TextReader {
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn new(as_openssh: bool) -> Self {
        Self {
            as_openssh,
            changed: false,
        }
    }

    pub(crate) fn text<R: Reader>(&mut self, r: &mut Decoder<R>) -> Result<String, crate::Error> {
        if !self.as_openssh {
            return Ok(map_err!(String::decode(r))?);
        }
        let bytes = self.bytes(r)?;
        let text = String::from_utf8_lossy(&bytes);
        self.changed |= matches!(text, std::borrow::Cow::Owned(_));
        Ok(text.into_owned())
    }

    /// [`decode_name`].
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn name<R: Reader>(
        &mut self,
        r: &mut Decoder<R>,
    ) -> Result<bytes::Bytes, crate::Error> {
        let len = r.remaining_len();
        let name = decode_name(r)?;
        self.changed |= name.len() + 4 < len - r.remaining_len();
        Ok(name)
    }

    /// One that need not be UTF-8 by default either.
    pub(crate) fn bytes<R: Reader>(
        &mut self,
        r: &mut Decoder<R>,
    ) -> Result<bytes::Bytes, crate::Error> {
        let mut bytes = map_err!(bytes::Bytes::decode(r))?;
        if self.as_openssh {
            let len = c_string(&bytes)?.len();
            self.changed |= len < bytes.len();
            bytes.truncate(len);
        }
        Ok(bytes)
    }
}

/// The name of a request or a channel type as OpenSSH reads it (a C
/// string): one NUL at its end is dropped and one inside is an error. A name
/// that is not UTF-8 is an unknown one, not a broken message: compare
/// [`name_text`] with the known names and keep the bytes as they came.
pub(crate) fn decode_name<R: Reader>(r: &mut Decoder<R>) -> Result<bytes::Bytes, crate::Error> {
    let mut name = map_err!(bytes::Bytes::decode(r))?;
    if name.last() == Some(&0) {
        name.truncate(name.len() - 1);
    }
    if name.contains(&0) {
        return Err(crate::Error::Inconsistent);
    }
    Ok(name)
}

/// A name from [`decode_name`] as text; one that is not UTF-8 matches no
/// known name.
pub(crate) fn name_text(name: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(name)
}

#[derive(Debug)]
pub struct OpenChannelMessage {
    pub typ: ChannelType,
    /// The channel type as it came.
    pub(crate) raw_type: bytes::Bytes,
    pub recipient_channel: u32,
    pub recipient_window_size: u32,
    pub recipient_maximum_packet_size: u32,
}

impl OpenChannelMessage {
    /// Parse an SSH `CHANNEL_OPEN` payload.
    ///
    /// Known channel types are parsed according to their fixed layouts and must
    /// not contain trailing bytes. Unknown extension channel types remain
    /// intentionally opaque so applications can implement extension-specific
    /// parsing and compatibility behavior.
    pub fn parse<R: Reader>(r: &mut Decoder<R>) -> Result<Self, crate::Error> {
        let msg = Self::parse_with(r, &mut TextReader::default())?;
        // A zero max packet size can never be satisfied, so writes would stall forever.
        if msg.recipient_maximum_packet_size == 0 {
            return Err(crate::Error::Inconsistent);
        }
        Ok(msg)
    }

    /// [`Self::parse`] with the strings as `texts` reads them, for a peer that
    /// may announce a maximum packet size of zero, which OpenSSH's sshd
    /// accepts: nothing is ever sent to it. What is in an open of a type sshd
    /// does not know is not looked at if `texts` reads as sshd.
    pub(crate) fn parse_with<R: Reader>(
        r: &mut Decoder<R>,
        texts: &mut TextReader,
    ) -> Result<Self, crate::Error> {
        // https://tools.ietf.org/html/rfc4254#section-5.1
        let raw_type = texts.name(r)?;
        let typ = name_text(&raw_type).into_owned();
        let sender = map_err!(u32::decode(r))?;
        let window = map_err!(u32::decode(r))?;
        let maxpacket = map_err!(u32::decode(r))?;

        let typ = match typ.as_str() {
            "x11" | "forwarded-tcpip" | "forwarded-streamlocal@openssh.com"
            | "auth-agent@openssh.com"
                if texts.as_openssh =>
            {
                ChannelType::Unknown { typ }
            }
            "session" => {
                ensure_end(r)?;
                ChannelType::Session
            }
            "x11" => {
                let originator_address = map_err!(String::decode(r))?;
                let originator_port = map_err!(u32::decode(r))?;
                ensure_end(r)?;
                ChannelType::X11 {
                    originator_address,
                    originator_port,
                }
            }
            "direct-tcpip" => {
                let info = TcpChannelInfo::read(r, texts)?;
                ensure_end(r)?;
                ChannelType::DirectTcpip(info)
            }
            "direct-streamlocal@openssh.com" => {
                let info = StreamLocalChannelInfo {
                    socket_path: texts.text(r)?,
                };
                texts.text(r)?; // originator address/reserved
                u32::decode(r)?; // originator port/reserved
                ensure_end(r)?;
                ChannelType::DirectStreamLocal(info)
            }
            "forwarded-tcpip" => {
                let info = TcpChannelInfo::read(r, texts)?;
                ensure_end(r)?;
                ChannelType::ForwardedTcpIp(info)
            }
            "forwarded-streamlocal@openssh.com" => {
                let info = StreamLocalChannelInfo {
                    socket_path: texts.text(r)?,
                };
                texts.text(r)?; // reserved
                ensure_end(r)?;
                ChannelType::ForwardedStreamLocal(info)
            }
            "auth-agent@openssh.com" => {
                ensure_end(r)?;
                ChannelType::AgentForward
            }
            _ => ChannelType::Unknown { typ },
        };

        Ok(Self {
            typ,
            raw_type,
            recipient_channel: sender,
            recipient_window_size: window,
            recipient_maximum_packet_size: maxpacket,
        })
    }



    /// Pushes a failure message to the vec.
    pub fn fail(
        &self,
        buffer: &mut Vec<u8>,
        reason: u8,
        message: &[u8],
    ) -> Result<(), crate::Error> {
        push_packet!(buffer, {
            msg::CHANNEL_OPEN_FAILURE.encode(buffer)?;
            self.recipient_channel.encode(buffer)?;
            (reason as u32).encode(buffer)?;
            message.encode(buffer)?;
            "en".encode(buffer)?;
        });
        Ok(())
    }

    /// Pushes an unknown type error to the vec.
    pub fn unknown_type(&self, buffer: &mut Vec<u8>) -> Result<(), crate::Error> {
        self.fail(
            buffer,
            msg::SSH_OPEN_UNKNOWN_CHANNEL_TYPE,
            b"Unknown channel type",
        )
    }
}

#[derive(Debug)]
pub enum ChannelType {
    Session,
    X11 {
        originator_address: String,
        originator_port: u32,
    },
    DirectTcpip(TcpChannelInfo),
    DirectStreamLocal(StreamLocalChannelInfo),
    ForwardedTcpIp(TcpChannelInfo),
    ForwardedStreamLocal(StreamLocalChannelInfo),
    AgentForward,
    Unknown {
        typ: String,
    },
}

#[derive(Debug)]
pub struct TcpChannelInfo {
    pub host_to_connect: String,
    pub port_to_connect: u32,
    pub originator_address: String,
    pub originator_port: u32,
}

#[derive(Debug)]
pub struct StreamLocalChannelInfo {
    pub socket_path: String,
}

impl TcpChannelInfo {
    fn read(r: &mut Decoder<impl Reader>, texts: &mut TextReader) -> Result<Self, crate::Error> {
        Ok(Self {
            host_to_connect: texts.text(r)?,
            port_to_connect: map_err!(u32::decode(r))?,
            originator_address: texts.text(r)?,
            originator_port: map_err!(u32::decode(r))?,
        })
    }
}

#[derive(Debug)]
pub(crate) struct ChannelOpenConfirmation {
    pub recipient_channel: u32,
    pub sender_channel: u32,
    pub initial_window_size: u32,
    pub maximum_packet_size: u32,
}

impl ChannelOpenConfirmation {
    pub fn parse(r: &mut Decoder<impl Reader>) -> Result<Self, crate::Error> {
        let recipient_channel = u32::decode(r)?;
        let sender_channel = u32::decode(r)?;
        let initial_window_size = u32::decode(r)?;
        let maximum_packet_size = u32::decode(r)?;
        // See OpenChannelMessage::parse.
        if maximum_packet_size == 0 {
            return Err(crate::Error::Inconsistent);
        }

        Ok(Self {
            recipient_channel,
            sender_channel,
            initial_window_size,
            maximum_packet_size,
        })
    }
}

#[cfg(test)]
mod tests {
    use ssh_encoding::Decoder;

    use super::{ChannelOpenConfirmation, ChannelType, OpenChannelMessage};
    use crate::tests::raw_no_crypto::{channel_open_payload, encode_string, push_u32};

    /// An error names the start of a long list and says what it leaves out.
    #[test]
    fn a_long_list_is_shown_cut() {
        let shown = |list: &[u8]| {
            let mut input = Vec::new();
            encode_string(&mut input, list);
            super::PeerNames::read(&mut input.as_slice()).unwrap().shown()
        };
        let name = "n".repeat(64);
        assert_eq!(shown(name.as_bytes()), [name.clone()]);
        assert_eq!(shown(format!("{name}n").as_bytes()), [format!("{name}...")]);
        let sixteen = ["a"; 16];
        assert_eq!(shown(sixteen.join(",").as_bytes()), sixteen);
        let cut = shown(["a"; 19].join(",").as_bytes());
        assert_eq!(cut[..16], sixteen);
        assert_eq!(cut[16..], ["... 3 more"]);
    }

    #[test]
    fn known_channel_open_with_trailing_bytes_is_rejected() {
        let mut payload = channel_open_payload(b"session");
        payload.push(0);

        assert!(
            OpenChannelMessage::parse(&mut Decoder::new(payload.as_slice()).unwrap()).is_err(),
            "known channel-open type accepted trailing bytes"
        );
    }

    #[test]
    fn unknown_channel_open_with_extra_payload_stays_permissive() {
        let mut payload = channel_open_payload(b"unknown@example.com");
        payload.extend_from_slice(b"opaque");

        let parsed = OpenChannelMessage::parse(&mut Decoder::new(payload.as_slice()).unwrap())
            .expect("unknown channel-open payload should remain opaque");

        assert!(matches!(parsed.typ, ChannelType::Unknown { .. }));
    }

    #[test]
    fn openssh_streamlocal_channel_open_reserved_fields_are_consumed() {
        let mut direct = channel_open_payload(b"direct-streamlocal@openssh.com");
        encode_string(&mut direct, b"/tmp/socket");
        encode_string(&mut direct, b"");
        push_u32(&mut direct, 0);

        let parsed = OpenChannelMessage::parse(&mut Decoder::new(direct.as_slice()).unwrap())
            .expect("direct streamlocal reserved fields should be consumed");
        assert!(matches!(parsed.typ, ChannelType::DirectStreamLocal(_)));

        let mut forwarded = channel_open_payload(b"forwarded-streamlocal@openssh.com");
        encode_string(&mut forwarded, b"/tmp/socket");
        encode_string(&mut forwarded, b"");

        let parsed = OpenChannelMessage::parse(&mut Decoder::new(forwarded.as_slice()).unwrap())
            .expect("forwarded streamlocal reserved field should be consumed");
        assert!(matches!(parsed.typ, ChannelType::ForwardedStreamLocal(_)));
    }

    #[test]
    fn channel_open_with_zero_max_packet_size_is_rejected() {
        let mut payload = Vec::new();
        encode_string(&mut payload, b"session");
        push_u32(&mut payload, 0); // sender channel
        push_u32(&mut payload, 1024 * 1024); // window
        push_u32(&mut payload, 0); // max packet size

        assert!(matches!(
            OpenChannelMessage::parse(&mut Decoder::new(payload.as_slice()).unwrap()),
            Err(crate::Error::Inconsistent)
        ));
    }

    #[test]
    fn channel_open_confirmation_with_zero_max_packet_size_is_rejected() {
        let confirmation = |max_packet: u32| {
            let mut payload = Vec::new();
            push_u32(&mut payload, 0); // recipient channel
            push_u32(&mut payload, 1); // sender channel
            push_u32(&mut payload, 1024 * 1024); // window
            push_u32(&mut payload, max_packet);
            payload
        };

        assert!(matches!(
            ChannelOpenConfirmation::parse(&mut Decoder::new(confirmation(0).as_slice()).unwrap()),
            Err(crate::Error::Inconsistent)
        ));
        let ok = ChannelOpenConfirmation::parse(
            &mut Decoder::new(confirmation(32 * 1024).as_slice()).unwrap(),
        )
        .expect("non-zero max packet size should be accepted");
        assert_eq!(ok.maximum_packet_size, 32 * 1024);
    }
}

/// The bytes of a string that OpenSSH reads as a C string
/// (`sshbuf_get_cstring`): one NUL may end them, which does not belong to
/// them, and one elsewhere is an error.
pub(crate) fn c_string(string: &[u8]) -> Result<&[u8], crate::Error> {
    let string = string.strip_suffix(&[0]).unwrap_or(string);
    if string.contains(&0) {
        return Err(crate::Error::Inconsistent);
    }
    Ok(string)
}

/// The most names of a peer's list an error shows, each cut to
/// [`SHOWN_NAME_BYTES`].
const SHOWN_NAMES: usize = 16;
const SHOWN_NAME_BYTES: usize = 64;

/// A name-list of the peer's `KEXINIT` as OpenSSH reads it (`kex_buf2prop`
/// and `match_list`): its names up to the first empty one, compared as
/// bytes, so a name that is not ASCII matches none of ours; read as a C string
/// ([`c_string`]). It borrows the
/// packet and allocates nothing for a name, however many the peer lists.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PeerNames<'a>(&'a [u8]);

impl<'a> PeerNames<'a> {
    /// Reads a list from the front of `input`.
    pub(crate) fn read(input: &mut &'a [u8]) -> Result<Self, crate::Error> {
        let (len, rest) = input
            .split_first_chunk::<4>()
            .ok_or(crate::Error::Inconsistent)?;
        let len = usize::try_from(u32::from_be_bytes(*len))
            .map_err(|_| crate::Error::Inconsistent)?;
        if len > rest.len() {
            return Err(crate::Error::Inconsistent);
        }
        let (list, rest) = rest.split_at(len);
        *input = rest;
        Ok(Self(c_string(list)?))
    }

    /// Its names, up to the first empty one.
    pub(crate) fn names(self) -> impl Iterator<Item = &'a [u8]> + Clone {
        self.0
            .split(|byte| *byte == b',')
            .take_while(|name| !name.is_empty())
    }

    /// Whether it names `name`.
    pub(crate) fn contains(self, name: &str) -> bool {
        self.names().any(|listed| listed == name.as_bytes())
    }

    /// Its first names as text, for an error.
    pub(crate) fn shown(self) -> Vec<String> {
        let mut shown: Vec<String> = self
            .names()
            .take(SHOWN_NAMES)
            .map(|name| match name.get(..SHOWN_NAME_BYTES) {
                Some(start) if start.len() < name.len() => {
                    format!("{}...", String::from_utf8_lossy(start))
                }
                _ => String::from_utf8_lossy(name).into_owned(),
            })
            .collect();
        let left_out = self.names().skip(SHOWN_NAMES).count();
        if left_out > 0 {
            shown.push(format!("... {left_out} more"));
        }
        shown
    }
}
