//! [`Config::openssh_connection`]: the connection protocol as OpenSSH's sshd
//! speaks it. The expectations are sshd 10.0's answers to the same packets,
//! recorded with a raw client.

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use byteorder::{BigEndian, ByteOrder};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::*;
use crate::tests::raw_no_crypto::{
    encode_string, no_crypto_server_config, push_u32, raw_client_no_crypto_kex, read_packet,
    read_ssh_id, ssh_packet,
};

const DISCONNECT: u8 = 1;
const SERVICE_REQUEST: u8 = 5;
const USERAUTH_REQUEST: u8 = 50;
const USERAUTH_SUCCESS: u8 = 52;
const GLOBAL_REQUEST: u8 = 80;
const REQUEST_FAILURE: u8 = 82;
const OPEN: u8 = 90;
const OPEN_CONFIRMATION: u8 = 91;
const OPEN_FAILURE: u8 = 92;
const WINDOW_ADJUST: u8 = 93;
const DATA: u8 = 94;
const EXTENDED_DATA: u8 = 95;
const EOF: u8 = 96;
const CLOSE: u8 = 97;
const REQUEST: u8 = 98;
const SUCCESS: u8 = 99;
const FAILURE: u8 = 100;

/// The window the handler grants when a program starts.
const GRANT: u32 = 100;
/// `Config::window_size` of these tests: a tenth of it may be exceeded.
const WINDOW_MAX: u32 = 1000;

#[derive(Default)]
struct Shared {
    events: Vec<String>,
    handle: Option<Handle>,
}

#[derive(Clone)]
struct Probe {
    shared: Arc<Mutex<Shared>>,
    defer_open: bool,
    prove: bool,
    disconnect_open: bool,
}

impl Probe {
    fn record(&self, event: String) {
        self.shared.lock().unwrap().events.push(event);
    }
}

impl Handler for Probe {
    type Error = crate::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("open {}", channel.id()));
        self.shared.lock().unwrap().handle = Some(session.handle());
        let limit = session.common.encrypted.as_ref().map(|enc| enc.output_limit);
        self.record(format!("holds {}", limit.unwrap()));
        if self.disconnect_open {
            // As sshd after `no-more-sessions@openssh.com`: the reply
            // handle is dropped, and no refusal follows the disconnect.
            session.disconnect(
                Disconnect::ProtocolError,
                "Possible attack: attempt to open a session after additional sessions disabled",
                "",
            )?;
            drop(reply);
            return Ok(());
        }
        if self.defer_open {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                reply.accept_with_window(0).await;
            });
        } else {
            reply.accept_with_window(0).await;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.grant_window(channel, GRANT)?;
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("data {channel} {}", data.len()));
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("eof {channel}"));
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("close {channel}"));
        Ok(())
    }

    async fn request_other(
        &mut self,
        channel: Option<ChannelId>,
        name: &[u8],
        data: &[u8],
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.record(format!("request {channel:?} {name:?} {data:?}"));
        Ok(false)
    }

    async fn message_failed(&mut self, message: &[u8], _session: &mut Session) {
        self.record(format!("failed {message:?}"));
    }

    async fn inexact_text(
        &mut self,
        message: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("inexact {message:?}"));
        Ok(())
    }

    async fn channel_open_refused(
        &mut self,
        channel_type: &[u8],
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("refused {channel_type:?} {data:?}"));
        Ok(())
    }

    async fn host_keys_prove(
        &mut self,
        proofs: &[HostKeyProof<'_>],
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let signs = proofs.iter().filter(|proof| proof.signs).count();
        self.record(format!("prove {} {signs}", proofs.len()));
        Ok(self.prove)
    }

    async fn channel_message_ignored(
        &mut self,
        channel: u32,
        message: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("ignored {channel} {} {}", message[0], message.len()));
        Ok(())
    }

    async fn protocol_error(
        &mut self,
        description: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record(format!("error {description}"));
        Ok(())
    }
}

/// The server's end of a connection, which gives no more once `left` bytes
/// were read.
struct Gated<S> {
    socket: S,
    left: Arc<AtomicUsize>,
    /// The most the server had to write at once.
    held: Arc<AtomicUsize>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Gated<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let left = self.left.load(Ordering::SeqCst);
        if left == 0 {
            return Poll::Pending;
        }
        let before = buf.filled().len();
        let read = Pin::new(&mut self.socket).poll_read(cx, buf);
        let taken = buf.filled().len() - before;
        self.left.store(left.saturating_sub(taken), Ordering::SeqCst);
        read
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Gated<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.held.fetch_max(data.len(), Ordering::SeqCst);
        Pin::new(&mut self.socket).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

struct Raw {
    keys: Vec<PrivateKey>,
    stream: tokio::net::TcpStream,
    /// How many bytes the server may still read.
    left: Arc<AtomicUsize>,
    shared: Arc<Mutex<Shared>>,
    /// What came before the expected packet and was skipped.
    host_keys: usize,
}

struct Options {
    client_id: &'static [u8],
    defer_open: bool,
    prove: bool,
    disconnect_open: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            client_id: b"SSH-2.0-OpenSSH_10.0p2 Debian-7",
            defer_open: false,
            prove: true,
            disconnect_open: false,
        }
    }
}

impl Raw {
    async fn connect(options: Options) -> Self {
        let mut config = Arc::try_unwrap(no_crypto_server_config()).unwrap();
        config.openssh_connection = true;
        config.manual_window = true;
        config.window_size = WINDOW_MAX;
        // No key exchange by time.
        config.limits.rekey_time_limit = Duration::MAX;
        let keys = config.keys.clone();
        let config = Arc::new(config);
        let left = Arc::new(AtomicUsize::new(usize::MAX));
        let shared = Arc::new(Mutex::new(Shared::default()));
        let probe = Probe {
            shared: shared.clone(),
            defer_open: options.defer_open,
            prove: options.prove,
            disconnect_open: options.disconnect_open,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gate = left.clone();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let socket = Gated { socket, left: gate, held: Default::default() };
            let running = run_stream(config, socket, probe).await.unwrap();
            let _ = running.await;
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(options.client_id).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        read_ssh_id(&mut stream).await.unwrap();
        let _kexinit = read_packet(&mut stream).await.unwrap();
        raw_client_no_crypto_kex(&mut stream).await.unwrap();
        let mut raw = Self {
            keys,
            stream,
            left,
            shared,
            host_keys: 0,
        };
        let mut service = vec![SERVICE_REQUEST];
        encode_string(&mut service, b"ssh-userauth");
        raw.send(&service).await;
        raw.recv().await;
        let mut auth = vec![USERAUTH_REQUEST];
        encode_string(&mut auth, b"test");
        encode_string(&mut auth, b"ssh-connection");
        encode_string(&mut auth, b"none");
        raw.send(&auth).await;
        assert_eq!(raw.recv().await[0], USERAUTH_SUCCESS);
        raw
    }

    async fn send(&mut self, payload: &[u8]) {
        self.stream.write_all(&ssh_packet(payload)).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    /// The next packet, past the host key announcement.
    async fn recv(&mut self) -> Vec<u8> {
        loop {
            let packet = tokio::time::timeout(Duration::from_secs(3), read_packet(&mut self.stream))
                .await
                .expect("no packet")
                .expect("connection ended");
            if packet[0] == GLOBAL_REQUEST && name_of(&packet[1..]) == b"hostkeys-00@openssh.com"
            {
                self.host_keys += 1;
                continue;
            }
            return packet;
        }
    }

    /// Nothing comes for a while.
    async fn silent(&mut self) {
        loop {
            let next =
                tokio::time::timeout(Duration::from_millis(150), read_packet(&mut self.stream))
                    .await;
            match next {
                Err(_) => return,
                Ok(Ok(packet))
                    if packet[0] == GLOBAL_REQUEST
                        && name_of(&packet[1..]) == b"hostkeys-00@openssh.com" =>
                {
                    self.host_keys += 1;
                }
                next => panic!("unexpected packet {next:?}"),
            }
        }
    }

    /// The connection ends without a message (sshd's `fatal`).
    async fn ended(&mut self) {
        let next = tokio::time::timeout(Duration::from_secs(3), read_packet(&mut self.stream))
            .await
            .expect("connection still open");
        assert!(next.is_err(), "unexpected packet {next:?}");
    }

    /// The connection ends with sshd's protocol error `text`.
    async fn disconnected(&mut self, text: &str) {
        let packet = self.recv().await;
        assert_eq!(packet[0], DISCONNECT, "{packet:?}");
        assert_eq!(BigEndian::read_u32(&packet[1..5]), 2);
        assert_eq!(name_of(&packet[5..]), text.as_bytes());
        assert!(self.events().contains(&format!("error {text}")));
    }

    async fn open(&mut self, sender: u32) -> u32 {
        self.open_with(sender, 1 << 21, 32768).await
    }

    async fn open_with(&mut self, sender: u32, window: u32, max_packet: u32) -> u32 {
        let mut open = vec![OPEN];
        encode_string(&mut open, b"session");
        push_u32(&mut open, sender);
        push_u32(&mut open, window);
        push_u32(&mut open, max_packet);
        self.send(&open).await;
        let confirmation = self.recv().await;
        assert_eq!(confirmation[0], OPEN_CONFIRMATION, "{confirmation:?}");
        assert_eq!(BigEndian::read_u32(&confirmation[1..5]), sender);
        // A session opens without a window and with sshd's packet size.
        assert_eq!(BigEndian::read_u32(&confirmation[9..13]), 0);
        assert_eq!(BigEndian::read_u32(&confirmation[13..17]), 32768);
        BigEndian::read_u32(&confirmation[5..9])
    }

    async fn exec(&mut self, channel: u32) {
        let mut exec = request(channel, b"exec", true);
        encode_string(&mut exec, b"true");
        self.send(&exec).await;
        let adjust = self.recv().await;
        assert_eq!(adjust, message(WINDOW_ADJUST, &[channel, GRANT]));
        assert_eq!(self.recv().await, message(SUCCESS, &[channel]));
    }

    fn handle(&self) -> Handle {
        self.shared.lock().unwrap().handle.clone().unwrap()
    }

    fn events(&self) -> Vec<String> {
        self.shared.lock().unwrap().events.clone()
    }

    /// Wait until the handler saw `event`.
    async fn saw(&self, event: &str) {
        for _ in 0..300 {
            if self.events().iter().any(|seen| seen == event) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{event:?} not in {:?}", self.events());
    }
}

/// The string at the start of `body`.
pub(super) fn name_of(body: &[u8]) -> &[u8] {
    let len = BigEndian::read_u32(&body[..4]) as usize;
    &body[4..4 + len]
}

fn message(kind: u8, numbers: &[u32]) -> Vec<u8> {
    let mut message = vec![kind];
    for number in numbers {
        push_u32(&mut message, *number);
    }
    message
}

fn request(channel: u32, name: &[u8], want_reply: bool) -> Vec<u8> {
    let mut request = message(REQUEST, &[channel]);
    encode_string(&mut request, name);
    request.push(u8::from(want_reply));
    request
}

fn data(channel: u32, len: usize) -> Vec<u8> {
    let mut data = message(DATA, &[channel]);
    encode_string(&mut data, &vec![b'x'; len]);
    data
}

#[tokio::test]
async fn channels_are_numbered_from_zero_and_reused_after_both_closes() {
    let mut raw = Raw::connect(Options::default()).await;
    assert_eq!(raw.open(10).await, 0);
    assert_eq!(raw.open(11).await, 1);

    // The client's close is the handler's to answer: the number stays taken.
    raw.send(&message(CLOSE, &[0])).await;
    raw.saw("close 0").await;
    raw.silent().await;
    assert_eq!(raw.open(12).await, 2);

    raw.handle().close(ChannelId(0)).await.unwrap();
    assert_eq!(raw.recv().await, message(CLOSE, &[10]));
    assert_eq!(raw.open(13).await, 0);

    // The server closes first: the number is free once the client answered.
    raw.handle().close(ChannelId(1)).await.unwrap();
    assert_eq!(raw.recv().await, message(CLOSE, &[11]));
    assert_eq!(raw.open(14).await, 3);
    raw.send(&message(CLOSE, &[1])).await;
    assert_eq!(raw.open(15).await, 1);
}

#[tokio::test]
async fn a_request_before_the_open_is_answered_is_ignored() {
    let mut raw = Raw::connect(Options {
        defer_open: true,
        ..Options::default()
    })
    .await;
    let mut open = vec![OPEN];
    encode_string(&mut open, b"session");
    push_u32(&mut open, 7);
    push_u32(&mut open, 1 << 21);
    push_u32(&mut open, 32768);
    raw.send(&open).await;
    raw.send(&request(0, b"exec", true)).await;
    raw.saw(&format!("ignored 0 {REQUEST} 14")).await;
    let confirmation = raw.recv().await;
    assert_eq!(confirmation[0], OPEN_CONFIRMATION);
    assert_eq!(BigEndian::read_u32(&confirmation[5..9]), 0);
}

#[tokio::test]
async fn a_second_close_from_the_client_is_ignored() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open(0).await;
    raw.exec(channel).await;
    raw.send(&message(CLOSE, &[channel])).await;
    raw.send(&message(CLOSE, &[channel])).await;
    raw.send(&data(channel, 1)).await;
    raw.send(&message(EOF, &[channel])).await;
    raw.saw(&format!("ignored 0 {EOF} 5")).await;
    raw.silent().await;
    assert_eq!(
        raw.events().iter().filter(|seen| *seen == "close 0").count(),
        1
    );

    raw.handle().exit_status_request(ChannelId(0), 0).await.unwrap();
    raw.handle().eof(ChannelId(0)).await.unwrap();
    raw.handle().end_of_write(ChannelId(0), false).await.unwrap();
    raw.handle().close(ChannelId(0)).await.unwrap();
    // No end of file and no eow@openssh.com after the client's close.
    let status = raw.recv().await;
    assert_eq!(&status[..5], &message(REQUEST, &[0])[..]);
    assert_eq!(name_of(&status[5..]), b"exit-status");
    assert_eq!(raw.recv().await, message(CLOSE, &[0]));

    raw.send(&data(channel, 1)).await;
    raw.disconnected("data packet referred to nonexistent channel 0")
        .await;
}

#[tokio::test]
async fn what_comes_after_the_servers_close_is_ignored_until_the_clients() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open(0).await;
    raw.exec(channel).await;
    raw.handle().close(ChannelId(0)).await.unwrap();
    assert_eq!(raw.recv().await, message(CLOSE, &[0]));

    raw.send(&request(channel, b"foo", true)).await;
    raw.send(&data(channel, 1)).await;
    raw.send(&message(EOF, &[channel])).await;
    raw.send(&message(WINDOW_ADJUST, &[channel, 1])).await;
    raw.silent().await;
    raw.send(&message(CLOSE, &[channel])).await;
    raw.send(&request(channel, b"foo", true)).await;
    raw.disconnected("server_input_channel_req: unknown channel 0")
        .await;
}

#[tokio::test]
async fn messages_for_channels_that_do_not_exist_end_the_connection_as_sshd() {
    let mut extended = message(EXTENDED_DATA, &[5, 1]);
    encode_string(&mut extended, b"x");
    let mut failure = message(OPEN_FAILURE, &[5, 1]);
    encode_string(&mut failure, b"");
    encode_string(&mut failure, b"");
    let mut wide_data = message(DATA, &[0x8000_0000]);
    encode_string(&mut wide_data, b"x");
    let mut eof_with_tail = message(EOF, &[0]);
    eof_with_tail.push(b'x');
    let mut close_with_tail = message(CLOSE, &[0]);
    close_with_tail.push(b'x');
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (data(5, 1), "data packet referred to nonexistent channel 5"),
        (
            extended,
            "extended data packet referred to nonexistent channel 5",
        ),
        (
            message(EOF, &[5]),
            "ieof packet referred to nonexistent channel 5",
        ),
        (
            message(CLOSE, &[5]),
            "oclose packet referred to nonexistent channel 5",
        ),
        (
            message(OPEN_CONFIRMATION, &[5, 1, 0, 32768]),
            "open confirmation packet referred to nonexistent channel 5",
        ),
        (
            failure,
            "open failure packet referred to nonexistent channel 5",
        ),
        (
            request(0x8000_0001, b"foo", true),
            "server_input_channel_req: unknown channel -2147483647",
        ),
        (wide_data, "Invalid data channel id"),
        (
            message(WINDOW_ADJUST, &[0x8000_0000, 1]),
            "Invalid window adjust channel id",
        ),
        (vec![DATA, 0, 0], "Invalid data message"),
        (eof_with_tail, "Invalid ieof message"),
        (close_with_tail, "Invalid oclose message"),
        (
            message(OPEN_CONFIRMATION, &[0, 1, 0, 32768]),
            "Received open confirmation for non-opening channel 0.",
        ),
    ];
    for (packet, text) in cases {
        let mut raw = Raw::connect(Options::default()).await;
        raw.open(0).await;
        raw.send(&packet).await;
        raw.disconnected(text).await;
    }
}

#[tokio::test]
async fn a_window_adjustment_for_no_channel_is_ignored() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.send(&message(WINDOW_ADJUST, &[5, 1])).await;
    raw.saw(&format!("ignored 5 {WINDOW_ADJUST} 9")).await;
    raw.silent().await;
    assert_eq!(raw.open(0).await, 0);
}

#[tokio::test]
async fn a_window_adjustment_past_the_limit_ends_the_connection_without_a_message() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open(0).await;
    raw.send(&message(WINDOW_ADJUST, &[channel, u32::MAX])).await;
    raw.ended().await;
}

#[tokio::test]
async fn channel_data_is_taken_as_sshd_takes_it() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open(0).await;
    // The program has not started: no window, the data is dropped.
    raw.send(&data(channel, 5)).await;
    raw.saw(&format!("ignored 0 {DATA} 14")).await;

    raw.exec(channel).await;
    raw.send(&data(channel, GRANT as usize)).await;
    raw.saw("data 0 100").await;
    // Up to a tenth of the window granted at once may come past the window.
    raw.send(&data(channel, (WINDOW_MAX / 10) as usize)).await;
    raw.saw("data 0 100").await;
    // Extended data is dropped.
    let mut extended = message(EXTENDED_DATA, &[channel, 1]);
    encode_string(&mut extended, b"x");
    raw.send(&extended).await;
    raw.saw(&format!("ignored 0 {EXTENDED_DATA} 14")).await;
    raw.silent().await;
    raw.send(&data(channel, 1)).await;
    raw.disconnected("channel 0: peer ignored channel window")
        .await;
    assert_eq!(
        raw.events().iter().filter(|seen| *seen == "data 0 100").count(),
        2
    );
}

#[tokio::test]
async fn a_packet_above_the_maximum_is_dropped() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open(0).await;
    raw.exec(channel).await;
    raw.handle().grant_window(ChannelId(0), 32768 * 2).unwrap();
    assert_eq!(raw.recv().await, message(WINDOW_ADJUST, &[0, 32768 * 2]));
    raw.send(&data(channel, 32769)).await;
    raw.saw(&format!("ignored 0 {DATA} 32778")).await;
    raw.send(&data(channel, 32768)).await;
    raw.saw("data 0 32768").await;
}

#[tokio::test]
async fn after_the_clients_end_of_file_data_is_counted_and_extended_data_refused() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open(0).await;
    raw.exec(channel).await;
    raw.send(&message(EOF, &[channel])).await;
    raw.saw("eof 0").await;
    raw.send(&data(channel, GRANT as usize)).await;
    raw.saw(&format!("ignored 0 {DATA} 109")).await;
    let mut extended = message(EXTENDED_DATA, &[channel, 1]);
    encode_string(&mut extended, b"x");
    raw.send(&extended).await;
    raw.disconnected("Received extended_data after EOF on channel 0.")
        .await;
}

#[tokio::test]
async fn a_client_may_take_no_packets() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.open_with(0, 1 << 21, 0).await;
    raw.exec(0).await;
    raw.handle()
        .data(ChannelId(0), bytes::Bytes::from_static(b"held"))
        .await
        .unwrap();
    raw.silent().await;
    raw.send(&message(WINDOW_ADJUST, &[0, 10])).await;
    raw.silent().await;
    // The connection goes on.
    assert_eq!(raw.open(1).await, 1);
}

/// What gathered while the client's window was shut goes out in as few
/// messages as it fits into, one of each stream at a time, and the end of
/// file behind the last.
#[tokio::test]
async fn output_that_waited_goes_out_together() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.open_with(0, 0, 32768).await;
    raw.exec(0).await;
    let handle = raw.handle();
    let data = |data: Vec<u8>| handle.data(ChannelId(0), data);
    let errors = |data: Vec<u8>| handle.extended_data(ChannelId(0), 1, data);
    data(b"abc".to_vec()).await.unwrap();
    errors(b"e".to_vec()).await.unwrap();
    raw.silent().await;
    data(vec![b'g'; 20_000]).await.unwrap();
    errors(b"f".to_vec()).await.unwrap();
    data(vec![b'g'; 20_000]).await.unwrap();
    handle.eof(ChannelId(0)).await.unwrap();
    raw.silent().await;
    let shown = |kind: u8, numbers: &[u32], data: &[u8]| {
        let mut shown = message(kind, numbers);
        encode_string(&mut shown, data);
        shown
    };
    raw.send(&message(WINDOW_ADJUST, &[0, 2])).await;
    assert_eq!(raw.recv().await, shown(DATA, &[0], b"ab"));
    raw.silent().await;
    raw.send(&message(WINDOW_ADJUST, &[0, 1 << 20])).await;
    let large = vec![b'g'; 40_000];
    let joined = [b"c".as_slice(), &large[..32_767]].concat();
    assert_eq!(raw.recv().await, shown(DATA, &[0], &joined));
    assert_eq!(raw.recv().await, shown(EXTENDED_DATA, &[0, 1], b"ef"));
    assert_eq!(raw.recv().await, shown(DATA, &[0], &large[32_767..]));
    assert_eq!(raw.recv().await, message(EOF, &[0]));
}

/// More than one round holds is answered whole and in order.
#[tokio::test]
async fn what_a_client_sends_at_once_is_answered_in_rounds() {
    let mut raw = Raw::connect(Options::default()).await;
    let pings: Vec<Vec<u8>> = (0..400u32)
        .map(|number| {
            let mut ping = vec![msg::PING];
            encode_string(&mut ping, &number.to_be_bytes().repeat(250));
            ping
        })
        .collect();
    for ping in &pings {
        raw.send(ping).await;
    }
    for ping in &pings {
        assert_eq!(raw.recv().await[1..], ping[1..]);
    }
}

/// What is held is written before an answer that goes past the limit with it.
#[tokio::test]
async fn a_large_ping_is_answered_apart_from_what_is_held() {
    const LARGE: usize = 250_000;
    let mut session = authenticated_session();
    let config = Arc::get_mut(&mut session.common.config).unwrap();
    config.openssh_connection = true;
    let enc = session.common.encrypted.as_mut().unwrap();
    enc.output_limit = crate::session::MAX_HELD_OUTPUT;
    // All of it is there when the server starts.
    let (mut peer, socket) = tokio::io::duplex(1 << 20);
    for len in [40_000, 40_000, 40_000, LARGE] {
        let mut ping = vec![msg::PING];
        encode_string(&mut ping, &vec![b'x'; len]);
        peer.write_all(&ssh_packet(&ping)).await.unwrap();
    }
    let held = Arc::new(AtomicUsize::new(0));
    let socket = Gated {
        socket,
        left: Arc::new(AtomicUsize::new(usize::MAX)),
        held: held.clone(),
    };
    tokio::spawn(session.run(SshRead::new(socket), TestEnd));
    for _ in 0..4 {
        assert_eq!(read_packet(&mut peer).await.unwrap()[0], msg::PONG);
    }
    let held = held.load(Ordering::SeqCst);
    assert!((LARGE..LARGE + 100).contains(&held), "{held}");
}

/// The answer to a PING is held once, in no more memory than it needs.
#[tokio::test]
async fn a_large_ping_is_answered_without_a_copy() {
    const LARGE: usize = 250_000;
    let mut session = authenticated_session();
    Arc::get_mut(&mut session.common.config).unwrap().openssh_connection = true;
    let mut ping = vec![msg::PING];
    encode_string(&mut ping, &vec![b'x'; LARGE]);
    reply(&mut session, &mut TestEnd, &mut incoming(ping)).await.unwrap();
    assert_eq!(session.common.encrypted.as_ref().unwrap().write.capacity(), 0);
    let output = &session.common.packet_writer.buffer().buffer;
    assert!(output.len() > LARGE);
    assert!(output.capacity() < LARGE + LARGE / 4 + 200, "{}", output.capacity());
}

/// A stream can make the client wait before each message, also where more of
/// them came at once: none is read ahead.
#[tokio::test]
async fn a_stream_is_asked_before_each_message() {
    let mut raw = Raw::connect(Options::default()).await;
    let mut ping = vec![msg::PING];
    encode_string(&mut ping, b"x");
    raw.silent().await;
    let packet = ssh_packet(&ping);
    raw.left.store(packet.len(), Ordering::SeqCst);
    raw.stream.write_all(&packet.repeat(3)).await.unwrap();
    assert_eq!(raw.recv().await[0], msg::PONG);
    raw.silent().await;
}

/// Output is for the channel that has its number when it is written: the one
/// just accepted, also where the server has not seen yet that it was, and
/// not the one that comes after.
#[tokio::test]
async fn output_is_for_the_channel_of_its_time() {
    struct Accepting;

    impl Handler for Accepting {
        type Error = crate::Error;

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            let handle = session.handle();
            let written = handle.data(channel.id(), "early").await;
            written.map_err(|_| crate::Error::SendError)
        }
    }

    let mut session = authenticated_session();
    Arc::get_mut(&mut session.common.config).unwrap().openssh_connection = true;
    let handle = session.handle();
    handle.data(ChannelId(0), "before").await.unwrap();
    handle.extended_data(ChannelId(0), 1, "before").await.unwrap();

    let mut open = vec![OPEN];
    encode_string(&mut open, b"session");
    for number in [7, 1 << 21, 32768] {
        push_u32(&mut open, number);
    }
    reply(&mut session, &mut Accepting, &mut incoming(open)).await.unwrap();
    let waits = |session: &Session| {
        let enc = session.common.encrypted.as_ref().unwrap();
        enc.channels[&ChannelId(0)].has_pending_data()
    };
    for early in [false, false, true] {
        let message = session.receiver.try_recv().unwrap();
        session.dispatch_msg(message).unwrap();
        assert_eq!(waits(&session), early);
    }
}

/// Data written behind the acceptance of a channel finds the channel, also
/// when another thread queues both while the session looks for messages.
#[test]
fn output_behind_an_acceptance_is_not_lost() {
    struct Passes(Option<(ChannelId, ChannelOpenHandle)>);

    impl Handler for Passes {
        type Error = crate::Error;

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            self.0 = Some((channel.id(), reply));
            Ok(())
        }
    }

    let mut session = authenticated_session();
    let handle = session.handle();
    let (opened, accepts) = std::sync::mpsc::channel::<(ChannelId, ChannelOpenHandle)>();
    let (wrote, written) = std::sync::mpsc::channel();
    let accepting = std::thread::spawn(move || {
        for (id, reply) in accepts {
            futures::executor::block_on(async {
                reply.accept().await;
                handle.data(id, "x").await.unwrap();
            });
            wrote.send(()).unwrap();
        }
    });
    let mut lost = 0;
    for number in 0..100_000 {
        let mut open = vec![OPEN];
        encode_string(&mut open, b"session");
        for value in [number, 0, 32768] {
            push_u32(&mut open, value);
        }
        let mut handler = Passes(None);
        let mut open = incoming(open);
        let opening = reply(&mut session, &mut handler, &mut open);
        futures::executor::block_on(opening).unwrap();
        let (id, reply) = handler.0.unwrap();
        opened.send((id, reply)).unwrap();
        while written.try_recv().is_err() {
            session.take_queued().unwrap();
        }
        session.take_queued().unwrap();
        let enc = session.common.encrypted.as_mut().unwrap();
        let channel = enc.channels.remove(&id).unwrap();
        lost += usize::from(!channel.has_pending_data());
        enc.write.clear();
    }
    drop(opened);
    accepting.join().unwrap();
    assert_eq!(lost, 0);
}

/// The packet of `payload` as the session takes it.
fn incoming(payload: Vec<u8>) -> IncomingSshPacket {
    IncomingSshPacket {
        buffer: payload,
        seqn: Wrapping(1),
    }
}

/// A channel the application closed and does not read any more does not hold
/// up the session, also while output waits that goes before the close.
#[tokio::test]
async fn a_channel_that_is_to_be_closed_does_not_hold_up_the_session() {
    struct Keeps(Vec<Channel<Msg>>);

    impl Handler for Keeps {
        type Error = crate::Error;

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            self.0.push(channel);
            Ok(())
        }
    }

    for openssh in [true, false] {
        let mut handler = Keeps(Vec::new());
        let mut session = authenticated_session();
        let config = Arc::get_mut(&mut session.common.config).unwrap();
        config.openssh_connection = openssh;
        let unread = config.channel_buffer_size;
        let mut open = vec![OPEN];
        encode_string(&mut open, b"session");
        for number in [0, 0, 32768] {
            push_u32(&mut open, number);
        }
        reply(&mut session, &mut handler, &mut incoming(open)).await.unwrap();
        while let Ok(message) = session.priority_receiver.try_recv() {
            session.dispatch_msg(message).unwrap();
        }
        let id = handler.0[0].id();
        session.data(id, "x").unwrap();
        session.eof(id).unwrap();
        session.close(id).unwrap();
        session.flush().unwrap();
        let mut request = request(id.0, b"signal", false);
        encode_string(&mut request, b"TERM");
        let requests = async {
            for _ in 0..unread + 10 {
                let mut packet = incoming(request.clone());
                reply(&mut session, &mut handler, &mut packet).await.unwrap();
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(5), requests).await;
        waited.expect("held up");
        // The window still lets out what waits, and the close behind it.
        let mut adjust = incoming(message(WINDOW_ADJUST, &[id.0, 2]));
        reply(&mut session, &mut handler, &mut adjust).await.unwrap();
        session.flush_pending(id).unwrap();
        let channel = &session.common.encrypted.as_ref().unwrap().channels[&id];
        assert!(channel.local_close_sent);

        // Data for it is dropped from then on, and the client's close ends it.
        let after_close = async {
            for _ in 0..unread + 10 {
                let mut packet = incoming(data(id.0, 1));
                reply(&mut session, &mut handler, &mut packet).await.unwrap();
            }
            let mut close = incoming(message(CLOSE, &[id.0]));
            reply(&mut session, &mut handler, &mut close).await.unwrap();
        };
        let waited = tokio::time::timeout(Duration::from_secs(5), after_close).await;
        waited.expect("held up by data");
        assert!(session.channels.is_empty());
        while let Some(Some(left)) =
            futures::FutureExt::now_or_never(handler.0[0].read_half.receiver.recv()) {
            assert!(!matches!(left, ChannelMsg::Data { .. }));
        }
    }
}

/// A session with `channels` channels, each with `len` bytes of output for a
/// window of `window`.
fn session_with_output(channels: u32, window: u32, len: usize) -> Session {
    let mut session = authenticated_session();
    Arc::get_mut(&mut session.common.config).unwrap().openssh_connection = true;
    let rooms = session.sender.rooms.clone();
    let enc = session.common.encrypted.as_mut().unwrap();
    enc.output_limit = crate::session::MAX_HELD_OUTPUT;
    for _ in 0..channels {
        let id = enc.new_channel(0, 32768);
        let channel = enc.channels.get_mut(&id).unwrap();
        channel.confirmed = true;
        channel.recipient_window_size = window;
        channel.recipient_maximum_packet_size = 32768;
        rooms.give(id, channel);
        enc.push_output(id, None, vec![b'x'; len].into(), None);
    }
    session
}

/// What goes out in one go is limited before it is compressed, too: the rest
/// waits until the session looked at what else there is to do.
#[cfg(feature = "flate2")]
#[tokio::test]
async fn compressed_output_goes_out_in_portions() {
    const LEN: usize = 60_000;
    let mut session = session_with_output(10, u32::MAX, LEN);
    let writer = &mut session.common.packet_writer;
    writer.start_compression(&crate::compression::Compression::Zlib);
    let enc = session.common.encrypted.as_mut().unwrap();
    let mut sent = Vec::new();
    while enc.channels.values().any(|channel| channel.has_sendable_output()) {
        sent.push(enc.send_output(writer).unwrap());
    }
    let most = crate::session::MAX_HELD_OUTPUT + 32768;
    assert!(sent.iter().all(|sent| (1..=most).contains(sent)), "{sent:?}");
    assert_eq!(sent.iter().sum::<usize>(), 10 * LEN);
}

/// A channel whose window is shut has one turn, however often the others
/// send something meanwhile.
#[tokio::test]
async fn a_shut_window_takes_one_turn() {
    let mut session = session_with_output(1, u32::MAX, 60_000);
    let writer = &mut session.common.packet_writer;
    let enc = session.common.encrypted.as_mut().unwrap();
    let id = *enc.channels.keys().next().unwrap();
    enc.channels.get_mut(&id).unwrap().recipient_maximum_packet_size = 1000;
    let shut = session_with_output(1, 0, 10).common.encrypted.unwrap().channels;
    for channel in shut.into_values() {
        enc.channels.insert(ChannelId(7), channel);
    }
    assert_eq!(enc.send_output(writer).unwrap(), 60_000);
    let turns = |id| enc.channels[&id].output.as_ref().unwrap().turns;
    assert_eq!(turns(id), 61);
    assert_eq!(turns(ChannelId(7)), 1);
}

/// Channels that always have more to send leave the others their turn.
#[tokio::test]
async fn busy_channels_do_not_starve_the_others() {
    let mut session = session_with_output(10, u32::MAX, 60_000);
    let writer = &mut session.common.packet_writer;
    let enc = session.common.encrypted.as_mut().unwrap();
    for _ in 0..10 {
        enc.send_output(writer).unwrap();
        writer.buffer().buffer.clear();
        let mut ids: Vec<ChannelId> = enc.channels.keys().copied().collect();
        ids.sort_unstable();
        for id in &ids[..6] {
            enc.push_output(*id, None, vec![b'x'; 60_000].into(), None);
        }
    }
    let mut waits = enc.channels.values().filter(|channel| channel.has_pending_data());
    assert_eq!(waits.by_ref().count(), 6);
}

/// What is written at once waits for room like what is written bit by bit.
#[tokio::test]
async fn a_large_write_waits_for_its_room() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.open_with(0, 0, 32768).await;
    raw.exec(0).await;
    let handle = raw.handle();
    let data: Vec<u8> = (0..300_000u32).map(|at| (at / 7) as u8).collect();
    let mut write = Box::pin(handle.data(ChannelId(0), data.clone()));
    let waited = tokio::time::timeout(Duration::from_millis(200), &mut write);
    assert!(waited.await.is_err(), "more than 64 KiB are held");
    let read = async {
        raw.send(&message(WINDOW_ADJUST, &[0, 1 << 20])).await;
        let mut read = Vec::new();
        while read.len() < data.len() {
            read.extend_from_slice(name_of(&raw.recv().await[5..]));
        }
        read
    };
    let (written, read) = tokio::join!(write, read);
    written.unwrap();
    assert!(read == data);
}

/// What is left of a write that waits for room does not go to the channel
/// that takes over the number meanwhile.
#[tokio::test]
async fn a_large_write_stays_with_its_channel() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.open_with(0, 0, 32768).await;
    let handle = raw.handle();
    let mut write = Box::pin(handle.data(ChannelId(0), vec![b'x'; 200_000]));
    let waited = tokio::time::timeout(Duration::from_millis(200), &mut write);
    assert!(waited.await.is_err(), "more than 64 KiB are held");

    raw.send(&message(CLOSE, &[0])).await;
    handle.close(ChannelId(0)).await.unwrap();
    assert_eq!(raw.recv().await, message(CLOSE, &[0]));
    assert_eq!(raw.open_with(0, 1 << 20, 32768).await, 0);
    let _ = tokio::time::timeout(Duration::from_secs(5), write).await.expect("no room");
    handle.data(ChannelId(0), "y").await.unwrap();
    let mut expected = message(DATA, &[0]);
    encode_string(&mut expected, b"y");
    assert_eq!(raw.recv().await, expected);
}

/// 64 KiB of a channel's output wait for the client's window and not a byte
/// more: what writes them waits then, and nothing else does.
#[tokio::test]
async fn a_shut_window_holds_up_one_program_after_64_kib() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.open_with(0, 0, 32768).await;
    raw.exec(0).await;
    let handle = raw.handle();
    let full = handle.data(ChannelId(0), vec![b'x'; 65_536]);
    tokio::time::timeout(Duration::from_secs(5), full).await.unwrap().unwrap();
    let mut more = Box::pin(handle.extended_data(ChannelId(0), 1, "y"));
    let waited = tokio::time::timeout(Duration::from_millis(200), &mut more);
    assert!(waited.await.is_err(), "more than 64 KiB are held");

    assert_eq!(raw.open(1).await, 1);
    raw.exec(1).await;
    handle.data(ChannelId(1), "z").await.unwrap();
    let mut expected = message(DATA, &[1]);
    encode_string(&mut expected, b"z");
    assert_eq!(raw.recv().await, expected);

    raw.send(&message(WINDOW_ADJUST, &[0, 1])).await;
    let mut expected = message(DATA, &[0]);
    encode_string(&mut expected, b"x");
    assert_eq!(raw.recv().await, expected);
    tokio::time::timeout(Duration::from_secs(5), more).await.unwrap().unwrap();
    // A channel that closes gives its room back to who still waits for it.
    let more = handle.data(ChannelId(0), "z");
    raw.send(&message(CLOSE, &[0])).await;
    tokio::time::timeout(Duration::from_secs(5), more).await.unwrap().unwrap();
}

/// A KEXINIT whose lists are `lists`, followed by `tail`.
pub(super) fn kexinit_of(lists: [&[u8]; 10], follows: u8, tail: &[u8]) -> Vec<u8> {
    let mut payload = vec![msg::KEXINIT];
    payload.extend_from_slice(&[0; 16]);
    for list in lists {
        encode_string(&mut payload, list);
    }
    payload.push(follows);
    push_u32(&mut payload, 0);
    payload.extend_from_slice(tail);
    payload
}

/// The next packet, or `None` once the connection ended.
async fn read_or_end(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(5), read_packet(stream))
        .await
        .expect("an answer or the end")
        .ok()
}

/// What the server answers to the client's KEXINIT `payload` with the
/// algorithms of the tests, and then to a service request: `None` where it
/// ends the connection without a packet.
async fn answer_to_kexinit(payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut config = Arc::try_unwrap(no_crypto_server_config()).unwrap();
    config.openssh_connection = true;
    let config = Arc::new(config);
    let probe = Probe {
        shared: Arc::default(),
        defer_open: false,
        prove: false,
        disconnect_open: false,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if let Ok(running) = run_stream(config, socket, probe).await {
            let _ = running.await;
        }
    });
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"SSH-2.0-OpenSSH_10.0p2 Debian-7\r\n").await.unwrap();
    read_ssh_id(&mut stream).await.unwrap();
    let _kexinit = read_packet(&mut stream).await.unwrap();
    stream.write_all(&ssh_packet(payload)).await.unwrap();
    let newkeys = read_or_end(&mut stream).await?;
    assert_eq!(newkeys, vec![msg::NEWKEYS]);
    stream.write_all(&ssh_packet(&[msg::NEWKEYS])).await.unwrap();
    let mut service = vec![msg::SERVICE_REQUEST];
    encode_string(&mut service, b"ssh-userauth");
    stream.write_all(&ssh_packet(&service)).await.unwrap();
    let mut answers = Vec::new();
    loop {
        let answer = read_or_end(&mut stream).await.expect("an answer");
        let accepted = answer[0] == msg::SERVICE_ACCEPT;
        answers.push(answer);
        if accepted {
            return Some(answers);
        }
    }
}

/// The lists of a KEXINIT as OpenSSH 10.0p1 reads them (`match_list`,
/// `kex_buf2prop`; recorded against `sshd` of the reference): a list ends
/// at its first empty name, a name that is not ASCII or not UTF-8 matches
/// none, a list may hold any number of names up to the packet, and a NUL in
/// a list, trailing bytes or no name in common end the connection without
/// a packet.
#[tokio::test]
async fn kexinit_lists_are_read_as_openssh_reads_them() {
    let none: &[u8] = b"none";
    let lists = |kex: &'static [u8]| [kex, b"ssh-ed25519", none, none, none, none, none, none, b"", b""];
    let ext_info = |answers: &[Vec<u8>]| answers.iter().any(|answer| answer[0] == msg::EXT_INFO);

    // `ext-info-c` after an empty name is no longer in the list.
    let answers = answer_to_kexinit(&kexinit_of(lists(b"none,ext-info-c"), 0, b""))
        .await
        .expect("negotiated");
    assert!(ext_info(&answers));
    let answers = answer_to_kexinit(&kexinit_of(lists(b"none,,ext-info-c"), 0, b""))
        .await
        .expect("negotiated");
    assert!(!ext_info(&answers));
    assert!(answer_to_kexinit(&kexinit_of(lists(b",none"), 0, b"")).await.is_none());
    // A trailing comma ends the list as an empty name does.
    assert!(answer_to_kexinit(&kexinit_of(lists(b"none,"), 0, b"")).await.is_some());

    // Names that are not ASCII, or not UTF-8, match none and end nothing.
    for kex in [
        b"\xc3\xa9x,none".as_slice(),
        b"\xff\xfe,none",
        b"a\x01b,none",
        b"a b,none",
    ] {
        assert!(answer_to_kexinit(&kexinit_of(lists(kex), 0, b"")).await.is_some());
    }
    let mut languages = lists(b"none");
    languages[8] = b"\xff";
    // One NUL may end a list.
    languages[9] = b"a\0";
    assert!(answer_to_kexinit(&kexinit_of(languages, 0, b"")).await.is_some());

    // Any number of names, up to the packet.
    let many = (0..1100)
        .map(|i| format!("x{i}"))
        .chain(["none".to_owned()])
        .collect::<Vec<_>>()
        .join(",");
    let many: &'static [u8] = Box::leak(many.into_bytes().into_boxed_slice());
    assert!(answer_to_kexinit(&kexinit_of(lists(many), 0, b"")).await.is_some());
    let mut keys = lists(b"none");
    keys[1] = many;
    // (`many` has no host key algorithm in common.)
    assert!(answer_to_kexinit(&kexinit_of(keys, 0, b"")).await.is_none());
    let long = [vec![b'x'; 20_000], b",none".to_vec()].concat();
    let long: &'static [u8] = Box::leak(long.into_boxed_slice());
    assert!(answer_to_kexinit(&kexinit_of(lists(long), 0, b"")).await.is_some());

    // What `sshd` refuses ends the connection without a packet.
    assert!(answer_to_kexinit(&kexinit_of(lists(b"a\0b,none"), 0, b"")).await.is_none());
    let mut languages = lists(b"none");
    languages[9] = b"a\0\0";
    assert!(answer_to_kexinit(&kexinit_of(languages, 0, b"")).await.is_none());
    assert!(answer_to_kexinit(&kexinit_of(lists(b"none"), 0, b"\0")).await.is_none());
    assert!(answer_to_kexinit(&kexinit_of(lists(b"x"), 0, b"")).await.is_none());
}

#[tokio::test]
async fn end_of_write_goes_to_recent_openssh_clients_only() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.open(0).await;
    raw.exec(0).await;
    raw.handle().end_of_write(ChannelId(0), false).await.unwrap();
    assert_eq!(raw.recv().await, request(0, b"eow@openssh.com", false));

    for client_id in [
        b"SSH-2.0-libssh_0.10.6".as_slice(),
        b"SSH-2.0-OpenSSH_4.3",
        b"SSH-2.0-Go",
    ] {
        let mut raw = Raw::connect(Options {
            client_id,
            ..Options::default()
        })
        .await;
        raw.open(0).await;
        raw.exec(0).await;
        raw.handle().end_of_write(ChannelId(0), false).await.unwrap();
        raw.handle().close(ChannelId(0)).await.unwrap();
        assert_eq!(raw.recv().await, message(CLOSE, &[0]));
    }

    // Not after the client's end of file.
    let mut raw = Raw::connect(Options::default()).await;
    raw.open(0).await;
    raw.exec(0).await;
    raw.send(&message(EOF, &[0])).await;
    raw.saw("eof 0").await;
    raw.handle().end_of_write(ChannelId(0), false).await.unwrap();
    raw.handle().close(ChannelId(0)).await.unwrap();
    assert_eq!(raw.recv().await, message(CLOSE, &[0]));
}

#[tokio::test]
async fn host_keys_are_announced_right_after_the_authentication() {
    let mut raw = Raw::connect(Options::default()).await;
    let announcement = tokio::time::timeout(Duration::from_secs(3), read_packet(&mut raw.stream))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(announcement[0], GLOBAL_REQUEST);
    assert_eq!(name_of(&announcement[1..]), b"hostkeys-00@openssh.com");

    for client_id in [
        b"SSH-2.0-TTSSH/2.72 Win32".as_slice(),
        b"SSH-2.0-Cisco-1.25",
    ] {
        let mut raw = Raw::connect(Options {
            client_id,
            ..Options::default()
        })
        .await;
        raw.silent().await;
        assert_eq!(raw.open(0).await, 0);
        assert_eq!(raw.host_keys, 0);
    }
}

#[tokio::test]
async fn proving_host_keys_is_the_handlers_to_allow() {
    let mut raw = Raw::connect(Options {
        prove: false,
        ..Options::default()
    })
    .await;
    let mut prove = vec![GLOBAL_REQUEST];
    encode_string(&mut prove, b"hostkeys-prove-00@openssh.com");
    prove.push(1);
    raw.send(&prove).await;
    assert_eq!(raw.recv().await, vec![REQUEST_FAILURE]);
    raw.saw("prove 0 0").await;
}

/// A proof nobody asked to see is not computed, and nothing is answered:
/// the next answer is that of the request after it.
#[tokio::test]
async fn no_proof_is_made_without_a_reply() {
    let mut raw = Raw::connect(Options::default()).await;
    let mut prove = vec![GLOBAL_REQUEST];
    encode_string(&mut prove, b"hostkeys-prove-00@openssh.com");
    prove.push(0);
    for key in &raw.keys {
        encode_string(&mut prove, &key.public_key().to_bytes().unwrap());
    }
    raw.send(&prove).await;
    raw.saw("prove 1 0").await;
    assert_eq!(raw.open(0).await, 0);
}

#[tokio::test]
async fn names_are_read_as_openssh_reads_them() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.open(0).await;
    raw.send(&request(0, b"\xff\xfe", true)).await;
    assert_eq!(raw.recv().await, message(FAILURE, &[0]));
    raw.saw("request Some(ChannelId(0)) [255, 254] []").await;
    raw.send(&request(0, b"foo\0", true)).await;
    assert_eq!(raw.recv().await, message(FAILURE, &[0]));
    raw.saw("request Some(ChannelId(0)) [102, 111, 111] []").await;
    raw.saw(&format!("inexact {:?}", request(0, b"foo\0", true))).await;

    // What a typed method gets is not what came.
    let mut terminal = request(0, b"pty-req", false);
    encode_string(&mut terminal, b"x\xff\0");
    for _ in 0..5 {
        push_u32(&mut terminal, 0);
    }
    raw.send(&terminal).await;
    raw.saw(&format!("inexact {terminal:?}")).await;
    assert_eq!(raw.events().iter().filter(|event| event.starts_with("inexact")).count(), 2);

    let mut global = vec![GLOBAL_REQUEST];
    encode_string(&mut global, b"\xff");
    global.push(1);
    raw.send(&global).await;
    assert_eq!(raw.recv().await, vec![REQUEST_FAILURE]);
    raw.saw("request None [255] []").await;

    let mut open = vec![OPEN];
    encode_string(&mut open, b"\xff");
    push_u32(&mut open, 3);
    push_u32(&mut open, 0);
    push_u32(&mut open, 0);
    raw.send(&open).await;
    let refusal = raw.recv().await;
    assert_eq!(&refusal[..9], &message(OPEN_FAILURE, &[3, 2])[..]);
    assert_eq!(name_of(&refusal[9..]), b"open failed");
    raw.saw("refused [255] []").await;

    let mut env = request(0, b"env", true);
    encode_string(&mut env, b"LANG");
    encode_string(&mut env, b"\xff");
    raw.send(&env).await;
    assert_eq!(raw.recv().await, message(FAILURE, &[0]));
    raw.saw("request Some(ChannelId(0)) [101, 110, 118] [0, 0, 0, 4, 76, 65, 78, 71, 0, 0, 0, 1, 255]")
        .await;

    raw.send(&request(0, b"fo\0o", true)).await;
    raw.ended().await;
    raw.saw(&format!("failed {:?}", request(0, b"fo\0o", true))).await;

    // A command that ends the connection is told of as it came.
    let mut raw = Raw::connect(Options::default()).await;
    raw.open(0).await;
    let mut exec = request(0, b"exec", true);
    encode_string(&mut exec, b"a\0b");
    raw.send(&exec).await;
    raw.ended().await;
    raw.saw(&format!("failed {exec:?}")).await;
}

#[test]
fn terminal_modes_are_read_as_openssh_reads_them() {
    use super::encrypted::decode_terminal_modes;
    use crate::Pty;

    let echo_on_off = [53, 0, 0, 0, 1, 53, 0, 0, 0, 0, 0];
    assert_eq!(
        decode_terminal_modes(&echo_on_off).unwrap(),
        vec![(Pty::ECHO, 0)]
    );
    // Bytes behind the end, or behind an opcode from 160, set no mode.
    assert!(decode_terminal_modes(&[53, 0, 0, 0, 1, 0, b'x']).unwrap().is_empty());
    assert!(decode_terminal_modes(&[53, 0, 0, 0, 1, 200, 0]).unwrap().is_empty());
    assert_eq!(
        decode_terminal_modes(&[53, 0, 0, 0, 1, 200]).unwrap(),
        vec![(Pty::ECHO, 1)]
    );
    // An unknown mode below 160 is skipped with its value.
    assert_eq!(
        decode_terminal_modes(&[150, 0, 0, 0, 9, 53, 0, 0, 0, 1]).unwrap(),
        vec![(Pty::ECHO, 1)]
    );
    assert!(decode_terminal_modes(&[]).unwrap().is_empty());
    assert!(decode_terminal_modes(&[3, 0, 0]).is_err());
    // Any number of modes, each held once.
    let many: Vec<u8> = (0..300u32)
        .flat_map(|i| {
            let mut mode = vec![1 + (i % 100) as u8];
            mode.extend_from_slice(&i.to_be_bytes());
            mode
        })
        .collect();
    let modes = decode_terminal_modes(&many).unwrap();
    assert!(modes.len() <= 100);
    let mut seen = modes.iter().map(|(mode, _)| *mode as u8).collect::<Vec<_>>();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), modes.len());
}

#[tokio::test]
async fn a_handler_that_ends_the_connection_at_an_open_answers_nothing_more() {
    let mut raw = Raw::connect(Options {
        disconnect_open: true,
        ..Options::default()
    })
    .await;
    let mut open = vec![OPEN];
    encode_string(&mut open, b"session");
    push_u32(&mut open, 0);
    push_u32(&mut open, 1 << 21);
    push_u32(&mut open, 32768);
    raw.send(&open).await;
    let packet = raw.recv().await;
    assert_eq!(packet[0], DISCONNECT, "{packet:?}");
    assert_eq!(
        name_of(&packet[5..]),
        b"Possible attack: attempt to open a session after additional sessions disabled"
    );
    raw.ended().await;
}

/// Grants made through a handle before the session runs go out as one
/// adjustment of their sum, and a sum past the largest window grows the
/// window to it.
#[tokio::test]
async fn grants_made_before_the_session_runs_go_out_as_one() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open(0).await;
    raw.exec(channel).await;
    let handle = raw.handle();
    for _ in 0..1000 {
        handle.grant_window(ChannelId(channel), 7).unwrap();
    }
    assert_eq!(raw.recv().await, message(WINDOW_ADJUST, &[channel, 7000]));
    raw.silent().await;
    for _ in 0..2 {
        handle.grant_window(ChannelId(channel), u32::MAX).unwrap();
    }
    let room = u32::MAX - GRANT - 7000;
    assert_eq!(raw.recv().await, message(WINDOW_ADJUST, &[channel, room]));
    handle.grant_window(ChannelId(channel), 1).unwrap();
    raw.silent().await;
}

/// Output past what the server holds at once goes on without a packet of
/// the client, as long as its window is open.
#[tokio::test]
async fn a_silent_client_gets_all_the_output_its_window_takes() {
    for max_packet in [32768, 32000, 16384, 1000] {
        let mut raw = Raw::connect(Options::default()).await;
        let channel = raw.open_with(7, 1 << 24, max_packet).await;
        let handle = raw.handle();
        let total = 32 * 32 * 1024;
        tokio::spawn(async move {
            for _ in 0..32 {
                let piece = vec![b'x'; 32 * 1024];
                handle.data(ChannelId(channel), piece).await.unwrap();
            }
        });
        let mut got = 0;
        while got < total {
            let packet = raw.recv().await;
            assert_eq!(packet[0], DATA);
            got += BigEndian::read_u32(&packet[5..9]) as usize;
        }
        assert_eq!(got, total);
    }
}

/// What was sent before it goes out before the disconnect, and the caller
/// does not wait for the client.
#[tokio::test]
async fn a_disconnect_follows_what_was_sent_before_it() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open(7).await;
    let handle = raw.handle();
    for _ in 0..8 {
        handle.data(ChannelId(channel), vec![b'x'; 60_000]).await.unwrap();
    }
    handle
        .disconnect(Disconnect::ByApplication, "bye".into(), "".into())
        .await
        .unwrap();
    let mut got = 0;
    loop {
        let packet = raw.recv().await;
        if packet[0] == DISCONNECT {
            break;
        }
        assert_eq!(packet[0], DATA);
        got += BigEndian::read_u32(&packet[5..9]);
    }
    assert_eq!(got, 8 * 60_000);
    raw.ended().await;
}

/// A client that opens no window or reads nothing puts a disconnect off for
/// a limited time only.
#[tokio::test]
async fn a_stalling_client_is_disconnected_all_the_same() {
    for window in [10, u32::MAX] {
        let mut raw = Raw::connect(Options::default()).await;
        let channel = raw.open_with(7, window, 32768).await;
        let handle = raw.handle();
        let producer = handle.clone();
        let queued = tokio::spawn(async move {
            while producer
                .data(ChannelId(channel), vec![b'x'; 32 * 1024])
                .await
                .is_ok()
            {}
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!queued.is_finished());
        let started = tokio::time::Instant::now();
        handle
            .disconnect(Disconnect::ByApplication, "bye".into(), "".into())
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(100));
        // The session has ended once its handles are refused.
        tokio::time::timeout(Duration::from_secs(10), queued)
            .await
            .expect("still connected")
            .unwrap();
    }
}

/// An exit status follows the data the window took and does not wait for the
/// rest, which the end of the channel does.
#[tokio::test]
async fn an_exit_status_does_not_wait_for_the_window() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.open_with(0, 1, 32768).await;
    raw.exec(0).await;
    let handle = raw.handle();
    handle.data(ChannelId(0), "abc").await.unwrap();
    handle.eof(ChannelId(0)).await.unwrap();
    handle.exit_status_request(ChannelId(0), 0).await.unwrap();
    handle.close(ChannelId(0)).await.unwrap();
    let shown = |data: &[u8]| {
        let mut shown = message(DATA, &[0]);
        encode_string(&mut shown, data);
        shown
    };
    assert_eq!(raw.recv().await, shown(b"a"));
    assert_eq!(name_of(&raw.recv().await[5..]), b"exit-status");
    raw.silent().await;
    // sshd finds the end of the output only while the window is open.
    raw.send(&message(WINDOW_ADJUST, &[0, 2])).await;
    assert_eq!(raw.recv().await, shown(b"bc"));
    raw.silent().await;
    raw.send(&message(WINDOW_ADJUST, &[0, 1])).await;
    assert_eq!(raw.recv().await, message(EOF, &[0]));
    assert_eq!(raw.recv().await, message(CLOSE, &[0]));
}

/// An overrun of the window is forgiven once a packet fits again, and what
/// comes after the client's end of file still uses the window up.
#[tokio::test]
async fn the_overrun_of_a_window_is_counted_until_a_packet_fits() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open(0).await;
    raw.exec(channel).await;
    let handle = raw.handle();
    for round in 0..3 {
        // The whole window and all that may exceed it, then a packet that
        // fits into what is granted next.
        raw.send(&data(channel, (GRANT + WINDOW_MAX / 10) as usize)).await;
        for _ in 0..500 {
            let seen = raw.events().iter().filter(|seen| *seen == "data 0 200").count();
            if seen > round {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        handle.grant_window(ChannelId(0), GRANT + 1).unwrap();
        assert_eq!(raw.recv().await, message(WINDOW_ADJUST, &[0, GRANT + 1]));
        raw.send(&data(channel, 1)).await;
    }
    raw.send(&message(EOF, &[channel])).await;
    raw.saw("eof 0").await;
    raw.send(&data(channel, GRANT as usize)).await;
    raw.saw(&format!("ignored 0 {DATA} 109")).await;
    raw.silent().await;
    // Connection still up.
    assert_eq!(raw.open(1).await, 1);
}

/// Old clients may send extended data after their end of file.
#[test]
fn extended_data_after_the_end_of_file_is_for_old_clients() {
    for (client_id, allowed) in [
        (&b"SSH-2.0-OpenSSH_2.9p2"[..], true),
        (b"SSH-2.0-OpenSSH_3.0.2p1", true),
        (b"SSH-2.0-OpenSSH_3.1p1", true),
        (b"SSH-2.0-Sun_SSH_1.0.1", true),
        (b"SSH-2.0-OpenSSH_3.2.3p1", false),
        (b"SSH-2.0-OpenSSH_10.0p2", false),
        (b"SSH-2.0-Sun_SSH_1.1", false),
        (b"SSH-2.0", false),
    ] {
        assert_eq!(
            crate::server::compat::extended_data_after_eof(client_id),
            allowed
        );
    }
}

/// The client may open its window up to the largest one, not past it.
#[tokio::test]
async fn a_window_adjustment_up_to_the_limit_is_taken() {
    let mut raw = Raw::connect(Options::default()).await;
    let channel = raw.open_with(0, 10, 32768).await;
    raw.send(&message(WINDOW_ADJUST, &[channel, u32::MAX - 10])).await;
    raw.silent().await;
    assert_eq!(raw.open(1).await, 1);
    raw.send(&message(WINDOW_ADJUST, &[channel, 1])).await;
    raw.ended().await;
}

/// A client whose first line is no identification, or that of another
/// version of the protocol, is told so in clear text.
#[tokio::test]
async fn a_refused_identification_is_answered_with_sshds_text() {
    use tokio::io::AsyncReadExt;

    const INVALID: &str = "Invalid SSH identification string.\r\n";
    const VERSIONS: &str = "Protocol major versions differ.\r\n";
    let long = [&[b'a'; 400][..], b"\r\n"].concat();
    for (line, openssh, text) in [
        (&b"GET / HTTP/1.0\r\n"[..], true, INVALID),
        (b"SSH-2.0\r\n", true, INVALID),
        (b"SSH-1.5-\r\n", true, INVALID),
        (&long, true, INVALID),
        (b"SSH-1.5-x\r\n", true, VERSIONS),
        (b"SSH-3.0-x\n", true, VERSIONS),
        (b"GET / HTTP/1.0\r\n", false, ""),
        (b"SSH-1.5-x\r\n", false, ""),
    ] {
        let mut config = Arc::try_unwrap(no_crypto_server_config()).unwrap();
        config.openssh_connection = openssh;
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(line).await.unwrap();
        let ended = start_stream(Arc::new(config), server, TestEnd).await;
        assert!(matches!(ended.err(), Some(crate::Error::Version)));
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        let (_, answer) = answer.split_once("\r\n").unwrap();
        assert_eq!(answer, text, "{}", String::from_utf8_lossy(line));
    }
}

struct TestEnd;

impl Handler for TestEnd {
    type Error = crate::Error;
}

/// The sessions of a server hold a limited amount of output.
#[tokio::test]
async fn the_output_a_session_holds_is_limited() {
    let mut raw = Raw::connect(Options::default()).await;
    raw.open(0).await;
    raw.saw(&format!("holds {}", crate::session::MAX_HELD_OUTPUT))
        .await;
}

/// OpenSSH's client takes the tags of each UMAC on packets of many sizes,
/// and the server its tags.
#[cfg(all(unix, feature = "mac-umac", feature = "cipher-aes-ctr"))]
#[tokio::test]
async fn the_umac_tags_are_those_of_openssh() {
    struct Printer;

    impl Handler for Printer {
        type Error = crate::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            for len in [1, 2, 900, 1023, 1024, 1025, 2048, 5000, 32_000] {
                session.data(channel, vec![b'x'; len])?;
            }
            session.exit_status_request(channel, data.len() as u32)?;
            session.eof(channel)?;
            session.close(channel)
        }
    }

    let key = PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
    let config = Arc::new(Config {
        keys: vec![key],
        preferred: crate::Preferred {
            mac: Cow::Borrowed(&[
                crate::mac::UMAC_64,
                crate::mac::UMAC_128,
                crate::mac::UMAC_64_ETM,
                crate::mac::UMAC_128_ETM,
            ]),
            ..crate::Preferred::default()
        },
        ..Config::default()
    });
    for mac in [
        "umac-64@openssh.com",
        "umac-128@openssh.com",
        "umac-64-etm@openssh.com",
        "umac-128-etm@openssh.com",
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let server = config.clone();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = run_stream(server, socket, Printer).await.unwrap().await;
        });
        let mut ssh = tokio::process::Command::new("ssh");
        ssh.args(["-F", "none", "-n", "-T", "-p", &port, "-c", "aes128-ctr", "-m", mac]);
        for option in [
            "BatchMode=yes",
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "GlobalKnownHostsFile=/dev/null",
            "UpdateHostKeys=no",
            "IdentityAgent=none",
            "IdentityFile=none",
        ] {
            ssh.args(["-o", option]);
        }
        ssh.args(["test@127.0.0.1", &"c".repeat(101)]);
        ssh.kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(20), ssh.output())
            .await
            .expect("the client does not end")
            .unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(101), "{mac}: {errors}");
        assert_eq!(output.stdout.len(), 43_023, "{mac}: {errors}");
    }
}
