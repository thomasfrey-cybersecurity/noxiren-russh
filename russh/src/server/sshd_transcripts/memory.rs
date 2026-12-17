//! The most memory a connection makes the server hold, as an application
//! that limits the number of its connections has to count it: a client that
//! is logged in fills whatever it can, on a number of channels.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::client::{Client, Offer, Step};
use super::probes;
use crate::server::*;
use crate::session::{MAX_HELD_REPLIES, sealed_at_most};
use crate::tests::raw_no_crypto::{encode_string, push_u32};
use crate::{Channel, msg};

/// What a connection holds, and the most it held.
#[derive(Default)]
struct Memory {
    held: AtomicIsize,
    most: AtomicIsize,
}

/// Counts what a thread allocates and frees, if it asks for that.
struct Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting;

thread_local! {
    static MEMORY: Cell<Option<&'static Memory>> = const { Cell::new(None) };
}

/// The thread holds `change` bytes more.
fn count(change: isize) {
    if let Ok(Some(memory)) = MEMORY.try_with(Cell::get) {
        let held = memory.held.fetch_add(change, Ordering::SeqCst) + change;
        memory.most.fetch_max(held, Ordering::SeqCst);
    }
}

// SAFETY: every call goes to the allocator of the system as it came.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        unsafe { System.dealloc(memory, layout) }
    }
}

/// A socket that takes nothing more while it is `shut`.
struct Shuttable {
    socket: TcpStream,
    shut: Arc<(AtomicBool, AtomicWaker)>,
}

impl AsyncRead for Shuttable {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl AsyncWrite for Shuttable {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.shut.1.register(cx.waker());
        if self.shut.0.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.socket).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

/// What the programs write, which no compression makes smaller.
static NOISE: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
    let mut noise = vec![0; 32 * 1024];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut noise);
    // A command holds no zero.
    noise.iter_mut().for_each(|byte| *byte = (*byte).max(1));
    noise
});

/// Programs that write to both streams without an end.
struct Programs;

impl Handler for Programs {
    type Error = crate::Error;

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        for ext in [None, Some(1)] {
            let (handle, id) = (session.handle(), channel.id());
            tokio::spawn(async move {
                // Borrowed, so that only what the library holds counts.
                for size in [1, 100, 2000].into_iter().cycle() {
                    let data = bytes::Bytes::from_static(&NOISE[..size]);
                    let written = match ext {
                        None => handle.data(id, data).await,
                        Some(ext) => handle.extended_data(id, ext, data).await,
                    };
                    if written.is_err() {
                        return;
                    }
                }
            });
        }
        Ok(())
    }
}

/// Serves two connections, one after the other, on a thread of its own. What
/// the second one holds is counted in `memory`: the first leaves the buffer
/// that each thread keeps for its key exchanges.
fn start(memory: &'static Memory, shut: Arc<(AtomicBool, AtomicWaker)>) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async move {
            let config = Arc::new(super::server::config());
            for counted in [None, Some(memory)] {
                let (socket, _) = listener.accept().unwrap();
                socket.set_nonblocking(true).unwrap();
                let socket = TcpStream::from_std(socket).unwrap();
                MEMORY.set(counted);
                let socket = Shuttable { socket, shut: shut.clone() };
                let _ = run_stream(config.clone(), socket, Programs).await.unwrap().await;
                MEMORY.set(None);
            }
        });
    });
    address
}

/// Nearly as large as a packet can be.
const LARGE: usize = 250_000;

fn with_string(mut message: Vec<u8>, data: &[u8]) -> Vec<u8> {
    encode_string(&mut message, data);
    message
}

/// A client that offers `compression`, with the KEXINIT it sends, as large as
/// a packet can be, once the first key exchange is over.
async fn connect(address: SocketAddr, compression: &'static str) -> (Client, Vec<u8>) {
    let offer = Offer {
        cipher: "aes256-ctr",
        mac: "hmac-sha2-512-etm@openssh.com",
        compression,
        ..Offer::default()
    };
    let language = "x".repeat(LARGE);
    let (cipher, mac) = (offer.cipher, offer.mac);
    let lists = [offer.kex, offer.host_key, cipher, cipher, mac, mac, compression, compression];
    let lists = [&lists[..], &[&language, ""]].concat();
    let lists: [&str; 10] = lists.try_into().unwrap();
    let kexinit = super::kexinit_of(lists.map(str::as_bytes), 0, b"");

    let mut client = Client::connect(address, offer.clone()).await;
    client.server_ident().await;
    client.until(&Step::Raw([offer.ident, b"\r\n"].concat()), "KEXINIT").await;
    let exchange = vec![kexinit.clone(), probes::ecdh_init()];
    client.until(&Step::Send(exchange), "NEWKEYS").await;
    client.until(&Step::Send(vec![vec![msg::NEWKEYS]]), "EXT_INFO").await;
    (client, kexinit)
}

/// The most memory a client with `channels` channels gets the server to hold.
async fn most_held(compression: &'static str, channels: u32) -> isize {
    let memory: &'static Memory = Box::leak(Box::default());
    let shut = Arc::new((AtomicBool::new(false), AtomicWaker::new()));
    let set = |to: bool| {
        shut.0.store(to, Ordering::SeqCst);
        shut.1.wake();
    };
    let address = start(memory, shut.clone());
    drop(connect(address, compression).await);
    let (mut client, kexinit) = connect(address, compression).await;
    client.until(&Step::Send(vec![probes::service(b"ssh-userauth")]), "SERVICE_ACCEPT").await;
    client.until(&Step::Send(vec![probes::password(b"probe", b"probe")]), "USERAUTH_SUCCESS").await;
    let quiet = Duration::from_millis(200);

    // Both streams of each channel fill while its window is shut.
    for number in 0..channels {
        let mut open = vec![msg::CHANNEL_OPEN];
        encode_string(&mut open, b"session");
        for value in [number, 0, 32768] {
            push_u32(&mut open, value);
        }
        client.until(&Step::Send(vec![open]), "CHANNEL_OPEN_CONFIRMATION").await;
    }
    client.step(&Step::Listen, None, quiet, quiet).await;

    // The answers to large messages wait for a client that does not read.
    let ping = |len| with_string(vec![msg::PING], &NOISE.repeat(8)[..len]);
    set(true);
    client.step(&Step::Send(vec![ping(120_000), ping(LARGE)]), Some(0), quiet, quiet).await;
    set(false);
    client.step(&Step::Listen, Some(2), quiet, Duration::from_secs(5)).await;

    // A re-key in which the client asks as much as it may meanwhile.
    let mut ask = with_string(vec![msg::GLOBAL_REQUEST], b"x");
    ask.push(1);
    let mut request = vec![msg::CHANNEL_REQUEST, 0, 0, 0, 0];
    encode_string(&mut request, b"exec");
    request.push(0);
    let large = match channels {
        0 => ping(LARGE),
        _ => with_string(request, &NOISE.repeat(8)[..LARGE]),
    };
    client.until(&Step::Send(vec![kexinit.clone()]), "KEXINIT").await;
    client.step(&Step::Send(vec![ask; 2400]), Some(0), quiet, quiet).await;
    client.step(&Step::Send(vec![large.clone()]), Some(0), quiet, quiet).await;
    client.until(&Step::Send(vec![probes::ecdh_init()]), "NEWKEYS").await;
    client.step(&Step::Send(vec![vec![msg::NEWKEYS]]), None, quiet, quiet).await;

    // Another one, in which the answers are as long as they get: proofs of
    // host keys.
    let mut prove = with_string(vec![msg::GLOBAL_REQUEST], b"hostkeys-prove-00@openssh.com");
    prove.push(1);
    for name in [&b"ssh-ed25519"[..], b"ssh-rsa"] {
        let mut keys = client.known.announced.iter();
        encode_string(&mut prove, keys.find(|key| key[4..].starts_with(name)).unwrap());
    }
    let answer = 1 + (4 + 4 + 11 + 4 + 64) + (4 + 4 + 12 + 4 + 384);
    let count = MAX_HELD_REPLIES / sealed_at_most(answer);
    client.until(&Step::Send(vec![kexinit]), "KEXINIT").await;
    client.step(&Step::Send(vec![prove; count]), Some(0), quiet, 5 * quiet).await;
    client.step(&Step::Send(vec![large]), Some(0), quiet, quiet).await;
    client.until(&Step::Send(vec![probes::ecdh_init()]), "NEWKEYS").await;
    let mut lines = std::mem::take(&mut client.seen);
    lines.extend(client.step(&Step::Send(vec![vec![msg::NEWKEYS]]), None, quiet, 5 * quiet).await);
    let proven = lines.iter().filter(|line| line.contains("REQUEST_SUCCESS")).count();
    assert_eq!(proven, count, "{lines:?}");

    // The windows open, and the client does not read.
    set(true);
    let adjust = |id| {
        let mut adjust = vec![msg::CHANNEL_WINDOW_ADJUST];
        push_u32(&mut adjust, id);
        push_u32(&mut adjust, 1 << 20);
        adjust
    };
    client.step(&Step::Send((0..channels).map(adjust).collect()), Some(0), quiet, quiet).await;
    client.step(&Step::Send(vec![ping(LARGE)]), Some(0), quiet, quiet).await;
    set(false);
    let lines = client.step(&Step::Listen, None, quiet, quiet).await;
    assert!(!lines.iter().any(|line| line == "end" || line == "reset"), "{lines:?}");
    memory.most.load(Ordering::SeqCst)
}

/// With `n` channels that have output of two streams, a connection holds at
/// most `REST + n * CHANNEL` bytes. The channel counts until both sides closed
/// it. Not in it: the buffer of up to 256 KiB each thread keeps for the key
/// exchanges of all its connections, what the application holds, the output
/// it sends from a handler without waiting for room, and input for a
/// [`Channel`] it keeps and does not read.
#[tokio::test(flavor = "multi_thread")]
async fn the_memory_of_a_connection_is_bounded() {
    const CHANNEL: isize = 76 * 1024;
    // Made here, so that no connection is charged for it.
    assert!(!NOISE.is_empty());
    for (compression, rest) in [("none", 1100 * 1024), ("zlib@openssh.com", 1450 * 1024)] {
        let held = tokio::join!(
            most_held(compression, 0),
            most_held(compression, 1),
            most_held(compression, 11)
        );
        println!("{compression}: {held:?} with 0, 1 and 11 channels");
        assert!(held.0 <= rest, "{compression}: {held:?}");
        assert!(held.1 <= rest + CHANNEL, "{compression}: {held:?}");
        assert!(held.2 <= rest + 11 * CHANNEL, "{compression}: {held:?}");
        // The channels were full.
        assert!(held.2 - held.1 >= 10 * 64 * 1024, "{compression}: {held:?}");
    }
}
