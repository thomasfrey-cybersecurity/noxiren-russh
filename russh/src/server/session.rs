use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use channels::WindowSizeRef;
use kex::ServerKex;
use log::debug;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::{Receiver, Sender, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;

use super::*;
use crate::channel_output::{Room, Rooms};
use crate::channels::{Channel, ChannelMsg, ChannelReadHalf, ChannelRef, ChannelWriteHalf};
use crate::kex::{KexCause, SessionKexState};
use crate::{ChannelOpenFailure, map_err, msg};

/// The most bytes of messages handled before the answers are written: what
/// sshd reads at once (`PACKET_MAX_SIZE`).
const MAX_ROUND: usize = 256 * 1024;

/// A connected server session. This type is unique to a client.
#[derive(Debug)]
pub struct Session {
    pub(crate) common: CommonSession<Arc<Config>>,
    pub(crate) sender: Handle,
    pub(crate) priority_receiver: UnboundedReceiver<Msg>,
    pub(crate) receiver: Receiver<Msg>,
    /// Where [`Handle::disconnect`] asks for the end of the connection.
    pub(crate) disconnect_receiver: Receiver<Msg>,
    pub(crate) leaving: Option<Leaving>,
    pub(crate) target_window_size: u32,
    pub(crate) pending_reads: Vec<crate::session::PendingPacket>,
    pub(crate) pending_len: u64,
    /// Bound on `pending_len` for the current key exchange, set by
    /// `begin_rekey`.
    pub(crate) pending_limit: u64,
    /// When the current or last key re-exchange started.
    pub(crate) rekey_started: Option<tokio::time::Instant>,
    pub(crate) host_key_proofs: super::encrypted::HostKeyProofs,
    pub(crate) reads_receiver: UnboundedReceiver<crate::channels::ReadEvent>,
    /// Peer channel opens that the handler has not answered yet
    pub(crate) pending_channel_opens: usize,
    pub(crate) channels: HashMap<ChannelId, ChannelRef>,
    /// Numbers of the channels the client opened and the handler has not
    /// answered yet ([`Config::openssh_connection`]).
    pub(crate) reserved_channels: std::collections::BTreeSet<ChannelId>,
    pub(crate) open_global_requests: VecDeque<GlobalRequestResponse>,
    pub(crate) kex: SessionKexState<ServerKex>,
    pub(super) ext_info: super::ext_info::ExtInfo,
    /// See [`super::encrypted::proof_hash_named`].
    pub(super) proof_hash_named: Option<ssh_key::HashAlg>,
}

/// How long a disconnect asked for through a [`Handle`] waits for what was
/// sent before it: a peer that keeps its window shut, stops reading or does
/// not finish a key exchange cannot put it off any further.
pub(crate) const DISCONNECT_GRACE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

/// How long the client has to close its side after a disconnect asked for
/// through a [`Handle`].
pub(crate) const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// A disconnect asked for through a [`Handle`], on its way out.
#[derive(Debug)]
pub(crate) struct Leaving {
    /// The [`Msg::Disconnect`].
    message: Option<Msg>,
    /// How many messages of the application's queue still go before it.
    behind: usize,
    /// When it goes out whatever waits before it.
    deadline: tokio::time::Instant,
}

impl Leaving {
    /// Leave with the disconnect `message`, behind what the application
    /// queued before it.
    fn new(message: Msg, queue: &Receiver<Msg>) -> Self {
        Self {
            message: Some(message),
            behind: queue.len(),
            deadline: tokio::time::Instant::now() + DISCONNECT_GRACE,
        }
    }
}

/// How a program ended: with a status, or by a signal with whether it dumped
/// its core, a text and the language of that.
enum Exit<'a> {
    Status(u32),
    Signal(Sig, bool, &'a str, &'a str),
}

/// Write the `hostkeys-00@openssh.com` announcement of `keys`, if any.
fn write_host_keys(keys: &[crate::keys::PrivateKey], write: &mut Vec<u8>) -> Result<(), Error> {
    if keys.is_empty() {
        return Ok(());
    }
    push_packet!(write, {
        msg::GLOBAL_REQUEST.encode(write)?;
        "hostkeys-00@openssh.com".encode(write)?;
        0u8.encode(write)?;
        for key in keys {
            key.public_key().to_bytes()?.encode(write)?;
        }
    });
    Ok(())
}

#[derive(Debug)]
pub enum Msg {
    ChannelOpenAgent {
        channel_ref: ChannelRef,
    },
    ChannelOpenSession {
        channel_ref: ChannelRef,
    },
    ChannelOpenDirectTcpIp {
        host_to_connect: String,
        port_to_connect: u32,
        originator_address: String,
        originator_port: u32,
        channel_ref: ChannelRef,
    },
    ChannelOpenDirectStreamLocal {
        socket_path: String,
        channel_ref: ChannelRef,
    },
    ChannelOpenForwardedTcpIp {
        connected_address: String,
        connected_port: u32,
        originator_address: String,
        originator_port: u32,
        channel_ref: ChannelRef,
    },
    ChannelOpenForwardedStreamLocal {
        server_socket_path: String,
        channel_ref: ChannelRef,
    },
    ChannelOpenX11 {
        originator_address: String,
        originator_port: u32,
        channel_ref: ChannelRef,
    },
    TcpIpForward {
        /// Provide a channel for the reply result to request a reply from the server
        reply_channel: Option<oneshot::Sender<Option<u32>>>,
        address: String,
        port: u32,
    },
    CancelTcpIpForward {
        /// Provide a channel for the reply result to request a reply from the server
        reply_channel: Option<oneshot::Sender<bool>>,
        address: String,
        port: u32,
    },
    Disconnect {
        reason: crate::Disconnect,
        description: String,
        language_tag: String,
    },
    Channel(ChannelId, ChannelMsg),
    ChannelOpenReply {
        pending: PendingChannelOpen,
        result: Result<(), ChannelOpenFailure>,
    },
    /// Apply the window grants waiting for a channel (see
    /// [`Config::manual_window`] and [`Handle::grant_window`]).
    WindowGrant {
        id: ChannelId,
    },
    /// Tell an OpenSSH client that the channel takes no more input.
    EndOfWrite {
        id: ChannelId,
        input_left: bool,
    },
    /// Data of a program, extended data if `ext` is its type, and the room
    /// it takes up in the channel ([`Config::openssh_connection`]).
    Output {
        id: ChannelId,
        ext: Option<u32>,
        data: bytes::Bytes,
        room: Option<Room>,
    },
}

impl From<(ChannelId, ChannelMsg)> for Msg {
    fn from((id, msg): (ChannelId, ChannelMsg)) -> Self {
        Msg::Channel(id, msg)
    }
}

pub use crate::PendingChannelOpen;

/// A handle passed to channel-open callbacks that the handler uses to
/// accept or reject the incoming channel request.
///
/// Dropping the handle without calling [`accept`](ChannelOpenHandle::accept) or
/// [`reject`](ChannelOpenHandle::reject) automatically sends an
/// `AdministrativelyProhibited` rejection to the client.
pub type ChannelOpenHandle = crate::ChannelOpenHandleInner<Msg>;

impl ChannelOpenHandle {
    /// Accept the channel open request with a receive window other than the
    /// configured one, as OpenSSH's sshd opens a session with none and grants
    /// it when a program starts ([`Handle::grant_window`]). It needs
    /// [`Config::manual_window`]: without it the window grows to
    /// [`Config::window_size`] with the first data.
    pub async fn accept_with_window(self, window: u32) {
        self.accept_in_window(window);
    }
}

/// How the channels of a session tell it what was read of them, if their
/// receive windows follow the reads. With [`Config::manual_window`] the
/// application grants them, and with [`Config::openssh_connection`] sshd's
/// rules hold: there nobody waits for an event, a channel number may be in use
/// again when one comes, and a client could pile them up during a key exchange
/// it does not finish.
pub(crate) fn read_events(
    config: &Config,
) -> (
    Option<UnboundedSender<crate::channels::ReadEvent>>,
    UnboundedReceiver<crate::channels::ReadEvent>,
) {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let paced = !config.manual_window && !config.openssh_connection;
    (paced.then_some(sender), receiver)
}

#[derive(Clone, Debug)]
/// Handle to a session, used to send messages to a client outside of
/// the request/response cycle.
pub struct Handle {
    /// See [`read_events`].
    pub(crate) reads: Option<UnboundedSender<crate::channels::ReadEvent>>,
    pub(crate) priority_sender: UnboundedSender<Msg>,
    pub(crate) sender: Sender<Msg>,
    /// Apart from `sender`, which the session does not read while a key
    /// exchange runs or a channel waits for its window.
    pub(crate) disconnect_sender: Sender<Msg>,
    pub(crate) channel_buffer_size: usize,
    /// The window grants not yet applied, per channel: a grant adds to
    /// them, and only the first grant of a channel since its grants were
    /// last applied queues a message, so the unbounded priority queue
    /// holds at most one grant per channel.
    pub(crate) window_grants: WindowGrants,
    /// The room for output of each channel, with
    /// [`Config::openssh_connection`].
    pub(crate) rooms: Rooms,
}

/// Window grants waiting for the session, per channel.
pub(crate) type WindowGrants = Arc<std::sync::Mutex<HashMap<ChannelId, u32>>>;

impl Handle {
    /// The queue of a channel this side opens.
    fn channel_queue(&self) -> (crate::channels::QueueSender, crate::channels::QueueReceiver) {
        crate::channels::queue(self.channel_buffer_size, self.reads.is_some())
    }

    /// Send data to the session referenced by this handler. With
    /// [`Config::openssh_connection`] it waits while 64 KiB of the channel's
    /// output wait for the client, as a program waits for a full pipe, and
    /// never for another channel. More than that goes in portions: dropped
    /// while it waits, it may have sent some of them.
    pub async fn data(
        &self,
        id: ChannelId,
        data: impl Into<bytes::Bytes>,
    ) -> Result<(), bytes::Bytes> {
        self.output(id, None, data.into()).await
    }

    async fn output(
        &self,
        id: ChannelId,
        ext: Option<u32>,
        mut data: bytes::Bytes,
    ) -> Result<(), bytes::Bytes> {
        // Another channel may take over the number while this one waits.
        let of = self.rooms.of(id);
        loop {
            let rest = data.clone();
            let room = match &of {
                Some(of) => Room::take(of.clone(), data.len()).await,
                None => None,
            };
            // What finds no room in an empty channel goes in portions.
            let portion = room.as_ref().map_or(data.len(), Room::bytes);
            let portion = data.split_to(portion);
            let sent = self.sender.send(Msg::Output { id, ext, data: portion, room });
            if sent.await.is_err() {
                return Err(rest);
            }
            if data.is_empty() {
                return Ok(());
            }
        }
    }

    /// Send extended data to the session referenced by this handler, as
    /// [`Self::data`].
    pub async fn extended_data(
        &self,
        id: ChannelId,
        ext: u32,
        data: impl Into<bytes::Bytes>,
    ) -> Result<(), bytes::Bytes> {
        self.output(id, Some(ext), data.into()).await
    }

    /// Send EOF to the session referenced by this handler.
    pub async fn eof(&self, id: ChannelId) -> Result<(), ()> {
        self.sender
            .send(Msg::Channel(id, ChannelMsg::Eof))
            .await
            .map_err(|_| ())
    }

    /// Grow a channel's receive window by `bytes`, for use with
    /// [`Config::manual_window`].
    ///
    /// Never waits, so it can be called from a handler, another task or a
    /// non-async thread. The grant is sent after an ongoing key exchange.
    ///
    /// Grants are ignored for a channel that is not open yet (grant after
    /// accepting a channel, or after the client confirmed one the server
    /// opened), that is closing or closed, and when empty; a grant that
    /// would take the window past `u32::MAX` grows it to `u32::MAX`. Without
    /// `manual_window`, a grant adds to russh's own refills. Fails only if
    /// the session has ended.
    ///
    /// Grants made before the session applies them are joined into one, so
    /// that a peer whose data a handler grants window for faster than the
    /// session runs cannot grow its queue.
    pub fn grant_window(&self, id: ChannelId, bytes: u32) -> Result<(), crate::SendError> {
        if self.priority_sender.is_closed() {
            return Err(crate::SendError {});
        }
        if bytes == 0 {
            return Ok(());
        }
        let first = {
            let mut grants = self
                .window_grants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match grants.entry(id) {
                std::collections::hash_map::Entry::Occupied(mut pending) => {
                    let sum = pending.get().saturating_add(bytes);
                    pending.insert(sum);
                    false
                }
                std::collections::hash_map::Entry::Vacant(pending) => {
                    pending.insert(bytes);
                    true
                }
            }
        };
        if first {
            self.priority_sender
                .send(Msg::WindowGrant { id })
                .map_err(|_| crate::SendError {})?;
        }
        Ok(())
    }

    /// Send `eow@openssh.com`, with which OpenSSH's sshd tells an OpenSSH
    /// client that the program behind a channel reads no more input. Tell
    /// with `input_left` whether the program left input unread: sshd sends it
    /// then even after the client ended its input.
    pub async fn end_of_write(&self, id: ChannelId, input_left: bool) -> Result<(), ()> {
        self.sender
            .send(Msg::EndOfWrite { id, input_left })
            .await
            .map_err(|_| ())
    }

    /// Send success to the session referenced by this handler.
    pub async fn channel_success(&self, id: ChannelId) -> Result<(), ()> {
        self.sender
            .send(Msg::Channel(id, ChannelMsg::Success))
            .await
            .map_err(|_| ())
    }

    /// Send failure to the session referenced by this handler.
    pub async fn channel_failure(&self, id: ChannelId) -> Result<(), ()> {
        self.sender
            .send(Msg::Channel(id, ChannelMsg::Failure))
            .await
            .map_err(|_| ())
    }

    /// Close a channel.
    pub async fn close(&self, id: ChannelId) -> Result<(), ()> {
        self.sender
            .send(Msg::Channel(id, ChannelMsg::Close))
            .await
            .map_err(|_| ())
    }

    /// Inform the client of whether they may perform
    /// control-S/control-Q flow control. See
    /// [RFC4254](https://tools.ietf.org/html/rfc4254#section-6.8).
    pub async fn xon_xoff_request(&self, id: ChannelId, client_can_do: bool) -> Result<(), ()> {
        self.sender
            .send(Msg::Channel(id, ChannelMsg::XonXoff { client_can_do }))
            .await
            .map_err(|_| ())
    }

    /// Send the exit status of a program.
    pub async fn exit_status_request(&self, id: ChannelId, exit_status: u32) -> Result<(), ()> {
        self.sender
            .send(Msg::Channel(id, ChannelMsg::ExitStatus { exit_status }))
            .await
            .map_err(|_| ())
    }

    /// Notifies the client that it can open TCP/IP forwarding channels for a port.
    pub async fn forward_tcpip(&self, address: String, port: u32) -> Result<u32, ()> {
        let (reply_send, reply_recv) = oneshot::channel();
        self.sender
            .send(Msg::TcpIpForward {
                reply_channel: Some(reply_send),
                address,
                port,
            })
            .await
            .map_err(|_| ())?;

        match reply_recv.await {
            Ok(Some(port)) => Ok(port),
            Ok(None) => Err(()), // crate::Error::RequestDenied
            Err(e) => {
                error!("Unable to receive TcpIpForward result: {e:?}");
                Err(()) // crate::Error::Disconnect
            }
        }
    }

    /// Notifies the client that it can no longer open TCP/IP forwarding channel for a port.
    pub async fn cancel_forward_tcpip(&self, address: String, port: u32) -> Result<(), ()> {
        let (reply_send, reply_recv) = oneshot::channel();
        self.sender
            .send(Msg::CancelTcpIpForward {
                reply_channel: Some(reply_send),
                address,
                port,
            })
            .await
            .map_err(|_| ())?;
        match reply_recv.await {
            Ok(true) => Ok(()),
            Ok(false) => Err(()), // crate::Error::RequestDenied
            Err(e) => {
                error!("Unable to receive CancelTcpIpForward result: {e:?}");
                Err(()) // crate::Error::Disconnect
            }
        }
    }

    /// Open an agent forwarding channel. This can be used once the client has
    /// confirmed that it allows agent forwarding. See
    /// [PROTOCOL.agent](https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent).
    pub async fn channel_open_agent(&self) -> Result<Channel<Msg>, Error> {
        let (sender, receiver) = self.channel_queue();
        let channel_ref = ChannelRef::new(sender);
        let window_size_ref = channel_ref.window_size().clone();

        self.sender
            .send(Msg::ChannelOpenAgent { channel_ref })
            .await
            .map_err(|_| Error::SendError)?;

        self.wait_channel_confirmation(receiver, window_size_ref)
            .await
    }

    /// Request a session channel (the most basic type of
    /// channel). This function returns `Ok(..)` immediately if the
    /// connection is authenticated, but the channel only becomes
    /// usable when it's confirmed by the server, as indicated by the
    /// `confirmed` field of the corresponding `Channel`.
    pub async fn channel_open_session(&self) -> Result<Channel<Msg>, Error> {
        let (sender, receiver) = self.channel_queue();
        let channel_ref = ChannelRef::new(sender);
        let window_size_ref = channel_ref.window_size().clone();

        self.sender
            .send(Msg::ChannelOpenSession { channel_ref })
            .await
            .map_err(|_| Error::SendError)?;

        self.wait_channel_confirmation(receiver, window_size_ref)
            .await
    }

    /// Open a TCP/IP forwarding channel. This is usually done when a
    /// connection comes to a locally forwarded TCP/IP port. See
    /// [RFC4254](https://tools.ietf.org/html/rfc4254#section-7). The
    /// TCP/IP packets can then be tunneled through the channel using
    /// `.data()`.
    pub async fn channel_open_direct_tcpip<A: Into<String>, B: Into<String>>(
        &self,
        host_to_connect: A,
        port_to_connect: u32,
        originator_address: B,
        originator_port: u32,
    ) -> Result<Channel<Msg>, Error> {
        let (sender, receiver) = self.channel_queue();
        let channel_ref = ChannelRef::new(sender);
        let window_size_ref = channel_ref.window_size().clone();

        self.sender
            .send(Msg::ChannelOpenDirectTcpIp {
                host_to_connect: host_to_connect.into(),
                port_to_connect,
                originator_address: originator_address.into(),
                originator_port,
                channel_ref,
            })
            .await
            .map_err(|_| Error::SendError)?;
        self.wait_channel_confirmation(receiver, window_size_ref)
            .await
    }

    /// Open a direct streamlocal (Unix domain socket) channel on the client.
    pub async fn channel_open_direct_streamlocal<A: Into<String>>(
        &self,
        socket_path: A,
    ) -> Result<Channel<Msg>, Error> {
        let (sender, receiver) = self.channel_queue();
        let channel_ref = ChannelRef::new(sender);
        let window_size_ref = channel_ref.window_size().clone();

        self.sender
            .send(Msg::ChannelOpenDirectStreamLocal {
                socket_path: socket_path.into(),
                channel_ref,
            })
            .await
            .map_err(|_| Error::SendError)?;
        self.wait_channel_confirmation(receiver, window_size_ref)
            .await
    }

    pub async fn channel_open_forwarded_tcpip<A: Into<String>, B: Into<String>>(
        &self,
        connected_address: A,
        connected_port: u32,
        originator_address: B,
        originator_port: u32,
    ) -> Result<Channel<Msg>, Error> {
        let (sender, receiver) = self.channel_queue();
        let channel_ref = ChannelRef::new(sender);
        let window_size_ref = channel_ref.window_size().clone();

        self.sender
            .send(Msg::ChannelOpenForwardedTcpIp {
                connected_address: connected_address.into(),
                connected_port,
                originator_address: originator_address.into(),
                originator_port,
                channel_ref,
            })
            .await
            .map_err(|_| Error::SendError)?;
        self.wait_channel_confirmation(receiver, window_size_ref)
            .await
    }

    pub async fn channel_open_forwarded_streamlocal<A: Into<String>>(
        &self,
        server_socket_path: A,
    ) -> Result<Channel<Msg>, Error> {
        let (sender, receiver) = self.channel_queue();
        let channel_ref = ChannelRef::new(sender);
        let window_size_ref = channel_ref.window_size().clone();

        self.sender
            .send(Msg::ChannelOpenForwardedStreamLocal {
                server_socket_path: server_socket_path.into(),
                channel_ref,
            })
            .await
            .map_err(|_| Error::SendError)?;
        self.wait_channel_confirmation(receiver, window_size_ref)
            .await
    }

    pub async fn channel_open_x11<A: Into<String>>(
        &self,
        originator_address: A,
        originator_port: u32,
    ) -> Result<Channel<Msg>, Error> {
        let (sender, receiver) = self.channel_queue();
        let channel_ref = ChannelRef::new(sender);
        let window_size_ref = channel_ref.window_size().clone();

        self.sender
            .send(Msg::ChannelOpenX11 {
                originator_address: originator_address.into(),
                originator_port,
                channel_ref,
            })
            .await
            .map_err(|_| Error::SendError)?;
        self.wait_channel_confirmation(receiver, window_size_ref)
            .await
    }

    async fn wait_channel_confirmation(
        &self,
        mut receiver: crate::channels::QueueReceiver,
        window_size_ref: WindowSizeRef,
    ) -> Result<Channel<Msg>, Error> {
        loop {
            match receiver.recv().await {
                Some(ChannelMsg::Open {
                    id,
                    max_packet_size,
                    window_size,
                }) => {
                    window_size_ref.grow(window_size).await;

                    return Ok(Channel {
                        write_half: ChannelWriteHalf {
                            id,
                            sender: self.sender.clone(),
                            max_packet_size,
                            window_size: window_size_ref,
                        },
                        read_half: ChannelReadHalf {
                            receiver,
                            id,
                            reads: self.reads.clone(),
                            unreported: 0,
                        },
                    });
                }
                Some(ChannelMsg::OpenFailure(reason)) => {
                    return Err(Error::ChannelOpenFailure(reason));
                }
                None => {
                    return Err(Error::Disconnect);
                }
                msg => {
                    debug!("msg = {msg:?}");
                }
            }
        }
    }

    /// If the program was killed by a signal, send the details about the signal to the client.
    pub async fn exit_signal_request(
        &self,
        id: ChannelId,
        signal_name: Sig,
        core_dumped: bool,
        error_message: String,
        lang_tag: String,
    ) -> Result<(), ()> {
        self.sender
            .send(Msg::Channel(
                id,
                ChannelMsg::ExitSignal {
                    signal_name,
                    core_dumped,
                    error_message,
                    lang_tag,
                },
            ))
            .await
            .map_err(|_| ())
    }

    /// Allows a server to disconnect a client session.
    ///
    /// Never waits. The messages sent through handles before it go out
    /// first, for at most 30 seconds: after that the session ends even if
    /// the client keeps its window shut, reads nothing or leaves a key
    /// exchange unanswered, and what still waits is dropped. A second call
    /// changes nothing.
    pub async fn disconnect(
        &self,
        reason: Disconnect,
        description: String,
        language_tag: String,
    ) -> Result<(), Error> {
        use tokio::sync::mpsc::error::TrySendError;

        match self.disconnect_sender.try_send(Msg::Disconnect {
            reason,
            description,
            language_tag,
        }) {
            Ok(()) | Err(TrySendError::Full(_)) => Ok(()),
            Err(TrySendError::Closed(_)) => Err(Error::SendError),
        }
    }
}

impl Session {
    /// The packet read into `buffer`, which gives up its memory for it.
    pub(crate) fn maybe_decompress(&mut self, buffer: &mut SSHBuffer) -> Result<IncomingSshPacket, Error> {
        let seqn = buffer.seqn;
        let mut packet = std::mem::take(&mut buffer.buffer);
        packet.drain(..5.min(packet.len()));
        if let Some(ref mut enc) = self.common.encrypted
            && !matches!(enc.decompress, crate::compression::Decompress::None)
        {
            let mut decomp = Vec::new();
            let len = enc.decompress.decompress(&packet, &mut decomp)?.len();
            decomp.truncate(len);
            packet = decomp;
        }
        Ok(IncomingSshPacket {
            buffer: packet,
            seqn,
        })
    }

    /// Dispatch a single message received on the session's internal channel
    /// (sent via [`Handle`]). Shared by the `select!` receiver arm and the
    /// pre-`select!` backlog drain so the two can't drift apart.
    pub(crate) fn dispatch_msg(&mut self, msg: Msg) -> Result<(), Error> {
        match msg {
            Msg::Channel(id, ChannelMsg::Data { data }) => {
                self.data(id, data)?;
            }
            Msg::Channel(id, ChannelMsg::ExtendedData { ext, data }) => {
                self.extended_data(id, ext, data)?;
            }
            Msg::Channel(id, ChannelMsg::Eof) => {
                self.eof(id)?;
            }
            Msg::Channel(id, ChannelMsg::Close) => {
                self.close(id)?;
            }
            Msg::Channel(id, ChannelMsg::Success) => {
                self.channel_success(id)?;
            }
            Msg::Channel(id, ChannelMsg::Failure) => {
                self.channel_failure(id)?;
            }
            Msg::Channel(id, ChannelMsg::XonXoff { client_can_do }) => {
                self.xon_xoff_request(id, client_can_do)?;
            }
            Msg::Channel(id, ChannelMsg::ExitStatus { exit_status }) => {
                self.exit_request(id, &Exit::Status(exit_status))?;
            }
            Msg::Channel(
                id,
                ChannelMsg::ExitSignal {
                    signal_name,
                    core_dumped,
                    error_message,
                    lang_tag,
                },
            ) => {
                let exit = Exit::Signal(signal_name, core_dumped, &error_message, &lang_tag);
                self.exit_request(id, &exit)?;
            }
            Msg::Channel(id, ChannelMsg::WindowAdjusted { new_size }) => {
                debug!("window adjusted to {new_size:?} for channel {id:?}");
            }
            Msg::ChannelOpenAgent { channel_ref } => {
                let id = self.channel_open_agent()?;
                self.channels.insert(id, channel_ref);
            }
            Msg::ChannelOpenSession { channel_ref } => {
                let id = self.channel_open_session()?;
                self.channels.insert(id, channel_ref);
            }
            Msg::ChannelOpenDirectTcpIp {
                host_to_connect,
                port_to_connect,
                originator_address,
                originator_port,
                channel_ref,
            } => {
                let id = self.channel_open_direct_tcpip(
                    &host_to_connect,
                    port_to_connect,
                    &originator_address,
                    originator_port,
                )?;
                self.channels.insert(id, channel_ref);
            }
            Msg::ChannelOpenDirectStreamLocal {
                socket_path,
                channel_ref,
            } => {
                let id = self.channel_open_direct_streamlocal(&socket_path)?;
                self.channels.insert(id, channel_ref);
            }
            Msg::ChannelOpenForwardedTcpIp {
                connected_address,
                connected_port,
                originator_address,
                originator_port,
                channel_ref,
            } => {
                let id = self.channel_open_forwarded_tcpip(
                    &connected_address,
                    connected_port,
                    &originator_address,
                    originator_port,
                )?;
                self.channels.insert(id, channel_ref);
            }
            Msg::ChannelOpenForwardedStreamLocal {
                server_socket_path,
                channel_ref,
            } => {
                let id = self.channel_open_forwarded_streamlocal(&server_socket_path)?;
                self.channels.insert(id, channel_ref);
            }
            Msg::ChannelOpenX11 {
                originator_address,
                originator_port,
                channel_ref,
            } => {
                let id = self.channel_open_x11(&originator_address, originator_port)?;
                self.channels.insert(id, channel_ref);
            }
            Msg::TcpIpForward {
                address,
                port,
                reply_channel,
            } => {
                self.tcpip_forward(&address, port, reply_channel)?;
            }
            Msg::CancelTcpIpForward {
                address,
                port,
                reply_channel,
            } => {
                self.cancel_tcpip_forward(&address, port, reply_channel)?;
            }
            Msg::Disconnect {
                reason,
                description,
                language_tag,
            } => {
                self.disconnect(reason, &description, &language_tag)?;
            }
            Msg::ChannelOpenReply { pending, result } => {
                self.finalize_channel_open_reply(pending, result)?;
            }
            Msg::WindowGrant { id } => {
                let bytes = self
                    .sender
                    .window_grants
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                if let Some(bytes) = bytes {
                    self.grant_window(id, bytes)?;
                }
            }
            Msg::EndOfWrite { id, input_left } => {
                self.end_of_write(id, input_left)?;
            }
            Msg::Output { id, ext, data, room: Some(room) } => {
                if let Some(enc) = self.common.encrypted.as_mut() {
                    enc.push_output(id, ext, data, Some(room));
                }
            }
            Msg::Output { id, room: None, .. } if self.common.config.openssh_connection => {
                // A channel that has the number now got it later.
                debug!("output for {id:?}, which there was not");
            }
            Msg::Output { id, ext: None, data, room: None } => {
                self.data(id, data)?;
            }
            Msg::Output { id, ext: Some(ext), data, room: None } => {
                self.extended_data(id, ext, data)?;
            }
            other => {
                // should be unreachable, since the receiver only gets
                // messages from methods implemented within russh
                unimplemented!("unimplemented (client-only?) message: {other:?}")
            }
        }
        Ok(())
    }

    pub(crate) async fn run<H, R>(self, stream: SshRead<R>, handler: H) -> Result<(), H::Error>
    where
        H: Handler + Send + 'static,
        R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.run_from(SSHBuffer::new(), stream, handler).await
    }

    /// As [`Self::run`], with `buffer` for what is read, which counts the
    /// client's packets.
    async fn run_from<H, R>(
        mut self,
        mut buffer: SSHBuffer,
        stream: SshRead<R>,
        mut handler: H,
    ) -> Result<(), H::Error>
    where
        H: Handler + Send + 'static,
        R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.flush()?;

        let (stream_read, mut stream_write) = stream.split();
        if self.common.config.openssh_connection {
            buffer.max_packet_len = crate::cipher::MAXIMUM_PACKET_LEN_BASELINE;
        }

        // Allow handing out references to the cipher
        let mut opening_cipher = Box::new(clear::Key) as Box<dyn OpeningKey + Send>;
        std::mem::swap(&mut opening_cipher, &mut self.common.remote_to_local);

        let keepalive_timer =
            future_or_pending(self.common.config.keepalive_interval, tokio::time::sleep);
        pin!(keepalive_timer);

        let inactivity_timer =
            future_or_pending(self.common.config.inactivity_timeout, tokio::time::sleep);
        pin!(inactivity_timer);

        self.write_output(&mut stream_write, inactivity_timer.as_mut())
            .await?;

        let reading = start_reading(stream_read, buffer, opening_cipher);
        pin!(reading);
        let mut is_reading = None;
        let mut peer_left = false;

        #[allow(clippy::panic)] // false positive in macro
        'session: while !self.common.disconnected {
            self.common.received_data = false;
            let mut sent_keepalive = false;

            if self.leaving.is_none()
                && let Ok(message) = self.disconnect_receiver.try_recv()
            {
                self.leaving = Some(Leaving::new(message, &self.receiver));
            }
            if !self.output_held() {
                if self.common.config.openssh_connection {
                    self.take_queued()?;
                    self.send_output()?;
                } else {
                    // Channel data the held-output limit left pending goes
                    // out now that what was held is written.
                    if self.common.has_any_pending_data()
                        && let Some(enc) = self.common.encrypted.as_mut()
                    {
                        enc.flush_all_pending_with_writer(&mut self.common.packet_writer, false)?;
                    }
                    self.take_queued()?;
                }
            } else if self.common.encrypted.is_some() {
                // What answers a channel open counts among the replies held
                // until the key exchange is done.
                while let Ok(msg) = self.priority_receiver.try_recv() {
                    self.dispatch_msg(msg)?;
                }
            }
            if self.may_leave()
                && let Some(message) = self.leaving.as_mut().and_then(|l| l.message.take())
            {
                self.dispatch_msg(message)?;
            }
            self.flush()?;
            self.write_output(&mut stream_write, inactivity_timer.as_mut())
                .await?;
            // Don't block in `select!` after a disconnect.
            if self.common.disconnected {
                continue;
            }

            // More of the pending data can go out: the turn ends at once,
            // unless the peer sent something, which is looked at in between.
            let more_to_send = !self.output_held() && self.common.has_sendable_data();
            let leave_timer = future_or_pending(
                self.leaving.as_ref().map(|leaving| leaving.deadline),
                tokio::time::sleep_until,
            );
            pin!(leave_timer);
            let rekey_timer = future_or_pending(self.rekey_time_remaining(), tokio::time::sleep);
            pin!(rekey_timer);
            let rekey_timeout =
                future_or_pending(self.rekey_deadline(), tokio::time::sleep_until);
            pin!(rekey_timeout);

            tokio::select! {
                r = &mut reading => {
                    let mut read = r;
                    // The bytes of the messages handled in this round.
                    let mut round = 0usize;
                    loop {
                        let (stream_read, mut buffer, mut opening_cipher) = match read {
                            Ok((_, stream_read, buffer, opening_cipher)) => (stream_read, buffer, opening_cipher),
                            Err(Error::PaddingLength(padding)) => {
                                // OpenSSH tells the peer and waits until it is
                                // written before it closes ("Corrupted padlen").
                                self.common.disconnect(
                                    crate::Disconnect::ProtocolError,
                                    format!("Corrupted padlen {padding} on input."),
                                    "",
                                )?;
                                self.flush()?;
                                self.write_output(&mut stream_write, inactivity_timer.as_mut())
                                    .await?;
                                return Err(Error::PaddingLength(padding).into());
                            }
                            Err(e) => return Err(e.into())
                        };
                        if buffer.buffer.len() < 5 {
                            is_reading = Some((stream_read, buffer, opening_cipher));
                            break 'session
                        }

                        // sshd ends a first key exchange in which the sequence
                        // number comes round: strict key exchange counts on it.
                        if buffer.seqn.0 == 0 && self.common.encrypted.is_none() {
                            return Err(crate::Error::Inconsistent.into());
                        }
                        let mut pkt = self.maybe_decompress(&mut buffer)?;
                        round = round.saturating_add(pkt.buffer.len());
                        let goes_on = self.handles_in_rounds();
                        let global = pkt.buffer.first() == Some(&crate::msg::GLOBAL_REQUEST);
                        // The answer may be as large as the message.
                        if self.common.output_full_with(pkt.buffer.len()) {
                            self.write_output(&mut stream_write, inactivity_timer.as_mut())
                                .await?;
                        }

                        match pkt.buffer.first() {
                            None if !self.common.config.openssh_connection => (),
                            Some(&crate::msg::DISCONNECT) => {
                                debug!("the client disconnects");
                                peer_left = true;
                                break 'session;
                            }
                            _ => {
                                self.common.received_data = true;
                                // TODO it'd be cleaner to just pass cipher to reply()
                                std::mem::swap(&mut opening_cipher, &mut self.common.remote_to_local);

                                let kex_was_active = self.kex.active();
                                match reply(&mut self, &mut handler, &mut pkt).await {
                                    Ok(_) => {},
                                    Err(e) => {
                                        handler.message_failed(&pkt.buffer, &mut self).await;
                                        return Err(e);
                                    }
                                }
                                buffer.seqn = pkt.seqn; // TODO reply changes seqn internall, find cleaner way

                                if kex_was_active && !self.kex.active() {
                                    buffer.bytes = 0;
                                } else if self.automatic_rekey_allowed()
                                    && buffer.bytes >= self.common.config.limits.rekey_read_limit
                                {
                                    debug!("rekey read limit reached after {} inbound bytes", buffer.bytes);
                                    if let Some(enc) = self.common.encrypted.as_mut() {
                                        // flush checks this
                                        enc.rekey_wanted = true;
                                    }
                                }

                                std::mem::swap(&mut opening_cipher, &mut self.common.remote_to_local);
                            }
                        }
                        reading.set(start_reading(stream_read, buffer, opening_cipher));
                        if !goes_on
                            || self.common.disconnected
                            || round >= MAX_ROUND
                            || self.common.output_full()
                        {
                            break;
                        }
                        self.flush()?;
                        if global || std::mem::take(&mut self.common.write_now) {
                            self.write_output(&mut stream_write, inactivity_timer.as_mut())
                                .await?;
                        }
                        // What was read already, or can be without waiting.
                        let next = std::future::poll_fn(|cx| Poll::Ready(reading.as_mut().poll(cx)));
                        match next.await {
                            Poll::Ready(next) => read = next,
                            Poll::Pending => break,
                        }
                    }
                }
                // Other tasks of the thread have their turn, too.
                () = tokio::task::yield_now(), if more_to_send => {}
                Some(message) = self.disconnect_receiver.recv(), if self.leaving.is_none() => {
                    self.leaving = Some(Leaving::new(message, &self.receiver));
                }
                () = &mut leave_timer => {
                    debug!("the disconnect waits no longer");
                }
                () = &mut rekey_timer => {
                    // The flush after the select sees the elapsed limit.
                    debug!("rekey time limit reached");
                }
                () = &mut keepalive_timer => {
                    self.common.alive_timeouts = self.common.alive_timeouts.saturating_add(1);
                    if self.common.config.keepalive_max != 0 && self.common.alive_timeouts > self.common.config.keepalive_max {
                        debug!("Timeout, client not responding to keepalives");
                        return Err(crate::Error::KeepaliveTimeout.into());
                    }
                    sent_keepalive = true;
                    self.keepalive_request()?;
                }
                () = &mut inactivity_timer => {
                    debug!("timeout");
                    return Err(crate::Error::InactivityTimeout.into());
                }
                () = &mut rekey_timeout => {
                    debug!("the client did not finish a key exchange");
                    return Err(crate::Error::ConnectionTimeout.into());
                }
                Some((channel, bytes)) = self.reads_receiver.recv(), if !self.kex.active() => {
                    let target = self.target_window_size;
                    if let Some(ref mut enc) = self.common.encrypted
                        && enc.data_read(channel, bytes, target)?
                    {
                        let window = handler.adjust_window(channel, self.target_window_size);
                        if window > 0 {
                            self.target_window_size = window
                        }
                    }
                }
                msg = self.priority_receiver.recv(), if self.common.encrypted.is_some() => {
                    match msg {
                        Some(msg) => self.dispatch_msg(msg)?,
                        None => {
                            debug!("self.priority_receiver: received None");
                        }
                    }
                }
                msg = self.receiver.recv(), if self.takes_messages() => {
                    match msg {
                        Some(msg) => self.dispatch_queued(msg)?,
                        None => {
                            debug!("self.receiver: received None");
                        }
                    }
                }
            }
            self.flush()?;
            self.write_output(&mut stream_write, inactivity_timer.as_mut())
                .await?;

            if self.common.received_data {
                // Reset the number of failed keepalive attempts. We don't
                // bother detecting keepalive response messages specifically
                // (OpenSSH_9.6p1 responds with REQUEST_FAILURE aka 82). Instead
                // we assume that the client is still alive if we receive any
                // data from it.
                self.common.alive_timeouts = 0;
            }
            if (self.common.received_data || sent_keepalive)
                && let (futures::future::Either::Right(ref mut sleep), Some(d)) = (
                    keepalive_timer.as_mut().as_pin_mut(),
                    self.common.config.keepalive_interval,
                )
            {
                sleep.as_mut().reset(tokio::time::Instant::now() + d);
            }
            if !sent_keepalive
                && let (futures::future::Either::Right(ref mut sleep), Some(d)) = (
                    inactivity_timer.as_mut().as_pin_mut(),
                    self.common.config.inactivity_timeout,
                )
            {
                sleep.as_mut().reset(tokio::time::Instant::now() + d);
            }
        }
        debug!("disconnected");
        if self.common.config.openssh_connection {
            // sshd is gone at once. What it left unread makes that a reset.
            return Ok(());
        }
        // Shutdown
        map_err!(stream_write.shutdown().await)?;
        if peer_left {
            // The client accepts nothing more (RFC 4253, section 11.1) and
            // may never close its side.
            return Ok(());
        }
        let close_timer =
            future_or_pending(self.leaving.as_ref().map(|_| CLOSE_GRACE), tokio::time::sleep);
        pin!(close_timer);
        loop {
            if let Some((stream_read, buffer, opening_cipher)) = is_reading.take() {
                reading.set(start_reading(stream_read, buffer, opening_cipher));
            }
            tokio::select! {
                r = &mut reading => match r {
                    Ok((0, _, _, _)) => break,
                    Ok((_, r, b, opening_cipher)) => {
                        is_reading = Some((r, b, opening_cipher));
                    }
                    // at this stage of session shutdown, EOF is not unexpected
                    Err(Error::IO(ref e)) if e.kind() == ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e.into()),
                },
                // The client was told to disconnect and never closed its side;
                // dropping the stream closes it for them.
                () = &mut inactivity_timer => {
                    debug!("timeout waiting for the client to close");
                    break;
                }
                () = &mut close_timer => {
                    debug!("the client does not close");
                    break;
                }
            }
        }

        Ok(())
    }

    /// Take the messages already queued on the session channel (e.g. shell
    /// output pushed via `Handle::data()` from a spawned task) before the
    /// event loop blocks in `select!`. `select!` only handles one queued
    /// message per loop iteration, so a task producing faster than the loop
    /// drains falls behind. Not called during a key exchange, to match the
    /// `select!` receiver arm.
    ///
    /// It ends once as much output is held as the limit allows, so that a
    /// producer that refills the queue meanwhile cannot grow it further,
    /// and at a number of messages, so that high-rate output can't starve
    /// client input (Ctrl+C, resize). Messages stay in the bounded receiver
    /// once too much output waits (`takes_messages`); the network is still
    /// read, so a window adjustment can release the queued data.
    pub(super) fn take_queued(&mut self) -> Result<(), Error> {
        const MAX_MESSAGES_PER_BATCH: usize = 64;

        for _ in 0..MAX_MESSAGES_PER_BATCH {
            if self.common.output_full() || !self.takes_messages() {
                break;
            }
            // Only Empty/Disconnected end the drain; both mean "nothing
            // more to hand off right now", so treat them the same.
            match self.priority_receiver.try_recv() {
                Ok(msg) => self.dispatch_msg(msg)?,
                Err(_) => match self.receiver.try_recv() {
                    Ok(msg) => self.dispatch_queued(msg)?,
                    Err(_) => break,
                },
            }
        }
        Ok(())
    }

    /// Dispatch `msg`, taken from the queue of the channels.
    ///
    /// Channel open replies must be dispatched before any channel traffic
    /// queued after them: `msg` may be data for a channel whose confirmation
    /// has come to the priority queue only now, and dispatching that data
    /// first would silently drop it (the channel is only registered when its
    /// open reply is processed).
    fn dispatch_queued(&mut self, msg: Msg) -> Result<(), Error> {
        while let Ok(reply) = self.priority_receiver.try_recv() {
            self.dispatch_msg(reply)?;
        }
        self.passed_one();
        self.dispatch_msg(msg)
    }

    /// Whether the messages the client sent at once are handled before any
    /// answer is written: sshd does so once the client is authenticated
    /// ([`Config::openssh_connection`]), and so a message that ends the
    /// connection takes the answers to those before it with it.
    fn handles_in_rounds(&self) -> bool {
        self.common.config.openssh_connection
            && !self.common.disconnected
            && self
                .common
                .encrypted
                .as_ref()
                .is_some_and(|enc| matches!(enc.state, EncryptedState::Authenticated))
    }

    /// Whether the messages of the application are taken now. While a channel
    /// has data that waits for the client's window they are not, with
    /// [`Config::openssh_connection`] not while much waits that does not count
    /// against the room in its channel ([`Handle::data`]).
    fn takes_messages(&self) -> bool {
        if self.output_held() {
            return false;
        }
        if self.common.config.openssh_connection {
            let enc = self.common.encrypted.as_ref();
            return !enc.is_some_and(Encrypted::too_much_output);
        }
        !self.common.has_any_pending_data()
    }

    /// Note that a message of the application's queue was taken.
    fn passed_one(&mut self) {
        if let Some(leaving) = self.leaving.as_mut() {
            leaving.behind = leaving.behind.saturating_sub(1);
        }
    }

    /// Whether the disconnect asked for through a handle goes out now.
    fn may_leave(&self) -> bool {
        self.leaving.as_ref().is_some_and(|leaving| {
            leaving.deadline <= tokio::time::Instant::now()
                || (leaving.behind == 0
                    && !self.output_held()
                    && !self.common.has_any_pending_data())
        })
    }

    /// Write what is held to the peer, for as long as the inactivity timer,
    /// [`Config::rekey_timeout`] and a disconnect asked for meanwhile allow.
    async fn write_output<W: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut W,
        inactivity_timer: Pin<&mut impl Future<Output = ()>>,
    ) -> Result<(), Error> {
        if self.common.packet_writer.buffered() == 0 {
            return Ok(());
        }
        let rekey_timeout = future_or_pending(self.rekey_deadline(), tokio::time::sleep_until);
        pin!(rekey_timeout);
        let written =
            crate::flush_or_timeout(&mut self.common.packet_writer, stream, inactivity_timer);
        pin!(written);
        loop {
            let leave_timer = future_or_pending(
                self.leaving.as_ref().map(|leaving| leaving.deadline),
                tokio::time::sleep_until,
            );
            tokio::select! {
                biased;
                r = &mut written => return r,
                Some(message) = self.disconnect_receiver.recv(), if self.leaving.is_none() => {
                    self.leaving = Some(Leaving::new(message, &self.receiver));
                }
                () = &mut rekey_timeout => {
                    debug!("the client does not read during a key exchange");
                    return Err(Error::ConnectionTimeout);
                }
                () = leave_timer => {
                    debug!("the peer does not read, ending without a disconnect message");
                    return Err(Error::Disconnect);
                }
            }
        }
    }

    /// Get a handle to this session.
    pub fn handle(&self) -> Handle {
        self.sender.clone()
    }

    pub fn writable_packet_size(&self, channel: &ChannelId) -> u32 {
        if let Some(ref enc) = self.common.encrypted
            && let Some(channel) = enc.channels.get(channel)
            && !channel.local_close_sent
        {
            return channel
                .sender_window_size
                .min(channel.sender_maximum_packet_size);
        }
        0
    }

    pub fn window_size(&self, channel: &ChannelId) -> u32 {
        if let Some(ref enc) = self.common.encrypted
            && let Some(channel) = enc.channels.get(channel)
            && !channel.local_close_sent
        {
            return channel.sender_window_size;
        }
        0
    }

    pub fn max_packet_size(&self, channel: &ChannelId) -> u32 {
        if let Some(ref enc) = self.common.encrypted
            && let Some(channel) = enc.channels.get(channel)
            && !channel.local_close_sent
        {
            return channel.sender_maximum_packet_size;
        }
        0
    }

    /// Flush the session, i.e. encrypt the pending buffer.
    pub fn flush(&mut self) -> Result<(), Error> {
        let is_rekeying = self.output_held();
        if is_rekeying && self.common.disconnected {
            // The DISCONNECT is written; what a key exchange holds back
            // stays with it.
            return Ok(());
        }
        let mut wants_rekey = self.flush_packets(is_rekeying)?;
        if !is_rekeying {
            self.start_delayed_compression();
        }
        if self.common.config.openssh_connection && !is_rekeying && !self.common.disconnected {
            // USERAUTH_SUCCESS is out. sshd compresses from here on and
            // announces its host keys without waiting for the client.
            self.finish_authentication()?;
            wants_rekey |= self.flush_packets(is_rekeying)?;
        }
        if let Some(ref mut enc) = self.common.encrypted
            && wants_rekey
            && self.kex == SessionKexState::Idle
            && Self::automatic_rekey_eligible(&enc.state)
        {
            debug!("starting rekeying");
            if enc.exchange.take().is_some() {
                self.begin_rekey()?;
            }
        }
        Ok(())
    }

    /// Seal the messages waiting, and tell whether a re-key is due.
    fn flush_packets(&mut self, is_rekeying: bool) -> Result<bool, Error> {
        let common = &mut self.common;
        match common.encrypted {
            Some(ref mut enc) => enc.flush(
                &common.config.as_ref().limits,
                &mut common.packet_writer,
                is_rekeying,
            ),
            None => Ok(false),
        }
    }

    /// Leave `InitCompression` once USERAUTH_SUCCESS is flushed: what follows
    /// it, the KEXINIT of a re-exchange included, is compressed as
    /// negotiated, and the host keys are announced.
    pub(crate) fn finish_authentication(&mut self) -> Result<(), Error> {
        self.start_delayed_compression();
        let Some(ref mut enc) = self.common.encrypted else {
            return Ok(());
        };
        if !matches!(enc.state, EncryptedState::InitCompression) {
            return Ok(());
        }
        enc.state = EncryptedState::Authenticated;
        self.announce_host_keys()
    }

    /// Compress what follows USERAUTH_SUCCESS, which is flushed, if a method
    /// was negotiated that waits for it.
    fn start_delayed_compression(&mut self) {
        let writer = &mut self.common.packet_writer;
        if let Some(enc) = &self.common.encrypted
            && matches!(enc.state, EncryptedState::InitCompression)
            && enc.server_compression.is_deferred()
            && matches!(writer.compress, crate::compression::Compress::None)
        {
            writer.start_compression(&enc.server_compression);
        }
    }

    /// `InitCompression` counts: USERAUTH_SUCCESS is flushed in that state and
    /// an idle peer never sends the packet that would advance it.
    fn automatic_rekey_eligible(state: &EncryptedState) -> bool {
        matches!(
            state,
            EncryptedState::InitCompression | EncryptedState::Authenticated
        )
    }

    /// Is a limit-triggered rekey allowed now? no kex in flight & authed
    fn automatic_rekey_allowed(&self) -> bool {
        !self.kex.active()
            && self
                .common
                .encrypted
                .as_ref()
                .is_some_and(|enc| Self::automatic_rekey_eligible(&enc.state))
    }

    /// Whether what is above the transport layer waits for a key exchange:
    /// from our KEXINIT to our NEWKEYS, and all of the first one.
    pub(crate) fn output_held(&self) -> bool {
        self.common.output_held
    }

    fn rekey_time_remaining(&self) -> Option<Duration> {
        if !self.automatic_rekey_allowed() {
            return None;
        }
        self.common
            .encrypted
            .as_ref()?
            .rekey_time_remaining(&self.common.config.limits, &self.common.packet_writer)
    }

    /// When [`Config::rekey_timeout`] ends the connection.
    fn rekey_deadline(&self) -> Option<tokio::time::Instant> {
        if !self.kex.active() {
            return None;
        }
        self.rekey_started?.checked_add(self.common.config.rekey_timeout?)
    }

    pub fn flush_pending(&mut self, channel: ChannelId) -> Result<usize, Error> {
        let is_rekeying = self.output_held();
        let common = &mut self.common;
        if let Some(enc) = common.encrypted.as_mut() {
            if common.config.openssh_connection {
                if is_rekeying {
                    return Ok(0);
                }
                return enc.send_output_of(&mut common.packet_writer, channel);
            }
            enc.flush_pending_with_writer(&mut common.packet_writer, channel, is_rekeying)
        } else {
            Ok(0)
        }
    }

    pub fn sender_window_size(&self, channel: ChannelId) -> usize {
        if let Some(ref enc) = self.common.encrypted {
            enc.sender_window_size(channel)
        } else {
            0
        }
    }

    pub fn has_pending_data(&self, channel: ChannelId) -> bool {
        if let Some(ref enc) = self.common.encrypted {
            enc.has_pending_data(channel)
        } else {
            false
        }
    }

    /// Retrieves the configuration of this session.
    pub fn config(&self) -> &Config {
        &self.common.config
    }

    /// Give every channel its turn to send, outside a key exchange (see
    /// [`Config::openssh_connection`]).
    fn send_output(&mut self) -> Result<(), Error> {
        if !self.output_held()
            && let Some(enc) = self.common.encrypted.as_mut()
        {
            enc.send_output(&mut self.common.packet_writer)?;
        }
        Ok(())
    }

    /// Sends a disconnect message, behind the data that can go out.
    pub fn disconnect(
        &mut self,
        reason: Disconnect,
        description: &str,
        language_tag: &str,
    ) -> Result<(), Error> {
        if !self.common.disconnected {
            self.send_output()?;
        }
        self.common.disconnect(reason, description, language_tag)
    }

    /// Sends a debug message to the client.
    ///
    /// Debug messages are intended for debugging purposes and may be
    /// optionally displayed by the client, depending on the
    /// `always_display` flag and client configuration.
    ///
    /// # Parameters
    ///
    /// - `always_display`: If `true`, the client is encouraged to
    ///   display the message regardless of user preferences.
    /// - `message`: The debug message to be sent.
    /// - `language_tag`: The language tag of the message.
    ///
    /// # Notes
    ///
    /// This message is informational and does not affect the SSH session
    /// state. Most clients (e.g., OpenSSH) will only display the message
    /// if verbose mode is enabled.
    ///
    /// With [`Config::openssh_connection`](super::Config::openssh_connection)
    /// nothing is sent to the clients sshd sends none to, for what they name
    /// as their software.
    pub fn debug(
        &mut self,
        always_display: bool,
        message: &str,
        language_tag: &str,
    ) -> Result<(), Error> {
        if self.common.config.openssh_connection && compat::no_debug(&self.common.remote_sshid) {
            return Ok(());
        }
        self.common.debug(always_display, message, language_tag)
    }

    /// Send a "success" reply to a /global/ request (requests without
    /// a channel number, such as TCP/IP forwarding or
    /// cancelling). Always call this function if the request was
    /// successful (it checks whether the client expects an answer).
    pub fn request_success(&mut self) {
        if self.common.wants_reply
            && let Some(ref mut enc) = self.common.encrypted
        {
            self.common.wants_reply = false;
            push_packet!(enc.write, enc.write.push(msg::REQUEST_SUCCESS))
        }
    }

    /// Send a "failure" reply to a global request (it checks whether the
    /// client expects an answer).
    pub fn request_failure(&mut self) {
        if self.common.wants_reply
            && let Some(ref mut enc) = self.common.encrypted
        {
            self.common.wants_reply = false;
            push_packet!(enc.write, enc.write.push(msg::REQUEST_FAILURE))
        }
    }

    /// Send a "success" reply to a channel request. Always call this
    /// function if the request was successful (it checks whether the
    /// client expects an answer).
    pub fn channel_success(&mut self, channel: ChannelId) -> Result<(), crate::Error> {
        if let Some(ref mut enc) = self.common.encrypted
            && let Some(channel) = enc.channels.get_mut(&channel)
            && !channel.local_close_sent
        {
            assert!(channel.confirmed);
            if channel.wants_reply {
                channel.wants_reply = false;
                debug!("channel_success {channel:?}");
                push_packet!(enc.write, {
                    msg::CHANNEL_SUCCESS.encode(&mut enc.write)?;
                    channel.recipient_channel.encode(&mut enc.write)?;
                })
            }
        }
        Ok(())
    }

    /// Send a "failure" reply to a global request.
    pub fn channel_failure(&mut self, channel: ChannelId) -> Result<(), crate::Error> {
        if let Some(ref mut enc) = self.common.encrypted
            && let Some(channel) = enc.channels.get_mut(&channel)
            && !channel.local_close_sent
        {
            assert!(channel.confirmed);
            if channel.wants_reply {
                channel.wants_reply = false;
                push_packet!(enc.write, {
                    enc.write.push(msg::CHANNEL_FAILURE);
                    channel.recipient_channel.encode(&mut enc.write)?;
                })
            }
        }
        Ok(())
    }

    fn finalize_channel_open_reply(
        &mut self,
        pending: PendingChannelOpen,
        result: Result<(), ChannelOpenFailure>,
    ) -> Result<(), Error> {
        self.reserved_channels.remove(&pending.sender_channel);
        self.pending_channel_opens = self.pending_channel_opens.saturating_sub(1);
        if let Some(ref mut enc) = self.common.encrypted {
            match result {
                Ok(()) => {
                    push_packet!(enc.write, {
                        msg::CHANNEL_OPEN_CONFIRMATION.encode(&mut enc.write)?;
                        pending.recipient_channel.encode(&mut enc.write)?;
                        pending.sender_channel.0.encode(&mut enc.write)?;
                        pending.window_size.encode(&mut enc.write)?;
                        pending.packet_size.encode(&mut enc.write)?;
                    });
                    enc.channels
                        .insert(pending.sender_channel, pending.channel_params);
                    self.channels
                        .insert(pending.sender_channel, pending.channel_ref);
                }
                Err(reason) => {
                    // sshd (`server_input_channel_open`) gives every refusal
                    // the text "open failed"; a handler's own text is kept.
                    let openssh = self.common.config.openssh_connection;
                    let description = match &reason {
                        ChannelOpenFailure::Other { .. } => reason.description(),
                        _ if openssh => "open failed",
                        _ => reason.description(),
                    };
                    push_packet!(enc.write, {
                        msg::CHANNEL_OPEN_FAILURE.encode(&mut enc.write)?;
                        pending.recipient_channel.encode(&mut enc.write)?;
                        reason.code().encode(&mut enc.write)?;
                        description.encode(&mut enc.write)?;
                        "".encode(&mut enc.write)?;
                    });
                }
            }
        }
        Ok(())
    }

    /// Send a "failure" reply to a request to open a channel open.
    pub fn channel_open_failure(
        &mut self,
        channel: ChannelId,
        reason: ChannelOpenFailure,
        description: &str,
        language: &str,
    ) -> Result<(), crate::Error> {
        if let Some(ref mut enc) = self.common.encrypted {
            push_packet!(enc.write, {
                enc.write.push(msg::CHANNEL_OPEN_FAILURE);
                channel.encode(&mut enc.write)?;
                reason.code().encode(&mut enc.write)?;
                description.encode(&mut enc.write)?;
                language.encode(&mut enc.write)?;
            })
        }
        Ok(())
    }

    /// Grow a channel's receive window, as [`Handle::grant_window`] does, in
    /// order with what the handler sends on this session.
    pub fn grant_window(&mut self, channel: ChannelId, bytes: u32) -> Result<(), Error> {
        match self.common.encrypted {
            Some(ref mut enc) => enc.grant_window(channel, bytes),
            None => Ok(()),
        }
    }

    /// Send `eow@openssh.com` (see [`Handle::end_of_write`]): with
    /// [`Config::openssh_connection`] only to a recent OpenSSH client, as
    /// sshd, and only while the client's input to the channel is open or with
    /// `input_left`.
    pub fn end_of_write(&mut self, channel: ChannelId, input_left: bool) -> Result<(), Error> {
        if self.common.config.openssh_connection && !compat::recent_openssh(&self.common.remote_sshid) {
            return Ok(());
        }
        if let Some(ref mut enc) = self.common.encrypted
            && enc.may_end_write(channel, input_left)
            && let Some(channel) = enc.channels.get(&channel)
        {
            push_packet!(enc.write, {
                msg::CHANNEL_REQUEST.encode(&mut enc.write)?;
                channel.recipient_channel.encode(&mut enc.write)?;
                "eow@openssh.com".encode(&mut enc.write)?;
                0u8.encode(&mut enc.write)?;
            })
        }
        Ok(())
    }

    /// Close a channel.
    pub fn close(&mut self, channel: ChannelId) -> Result<(), Error> {
        if let Some(ref mut enc) = self.common.encrypted {
            enc.close(channel)
        } else {
            unreachable!()
        }
    }

    /// Send EOF to a channel
    pub fn eof(&mut self, channel: ChannelId) -> Result<(), Error> {
        if let Some(ref mut enc) = self.common.encrypted {
            enc.eof(channel)
        } else {
            unreachable!()
        }
    }

    /// Send data to a channel. On session channels, `extended` can be
    /// used to encode standard error by passing `Some(1)`, and stdout
    /// by passing `None`.
    ///
    /// The number of bytes added to the "sending pipeline" (to be
    /// processed by the event loop) is returned.
    pub fn data(&mut self, channel: ChannelId, data: impl Into<bytes::Bytes>) -> Result<(), Error> {
        let is_rekeying = self.output_held();
        let common = &mut self.common;
        if let Some(enc) = common.encrypted.as_mut() {
            enc.data_with_writer(&mut common.packet_writer, channel, data, is_rekeying)
        } else {
            unreachable!()
        }
    }

    /// Send data to a channel. On session channels, `extended` can be
    /// used to encode standard error by passing `Some(1)`, and stdout
    /// by passing `None`.
    ///
    /// The number of bytes added to the "sending pipeline" (to be
    /// processed by the event loop) is returned.
    pub fn extended_data(
        &mut self,
        channel: ChannelId,
        extended: u32,
        data: impl Into<bytes::Bytes>,
    ) -> Result<(), Error> {
        let is_rekeying = self.output_held();
        let common = &mut self.common;
        if let Some(enc) = common.encrypted.as_mut() {
            enc.extended_data_with_writer(
                &mut common.packet_writer,
                channel,
                extended,
                data,
                is_rekeying,
            )
        } else {
            unreachable!()
        }
    }

    /// Inform the client of whether they may perform
    /// control-S/control-Q flow control. See
    /// [RFC4254](https://tools.ietf.org/html/rfc4254#section-6.8).
    pub fn xon_xoff_request(
        &mut self,
        channel: ChannelId,
        client_can_do: bool,
    ) -> Result<(), Error> {
        if let Some(ref mut enc) = self.common.encrypted
            && let Some(channel) = enc.channels.get(&channel)
            && !channel.local_close_sent
        {
            assert!(channel.confirmed);
            push_packet!(enc.write, {
                msg::CHANNEL_REQUEST.encode(&mut enc.write)?;

                channel.recipient_channel.encode(&mut enc.write)?;
                "xon-xoff".encode(&mut enc.write)?;
                0u8.encode(&mut enc.write)?;
                (client_can_do as u8).encode(&mut enc.write)?;
            })
        }
        Ok(())
    }

    pub(crate) fn announce_host_keys(&mut self) -> Result<(), Error> {
        if compat::spared_host_keys(&self.common.remote_sshid) {
            return Ok(());
        }
        if let Some(ref mut enc) = self.common.encrypted {
            write_host_keys(&self.common.config.keys, &mut enc.write)?;
        }
        Ok(())
    }

    /// Ping the client to verify there is still connectivity.
    pub fn keepalive_request(&mut self) -> Result<(), Error> {
        let want_reply = u8::from(true);
        if let Some(ref mut enc) = self.common.encrypted {
            self.open_global_requests
                .push_back(GlobalRequestResponse::Keepalive);
            push_packet!(enc.write, {
                msg::GLOBAL_REQUEST.encode(&mut enc.write)?;
                "keepalive@openssh.com".encode(&mut enc.write)?;
                want_reply.encode(&mut enc.write)?;
            })
        }
        Ok(())
    }

    /// Ping the client with a Keepalive and get a notification when the client responds.
    pub fn send_ping(&mut self, reply_channel: oneshot::Sender<()>) -> Result<(), Error> {
        let want_reply = u8::from(true);
        if let Some(ref mut enc) = self.common.encrypted {
            self.open_global_requests
                .push_back(GlobalRequestResponse::Ping(reply_channel));
            push_packet!(enc.write, {
                msg::GLOBAL_REQUEST.encode(&mut enc.write)?;
                "keepalive@openssh.com".encode(&mut enc.write)?;
                want_reply.encode(&mut enc.write)?;
            })
        }
        Ok(())
    }

    /// Send the exit status of a program, behind the data sent before it.
    /// With [`Config::openssh_connection`] it does not wait for the client's
    /// window, as sshd sends it: ahead of the data that does.
    pub fn exit_status_request(
        &mut self,
        channel: ChannelId,
        exit_status: u32,
    ) -> Result<(), Error> {
        self.exit_request(channel, &Exit::Status(exit_status))
    }

    /// If the program was killed by a signal, send the details about the
    /// signal to the client, in the order of
    /// [`Self::exit_status_request`].
    pub fn exit_signal_request(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        core_dumped: bool,
        error_message: &str,
        language_tag: &str,
    ) -> Result<(), Error> {
        let exit = Exit::Signal(signal, core_dumped, error_message, language_tag);
        self.exit_request(channel, &exit)
    }

    /// Tell the client how a program ended: behind the channel's data, with
    /// [`Config::openssh_connection`] behind what of it can go out.
    fn exit_request(&mut self, id: ChannelId, exit: &Exit<'_>) -> Result<(), Error> {
        let openssh = self.common.config.openssh_connection;
        let held = self.output_held();
        if let Some(ref mut enc) = self.common.encrypted
            && openssh
            && !held
        {
            enc.send_output_of(&mut self.common.packet_writer, id)?;
        }
        if let Some(ref mut enc) = self.common.encrypted
            && let Some(channel) = enc.channels.get_mut(&id)
            && !channel.local_close_sent
        {
            channel.program = crate::Program::Ended;
            assert!(channel.confirmed);
            let mut message = vec![msg::CHANNEL_REQUEST];
            channel.recipient_channel.encode(&mut message)?;
            match exit {
                Exit::Status(status) => {
                    "exit-status".encode(&mut message)?;
                    0u8.encode(&mut message)?;
                    status.encode(&mut message)?;
                }
                Exit::Signal(signal, core_dumped, error_message, language_tag) => {
                    "exit-signal".encode(&mut message)?;
                    0u8.encode(&mut message)?;
                    signal.name().encode(&mut message)?;
                    u8::from(*core_dumped).encode(&mut message)?;
                    error_message.encode(&mut message)?;
                    language_tag.encode(&mut message)?;
                }
            }
            if openssh {
                push_packet!(enc.write, enc.write.extend_from_slice(&message));
            } else {
                enc.exit_behind_data(id, message);
            }
        }
        Ok(())
    }

    /// Opens a new session channel on the client.
    pub fn channel_open_session(&mut self) -> Result<ChannelId, Error> {
        self.channel_open_generic(b"session", |_| Ok(()))
    }

    /// Opens a direct-tcpip channel on the client (non-standard).
    pub fn channel_open_direct_tcpip(
        &mut self,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
    ) -> Result<ChannelId, Error> {
        self.channel_open_generic(b"direct-tcpip", |write| {
            host_to_connect.encode(write)?;
            port_to_connect.encode(write)?; // sender channel id.
            originator_address.encode(write)?;
            originator_port.encode(write)?; // sender channel id.
            Ok(())
        })
    }

    /// Opens a direct-streamlocal channel on the client (non-standard).
    pub fn channel_open_direct_streamlocal(
        &mut self,
        socket_path: &str,
    ) -> Result<ChannelId, Error> {
        self.channel_open_generic(b"direct-streamlocal@openssh.com", |write| {
            socket_path.encode(write)?;
            "".encode(write)?; // reserved
            0u32.encode(write)?; // reserved
            Ok(())
        })
    }

    /// Open a TCP/IP forwarding channel, when a connection comes to a
    /// local port for which forwarding has been requested. See
    /// [RFC4254](https://tools.ietf.org/html/rfc4254#section-7). The
    /// TCP/IP packets can then be tunneled through the channel using
    /// `.data()`.
    pub fn channel_open_forwarded_tcpip(
        &mut self,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
    ) -> Result<ChannelId, Error> {
        self.channel_open_generic(b"forwarded-tcpip", |write| {
            connected_address.encode(write)?;
            connected_port.encode(write)?; // sender channel id.
            originator_address.encode(write)?;
            originator_port.encode(write)?; // sender channel id.
            Ok(())
        })
    }

    pub fn channel_open_forwarded_streamlocal(
        &mut self,
        socket_path: &str,
    ) -> Result<ChannelId, Error> {
        self.channel_open_generic(b"forwarded-streamlocal@openssh.com", |write| {
            socket_path.encode(write)?;
            "".encode(write)?;
            Ok(())
        })
    }

    /// Open a new X11 channel, when a connection comes to a
    /// local port. See [RFC4254](https://tools.ietf.org/html/rfc4254#section-6.3.2).
    /// TCP/IP packets can then be tunneled through the channel using `.data()`.
    pub fn channel_open_x11(
        &mut self,
        originator_address: &str,
        originator_port: u32,
    ) -> Result<ChannelId, Error> {
        self.channel_open_generic(b"x11", |write| {
            originator_address.encode(write)?;
            originator_port.encode(write)?;
            Ok(())
        })
    }

    /// Opens a new agent channel on the client.
    pub fn channel_open_agent(&mut self) -> Result<ChannelId, Error> {
        self.channel_open_generic(b"auth-agent@openssh.com", |_| Ok(()))
    }

    fn channel_open_generic<F>(&mut self, kind: &[u8], write_suffix: F) -> Result<ChannelId, Error>
    where
        F: FnOnce(&mut Vec<u8>) -> Result<(), Error>,
    {
        let result = if let Some(ref mut enc) = self.common.encrypted {
            if !matches!(
                enc.state,
                EncryptedState::Authenticated | EncryptedState::InitCompression
            ) {
                return Err(Error::Inconsistent);
            }

            if self.common.config.openssh_connection {
                enc.number_next_channel_lowest(&self.reserved_channels);
            }
            let sender_channel = enc.new_channel(
                self.common.config.window_size,
                self.common.config.maximum_packet_size,
            );
            if self.common.config.openssh_connection
                && let Some(channel) = enc.channels.get_mut(&sender_channel)
            {
                self.sender.rooms.give(sender_channel, channel);
            }
            push_packet!(enc.write, {
                enc.write.push(msg::CHANNEL_OPEN);
                kind.encode(&mut enc.write)?;

                // sender channel id.
                sender_channel.encode(&mut enc.write)?;

                // window.
                self.common
                    .config
                    .as_ref()
                    .window_size
                    .encode(&mut enc.write)?;

                // max packet size.
                self.common
                    .config
                    .as_ref()
                    .maximum_packet_size
                    .encode(&mut enc.write)?;

                write_suffix(&mut enc.write)?;
            });
            sender_channel
        } else {
            return Err(Error::Inconsistent);
        };
        Ok(result)
    }

    /// Requests that the client forward connections to the given host and port.
    /// See [RFC4254](https://tools.ietf.org/html/rfc4254#section-7). The client
    /// will open forwarded_tcpip channels for each connection.
    pub fn tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        reply_channel: Option<oneshot::Sender<Option<u32>>>,
    ) -> Result<(), Error> {
        if let Some(ref mut enc) = self.common.encrypted {
            let want_reply = reply_channel.is_some();
            if let Some(reply_channel) = reply_channel {
                self.open_global_requests.push_back(
                    crate::session::GlobalRequestResponse::TcpIpForward(reply_channel),
                );
            }
            push_packet!(enc.write, {
                enc.write.push(msg::GLOBAL_REQUEST);
                "tcpip-forward".encode(&mut enc.write)?;
                (want_reply as u8).encode(&mut enc.write)?;
                address.encode(&mut enc.write)?;
                port.encode(&mut enc.write)?;
            });
        }
        Ok(())
    }

    /// Cancels a previously tcpip_forward request.
    pub fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        reply_channel: Option<oneshot::Sender<bool>>,
    ) -> Result<(), Error> {
        if let Some(ref mut enc) = self.common.encrypted {
            let want_reply = reply_channel.is_some();
            if let Some(reply_channel) = reply_channel {
                self.open_global_requests.push_back(
                    crate::session::GlobalRequestResponse::CancelTcpIpForward(reply_channel),
                );
            }
            push_packet!(enc.write, {
                msg::GLOBAL_REQUEST.encode(&mut enc.write)?;
                "cancel-tcpip-forward".encode(&mut enc.write)?;
                (want_reply as u8).encode(&mut enc.write)?;
                address.encode(&mut enc.write)?;
                port.encode(&mut enc.write)?;
            });
        }
        Ok(())
    }

    /// Returns the SSH ID (Protocol Version + Software Version) the client sent when connecting
    ///
    /// This should contain only ASCII characters for implementations conforming to RFC4253, Section 4.2:
    ///
    /// > Both the 'protoversion' and 'softwareversion' strings MUST consist of
    /// > printable US-ASCII characters, with the exception of whitespace
    /// > characters and the minus sign (-).
    ///
    /// So it usually is fine to convert it to a [`String`] using [`String::from_utf8_lossy`]
    pub fn remote_sshid(&self) -> &[u8] {
        &self.common.remote_sshid
    }

    /// Our NEWKEYS is written and the new key in use: what follows it, as in
    /// OpenSSH without waiting for the client's.
    pub(crate) fn keys_sent(&mut self, newkeys: &NewKeys) -> Result<(), Error> {
        self.common.keys_sent(&newkeys.names, Role::Server);
        if self.common.encrypted.is_none() {
            self.proof_hash_named =
                super::encrypted::proof_hash_named(&newkeys.exchange.client_kex_init);
            return self.ext_info.keys_sent(
                &self.common.config,
                &newkeys.exchange.client_kex_init,
                &mut self.common.packet_writer,
            );
        }
        self.common.output_held = false;
        if let Some(enc) = self.common.encrypted.as_mut() {
            enc.flush_all_pending_with_writer(&mut self.common.packet_writer, false)?;
        }
        Ok(())
    }

    /// How much non-kex traffic the peer may send before it sees our KEXINIT:
    /// twice the larger of `window_size` and the receive window granted across
    /// all channels (that can be more than `window_size`, and nothing is
    /// granted during the key exchange).
    fn rekey_pending_limit(&self) -> u64 {
        let enc = self.common.encrypted.as_ref();
        let granted = enc.map_or(0, |enc| enc.receive_window_total());
        rekey_pending_bound(self.common.config.window_size, granted)
    }

    /// What a non-kex message received during a key exchange counts against
    /// `pending_limit`: its length, except that channel data counts by its
    /// payload (at least one byte), which is what the grants in `pending_limit` measure. Data
    /// for a channel that is not open, or that we closed while the peer's
    /// data was in flight, counts nothing: it is dropped on arrival without
    /// keeping anything. (If the channel closed after `begin_rekey`, its
    /// credit is still in `pending_limit`; that only makes the bound looser.)
    pub(crate) fn pending_cost(&self, packet: &[u8]) -> u64 {
        let header = match packet.first() {
            Some(&msg::CHANNEL_DATA) => 9,
            Some(&msg::CHANNEL_EXTENDED_DATA) => 13,
            _ => return packet.len() as u64,
        };
        let open = packet
            .get(1..5)
            .and_then(|id| <[u8; 4]>::try_from(id).ok())
            .is_some_and(|id| {
                let id = ChannelId(u32::from_be_bytes(id));
                self.common.encrypted.as_ref().is_some_and(|enc| {
                    enc.channels
                        .get(&id)
                        .is_some_and(|channel| channel.confirmed && !channel.local_close_sent)
                })
            });
        if !open {
            return 0;
        }
        packet.len().saturating_sub(header).max(1) as u64
    }

    pub(crate) fn begin_rekey(&mut self) -> Result<(), Error> {
        debug!("beginning re-key");
        self.finish_authentication()?;
        self.pending_len = 0;
        self.pending_limit = self.rekey_pending_limit();
        self.rekey_started = self
            .common
            .encrypted
            .as_ref()
            .map(|_| tokio::time::Instant::now());
        let mut kex = ServerKex::new(
            self.common.config.clone(),
            &self.common.remote_sshid,
            &self.common.config.server_id,
            match self.common.encrypted {
                None => KexCause::Initial,
                Some(ref enc) => KexCause::Rekey {
                    strict: self.common.strict_kex,
                    session_id: enc.session_id.clone(),
                },
            },
        );

        kex.kexinit(&mut self.common.packet_writer)?;
        self.common.output_held = true;
        self.kex = SessionKexState::InProgress(kex);
        Ok(())
    }
}

/// Twice the larger of `window_size` and `granted`, saturating (see
/// `Session::rekey_pending_limit`).
fn rekey_pending_bound(window_size: u32, granted: u64) -> u64 {
    u64::from(window_size).max(granted).saturating_mul(2)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{HashMap, VecDeque};
    #[cfg(feature = "flate2")]
    use std::io::Write;
    use std::num::Wrapping;
    use std::sync::Arc;

    use ssh_encoding::Encode;

    use super::*;
    #[cfg(feature = "flate2")]
    use crate::auth::{AuthRequest, MethodSet};
    #[cfg(feature = "flate2")]
    use crate::compression::Compress;
    use crate::compression::{Compression, Decompress};
    use crate::kex::{KEXES, NONE, SessionKexState};
    use crate::session::{CommonSession, Encrypted, EncryptedState, Exchange};
    use crate::sshbuffer::{IncomingSshPacket, PacketWriter, SSHBuffer};
    use crate::{CryptoVec, cipher, mac};

    struct TestHandler;

    impl crate::server::Handler for TestHandler {
        type Error = crate::Error;
    }

    #[cfg(feature = "flate2")]
    struct AcceptNoneHandler;

    #[cfg(feature = "flate2")]
    impl crate::server::Handler for AcceptNoneHandler {
        type Error = crate::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }
    }

    #[cfg(feature = "flate2")]
    fn none_auth_request(user: &str) -> Vec<u8> {
        let mut packet = vec![crate::msg::USERAUTH_REQUEST];
        user.encode(&mut packet).unwrap();
        "ssh-connection".encode(&mut packet).unwrap();
        "none".encode(&mut packet).unwrap();
        packet
    }

    pub(crate) fn authenticated_session() -> Session {
        let config = Arc::new(crate::server::Config::default());
        let (priority_sender, priority_receiver) = tokio::sync::mpsc::unbounded_channel();
        let (reads, reads_receiver) = read_events(&config);
        let (sender, receiver) = tokio::sync::mpsc::channel(config.event_buffer_size);
        let (disconnect_sender, disconnect_receiver) = tokio::sync::mpsc::channel(1);
        let handle = Handle {
            reads,
            priority_sender,
            sender,
            disconnect_sender,
            channel_buffer_size: config.channel_buffer_size,
            window_grants: WindowGrants::default(),
            rooms: Rooms::default(),
        };

        Session {
            common: CommonSession {
                auth_user: String::new(),
                remote_sshid: b"SSH-2.0-test".to_vec(),
                config: config.clone(),
                encrypted: Some(Encrypted {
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
                }),
                auth_method: None,
                auth_attempts: 0,
                packet_writer: PacketWriter::clear(),
                remote_to_local: Box::new(cipher::clear::Key),
                wants_reply: false,
                disconnected: false,
                buffer: Vec::new(),
                strict_kex: false,
                output_held: false,
                write_now: false,
                alive_timeouts: 0,
                received_data: false,
                received_seqn: 0,
            },
            sender: handle,
            priority_receiver,
            receiver,
            disconnect_receiver,
            leaving: None,
            target_window_size: config.window_size,
            pending_reads: Vec::new(),
            pending_len: 0,
            reserved_channels: Default::default(),
            pending_limit: 0,
            rekey_started: None,
            host_key_proofs: Default::default(),
            proof_hash_named: None,
            reads_receiver,
            pending_channel_opens: 0,
            channels: HashMap::new(),
            open_global_requests: VecDeque::new(),
            kex: SessionKexState::Idle,
            ext_info: Default::default(),
        }
    }

    /// Grants made before the session applies them join into one message
    /// of their sum, saturating, so the priority queue holds at most one
    /// grant per channel; an empty grant queues nothing, and a grant after
    /// the session took the sum queues a message of its own.
    #[test]
    fn window_grants_of_a_channel_are_joined() {
        let mut session = authenticated_session();
        let handle = session.handle();
        let channel = ChannelId(5);
        handle.grant_window(channel, 0).unwrap();
        assert!(session.priority_receiver.try_recv().is_err());
        for _ in 0..1000 {
            handle.grant_window(channel, 96 * 1024).unwrap();
        }
        handle.grant_window(ChannelId(6), 1).unwrap();
        let first = session.priority_receiver.try_recv().unwrap();
        assert!(matches!(first, Msg::WindowGrant { id } if id == channel));
        let other = session.priority_receiver.try_recv().unwrap();
        assert!(matches!(other, Msg::WindowGrant { id } if id == ChannelId(6)));
        assert!(session.priority_receiver.try_recv().is_err());
        let taken = handle.window_grants.lock().unwrap().remove(&channel);
        assert_eq!(taken, Some(96 * 1024 * 1000));
        for _ in 0..2 {
            handle.grant_window(channel, u32::MAX).unwrap();
        }
        assert!(matches!(
            session.priority_receiver.try_recv().unwrap(),
            Msg::WindowGrant { id } if id == channel
        ));
        assert_eq!(handle.window_grants.lock().unwrap().get(&channel), Some(&u32::MAX));
    }

    #[cfg(feature = "flate2")]
    fn expect_compressed(session: &mut Session) {
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.decompress = Decompress::Zlib(flate2::Decompress::new(true));
    }

    #[cfg(feature = "flate2")]
    fn compressed_debug_payload(payload_len: usize) -> Vec<u8> {
        let mut payload = vec![b'A'; payload_len];
        payload[0] = crate::msg::DEBUG;

        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(&payload).unwrap();
        encoder.flush().unwrap();
        let compressed = encoder.get_ref().clone();
        assert!(compressed.len() < 256 * 1024);
        compressed
    }

    fn incoming_packet(compressed: Vec<u8>) -> SSHBuffer {
        let mut buffer = SSHBuffer::new();
        buffer.buffer.extend_from_slice(&[0; 5]);
        buffer.buffer.extend_from_slice(&compressed);
        buffer
    }

    #[cfg(feature = "flate2")]
    #[tokio::test]
    async fn compressed_debug_is_ignored_after_server_parses_it() {
        let mut session = authenticated_session();
        expect_compressed(&mut session);
        let mut handler = TestHandler;
        let mut buffer = incoming_packet(compressed_debug_payload(200 * 1024));
        let mut pkt: IncomingSshPacket = session.maybe_decompress(&mut buffer).unwrap();

        super::super::reply(&mut session, &mut handler, &mut pkt)
            .await
            .unwrap();

        assert!(!session.common.disconnected);
    }

    #[cfg(feature = "flate2")]
    #[test]
    fn oversized_compressed_debug_is_rejected_before_server_ignores_it() {
        let mut session = authenticated_session();
        expect_compressed(&mut session);
        let mut buffer = incoming_packet(compressed_debug_payload(
            crate::cipher::MAXIMUM_DECOMPRESSED_PACKET_LEN + 1024,
        ));

        let err = session.maybe_decompress(&mut buffer).unwrap_err();
        assert!(
            matches!(err, crate::Error::PacketSize(len) if len > crate::cipher::MAXIMUM_DECOMPRESSED_PACKET_LEN)
        );
    }

    #[cfg(feature = "flate2")]
    #[test]
    fn limit_triggered_rekey_waits_for_authentication() {
        let mut session = authenticated_session();
        allow_rekey(&mut session, crate::Limits::new(0, 0, Duration::from_secs(3600)));
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.state = EncryptedState::WaitingAuthServiceRequest {
            accepted: false,
            sent: false,
        };
        enc.server_compression = Compression::ZlibOpenSSH;

        session.flush().unwrap();
        assert!(!session.kex.active(), "write limit hit before authentication");
        assert_eq!(session.rekey_time_remaining(), None);

        // USERAUTH_SUCCESS has been flushed; the next peer packet would
        // activate delayed compression, but the rekey comes first.
        session.common.encrypted.as_mut().unwrap().state = EncryptedState::InitCompression;
        assert_eq!(session.rekey_time_remaining(), Some(Duration::ZERO));
        session.flush().unwrap();
        assert!(session.kex.active());
        assert!(matches!(
            session.common.encrypted.as_ref().unwrap().state,
            EncryptedState::Authenticated
        ));
        assert!(matches!(
            &mut session.common.packet_writer.compress,
            Compress::Zlib(_)
        ));
    }

    #[cfg(feature = "flate2")]
    #[tokio::test]
    async fn auth_success_arms_the_rekey_deadline_before_the_next_packet() {
        let mut session = authenticated_session();
        allow_rekey(
            &mut session,
            crate::Limits::new(1 << 30, 1 << 30, Duration::ZERO),
        );
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.state =
            EncryptedState::WaitingAuthRequest(AuthRequest::server(MethodSet::server_supported(), 0));
        enc.server_compression = Compression::ZlibOpenSSH;

        session
            .process_packet(&mut AcceptNoneHandler, &none_auth_request("user"))
            .await
            .unwrap();

        assert!(matches!(
            session.common.encrypted.as_ref().unwrap().state,
            EncryptedState::InitCompression
        ));
        assert!(matches!(
            &mut session.common.packet_writer.compress,
            Compress::None
        ));
        assert_eq!(session.rekey_time_remaining(), Some(Duration::ZERO));

        // What the event loop does once that deadline fires.
        session.flush().unwrap();

        assert!(session.kex.active());
        assert!(matches!(
            session.common.encrypted.as_ref().unwrap().state,
            EncryptedState::Authenticated
        ));
        assert!(matches!(
            &mut session.common.packet_writer.compress,
            Compress::Zlib(_)
        ));
    }

    /// The outcome of a key exchange in which the client offered `to_server`
    /// and `to_client` as its compression.
    #[cfg(feature = "flate2")]
    fn exchanged(to_server: &[u8], to_client: &[u8]) -> crate::session::NewKeys {
        use std::borrow::Cow;

        use crate::negotiation::Select;

        let preferred = crate::Preferred {
            kex: Cow::Borrowed(&[crate::kex::NONE]),
            key: Cow::Borrowed(&[ssh_key::Algorithm::Ed25519]),
            cipher: Cow::Borrowed(&[cipher::NONE]),
            mac: Cow::Borrowed(&[mac::NONE]),
            ..crate::Preferred::DEFAULT
        };
        let none = &b"none"[..];
        let lists = [
            none,
            b"ssh-ed25519",
            none,
            none,
            none,
            none,
            to_server,
            to_client,
            b"",
            b"",
        ];
        let mut kexinit = vec![msg::KEXINIT];
        kexinit.extend_from_slice(&[0; 16]);
        for list in lists {
            list.encode(&mut kexinit).unwrap();
        }
        kexinit.extend_from_slice(&[0; 5]);
        let names = crate::negotiation::Server::read_kex(
            &kexinit,
            &preferred,
            None,
            None,
            &KexCause::Initial,
            false,
        )
        .unwrap();
        crate::session::NewKeys {
            exchange: Exchange::default(),
            names,
            kex: KEXES.get(&NONE).unwrap().make(),
            key: 0,
            opening_key: Box::new(cipher::clear::Key),
            session_id: CryptoVec::new(),
        }
    }

    /// Whether the output and the input of a session are compressed.
    #[cfg(feature = "flate2")]
    fn compressed(session: &mut Session) -> (bool, bool) {
        (
            matches!(&mut session.common.packet_writer.compress, Compress::Zlib(_)),
            session
                .common
                .encrypted
                .as_ref()
                .is_some_and(|enc| matches!(enc.decompress, Decompress::Zlib(_))),
        )
    }

    /// Each direction is compressed as the last key exchange negotiated it
    /// for that direction, the delayed method only for an authenticated
    /// client, and from the NEWKEYS of that direction on.
    #[cfg(feature = "flate2")]
    #[test]
    fn a_rekey_changes_the_compression_of_each_direction() {
        let (none, delayed, zlib) = (&b"none"[..], &b"zlib@openssh.com"[..], &b"zlib"[..]);
        let unauthenticated = || {
            EncryptedState::WaitingAuthRequest(AuthRequest::server(
                MethodSet::server_supported(),
                0,
            ))
        };
        let mut session = authenticated_session();
        let rekeyed = |session: &mut Session, to_server, to_client, expected: (bool, bool)| {
            let newkeys = exchanged(to_server, to_client);
            let (_, before) = compressed(session);
            session.keys_sent(&newkeys).unwrap();
            assert_eq!(compressed(session), (expected.0, before));
            session.common.newkeys(newkeys, crate::session::Role::Server);
            assert_eq!(compressed(session), expected);
        };
        for (to_server, to_client, expected) in [
            (none, none, (false, false)),
            (delayed, delayed, (true, true)),
            (delayed, none, (false, true)),
            (none, delayed, (true, false)),
            (zlib, none, (false, true)),
            (none, none, (false, false)),
        ] {
            rekeyed(&mut session, to_server, to_client, expected);
        }
        for (to_server, to_client, expected) in [
            (delayed, delayed, (false, false)),
            (zlib, delayed, (false, true)),
            (delayed, zlib, (true, false)),
        ] {
            let newkeys = exchanged(to_server, to_client);
            session.common.encrypted = None;
            session.keys_sent(&newkeys).unwrap();
            assert_eq!(compressed(&mut session), (expected.0, false));
            session
                .common
                .encrypted(unauthenticated(), newkeys, crate::session::Role::Server);
            assert_eq!(compressed(&mut session), expected);
            rekeyed(&mut session, to_server, to_client, expected);
        }
    }

    /// The host keys are announced once, but not to the clients sshd spares.
    #[test]
    fn host_keys_are_announced_to_clients_that_cope_with_it() {
        let key = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519);
        for (client_id, announced) in [
            (&b"SSH-2.0-test"[..], true),
            (b"SSH-2.0-TTSSH/2.72 Win32", false),
            (b"SSH-2.0-Cisco-1.25", false),
        ] {
            let mut session = authenticated_session();
            let config = Arc::get_mut(&mut session.common.config).unwrap();
            config.keys = vec![key.clone().unwrap()];
            session.common.remote_sshid = client_id.to_vec();
            session.common.encrypted.as_mut().unwrap().state = EncryptedState::InitCompression;
            session.finish_authentication().unwrap();
            session.finish_authentication().unwrap();
            let write = &session.common.encrypted.as_ref().unwrap().write;
            assert_eq!(!write.is_empty(), announced);
            let name = &b"hostkeys-00@openssh.com"[..];
            let times = write.windows(name.len()).filter(|at| *at == name).count();
            assert_eq!(times, usize::from(announced));
        }
    }

    /// Strict key exchange counts on the sequence numbers of the first one:
    /// they do not come round in it.
    #[tokio::test]
    async fn the_numbers_of_the_first_key_exchange_do_not_come_round() {
        for before in [0, u32::MAX] {
            let mut session = authenticated_session();
            allow_rekey(&mut session, crate::Limits::default());
            session.common.encrypted = None;
            session.begin_rekey().unwrap();
            let (mut peer, stream) = tokio::io::duplex(64 * 1024);
            let mut writer = PacketWriter::clear();
            for message in [msg::IGNORE, msg::DISCONNECT] {
                writer.packet_raw(&[message]).unwrap();
            }
            writer.flush_into(&mut peer).await.unwrap();
            let mut buffer = SSHBuffer::new();
            buffer.seqn = Wrapping(before);
            let ended = session.run_from(buffer, SshRead::new(stream), TestHandler).await;
            match before {
                0 => assert!(ended.is_ok(), "{ended:?}"),
                _ => assert!(matches!(ended, Err(crate::Error::Inconsistent)), "{ended:?}"),
            }
        }
    }

    /// The number before 0 is the last, also in a strict key exchange: for a
    /// KEXINIT that is not the first packet, and for a message behind it.
    #[tokio::test]
    async fn the_number_before_zero_is_the_last() {
        let strict = b"curve25519-sha256,kex-strict-c-v00@openssh.com";
        for kexinit_at in [0, 1] {
            let mut session = authenticated_session();
            allow_rekey(&mut session, crate::Limits::default());
            let config = Arc::get_mut(&mut session.common.config).unwrap();
            let key = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519);
            config.keys = vec![key.unwrap()];
            session.common.encrypted = None;
            session.begin_rekey().unwrap();
            let incoming = |buffer, number| IncomingSshPacket {
                buffer,
                seqn: Wrapping(number),
            };
            let mut kexinit = incoming(client_kexinit_with(strict), kexinit_at);
            let taken = super::super::reply(&mut session, &mut TestHandler, &mut kexinit).await;
            if kexinit_at == 1 {
                taken.unwrap();
                let mut behind = incoming(vec![msg::IGNORE], 0);
                let mut handler = TestHandler;
                super::super::reply(&mut session, &mut handler, &mut behind).await.unwrap();
                assert_eq!(session.common.received_seqn, u32::MAX);
                continue;
            }
            let last = u32::MAX as usize;
            assert!(
                matches!(
                    taken,
                    Err(crate::Error::StrictKeyExchangeViolation { sequence_number, .. })
                        if sequence_number == last
                ),
                "{taken:?}"
            );
        }
    }

    /// A packet takes over the memory it was read into.
    #[test]
    fn a_packet_is_not_copied() {
        let mut session = authenticated_session();
        let mut buffer = incoming_packet(vec![msg::IGNORE; 200_000]);
        let memory = buffer.buffer.as_ptr();
        let packet = session.maybe_decompress(&mut buffer).unwrap();
        assert_eq!(packet.buffer, [msg::IGNORE; 200_000]);
        assert_eq!(packet.buffer.as_ptr(), memory);
        assert_eq!(buffer.buffer.capacity(), 0);
    }

    /// What follows USERAUTH_SUCCESS is compressed, also before the client
    /// sends anything more.
    #[cfg(feature = "flate2")]
    #[tokio::test]
    async fn output_right_after_the_authentication_is_compressed() {
        for openssh in [true, false] {
            let mut session = authenticated_session();
            let config = Arc::get_mut(&mut session.common.config).unwrap();
            config.openssh_connection = openssh;
            let enc = session.common.encrypted.as_mut().unwrap();
            enc.state = EncryptedState::WaitingAuthRequest(AuthRequest::server(
                MethodSet::server_supported(),
                0,
            ));
            enc.server_compression = Compression::ZlibOpenSSH;
            let request = none_auth_request("user");
            session.process_packet(&mut AcceptNoneHandler, &request).await.unwrap();
            session.flush().unwrap();
            let success = std::mem::take(&mut session.common.packet_writer.buffer().buffer);
            assert_eq!(success[5], msg::USERAUTH_SUCCESS);
            session.debug(false, "x", "").unwrap();
            session.flush().unwrap();
            // The first packet is the start of a zlib stream.
            assert_eq!(session.common.packet_writer.buffer().buffer[5], 0x78);
        }
    }

    /// The KEXINIT that answers a client's right after the authentication is
    /// compressed as all that follows USERAUTH_SUCCESS.
    #[cfg(feature = "flate2")]
    #[tokio::test]
    async fn a_rekey_right_after_the_authentication_is_compressed() {
        let mut session = authenticated_session();
        allow_rekey(&mut session, crate::Limits::default());
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.state = EncryptedState::InitCompression;
        enc.server_compression = Compression::ZlibOpenSSH;
        session.begin_rekey().unwrap();
        let enc = session.common.encrypted.as_ref().unwrap();
        assert!(matches!(enc.state, EncryptedState::Authenticated));
        // The first packet is a zlib stream.
        assert_eq!(session.common.packet_writer.buffer().buffer[5], 0x78);
    }

    /// `authenticated_session` negotiates the `none` kex, which cannot be
    /// repeated, and expects compressed input; undo both and install `limits`.
    fn allow_rekey(session: &mut Session, limits: crate::Limits) {
        Arc::get_mut(&mut session.common.config).unwrap().limits = limits;
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.kex = KEXES.get(&crate::kex::CURVE25519).unwrap().make();
        enc.decompress = Decompress::None;
    }

    struct AcceptSessions(usize);

    impl crate::server::Handler for AcceptSessions {
        type Error = crate::Error;

        async fn channel_open_session(
            &mut self,
            _channel: crate::Channel<Msg>,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.0 += 1;
            reply.accept().await;
            Ok(())
        }
    }

    /// Replies to channel opens are held back during a rekey that we started.
    /// At most `max_channels` opens may each hold a channel and a queued reply
    #[tokio::test]
    async fn channel_open_flood_during_stalled_rekey_is_bounded() {
        const MAX_CHANNELS: usize = 4;
        let mut session = authenticated_session();
        allow_rekey(&mut session, crate::Limits::new(0, 0, Duration::from_secs(3600)));
        Arc::get_mut(&mut session.common.config)
            .unwrap()
            .max_channels = MAX_CHANNELS;
        session.flush().unwrap();
        assert!(session.kex.active(), "the peer never answers this rekey");

        let mut open = vec![crate::msg::CHANNEL_OPEN];
        "session".encode(&mut open).unwrap();
        for field in [0u32, 1024 * 1024, 32 * 1024] {
            field.encode(&mut open).unwrap();
        }
        let mut handler = AcceptSessions(0);
        for _ in 0..200 {
            let mut pkt = session
                .maybe_decompress(&mut incoming_packet(open.clone()))
                .unwrap();
            super::super::reply(&mut session, &mut handler, &mut pkt)
                .await
                .unwrap();
        }
        assert_eq!(handler.0, MAX_CHANNELS);
        assert_eq!(session.pending_channel_opens, MAX_CHANNELS);

        let mut queued = Vec::new();
        while let Ok(msg) = session.priority_receiver.try_recv() {
            queued.push(msg);
        }
        assert_eq!(queued.len(), MAX_CHANNELS);

        // The opened channels still count against the limit
        for msg in queued {
            session.dispatch_msg(msg).unwrap();
        }
        assert_eq!(session.pending_channel_opens, 0);
        assert_eq!(session.channels.len(), MAX_CHANNELS);
        let mut pkt = session.maybe_decompress(&mut incoming_packet(open)).unwrap();
        super::super::reply(&mut session, &mut handler, &mut pkt)
            .await
            .unwrap();
        assert_eq!(handler.0, MAX_CHANNELS);
    }

    /// Reads the client's opens and drops their channels, as a handler does
    /// that takes the data itself
    #[tokio::test]
    async fn only_a_window_paced_by_reads_is_told_of_them() {
        for (manual, openssh) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut session = authenticated_session();
            let config = Arc::get_mut(&mut session.common.config).unwrap();
            config.manual_window = manual;
            config.openssh_connection = openssh;
            (session.sender.reads, session.reads_receiver) = read_events(&session.common.config);
            let mut open = vec![crate::msg::CHANNEL_OPEN];
            "session".encode(&mut open).unwrap();
            for field in [0u32, 1024 * 1024, 32 * 1024] {
                field.encode(&mut open).unwrap();
            }
            for _ in 0..50 {
                let mut pkt = session
                    .maybe_decompress(&mut incoming_packet(open.clone()))
                    .unwrap();
                super::super::reply(&mut session, &mut AcceptSessions(0), &mut pkt)
                    .await
                    .unwrap();
            }
            let told = if manual || openssh { 0 } else { 50 };
            assert_eq!(session.reads_receiver.len(), told, "{manual} {openssh}");
        }
    }

    #[test]
    fn no_rekey_deadline_when_the_kex_cannot_be_repeated() {
        let mut session = authenticated_session();
        Arc::get_mut(&mut session.common.config).unwrap().limits =
            crate::Limits::new(1 << 30, 1 << 30, Duration::ZERO);
        assert_eq!(session.rekey_time_remaining(), None, "`none` kex");

        allow_rekey(
            &mut session,
            crate::Limits::new(1 << 30, 1 << 30, Duration::ZERO),
        );
        assert_eq!(session.rekey_time_remaining(), Some(Duration::ZERO));
    }

    /// Runs the server event loop on one end of an in-memory stream and
    /// returns the type of the first packet it writes.
    async fn first_packet_from_event_loop(
        session: Session,
        peer: &mut tokio::io::DuplexStream,
        stream: tokio::io::DuplexStream,
    ) -> Option<u8> {
        let event_loop = tokio::spawn(session.run(SshRead::new(stream), TestHandler));
        let mut buffer = SSHBuffer::new();
        let mut opening_key = cipher::clear::Key;
        let packet = cipher::read(peer, &mut buffer, &mut opening_key);
        let result = tokio::time::timeout(Duration::from_secs(5), packet).await;
        event_loop.abort();
        result.ok()?.unwrap();
        buffer.buffer.get(5).copied()
    }

    #[tokio::test]
    async fn read_limit_starts_rekey_from_the_event_loop() {
        let mut session = authenticated_session();
        allow_rekey(
            &mut session,
            crate::Limits::new(1 << 30, 16, Duration::from_secs(3600)),
        );
        let (mut peer, stream) = tokio::io::duplex(64 * 1024);
        let mut ignore = PacketWriter::clear();
        ignore.packet_raw(&[msg::IGNORE; 32]).unwrap();
        peer.write_all(&ignore.buffer().buffer).await.unwrap();

        assert_eq!(
            first_packet_from_event_loop(session, &mut peer, stream).await,
            Some(msg::KEXINIT)
        );
    }

    #[tokio::test]
    async fn time_limit_starts_rekey_from_the_event_loop() {
        let mut session = authenticated_session();
        allow_rekey(
            &mut session,
            crate::Limits::new(1 << 30, 1 << 30, Duration::from_millis(50)),
        );
        let (mut peer, stream) = tokio::io::duplex(64 * 1024);

        assert_eq!(
            first_packet_from_event_loop(session, &mut peer, stream).await,
            Some(msg::KEXINIT)
        );
    }

    /// A client that leaves a key exchange unanswered puts a disconnect off
    /// for a limited time only.
    #[tokio::test]
    async fn a_disconnect_does_not_wait_for_a_key_exchange() {
        let mut session = authenticated_session();
        allow_rekey(&mut session, crate::Limits::default());
        session.begin_rekey().unwrap();
        let handle = session.handle();
        let (mut peer, stream) = tokio::io::duplex(64 * 1024);
        let event_loop = tokio::spawn(session.run(SshRead::new(stream), TestHandler));
        handle
            .disconnect(Disconnect::ByApplication, "bye".into(), "".into())
            .await
            .unwrap();
        let mut types = Vec::new();
        while types.last() != Some(&msg::DISCONNECT) {
            let mut buffer = SSHBuffer::new();
            let mut opening_key = cipher::clear::Key;
            let packet = cipher::read(&mut peer, &mut buffer, &mut opening_key);
            tokio::time::timeout(Duration::from_secs(5), packet)
                .await
                .expect("no disconnect")
                .unwrap();
            types.push(buffer.buffer[5]);
        }
        assert_eq!(types, [msg::KEXINIT, msg::DISCONNECT]);
        drop(peer);
        event_loop.await.unwrap().unwrap();
    }

    /// The client's DISCONNECT ends the connection, also when the client
    /// keeps its side open behind it.
    #[tokio::test]
    async fn the_clients_disconnect_ends_the_connection() {
        for openssh in [false, true] {
            let mut session = authenticated_session();
            Arc::get_mut(&mut session.common.config)
                .unwrap()
                .openssh_connection = openssh;
            session.common.encrypted.as_mut().unwrap().decompress = Decompress::None;
            let (mut peer, stream) = tokio::io::duplex(64 * 1024);
            let event_loop = tokio::spawn(session.run(SshRead::new(stream), TestHandler));
            let mut disconnect = vec![msg::DISCONNECT];
            11u32.encode(&mut disconnect).unwrap();
            "bye".encode(&mut disconnect).unwrap();
            "".encode(&mut disconnect).unwrap();
            let mut writer = PacketWriter::clear();
            writer.packet_raw(&disconnect).unwrap();
            peer.write_all(&writer.buffer().buffer).await.unwrap();
            let ended = tokio::time::timeout(Duration::from_secs(5), event_loop);
            ended.await.expect("still there").unwrap().unwrap();
            drop(peer);
        }
    }

    /// A KEXINIT the sessions of these tests have all algorithms of.
    fn client_kexinit() -> Vec<u8> {
        client_kexinit_with(b"curve25519-sha256")
    }

    /// As [`client_kexinit`], with the key exchange methods `kex`.
    fn client_kexinit_with(kex: &[u8]) -> Vec<u8> {
        super::super::openssh_tests::kexinit_of(
            [
                kex,
                b"ssh-ed25519",
                b"chacha20-poly1305@openssh.com",
                b"chacha20-poly1305@openssh.com",
                b"hmac-sha2-256",
                b"hmac-sha2-256",
                b"none",
                b"none",
                b"",
                b"",
            ],
            0,
            b"",
        )
    }

    /// Without [`Config::rekey_timeout`] nothing else keeps a client that
    /// stops in the middle of a key exchange: the idle time ends it and so
    /// does a disconnect, wherever it stops.
    #[tokio::test]
    async fn a_stalled_key_exchange_without_a_timeout_ends_all_the_same() {
        let kexinit = client_kexinit();
        let mut init = vec![msg::KEX_ECDH_INIT];
        let mut point = [0; 32];
        point[0] = 9;
        point[..].encode(&mut init).unwrap();
        // It answers nothing, or it stops before its half of the exchange,
        // or before its NEWKEYS.
        let stalls = [vec![], vec![kexinit.clone()], vec![kexinit, init]];
        let ends = stalls.into_iter().flat_map(|sent| {
            [true, false].map(|idle| {
                let sent = sent.clone();
                async move {
                    let mut session = authenticated_session();
                    allow_rekey(&mut session, crate::Limits::default());
                    let config = Arc::get_mut(&mut session.common.config).unwrap();
                    config.keys = vec![
                        ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)
                            .unwrap(),
                    ];
                    config.rekey_timeout = None;
                    config.inactivity_timeout = idle.then_some(Duration::from_millis(300));
                    session.begin_rekey().unwrap();
                    let handle = session.handle();
                    let (mut peer, stream) = tokio::io::duplex(64 * 1024);
                    let event_loop = Box::pin(session.run(SshRead::new(stream), TestHandler));
                    let client = async {
                        let mut writer = PacketWriter::clear();
                        for packet in &sent {
                            writer.packet_raw(packet).unwrap();
                        }
                        writer.flush_into(&mut peer).await.unwrap();
                        if !idle {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            handle
                                .disconnect(Disconnect::ByApplication, "".into(), "".into())
                                .await
                                .unwrap();
                        }
                        // Everything the server writes, up to its end.
                        tokio::io::copy(&mut peer, &mut tokio::io::sink()).await.unwrap();
                    };
                    let (ended, ()) = tokio::time::timeout(Duration::from_secs(10), async {
                        tokio::join!(event_loop, client)
                    })
                    .await
                    .expect("still connected");
                    match idle {
                        true => assert!(matches!(ended, Err(crate::Error::InactivityTimeout))),
                        false => assert!(ended.is_ok(), "{ended:?}"),
                    }
                }
            })
        });
        futures::future::join_all(ends).await;
    }

    /// A client that takes nothing more of what the server writes does not
    /// outlast [`Config::rekey_timeout`] either.
    #[tokio::test]
    async fn a_key_exchange_whose_output_is_not_read_ends_in_time() {
        for before_the_loop in [true, false] {
            let mut session = authenticated_session();
            allow_rekey(&mut session, crate::Limits::default());
            let config = Arc::get_mut(&mut session.common.config).unwrap();
            config.rekey_timeout = Some(Duration::from_millis(200));
            if before_the_loop {
                session.begin_rekey().unwrap();
            } else {
                config.limits.rekey_time_limit = Duration::from_millis(50);
            }
            // Less than a KEXINIT.
            let (_peer, stream) = tokio::io::duplex(64);
            let event_loop = session.run(SshRead::new(stream), TestHandler);
            let ended = tokio::time::timeout(Duration::from_secs(5), event_loop).await;
            let ended = ended.expect("still connected");
            assert!(matches!(ended, Err(crate::Error::ConnectionTimeout)), "{ended:?}");
        }
    }

    // manual receive window (Config::manual_window): the rekey bound

    fn channel_data(payload: usize) -> Vec<u8> {
        channel_data_on(7, payload)
    }

    fn channel_data_on(channel: u32, payload: usize) -> Vec<u8> {
        let mut packet = vec![msg::CHANNEL_DATA];
        channel.encode(&mut packet).unwrap();
        vec![b'x'; payload].encode(&mut packet).unwrap();
        packet
    }

    fn channel_extended_data(payload: usize) -> Vec<u8> {
        let mut packet = vec![msg::CHANNEL_EXTENDED_DATA];
        7u32.encode(&mut packet).unwrap();
        1u32.encode(&mut packet).unwrap();
        vec![b'x'; payload].encode(&mut packet).unwrap();
        packet
    }

    fn open_channel(id: u32, window: u32, confirmed: bool) -> crate::ChannelParams {
        crate::ChannelParams {
            recipient_channel: id,
            sender_channel: ChannelId(id),
            recipient_window_size: 0,
            sender_window_size: window,
            unread: 0,
            recipient_maximum_packet_size: 0,
            sender_maximum_packet_size: 0,
            confirmed,
            wants_reply: false,
            pending_data: VecDeque::new(),
            pending_eof: false,
            pending_close: false,
            pending_exit: Vec::new(),
            local_close_sent: false,
            peer_close_received: false,
            program: crate::Program::Unknown,
                    session: true,
            window_exceeded: 0,
            peer_eof_received: false,
            output: None,
        }
    }

    const PACKET: u32 = 32 * 1024;

    /// `tun@openssh.com` as a channel open: refused with more bytes than it
    /// has.
    fn refused_open() -> Vec<u8> {
        let mut packet = vec![msg::CHANNEL_OPEN];
        "tun@openssh.com".encode(&mut packet).unwrap();
        for number in [7u32, 0, 1, 1] {
            number.encode(&mut packet).unwrap();
        }
        packet
    }

    /// What the server holds for a client that leaves its KEXINIT
    /// unanswered is bounded, whatever windows its channels had, and so it is
    /// behind the client's KEXINIT, where `openssh_connection` goes on.
    #[tokio::test]
    async fn the_replies_held_during_a_key_exchange_are_bounded() {
        for (openssh, answered, closed, packet) in [
            (true, false, 0, refused_open()),
            (true, false, 512, refused_open()),
            (false, false, 0, refused_open()),
            (false, false, 512, refused_open()),
            (true, false, 512, none_global_request()),
            (true, true, 0, refused_open()),
            (true, true, 512, none_global_request()),
        ] {
            let mut session = authenticated_session();
            with_manual_window(&mut session, true);
            allow_rekey(&mut session, crate::Limits::default());
            let config = Arc::get_mut(&mut session.common.config).unwrap();
            config.openssh_connection = openssh;
            let key = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519);
            config.keys = vec![key.unwrap()];
            for id in 0..closed {
                let mut channel = open_channel(id, 1 << 21, true);
                channel.local_close_sent = true;
                let enc = session.common.encrypted.as_mut().unwrap();
                enc.channels.insert(ChannelId(id), channel);
            }
            session.begin_rekey().unwrap();
            let (peer, stream) = tokio::io::duplex(64 * 1024);
            let event_loop = tokio::spawn(session.run(SshRead::new(stream), TestHandler));
            let (mut from_server, mut to_server) = tokio::io::split(peer);
            tokio::spawn(async move {
                let mut sink = tokio::io::sink();
                tokio::io::copy(&mut from_server, &mut sink).await
            });
            let mut framed = PacketWriter::clear();
            if answered {
                framed.packet_raw(&client_kexinit()).unwrap();
                framed.flush_into(&mut to_server).await.unwrap();
            }
            framed.packet_raw(&packet).unwrap();
            let framed = framed.buffer().buffer.clone();
            let mut sent = 0;
            while to_server.write_all(&framed).await.is_ok() {
                sent += packet.len();
                assert!(sent < 2 * 1024 * 1024, "{openssh} {answered} {closed}");
            }
            let ended = event_loop.await.unwrap();
            assert!(matches!(ended, Err(crate::Error::Pending)), "{ended:?}");
            assert!(sent > 2000 * packet.len().min(16), "{sent}");
        }
    }

    /// A global request that is refused.
    fn none_global_request() -> Vec<u8> {
        let mut packet = vec![msg::GLOBAL_REQUEST];
        "x".encode(&mut packet).unwrap();
        packet.push(1);
        packet
    }

    /// A client that leaves the server's KEXINIT unanswered does not keep
    /// the connection, whatever else it sends meanwhile.
    #[tokio::test]
    async fn a_key_exchange_the_client_does_not_finish_ends_the_connection() {
        let mut session = authenticated_session();
        allow_rekey(&mut session, crate::Limits::default());
        Arc::get_mut(&mut session.common.config).unwrap().rekey_timeout =
            Some(Duration::from_millis(300));
        session.begin_rekey().unwrap();
        let (mut peer, stream) = tokio::io::duplex(64 * 1024);
        let event_loop = tokio::spawn(session.run(SshRead::new(stream), TestHandler));
        let mut ignore = PacketWriter::clear();
        ignore.packet_raw(&[msg::IGNORE; 32]).unwrap();
        let ignore = ignore.buffer().buffer.clone();
        let flood = async {
            while peer.write_all(&ignore).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), flood)
            .await
            .expect("still connected");
        assert!(matches!(
            event_loop.await.unwrap(),
            Err(crate::Error::ConnectionTimeout)
        ));
    }

    fn with_manual_window(session: &mut Session, manual_window: bool) {
        session.common.config = Arc::new(crate::server::Config {
            manual_window,
            ..Default::default()
        });
    }

    #[test]
    fn pending_cost_counts_channel_data_by_payload_with_manual_window() {
        let mut session = authenticated_session();
        with_manual_window(&mut session, true);
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.channels.insert(ChannelId(7), open_channel(7, 0, true));
        assert_eq!(session.pending_cost(&channel_data(1000)), 1000);
        assert_eq!(session.pending_cost(&channel_extended_data(1000)), 1000);
        // An empty payload still costs a byte, so a flood of them is bounded.
        assert_eq!(session.pending_cost(&channel_data(0)), 1);
        assert_eq!(session.pending_cost(&channel_extended_data(0)), 1);
        // Other messages count whole.
        assert_eq!(session.pending_cost(&[msg::IGNORE; 100]), 100);
    }

    #[test]
    fn pending_cost_counts_nothing_for_data_on_a_channel_that_is_not_open() {
        let mut session = authenticated_session();
        with_manual_window(&mut session, true);
        // Channel 7 is closed (gone) or not confirmed: its data is dropped.
        assert_eq!(session.pending_cost(&channel_data(1000)), 0);
        assert_eq!(session.pending_cost(&channel_extended_data(1000)), 0);
        assert_eq!(session.pending_cost(&channel_data(1)), 0);
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.channels.insert(ChannelId(7), open_channel(7, 0, false));
        assert_eq!(session.pending_cost(&channel_data(1000)), 0);
        // A truncated message has no channel to look up.
        assert_eq!(session.pending_cost(&[msg::CHANNEL_DATA, 0, 0]), 0);
    }

    #[test]
    fn pending_cost_is_the_same_with_and_without_manual_window() {
        let mut session = authenticated_session();
        let window = session.common.config.window_size;
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.channels.insert(ChannelId(7), open_channel(7, window, true));
        for manual in [false, true] {
            with_manual_window(&mut session, manual);
            assert_eq!(session.pending_cost(&channel_data(1000)), 1000);
            assert_eq!(session.pending_cost(&channel_extended_data(1000)), 1000);
        }
        assert_eq!(session.pending_cost(&[msg::IGNORE; 100]), 100);
    }

    #[test]
    fn rekey_pending_limit_covers_the_granted_window() {
        let mut session = authenticated_session();
        let window = session.common.config.window_size;
        let enc = session.common.encrypted.as_mut().unwrap();
        for id in 0..3 {
            enc.channels
                .insert(ChannelId(id), open_channel(id, window, true));
        }
        for manual in [false, true] {
            with_manual_window(&mut session, manual);
            assert_eq!(session.rekey_pending_limit(), 6 * u64::from(window));
        }
    }

    /// What `reply` makes of `packet` while our KEXINIT is unanswered.
    async fn reply_during_rekey(
        session: &mut Session,
        packet: Vec<u8>,
    ) -> Result<(), crate::Error> {
        let mut buffer = incoming_packet(packet);
        let mut pkt = session.maybe_decompress(&mut buffer).unwrap();
        super::super::reply(session, &mut TestHandler, &mut pkt).await
    }

    #[tokio::test]
    async fn a_peer_that_sends_past_the_rekey_bound_is_cut_off() {
        let mut session = authenticated_session();
        with_manual_window(&mut session, true);
        allow_rekey(&mut session, crate::Limits::default());
        let window = 2 * session.common.config.window_size;
        let enc = session.common.encrypted.as_mut().unwrap();
        enc.channels
            .insert(ChannelId(7), open_channel(7, window, true));
        session.begin_rekey().unwrap();
        let limit = session.pending_limit;
        assert_eq!(limit, 2 * u64::from(window));

        // Data for a channel that is not open is dropped and costs nothing.
        for _ in 0..4 * limit / u64::from(PACKET) {
            reply_during_rekey(&mut session, channel_data_on(9, PACKET as usize))
                .await
                .unwrap();
        }
        // Data for an open channel counts until the bound, then ends the
        // session.
        let mut sent = 0;
        while sent + u64::from(PACKET) <= limit {
            reply_during_rekey(&mut session, channel_data(PACKET as usize))
                .await
                .unwrap();
            sent += u64::from(PACKET);
        }
        assert!(matches!(
            reply_during_rekey(&mut session, channel_data(PACKET as usize)).await,
            Err(crate::Error::Pending)
        ));
    }

    /// The data packets and the types of the others, in order, `session`
    /// writes to a peer whose window is open.
    fn written(session: &mut Session) -> Vec<(u8, usize)> {
        let mut packets = Vec::new();
        loop {
            session.flush().unwrap();
            let out = std::mem::take(&mut session.common.packet_writer.buffer().buffer);
            let mut cursor = 0;
            while cursor < out.len() {
                let len = u32::from_be_bytes(out[cursor..cursor + 4].try_into().unwrap()) as usize;
                let padding = out[cursor + 4] as usize;
                packets.push((out[cursor + 5], len - 1 - padding));
                cursor += 4 + len;
            }
            let common = &mut session.common;
            let enc = common.encrypted.as_mut().unwrap();
            enc.flush_all_pending_with_writer(&mut common.packet_writer, false)
                .unwrap();
            if common.packet_writer.buffered() == 0
                && common.encrypted.as_ref().unwrap().write.is_empty()
            {
                return packets;
            }
        }
    }

    /// An exit status or signal sent after data follows all of it, also
    /// past what the server holds to be written at once.
    #[test]
    fn the_exit_of_a_program_follows_its_output() {
        for signal in [false, true] {
            let mut session = authenticated_session();
            allow_rekey(&mut session, crate::Limits::default());
            let enc = session.common.encrypted.as_mut().unwrap();
            enc.output_limit = crate::session::MAX_HELD_OUTPUT;
            let mut channel = open_channel(7, 0, true);
            channel.recipient_window_size = 1 << 24;
            channel.recipient_maximum_packet_size = 32 * 1024;
            enc.channels.insert(ChannelId(7), channel);
            let id = ChannelId(7);
            session.data(id, vec![b'x'; 1 << 20]).unwrap();
            if signal {
                session
                    .exit_signal_request(id, Sig::KILL, false, "", "")
                    .unwrap();
            } else {
                session.exit_status_request(id, 0).unwrap();
            }
            session.eof(id).unwrap();
            session.close(id).unwrap();
            let types: Vec<u8> = written(&mut session).iter().map(|(t, _)| *t).collect();
            let mut expected = vec![msg::CHANNEL_DATA; 32];
            expected.extend([msg::CHANNEL_REQUEST, msg::CHANNEL_EOF, msg::CHANNEL_CLOSE]);
            assert_eq!(types, expected);
        }
    }

    #[test]
    fn rekey_pending_bound_saturates() {
        assert_eq!(rekey_pending_bound(1024, 0), 2048);
        assert_eq!(rekey_pending_bound(1024, 5000), 10000);
        assert_eq!(rekey_pending_bound(u32::MAX, u64::MAX / 2 + 1), u64::MAX);
    }
}
