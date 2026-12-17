//! What a server's channel sends, in the order and the packets of sshd
//! (`server::Config::openssh_connection`).
//!
//! sshd reads what a program wrote into a buffer for each channel and stream,
//! and takes packets from it when it is the channel's turn: once for each
//! round of its event loop, after it handled everything the client sent
//! before. So what gathered while the client's window was shut goes out in as
//! few packets as it fits into, standard output before standard error, and the
//! end of file and the close of the channel follow when the buffers are empty.
#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use bytes::Bytes;
use ssh_encoding::Encode;
use tokio::sync::Semaphore;

use crate::session::Encrypted;
use crate::sshbuffer::PacketWriter;
use crate::{ChannelId, ChannelParams, Error, msg};

/// How many bytes wait in a channel before the program that writes them does:
/// what a pipe of Linux holds.
pub(crate) const ROOM: usize = 64 * 1024;

/// Room taken in a channel, given back when this is dropped.
#[derive(Debug)]
pub struct Room {
    of: Arc<Semaphore>,
    bytes: usize,
}

impl Room {
    /// Wait until `of` has room for `len` bytes, or for all it holds.
    pub(crate) async fn take(of: Arc<Semaphore>, len: usize) -> Option<Self> {
        let bytes = len.min(ROOM);
        of.acquire_many(u32::try_from(bytes).ok()?).await.ok()?.forget();
        Some(Self { of, bytes })
    }

    /// How many bytes it is for.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Give back all but `bytes`.
    fn shrink(&mut self, bytes: usize) {
        self.of.add_permits(self.bytes.saturating_sub(bytes));
        self.bytes = self.bytes.min(bytes);
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.shrink(0);
    }
}

/// Bytes that wait, in pieces, so that they take up little more memory than
/// they are, however they came and went.
#[derive(Debug, Default)]
struct Waiting {
    pieces: VecDeque<Vec<u8>>,
    /// How much of the first piece is gone.
    gone: usize,
    len: usize,
}

impl Waiting {
    /// The most a piece holds.
    const PIECE: usize = 2048;

    fn push(&mut self, mut data: &[u8]) {
        self.len += data.len();
        while !data.is_empty() {
            let piece = match self.pieces.pop_back() {
                Some(last) if last.len() < Self::PIECE => last,
                full => {
                    self.pieces.extend(full);
                    Vec::new()
                }
            };
            let (now, rest) = data.split_at(data.len().min(Self::PIECE - piece.len()));
            self.pieces.push_back(Self::with(piece, now));
            data = rest;
        }
    }

    /// `piece` with `data` behind it, in twice the memory at most and never
    /// in more than a whole piece takes.
    fn with(mut piece: Vec<u8>, data: &[u8]) -> Vec<u8> {
        let needed = piece.len() + data.len();
        if needed > piece.capacity() {
            let size = needed.max(2 * piece.capacity()).min(Self::PIECE);
            piece.reserve_exact(size - piece.len());
        }
        piece.extend_from_slice(data);
        piece
    }

    /// Append the first `size` bytes to `buffer`.
    fn copy(&self, mut size: usize, buffer: &mut Vec<u8>) {
        let mut gone = self.gone;
        for piece in &self.pieces {
            let data = piece.get(gone..).unwrap_or_default();
            let data = data.get(..size).unwrap_or(data);
            buffer.extend_from_slice(data);
            size -= data.len();
            gone = 0;
            if size == 0 {
                return;
            }
        }
    }

    /// The first `size` bytes are gone.
    fn advance(&mut self, size: usize) {
        self.len = self.len.saturating_sub(size);
        self.gone += size;
        while let Some(first) = self.pieces.front().map(Vec::len)
            && first <= self.gone
        {
            self.pieces.pop_front();
            self.gone -= first;
        }
        if self.pieces.is_empty() {
            *self = Self::default();
        }
    }
}

/// One stream of a channel: its data, or extended data of one type.
#[derive(Debug)]
struct Stream {
    ext: Option<u32>,
    waiting: Waiting,
    /// The room what waits takes up.
    room: Room,
    /// How much of what waits was sent without asking for room.
    unmetered: usize,
}

impl Stream {
    /// `size` bytes were sent.
    fn sent(&mut self, size: usize) {
        self.waiting.advance(size);
        let left = self.waiting.len;
        self.unmetered = self.unmetered.min(left);
        self.room.shrink(left);
    }
}

/// What a channel has to send.
#[derive(Debug)]
pub(crate) struct Output {
    /// Standard output first.
    streams: Vec<Stream>,
    /// The client reads no more data (`eow@openssh.com`): none is sent, and
    /// no end of file.
    shut: bool,
    eof_sent: bool,
    room: Arc<Semaphore>,
    /// How many turns the channel had.
    #[cfg(test)]
    pub(crate) turns: usize,
}

impl Output {
    fn new() -> Self {
        Self {
            streams: Vec::new(),
            shut: false,
            eof_sent: false,
            room: Arc::new(Semaphore::new(ROOM)),
            #[cfg(test)]
            turns: 0,
        }
    }

    fn push(&mut self, ext: Option<u32>, data: Bytes, room: Option<Room>) {
        let for_another = |room: &Room| !Arc::ptr_eq(&room.of, &self.room);
        if data.is_empty()
            || (self.shut && ext.is_none())
            // Written for the channel that had this number before.
            || room.as_ref().is_some_and(for_another)
        {
            return;
        }
        let place = match self.streams.iter().position(|stream| stream.ext == ext) {
            Some(place) => place,
            None => {
                let place = if ext.is_none() { 0 } else { self.streams.len() };
                self.streams.insert(
                    place,
                    Stream {
                        ext,
                        waiting: Waiting::default(),
                        room: Room {
                            of: self.room.clone(),
                            bytes: 0,
                        },
                        unmetered: 0,
                    },
                );
                place
            }
        };
        let Some(stream) = self.streams.get_mut(place) else {
            return;
        };
        stream.waiting.push(&data);
        match room {
            None => stream.unmetered += data.len(),
            Some(mut room) => stream.room.bytes += std::mem::take(&mut room.bytes),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.streams.iter().all(|stream| stream.waiting.len == 0)
    }

    fn unmetered(&self) -> usize {
        self.streams.iter().map(|stream| stream.unmetered).sum()
    }

    /// Standard output that waits.
    fn data_len(&self) -> usize {
        let data = self.streams.iter().find(|stream| stream.ext.is_none());
        data.map_or(0, |stream| stream.waiting.len)
    }
}

/// The room for output of each channel, for those who write it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Rooms(Arc<Mutex<HashMap<ChannelId, Weak<Semaphore>>>>);

impl Rooms {
    /// The room of the channel that has the number `id` now. `None` for a
    /// channel without a limit.
    pub(crate) fn of(&self, id: ChannelId) -> Option<Arc<Semaphore>> {
        let rooms = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        rooms.get(&id)?.upgrade()
    }

    /// Give `channel`, whose number is `id`, output of this kind.
    pub(crate) fn give(&self, id: ChannelId, channel: &mut ChannelParams) {
        let output = Output::new();
        let mut rooms = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        rooms.retain(|_, room| room.strong_count() > 0);
        rooms.insert(id, Arc::downgrade(&output.room));
        channel.output = Some(output);
    }
}

impl ChannelParams {
    /// Something is to be sent when it is the channel's turn.
    fn has_a_turn(&self) -> bool {
        self.confirmed
            && self.output.is_some()
            && (self.pending_eof || self.pending_close || self.has_pending_data())
    }

    /// Output waits that the client takes.
    pub(crate) fn has_sendable_output(&self) -> bool {
        self.confirmed
            && self.recipient_window_size > 0
            && self.recipient_maximum_packet_size > 0
            && self.output.as_ref().is_some_and(|output| !output.is_empty())
    }

    /// Send a packet of each stream, and what follows the last. Returns how
    /// much data was sent.
    fn take_turn(&mut self, writer: &mut PacketWriter) -> Result<usize, Error> {
        let Some(output) = &mut self.output else {
            return Ok(0);
        };
        #[cfg(test)]
        {
            output.turns += 1;
        }
        let mut sent = 0;
        for stream in &mut output.streams {
            let size = (self.recipient_window_size.min(self.recipient_maximum_packet_size) as usize)
                .min(stream.waiting.len);
            if size == 0 {
                continue;
            }
            let packet = 1 + 4 + 4 + 4 + size;
            writer.reserve_cleartext_packet_output(packet, 1, usize::MAX);
            writer.write_packet(|packet| {
                match stream.ext {
                    None => {
                        packet.push(msg::CHANNEL_DATA);
                        self.recipient_channel.encode(packet)?;
                    }
                    Some(ext) => {
                        packet.push(msg::CHANNEL_EXTENDED_DATA);
                        self.recipient_channel.encode(packet)?;
                        ext.encode(packet)?;
                    }
                }
                size.encode(packet)?;
                stream.waiting.copy(size, packet);
                Ok(())
            })?;
            self.recipient_window_size -= size as u32;
            stream.sent(size);
            sent += size;
        }
        // sshd reads what the program wrote, and finds its end, only while the
        // window is open. It does not wait for that where the client reads no
        // more standard output.
        let shut_window = self.recipient_window_size == 0;
        let waits = !output.is_empty() || (self.pending_eof && shut_window);
        if waits && !(output.shut && self.pending_close && shut_window) {
            return Ok(sent);
        }
        if std::mem::take(&mut self.pending_eof) {
            output.eof_sent = true;
            writer.write_packet(|packet| {
                packet.push(msg::CHANNEL_EOF);
                Ok(self.recipient_channel.encode(packet)?)
            })?;
        }
        if std::mem::take(&mut self.pending_close) {
            self.local_close_sent = true;
            output.streams.clear();
            writer.write_packet(|packet| {
                packet.push(msg::CHANNEL_CLOSE);
                Ok(self.recipient_channel.encode(packet)?)
            })?;
        }
        Ok(sent)
    }
}

impl Encrypted {
    /// Keep `data` until it is the channel's turn.
    pub(crate) fn push_output(
        &mut self,
        id: ChannelId,
        ext: Option<u32>,
        data: Bytes,
        room: Option<Room>,
    ) {
        if let Some(channel) = self.channels.get_mut(&id)
            && !channel.local_close_sent
            && !channel.pending_close
            && !channel.peer_close_received
            && let Some(output) = &mut channel.output
        {
            output.push(ext, data, room);
        }
    }

    /// Give every channel its turn, in the order of their numbers, until
    /// nothing more goes out or as much did as [`Self::output_limit`] allows
    /// at once. The next call goes on where this one ended.
    pub(crate) fn send_output(&mut self, writer: &mut PacketWriter) -> Result<usize, Error> {
        let mut waiting: Vec<ChannelId> = self
            .channels
            .iter()
            .filter(|(_, channel)| channel.has_a_turn())
            .map(|(id, _)| *id)
            .collect();
        waiting.sort_unstable();
        let from = waiting.partition_point(|id| *id < self.next_turn);
        let rest = waiting.split_off(from);
        let (sent, next) = self.send_in_rounds(writer, rest, waiting)?;
        self.next_turn = next.unwrap_or(ChannelId(0));
        Ok(sent)
    }

    /// As [`Self::send_output`], for the channel `id` only. Returns how much
    /// data was sent.
    pub(crate) fn send_output_of(
        &mut self,
        writer: &mut PacketWriter,
        id: ChannelId,
    ) -> Result<usize, Error> {
        Ok(self.send_in_rounds(writer, vec![id], Vec::new())?.0)
    }

    /// Give the channels of `round` a turn, then those of `next` and those
    /// that sent something, and so on. Returns how much data was sent, and
    /// the channel whose turn it was when that was enough.
    fn send_in_rounds(
        &mut self,
        writer: &mut PacketWriter,
        mut round: Vec<ChannelId>,
        mut next: Vec<ChannelId>,
    ) -> Result<(usize, Option<ChannelId>), Error> {
        // What waits in `write` goes first.
        self.seal_waiting(writer)?;
        let mut total = 0;
        while !round.is_empty() || !next.is_empty() {
            for id in round {
                let Some(channel) = self.channels.get_mut(&id) else {
                    continue;
                };
                // What is compressed counts with the work it makes, too.
                let held = writer.buffered().max(total);
                if held >= self.output_limit && channel.has_sendable_output() {
                    return Ok((total, Some(id)));
                }
                let sent = channel.take_turn(writer)?;
                total += sent;
                if channel.local_close_sent && channel.peer_close_received {
                    self.channels.remove(&id);
                } else if sent > 0 {
                    next.push(id);
                }
            }
            round = std::mem::take(&mut next);
        }
        Ok((total, None))
    }

    /// The client reads no more data from the channel. An end of file that
    /// sshd has seen stays: it reads no further than the window lets out.
    pub(crate) fn shut_output(&mut self, id: ChannelId) {
        if let Some(channel) = self.channels.get_mut(&id)
            && !channel.end_of_output_seen()
            && let Some(output) = &mut channel.output
        {
            output.shut = true;
            output.streams.retain(|stream| stream.ext.is_some());
            channel.pending_eof = false;
        }
    }

    /// Whether more than [`ROOM`] waits that nobody asked for room for.
    pub(crate) fn too_much_output(&self) -> bool {
        let outputs = self.channels.values().filter_map(|channel| channel.output.as_ref());
        outputs.map(Output::unmetered).sum::<usize>() > ROOM
    }
}

impl ChannelParams {
    /// Whether sshd would have read the end of the program's output, which
    /// follows what still waits: it reads no more than the window lets out.
    pub(crate) fn end_of_output_seen(&self) -> bool {
        self.pending_eof
            && self.output.as_ref().is_some_and(|output| {
                output.data_len() < self.recipient_window_size as usize
            })
    }

    pub(crate) fn has_pending_data(&self) -> bool {
        !self.pending_data.is_empty()
            || self.output.as_ref().is_some_and(|output| !output.is_empty())
    }

    /// The client takes nothing more.
    pub(crate) fn drop_output(&mut self) {
        if let Some(output) = &mut self.output {
            output.streams.clear();
        }
    }

    /// Note that the application ended the channel's output. Returns false
    /// if it is not for this module.
    pub(crate) fn end_output(&mut self) -> bool {
        let Some(output) = &self.output else {
            return false;
        };
        self.pending_eof = !output.shut && !output.eof_sent;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Output {
        /// The memory of what waits.
        fn memory(&self) -> usize {
            let streams = self.streams.iter().map(|stream| {
                let pieces = &stream.waiting.pieces;
                let bytes: usize = pieces.iter().map(Vec::capacity).sum();
                bytes + pieces.capacity() * size_of::<Vec<u8>>()
            });
            streams.sum()
        }
    }

    /// The room of a channel bounds the memory of both streams together,
    /// whatever the sizes written and however much of each was sent before.
    #[test]
    fn waiting_output_takes_little_more_memory_than_its_room() {
        const MOST: usize = ROOM + 8 * 1024;
        for size in [1, 7, 1000, 2049, ROOM / 2] {
            let mut output = Output::new();
            let data: Bytes = (0..ROOM).map(|at| at as u8).collect::<Vec<u8>>().into();
            let fill = |output: &mut Output, ext, len| {
                for start in (0..len).step_by(size) {
                    output.push(ext, data.slice(start..len.min(start + size)), None);
                    assert!(output.memory() <= MOST, "{size} {}", output.memory());
                }
            };
            fill(&mut output, None, ROOM);
            // All but the last byte is sent, then the other stream fills.
            output.streams[0].sent(ROOM - 1);
            fill(&mut output, Some(1), ROOM - 1);
            let mut sent = Vec::new();
            for stream in &mut output.streams {
                while stream.waiting.len > 0 {
                    let size = stream.waiting.len.min(3000);
                    stream.waiting.copy(size, &mut sent);
                    stream.sent(size);
                }
            }
            assert!(sent[0] == data[ROOM - 1] && sent[1..] == data[..ROOM - 1]);
            assert_eq!(output.memory(), 0);
        }
    }

    /// A channel's number is used again: what was written for the channel
    /// before does not reach the next one, and its room is given back.
    #[test]
    fn output_for_a_channel_before_is_dropped() {
        let (before, mut now) = (Output::new(), Output::new());
        let room = |output: &Output| {
            output.room.try_acquire().unwrap().forget();
            Some(Room {
                of: output.room.clone(),
                bytes: 1,
            })
        };
        now.push(None, Bytes::from_static(b"x"), room(&before));
        assert!(now.is_empty());
        assert_eq!(before.room.available_permits(), ROOM);

        now.push(None, Bytes::from_static(b"x"), room(&now));
        assert!(!now.is_empty());
        assert_eq!(now.room.available_permits(), ROOM - 1);
        now.streams[0].sent(1);
        assert_eq!(now.room.available_permits(), ROOM);
    }
}
