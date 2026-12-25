//! Outgoing multiplexer: WFQ over chunks, bounded queues, control frames out of band.
//!
//! Logical messages are queued per priority level and cut into chunks lazily,
//! so one large `Bulk` message never blocks `Normal` traffic for longer than one chunk.
//!
//! `Stream` and `Bulk` chunks are also limited by a flow control window: at most
//! `window` payload bytes may be unacknowledged by the peer (`WindowUpdate`),
//! so socket buffers never hold more low priority data than that.
//! The window adapts to the measured queuing delay ([`delay`]) and never exceeds
//! the configured one.
//!
//! The mux wakes nobody. Its adapter wakes its writer after each call that changed the mux:
//! a queued push, a queued control frame, counted received bytes, an accepted
//! acknowledgement, closing and shutdown. It wakes senders waiting for room after a
//! [`Chunk::Data`], closing and shutdown.

mod delay;

use crate::error::Error;
use crate::frame::{ChunkHeader, ChunkKind, Message, Priority, chunk_count, encode_chunk};
use crate::time::Timestamp;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use delay::DelayWindow;

/// Upper bound of queued control chunks; exceeding it means the peer floods us with pings.
const MAX_CONTROL_QUEUE: usize = 256;

/// What [`Mux::push`] did with a message.
#[derive(Debug, PartialEq, Eq)]
pub enum Push {
    /// The message is queued.
    Queued,
    /// Its level is full; the message comes back to be pushed again later.
    Full(Message),
}

/// A plaintext chunk to write.
#[derive(Debug, PartialEq, Eq)]
pub enum Chunk {
    /// A control frame or a `WindowUpdate`: it frees no room in a level.
    Control(Vec<u8>),
    /// A chunk of a queued message: its level has room for one more chunk.
    Data(Vec<u8>),
}

impl Chunk {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Control(bytes) | Self::Data(bytes) => bytes,
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Control(bytes) | Self::Data(bytes) => bytes,
        }
    }
}

/// A queued message and how much of it has gone out.
struct Pending {
    msg: Message,
    offset: usize,
}

fn weights() -> [usize; Priority::COUNT] {
    Priority::ALL.map(Priority::weight)
}

/// The outgoing queue of one connection.
pub struct Mux {
    control: VecDeque<Vec<u8>>,
    levels: [VecDeque<Pending>; Priority::COUNT],
    /// Remaining chunks per level (the bounded resource).
    used: [usize; Priority::COUNT],
    credits: [usize; Priority::COUNT],
    /// Flow controlled payload bytes sent but not yet acknowledged by the peer.
    in_flight: usize,
    /// Current flow window (adapts to the queuing delay).
    flow: DelayWindow,
    /// Flow controlled payload bytes received and not yet acknowledged to the peer.
    pending_ack: u64,
    /// No new data messages are accepted; queued data is still flushed.
    closing: bool,
    /// Everything is dropped.
    closed: bool,
    chunk_size: usize,
    capacity: usize,
    max_message_size: usize,
    /// Configured (maximum) flow control window in bytes; 0 disables flow control.
    window: usize,
}

impl Mux {
    /// `capacity` is counted in chunks per level; `window` 0 turns flow control off.
    pub fn new(chunk_size: usize, capacity: usize, max_message_size: usize, window: usize) -> Self {
        Self {
            control: VecDeque::new(),
            levels: Default::default(),
            used: [0; Priority::COUNT],
            credits: weights(),
            in_flight: 0,
            flow: DelayWindow::new(window, chunk_size),
            pending_ack: 0,
            closing: false,
            closed: false,
            chunk_size,
            capacity: capacity.max(1),
            max_message_size,
            window,
        }
    }

    /// Queue a data message; `Full` hands it back when its level has no room.
    ///
    /// An empty level always takes one message, so a message larger than the capacity
    /// cannot wait forever.
    pub fn push(&mut self, msg: Message) -> Result<Push, Error> {
        if msg.payload.len() > self.max_message_size {
            return Err(Error::TooLarge {
                max: self.max_message_size,
            });
        }
        if self.closed || self.closing {
            return Err(Error::Closed);
        }
        let needed = chunk_count(msg.payload.len(), self.chunk_size);
        let level = msg.priority.index();
        if self.used[level] != 0 && self.used[level] + needed > self.capacity {
            return Ok(Push::Full(msg));
        }
        self.used[level] += needed;
        self.levels[level].push_back(Pending { msg, offset: 0 });
        Ok(Push::Queued)
    }

    /// Queue a single-chunk control frame ahead of all data.
    pub fn send_control(&mut self, kind: ChunkKind, id: u32, payload: &[u8]) -> Result<(), Error> {
        if payload.len() > self.chunk_size {
            return Err(Error::TooLarge {
                max: self.chunk_size,
            });
        }
        if self.closed {
            return Err(Error::Closed);
        }
        if self.control.len() >= MAX_CONTROL_QUEUE {
            return Err(Error::Protocol("control queue overflow".into()));
        }
        let header = ChunkHeader::new(kind, Priority::RealTime, id, true);
        self.control.push_back(encode_chunk(&header, payload));
        Ok(())
    }

    /// Account `len` received payload bytes of a flow controlled chunk; they are acknowledged
    /// with the next `WindowUpdate`. `false` when nothing was counted (no bytes, or shut down).
    pub fn record_received(&mut self, len: usize) -> bool {
        if len == 0 || self.closed {
            return false;
        }
        self.pending_ack = self.pending_ack.saturating_add(len as u64);
        true
    }

    /// The peer acknowledged `len` payload bytes of flow controlled chunks at `now`.
    pub fn release(&mut self, len: u32, now: Timestamp) -> Result<(), Error> {
        let len = len as usize;
        if len > self.in_flight {
            return Err(Error::Protocol(
                "window update exceeds bytes in flight".into(),
            ));
        }
        if self.window != 0 {
            self.flow.on_ack(len, self.in_flight, now);
        }
        self.in_flight -= len;
        Ok(())
    }

    /// Next plaintext chunk to write at `now`: control frames, then `WindowUpdate`,
    /// then WFQ over the levels.
    pub fn next_chunk(&mut self, now: Timestamp) -> Option<Chunk> {
        if self.closed {
            return None;
        }
        if let Some(control) = self.control.pop_front() {
            return Some(Chunk::Control(control));
        }
        if self.pending_ack > 0 {
            let ack = u32::try_from(self.pending_ack).unwrap_or(u32::MAX);
            self.pending_ack -= u64::from(ack);
            let header = ChunkHeader::new(ChunkKind::WindowUpdate, Priority::RealTime, 0, true);
            return Some(Chunk::Control(encode_chunk(&header, &ack.to_le_bytes())));
        }
        let level = self.pick_level()?;
        self.cut(level, now).map(Chunk::Data)
    }

    /// Cut the next chunk of the first message of `level` and account for it.
    fn cut(&mut self, level: usize, now: Timestamp) -> Option<Vec<u8>> {
        let chunk_size = self.chunk_size;
        let queue = &mut self.levels[level];
        let pending = queue.front_mut()?;
        let len = pending.msg.payload.len();
        let end = if chunk_size == 0 {
            len
        } else {
            (pending.offset + chunk_size).min(len)
        };
        let fin = end >= len;
        let msg = &pending.msg;
        let header = ChunkHeader::new(msg.kind, msg.priority, msg.id, fin);
        let sent = end - pending.offset;
        let chunk = encode_chunk(&header, &msg.payload[pending.offset..end]);
        pending.offset = end;
        if fin {
            queue.pop_front();
        }
        if Priority::ALL[level].is_flow_controlled() {
            self.in_flight += sent;
            if self.window != 0 {
                self.flow.on_sent(sent, now);
            }
        }
        self.used[level] = self.used[level].saturating_sub(1);
        Some(chunk)
    }

    /// `true` if level `i` has a chunk that may be sent now (flow control permitting).
    fn ready(&self, i: usize) -> bool {
        let Some(pending) = self.levels[i].front() else {
            return false;
        };
        if self.window == 0 || !Priority::ALL[i].is_flow_controlled() || self.in_flight == 0 {
            return true;
        }
        let remaining = pending.msg.payload.len() - pending.offset;
        let next = if self.chunk_size == 0 {
            remaining
        } else {
            remaining.min(self.chunk_size)
        };
        self.in_flight + next <= self.flow.window()
    }

    fn pick_level(&mut self) -> Option<usize> {
        if let Some(i) = (0..Priority::COUNT).find(|&i| self.credits[i] > 0 && self.ready(i)) {
            self.credits[i] -= 1;
            return Some(i);
        }
        // Round finished (or only exhausted levels have data): start a new round.
        self.credits = weights();
        let i = (0..Priority::COUNT).find(|&i| self.ready(i))?;
        self.credits[i] -= 1;
        Some(i)
    }

    /// Stop accepting data; queued data is still delivered.
    pub fn begin_close(&mut self) {
        self.closing = true;
    }

    /// `true` once closing has begun or everything was dropped.
    pub fn is_closing(&self) -> bool {
        self.closing || self.closed
    }

    /// `true` when no control or data chunks are queued.
    pub fn is_drained(&self) -> bool {
        self.control.is_empty()
            && self.pending_ack == 0
            && self.levels.iter().all(VecDeque::is_empty)
    }

    /// Drop everything; later pushes fail with `Closed`.
    pub fn shutdown(&mut self) {
        self.closed = true;
        self.control.clear();
        for level in self.levels.iter_mut() {
            level.clear();
        }
        self.used = [0; Priority::COUNT];
        self.in_flight = 0;
        self.flow.clear_in_flight();
        self.pending_ack = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Assembled, Reassembler};
    use alloc::vec;

    const NOW: Timestamp = Timestamp::from_micros(0);

    fn push(
        mux: &mut Mux,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<Push, Error> {
        mux.push(Message {
            kind,
            priority,
            id,
            payload,
        })
    }

    /// Push a message that must find room.
    fn queued(
        mux: &mut Mux,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), Error> {
        match push(mux, kind, priority, id, payload)? {
            Push::Queued => Ok(()),
            Push::Full(_) => Err(Error::Protocol("level full".into())),
        }
    }

    fn drain(mux: &mut Mux) -> Result<Vec<ChunkHeader>, Error> {
        let mut out = Vec::new();
        while let Some(chunk) = mux.next_chunk(NOW) {
            out.push(ChunkHeader::parse(chunk.bytes())?.0);
        }
        Ok(out)
    }

    #[test]
    fn wfq_weights_apply_to_chunks() -> Result<(), Error> {
        let mut mux = Mux::new(4, 1000, 1 << 20, 0);
        for (i, p) in Priority::ALL.iter().enumerate() {
            // One large message per level: 40 chunks each.
            queued(
                &mut mux,
                ChunkKind::Response,
                *p,
                i as u32 + 1,
                vec![0; 160],
            )?;
        }
        let headers = drain(&mut mux)?;
        let first_round: Vec<Priority> = headers.iter().take(15).map(|h| h.priority).collect();
        let count = |p| first_round.iter().filter(|&&x| x == p).count();
        assert_eq!(count(Priority::RealTime), 8);
        assert_eq!(count(Priority::Normal), 4);
        assert_eq!(count(Priority::Stream), 2);
        assert_eq!(count(Priority::Bulk), 1);
        assert_eq!(headers.len(), 160);
        Ok(())
    }

    #[test]
    fn bulk_is_not_starved_and_normal_interleaves() -> Result<(), Error> {
        let mut mux = Mux::new(4, 1000, 1 << 20, 0);
        queued(
            &mut mux,
            ChunkKind::StreamItem,
            Priority::Bulk,
            1,
            vec![0; 400],
        )?;
        queued(
            &mut mux,
            ChunkKind::Response,
            Priority::Normal,
            2,
            vec![0; 8],
        )?;
        let headers = drain(&mut mux)?;
        // The normal message (2 chunks) completes within the first round.
        let normal_done = headers
            .iter()
            .position(|h| h.id == 2 && h.fin)
            .ok_or_else(|| Error::Protocol("normal message missing".into()))?;
        assert!(normal_done < 3);
        assert_eq!(headers.iter().filter(|h| h.id == 1).count(), 100);
        Ok(())
    }

    #[test]
    fn control_frames_jump_the_queue() -> Result<(), Error> {
        let mut mux = Mux::new(8, 1000, 1 << 20, 0);
        queued(
            &mut mux,
            ChunkKind::Response,
            Priority::Normal,
            1,
            vec![0; 40],
        )?;
        assert!(mux.next_chunk(NOW).is_some());
        mux.send_control(ChunkKind::Pong, 0, &1u64.to_le_bytes())?;
        let headers = drain(&mut mux)?;
        assert_eq!(headers[0].kind, ChunkKind::Pong);
        Ok(())
    }

    #[test]
    fn queue_capacity_is_counted_in_chunks() -> Result<(), Error> {
        let mut mux = Mux::new(4, 4, 1 << 20, 0);
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 12])?; // 3 chunks
        assert!(matches!(
            push(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 8])?,
            Push::Full(_)
        ));
        // Other levels are independent.
        queued(&mut mux, ChunkKind::Event, Priority::Bulk, 0, vec![0; 8])?;
        assert!(mux.next_chunk(NOW).is_some());
        assert!(mux.next_chunk(NOW).is_some());
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 4])?;
        Ok(())
    }

    #[test]
    fn oversized_message_is_rejected_locally() {
        let mut mux = Mux::new(4, 4, 16, 0);
        assert_eq!(
            push(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 17]),
            Err(Error::TooLarge { max: 16 })
        );
    }

    #[test]
    fn chunks_reassemble_to_original_messages() -> Result<(), Error> {
        let mut mux = Mux::new(5, 1000, 1 << 20, 0);
        let a: Vec<u8> = (0..=255).collect();
        let b: Vec<u8> = (0..33).collect();
        queued(&mut mux, ChunkKind::Response, Priority::Bulk, 1, a.clone())?;
        queued(&mut mux, ChunkKind::Event, Priority::RealTime, 0, b.clone())?;
        let mut r = Reassembler::new(1 << 20, 8);
        let mut out = Vec::new();
        while let Some(chunk) = mux.next_chunk(NOW) {
            let (h, p) = ChunkHeader::parse(chunk.bytes())?;
            if let Some(Assembled::Message(Message { payload, .. })) = r.feed(h, p)? {
                out.push(payload);
            }
        }
        assert_eq!(out, vec![b, a]);
        Ok(())
    }

    #[test]
    fn flow_window_limits_low_priority_in_flight() -> Result<(), Error> {
        let mut mux = Mux::new(4, 1000, 1 << 20, 8);
        queued(
            &mut mux,
            ChunkKind::StreamItem,
            Priority::Bulk,
            1,
            vec![0; 40],
        )?;
        let headers = drain(&mut mux)?;
        // Two 4-byte chunks fill the 8-byte window.
        assert_eq!(headers.len(), 2);
        // Normal traffic is not flow controlled.
        queued(
            &mut mux,
            ChunkKind::Response,
            Priority::Normal,
            2,
            vec![0; 40],
        )?;
        assert_eq!(drain(&mut mux)?.len(), 10);
        assert!(mux.release(9, NOW).is_err());
        mux.release(4, NOW)?;
        assert_eq!(drain(&mut mux)?.len(), 1);
        mux.release(8, NOW)?;
        assert_eq!(drain(&mut mux)?.len(), 2);
        Ok(())
    }

    #[test]
    fn oversized_chunk_passes_an_empty_window() -> Result<(), Error> {
        let mut mux = Mux::new(16, 1000, 1 << 20, 8);
        queued(
            &mut mux,
            ChunkKind::StreamItem,
            Priority::Stream,
            1,
            vec![0; 20],
        )?;
        assert_eq!(drain(&mut mux)?.len(), 1);
        mux.release(16, NOW)?;
        assert_eq!(drain(&mut mux)?.len(), 1);
        Ok(())
    }

    #[test]
    fn received_bytes_are_acknowledged_first() -> Result<(), Error> {
        let mut mux = Mux::new(4, 1000, 1 << 20, 0);
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 4])?;
        mux.record_received(10);
        mux.record_received(6);
        assert!(!mux.is_drained());
        let chunk = mux
            .next_chunk(NOW)
            .ok_or_else(|| Error::Protocol("missing ack".into()))?;
        let (header, payload) = ChunkHeader::parse(chunk.bytes())?;
        assert_eq!(header.kind, ChunkKind::WindowUpdate);
        assert_eq!(payload, 16u32.to_le_bytes());
        assert_eq!(drain(&mut mux)?[0].kind, ChunkKind::Event);
        Ok(())
    }

    #[test]
    fn limits_take_the_exact_size_and_refuse_one_more() -> Result<(), Error> {
        let mut mux = Mux::new(8, 5, 16, 0);
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 16])?;
        assert_eq!(
            push(&mut mux, ChunkKind::Event, Priority::Bulk, 0, vec![0; 17]),
            Err(Error::TooLarge { max: 16 })
        );
        mux.send_control(ChunkKind::Pong, 0, &[1])?;
        mux.send_control(ChunkKind::Pong, 0, &[0; 8])?;
        assert_eq!(
            mux.send_control(ChunkKind::Pong, 0, &[0; 9]),
            Err(Error::TooLarge { max: 8 })
        );
        Ok(())
    }

    #[test]
    fn a_level_fills_exactly_to_its_capacity() -> Result<(), Error> {
        // 5 chunks per level: 2 + 3 fit exactly, one more chunk does not.
        let mut mux = Mux::new(4, 5, 1 << 20, 0);
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 8])?;
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 12])?;
        let back = push(&mut mux, ChunkKind::Event, Priority::Normal, 7, vec![3; 4])?;
        assert_eq!(
            back,
            Push::Full(Message {
                kind: ChunkKind::Event,
                priority: Priority::Normal,
                id: 7,
                payload: vec![3; 4],
            })
        );
        Ok(())
    }

    #[test]
    fn closing_flushes_queued_data_and_takes_no_more() -> Result<(), Error> {
        let mut mux = Mux::new(4, 100, 1 << 20, 0);
        assert!(!mux.is_closing());
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 8])?;
        mux.begin_close();
        assert!(mux.is_closing());
        assert_eq!(
            push(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 4]),
            Err(Error::Closed)
        );
        assert_eq!(drain(&mut mux)?.len(), 2);
        // Control frames still go out while closing.
        mux.send_control(ChunkKind::Close, 0, &[0])?;
        assert_eq!(drain(&mut mux)?.len(), 1);
        Ok(())
    }

    #[test]
    fn shutdown_drops_everything() -> Result<(), Error> {
        let mut mux = Mux::new(4, 100, 1 << 20, 0);
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 8])?;
        mux.record_received(4);
        mux.shutdown();
        assert!(mux.is_closing());
        assert!(mux.is_drained());
        assert_eq!(mux.next_chunk(NOW), None);
        assert_eq!(
            push(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 4]),
            Err(Error::Closed)
        );
        assert_eq!(
            mux.send_control(ChunkKind::Pong, 0, &[0]),
            Err(Error::Closed)
        );
        mux.record_received(4);
        assert!(mux.is_drained());
        Ok(())
    }

    #[test]
    fn drained_means_no_data_no_control_and_no_ack_left() -> Result<(), Error> {
        let mut mux = Mux::new(4, 100, 1 << 20, 0);
        assert!(mux.is_drained());
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 4])?;
        assert!(!mux.is_drained());
        drain(&mut mux)?;
        assert!(mux.is_drained());
        mux.send_control(ChunkKind::Pong, 0, &[0])?;
        assert!(!mux.is_drained());
        drain(&mut mux)?;
        mux.record_received(3);
        assert!(!mux.is_drained());
        drain(&mut mux)?;
        assert!(mux.is_drained());
        Ok(())
    }

    #[test]
    fn the_last_short_chunk_waits_for_exactly_its_room() -> Result<(), Error> {
        // Window 8, chunks 4 + 4 + 2.
        let mut mux = Mux::new(4, 100, 1 << 20, 8);
        queued(
            &mut mux,
            ChunkKind::StreamItem,
            Priority::Bulk,
            1,
            vec![0; 10],
        )?;
        assert_eq!(drain(&mut mux)?.len(), 2);
        mux.release(1, NOW)?; // 7 in flight: 2 more would make 9
        assert_eq!(drain(&mut mux)?.len(), 0);
        mux.release(1, NOW)?; // 6 in flight: 2 more make 8
        assert_eq!(drain(&mut mux)?.len(), 1);
        Ok(())
    }

    #[test]
    fn every_round_keeps_the_weights() -> Result<(), Error> {
        let mut mux = Mux::new(4, 1000, 1 << 20, 0);
        for (i, p) in Priority::ALL.iter().enumerate() {
            queued(
                &mut mux,
                ChunkKind::Response,
                *p,
                i as u32 + 1,
                vec![0; 160],
            )?;
        }
        let headers = drain(&mut mux)?;
        for round in headers.chunks(15).take(3) {
            let count = |p| round.iter().filter(|h| h.priority == p).count();
            assert_eq!(
                [
                    count(Priority::RealTime),
                    count(Priority::Normal),
                    count(Priority::Stream),
                    count(Priority::Bulk)
                ],
                [8, 4, 2, 1]
            );
        }
        Ok(())
    }

    #[test]
    fn acknowledged_round_trips_open_the_window() -> Result<(), Error> {
        // 512 KiB window, 16 KiB chunks: it starts at 32 KiB, two chunks.
        let mut mux = Mux::new(16 * 1024, 1000, 1 << 20, 512 * 1024);
        queued(
            &mut mux,
            ChunkKind::StreamItem,
            Priority::Bulk,
            1,
            vec![0; 1 << 20],
        )?;
        assert_eq!(drain(&mut mux)?.len(), 2);
        mux.release(32 * 1024, Timestamp::from_micros(20_000))?;
        // Slow start: the acknowledged 32 KiB are added to the window.
        assert_eq!(drain(&mut mux)?.len(), 4);
        Ok(())
    }

    #[test]
    fn without_a_window_acks_change_nothing_but_the_count() -> Result<(), Error> {
        let mut mux = Mux::new(4, 100, 1 << 20, 0);
        queued(
            &mut mux,
            ChunkKind::StreamItem,
            Priority::Bulk,
            1,
            vec![0; 40],
        )?;
        assert_eq!(drain(&mut mux)?.len(), 10);
        mux.release(40, Timestamp::from_micros(20_000))?;
        assert!(mux.release(1, NOW).is_err());
        Ok(())
    }

    #[test]
    fn only_data_chunks_free_room_in_a_level() -> Result<(), Error> {
        let mut mux = Mux::new(4, 100, 1 << 20, 0);
        queued(&mut mux, ChunkKind::Event, Priority::Normal, 0, vec![0; 4])?;
        mux.send_control(ChunkKind::Pong, 0, &[0])?;
        assert!(mux.record_received(5));
        let kinds: Vec<bool> = core::iter::from_fn(|| mux.next_chunk(NOW))
            .map(|c| matches!(c, Chunk::Data(_)))
            .collect();
        // Pong, then WindowUpdate, then the event.
        assert_eq!(kinds, [false, false, true]);
        Ok(())
    }

    #[test]
    fn only_received_bytes_of_an_open_mux_are_counted() {
        let mut mux = Mux::new(4, 100, 1 << 20, 0);
        assert!(!mux.record_received(0));
        assert!(mux.record_received(1));
        mux.shutdown();
        assert!(!mux.record_received(1));
    }
}
