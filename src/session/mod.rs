//! Established connection as a state machine: framing, WFQ mux, flow control, heartbeat and close,
//! with no I/O and no clock.
//!
//! After [`crate::setup`] finishes, the adapter builds a [`Session`] from the established ciphers
//! and drives it in a loop: feed incoming [`LinkMessage`]s to [`Session::on_message`], drain
//! outgoing bytes from [`Session::poll_transmit`], take events from [`Session::poll_event`], and
//! fire [`Session::on_timeout`] at [`Session::next_timeout`].

use crate::crypto::{RxCipher, TxCipher};
use crate::error::Error;
use crate::frame::{
    Assembled, ChunkHeader, ChunkKind, CloseReason, Limits, Message, Priority, Reassembler,
    encode_chunk,
};
use crate::link::LinkMessage;
use crate::mux::{Chunk, Mux, Push};
use crate::time::Timestamp;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::time::Duration;

/// Limits and heartbeat timings of one [`Session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionConfig {
    pub chunk_size: usize,
    pub queue_capacity: usize,
    pub max_message_size: usize,
    pub flow_window: usize,
    pub max_partial_messages: usize,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
}

/// Why and by whom a session was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseInfo {
    pub reason: CloseReason,
    /// `true` if the peer sent the `Close` chunk.
    pub by_peer: bool,
}

/// Something the session produced for its caller.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Message(Message),
    TooLarge {
        kind: ChunkKind,
        id: u32,
    },
    Rtt(Duration),
    /// Emitted once, when the session ends; `None` when the link was lost without a close.
    Closed(Option<CloseInfo>),
}

/// Bytes the adapter must send over the WebSocket.
#[derive(Debug, PartialEq, Eq)]
pub enum Transmit {
    /// A sealed chunk to send as one binary WebSocket message; `freed` when it was a data chunk
    /// (its queue level has room again: the adapter wakes senders waiting for space).
    Chunk { bytes: Vec<u8>, freed: bool },
    /// The sealed `Close` chunk: send it, then close the socket. The session is closed after it.
    Last(Vec<u8>),
}

/// One established connection: outgoing mux, reassembler, heartbeat and close handling.
pub struct Session {
    tx: TxCipher,
    rx: RxCipher,
    mux: Mux,
    reassembler: Reassembler,
    config: SessionConfig,
    last_rx: Timestamp,
    ping_at: Option<Timestamp>,
    close_deadline: Option<Timestamp>,
    close_info: Option<CloseInfo>,
    closed: bool,
    rtt: Option<Duration>,
    events: VecDeque<Event>,
}

impl Session {
    /// Start a session over an established channel at `now`, respecting `peer_limits` when sending.
    pub fn new(
        tx: TxCipher,
        rx: RxCipher,
        config: SessionConfig,
        peer_limits: Limits,
        now: Timestamp,
    ) -> Self {
        let send_chunk = config.chunk_size.min(peer_limits.max_chunk as usize);
        let send_max_message = config
            .max_message_size
            .min(peer_limits.max_message as usize);
        Self {
            tx,
            rx,
            mux: Mux::new(
                send_chunk,
                config.queue_capacity,
                send_max_message,
                config.flow_window,
            ),
            reassembler: Reassembler::new(config.max_message_size, config.max_partial_messages),
            config,
            last_rx: now,
            ping_at: None,
            close_deadline: None,
            close_info: None,
            closed: false,
            rtt: None,
            events: VecDeque::new(),
        }
    }

    /// Queue a data message; returns `Error::Closed` once closing or closed.
    pub fn push(&mut self, msg: Message) -> Result<Push, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        self.mux.push(msg)
    }

    /// Queue a single-chunk control frame ahead of all data.
    pub fn send_control(&mut self, kind: ChunkKind, id: u32, payload: &[u8]) -> Result<(), Error> {
        self.mux.send_control(kind, id, payload)
    }

    /// Feed one WebSocket message received at `now`.
    ///
    /// A message that breaks the protocol aborts the session with `ProtocolError`; the error is
    /// returned so the adapter can log why.
    pub fn on_message(&mut self, message: LinkMessage, now: Timestamp) -> Result<(), Error> {
        if self.closed {
            return Ok(());
        }
        let result = match message {
            LinkMessage::Binary(data) => {
                self.last_rx = now;
                self.ping_at = None;
                self.handle_chunk(&data, now)
            }
            LinkMessage::Text(_) => Err(Error::Protocol("unexpected text message".into())),
        };
        if result.is_err() {
            self.abort(CloseReason::ProtocolError);
        }
        result
    }

    /// Next sealed chunk to send at `now`, or `Last` when a graceful close has drained.
    ///
    /// A chunk that fails to seal ends the session; the error is returned so the adapter can log it.
    pub fn poll_transmit(&mut self, now: Timestamp) -> Result<Option<Transmit>, Error> {
        if self.closed {
            return Ok(None);
        }
        if let Some(chunk) = self.mux.next_chunk(now) {
            let freed = matches!(chunk, Chunk::Data(_));
            let sealed = self.tx.seal(chunk.bytes());
            if sealed.is_err() {
                self.terminate();
            }
            return Ok(Some(Transmit::Chunk {
                bytes: sealed?,
                freed,
            }));
        }
        if self.mux.is_closing() && self.mux.is_drained() {
            let reason = self.close_info.map_or(CloseReason::Normal, |i| i.reason);
            let header = ChunkHeader::new(ChunkKind::Close, Priority::RealTime, 0, true);
            let sealed = self.tx.seal(&encode_chunk(&header, &[reason as u8]));
            self.terminate();
            return Ok(Some(Transmit::Last(sealed?)));
        }
        Ok(None)
    }

    /// Next event produced by the session, in order.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Earliest deadline the adapter must wake the session for; `None` once closed.
    pub fn next_timeout(&self) -> Option<Timestamp> {
        if self.closed {
            return None;
        }
        let heartbeat = match self.ping_at {
            Some(sent) => sent + self.config.heartbeat_timeout,
            None => self.last_rx + self.config.heartbeat_interval,
        };
        Some(match self.close_deadline {
            Some(deadline) => heartbeat.min(deadline),
            None => heartbeat,
        })
    }

    /// Run any deadline that has passed at `now`; calling early changes nothing.
    pub fn on_timeout(&mut self, now: Timestamp) {
        if self.closed {
            return;
        }
        if let Some(deadline) = self.close_deadline
            && now >= deadline
        {
            self.terminate();
            return;
        }
        match self.ping_at {
            Some(sent) => {
                if now >= sent + self.config.heartbeat_timeout {
                    self.abort(CloseReason::Timeout);
                }
            }
            None => {
                if now >= self.last_rx + self.config.heartbeat_interval
                    && let Ok(()) =
                        self.mux
                            .send_control(ChunkKind::Ping, 0, &now_ms(now).to_le_bytes())
                {
                    self.ping_at = Some(now);
                }
            }
        }
    }

    /// Graceful close: flush queued data, then send `Close(reason)`, or terminate at deadline.
    pub fn close(&mut self, reason: CloseReason, now: Timestamp) {
        if self.closed || self.mux.is_closing() {
            return;
        }
        self.record_close(reason, false);
        self.mux.begin_close();
        self.close_deadline = Some(now + self.config.heartbeat_timeout);
    }

    /// Immediate close without flushing.
    pub fn abort(&mut self, reason: CloseReason) {
        self.record_close(reason, false);
        self.terminate();
    }

    /// The underlying socket ended or failed without a `Close` chunk.
    pub fn link_lost(&mut self) {
        self.terminate();
    }

    /// `true` while neither closing nor closed.
    pub fn is_open(&self) -> bool {
        !self.closed && !self.mux.is_closing()
    }

    /// `true` once the session has terminated.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Why and by whom the session closed, if known.
    pub fn close_info(&self) -> Option<CloseInfo> {
        self.close_info
    }

    /// Most recent round-trip time measured from a heartbeat `Pong`.
    pub fn rtt(&self) -> Option<Duration> {
        self.rtt
    }

    fn record_close(&mut self, reason: CloseReason, by_peer: bool) {
        if self.close_info.is_none() {
            self.close_info = Some(CloseInfo { reason, by_peer });
        }
    }

    fn terminate(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.ping_at = None;
        self.close_deadline = None;
        self.mux.shutdown();
        self.events.push_back(Event::Closed(self.close_info));
    }

    fn handle_chunk(&mut self, data: &[u8], now: Timestamp) -> Result<(), Error> {
        let plain = self.rx.open(data)?;
        let (header, payload) = ChunkHeader::parse(&plain)?;
        match header.kind {
            ChunkKind::Ping => self.mux.send_control(ChunkKind::Pong, 0, payload),
            ChunkKind::Pong => {
                self.on_pong(payload, now);
                Ok(())
            }
            ChunkKind::Close => {
                let reason = CloseReason::from_u8(payload.first().copied().unwrap_or(0));
                self.record_close(reason, true);
                self.terminate();
                Ok(())
            }
            ChunkKind::Auth => Err(Error::Protocol("auth chunk after authentication".into())),
            ChunkKind::Settings => Err(Error::Protocol("settings chunk after setup".into())),
            ChunkKind::WindowUpdate => self.mux.release(window_update(payload)?, now),
            _ => self.on_data(header, payload),
        }
    }

    /// A `Pong` carries back the sender's ping time in milliseconds.
    fn on_pong(&mut self, payload: &[u8], now: Timestamp) {
        if let Some(ts) = payload.first_chunk::<8>() {
            let sent_ms = u64::from_le_bytes(*ts);
            let rtt = Duration::from_millis(now_ms(now).saturating_sub(sent_ms));
            self.rtt = Some(rtt);
            self.events.push_back(Event::Rtt(rtt));
        }
    }

    /// A chunk of a data message: acknowledge flow-controlled bytes, then reassemble.
    fn on_data(&mut self, header: ChunkHeader, payload: &[u8]) -> Result<(), Error> {
        if !header.kind.is_control() && header.priority.is_flow_controlled() {
            self.mux.record_received(payload.len());
        }
        match self.reassembler.feed(header, payload)? {
            Some(Assembled::Message(msg)) => self.events.push_back(Event::Message(msg)),
            Some(Assembled::TooLarge { kind, id, .. }) => {
                self.events.push_back(Event::TooLarge { kind, id });
            }
            None => {}
        }
        Ok(())
    }
}

/// The byte count a `WindowUpdate` releases.
fn window_update(payload: &[u8]) -> Result<u32, Error> {
    payload
        .first_chunk::<4>()
        .map(|b| u32::from_le_bytes(*b))
        .ok_or_else(|| Error::Protocol("short window update".into()))
}

fn now_ms(now: Timestamp) -> u64 {
    now.as_micros() / 1000
}

#[cfg(test)]
mod tests;
