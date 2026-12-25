//! Chunk format, splitting of logical messages into chunks and reassembly.
//!
//! One WebSocket binary message = one Noise transport message = one chunk.

mod header;
mod reassembly;

pub use header::{
    ChunkHeader, ChunkKind, FLAG_FIN, HEADER_LEN, Priority, chunk_count, encode_chunk,
    split_message,
};
pub use reassembly::{Assembled, Reassembler};

use alloc::vec::Vec;

/// A logical message: what a sender queues and what reassembly hands back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: ChunkKind,
    pub priority: Priority,
    pub id: u32,
    pub payload: Vec<u8>,
}

/// Noise transport messages are limited to 65535 bytes including the 16-byte AEAD tag.
pub const MAX_CHUNK_SIZE: usize = 65535 - 16 - HEADER_LEN;

/// Largest WebSocket message the transport sends (one Noise transport message).
/// Servers should cap the WebSocket message and frame size at it, so a peer cannot
/// make them buffer large messages before authentication.
pub const MAX_LINK_MESSAGE: usize = 65535;

/// Default payload bytes per chunk.
pub const DEFAULT_CHUNK_SIZE: usize = 16 * 1024;

/// Default maximum size of one logical message.
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

/// Default flow control window for `Stream` / `Bulk` data.
pub const DEFAULT_FLOW_WINDOW: usize = 512 * 1024;

/// Default limit of simultaneously incomplete messages per connection.
pub const DEFAULT_MAX_PARTIAL_MESSAGES: usize = 64;

/// Error codes carried by `Error` chunks (single byte payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    /// The request exceeded `max_message_size` and was discarded.
    MessageTooLarge = 1,
    /// The peer refused the request for transport reasons (e.g. shutting down).
    Unavailable = 2,
}

impl ErrorCode {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::MessageTooLarge),
            2 => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Reason carried by a `Close` chunk (single byte payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CloseReason {
    /// Regular close (drained connection, client going away).
    Normal = 0,
    /// The same device opened a newer connection.
    Replaced = 1,
    /// The server is shutting down.
    Shutdown = 2,
    /// The peer violated the wire format or limits.
    ProtocolError = 3,
    /// The device key was revoked (logout / device removed).
    Revoked = 4,
    /// The heartbeat detected a dead peer.
    Timeout = 5,
}

impl CloseReason {
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Replaced,
            2 => Self::Shutdown,
            3 => Self::ProtocolError,
            4 => Self::Revoked,
            5 => Self::Timeout,
            _ => Self::Normal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_reasons_keep_their_wire_codes() {
        let reasons = [
            (0, CloseReason::Normal),
            (1, CloseReason::Replaced),
            (2, CloseReason::Shutdown),
            (3, CloseReason::ProtocolError),
            (4, CloseReason::Revoked),
            (5, CloseReason::Timeout),
        ];
        for (code, reason) in reasons {
            assert_eq!(reason as u8, code);
            assert_eq!(CloseReason::from_u8(code), reason);
        }
        assert_eq!(CloseReason::from_u8(6), CloseReason::Normal);
        assert_eq!(CloseReason::from_u8(255), CloseReason::Normal);
    }

    #[test]
    fn error_codes_keep_their_wire_codes() {
        assert_eq!(ErrorCode::from_u8(1), Some(ErrorCode::MessageTooLarge));
        assert_eq!(ErrorCode::from_u8(2), Some(ErrorCode::Unavailable));
        assert_eq!(ErrorCode::MessageTooLarge as u8, 1);
        assert_eq!(ErrorCode::Unavailable as u8, 2);
        for code in [0, 3, 255] {
            assert_eq!(ErrorCode::from_u8(code), None);
        }
    }

    #[test]
    fn priorities_have_their_weights_indices_and_flow_control() {
        let levels = [
            (Priority::RealTime, 8, 0, false),
            (Priority::Normal, 4, 1, false),
            (Priority::Stream, 2, 2, true),
            (Priority::Bulk, 1, 3, true),
        ];
        for (priority, weight, index, flow) in levels {
            assert_eq!(priority.weight(), weight, "{priority:?}");
            assert_eq!(priority.index(), index, "{priority:?}");
            assert_eq!(priority.is_flow_controlled(), flow, "{priority:?}");
        }
    }

    #[test]
    fn the_defaults_are_the_documented_ones() {
        assert_eq!(DEFAULT_CHUNK_SIZE, 16 * 1024);
        assert_eq!(DEFAULT_MAX_MESSAGE_SIZE, 4 * 1024 * 1024);
        assert_eq!(DEFAULT_FLOW_WINDOW, 512 * 1024);
        assert_eq!(DEFAULT_MAX_PARTIAL_MESSAGES, 64);
    }
}
