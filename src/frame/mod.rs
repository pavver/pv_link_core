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

use crate::error::Error;
use alloc::format;
use alloc::vec::Vec;

/// A logical message: what a sender queues and what reassembly hands back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: ChunkKind,
    pub priority: Priority,
    pub id: u32,
    pub payload: Vec<u8>,
}

/// Minimum allowed payload bytes per chunk advertised in `Settings`.
pub const MIN_CHUNK_SIZE: u32 = 64;

/// Receiver limits advertised in a `Settings` chunk during setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum payload bytes per chunk the receiver accepts.
    pub max_chunk: u32,
    /// Maximum logical message size in bytes the receiver accepts.
    pub max_message: u32,
    /// Maximum number of simultaneously incomplete messages the receiver accepts.
    pub max_partial: u32,
}

impl Limits {
    /// Wire size of an encoded `Limits` payload in bytes.
    pub const ENCODED_LEN: usize = 12;

    /// Encode the three limits as little-endian `u32` values.
    pub fn encode(self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.max_chunk.to_le_bytes());
        out[4..8].copy_from_slice(&self.max_message.to_le_bytes());
        out[8..12].copy_from_slice(&self.max_partial.to_le_bytes());
        out
    }

    /// Decode and validate a 12-byte `Settings` payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let raw: &[u8; Self::ENCODED_LEN] = bytes.try_into().map_err(|_| {
            Error::Protocol(format!(
                "invalid settings length: expected {}, got {}",
                Self::ENCODED_LEN,
                bytes.len()
            ))
        })?;
        let max_chunk = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let max_message = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let max_partial = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if max_chunk < MIN_CHUNK_SIZE {
            return Err(Error::Protocol(format!(
                "settings max_chunk {max_chunk} below minimum {MIN_CHUNK_SIZE}"
            )));
        }
        if max_message == 0 {
            return Err(Error::Protocol("settings max_message must be > 0".into()));
        }
        if max_partial == 0 {
            return Err(Error::Protocol("settings max_partial must be > 0".into()));
        }
        Ok(Self {
            max_chunk,
            max_message,
            max_partial,
        })
    }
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

    #[test]
    fn limits_encode_and_decode_in_little_endian() -> Result<(), Error> {
        let limits = Limits {
            max_chunk: 2048,
            max_message: 16 * 1024,
            max_partial: 8,
        };
        let encoded = limits.encode();
        assert_eq!(
            encoded,
            [
                0x00, 0x08, 0x00, 0x00, // max_chunk = 2048
                0x00, 0x40, 0x00, 0x00, // max_message = 16384
                0x08, 0x00, 0x00, 0x00, // max_partial = 8
            ]
        );
        assert_eq!(Limits::decode(&encoded)?, limits);

        let min_valid = Limits {
            max_chunk: MIN_CHUNK_SIZE,
            max_message: 1,
            max_partial: 1,
        };
        assert_eq!(Limits::decode(&min_valid.encode())?, min_valid);
        Ok(())
    }

    #[test]
    fn limits_decode_rejects_bad_length_and_invalid_values() {
        assert!(matches!(Limits::decode(&[]), Err(Error::Protocol(_))));
        assert!(matches!(Limits::decode(&[1; 11]), Err(Error::Protocol(_))));
        assert!(matches!(Limits::decode(&[1; 13]), Err(Error::Protocol(_))));

        let bad_cases = [
            Limits {
                max_chunk: 0,
                max_message: 1024,
                max_partial: 4,
            },
            Limits {
                max_chunk: 63,
                max_message: 1024,
                max_partial: 4,
            },
            Limits {
                max_chunk: 64,
                max_message: 0,
                max_partial: 4,
            },
            Limits {
                max_chunk: 64,
                max_message: 1024,
                max_partial: 0,
            },
        ];
        for bad in bad_cases {
            assert!(
                matches!(Limits::decode(&bad.encode()), Err(Error::Protocol(_))),
                "{bad:?}"
            );
        }
    }
}
