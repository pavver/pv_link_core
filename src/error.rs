//! Errors of the core: all of them are fatal for the connection they came from.

use alloc::string::String;
use thiserror::Error;

/// A failure of framing, queuing, the Noise handshake or a key.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    /// The peer violated the wire format or a limit.
    #[error("protocol violation: {0}")]
    Protocol(String),

    /// The Noise handshake failed.
    #[error("handshake failed: {0}")]
    Handshake(String),

    /// The connection is closing or closed; nothing more is queued.
    #[error("connection closed")]
    Closed,

    /// A message is larger than the limit `max` in bytes.
    #[error("message too large (max {max} bytes)")]
    TooLarge { max: usize },

    /// A key could not be generated or decoded.
    #[error("key error: {0}")]
    Key(String),
}
