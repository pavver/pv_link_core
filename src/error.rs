//! Errors of the core: all of them are fatal for the connection they came from.

use alloc::string::String;
use thiserror::Error;

/// A failure of framing, the Noise handshake or a key.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    /// The peer violated the wire format or a limit.
    #[error("protocol violation: {0}")]
    Protocol(String),

    /// The Noise handshake failed.
    #[error("handshake failed: {0}")]
    Handshake(String),

    /// A key could not be generated or decoded.
    #[error("key error: {0}")]
    Key(String),
}
