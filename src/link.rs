//! The unit the core reads and writes: one WebSocket message.

use alloc::string::String;
use alloc::vec::Vec;

/// One WebSocket message. Text carries the version exchange; everything after it is binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkMessage {
    Text(String),
    Binary(Vec<u8>),
}
