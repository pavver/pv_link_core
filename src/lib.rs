//! # pv_link_core
//!
//! The sans-IO core of the pv_link transport. It reads and writes nothing itself: adapters
//! (`pv_link`: tokio, browser, ESP-IDF) feed it bytes and take bytes back, so every side
//! runs the same protocol code.
//!
//! ```text
//! one WebSocket binary message = one Noise transport message = one chunk
//! chunk = 8-byte header (kind, flags, priority, reserved, id) + payload
//! Noise_XX_25519_ChaChaPoly_BLAKE2b with a persistent static key on each side
//! ```
//!
//! `no_std` + `alloc`. Randomness for keys comes from `getrandom`, so the target must be one it
//! supports (ESP-IDF, wasm with `wasm_js`, any OS).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod crypto;
pub mod error;
pub mod frame;
pub mod ids;
pub mod link;
pub mod mux;
pub mod session;
pub mod setup;
pub mod time;

pub use crypto::{Keypair, PublicKey, fingerprint};
pub use error::Error;
pub use frame::{CloseReason, Limits, MAX_LINK_MESSAGE, Priority};
pub use ids::{RequestIds, Role};
pub use time::Timestamp;
