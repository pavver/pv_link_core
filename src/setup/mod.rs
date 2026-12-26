//! Connection setup as state machines: version exchange, Noise XX, server key check and the
//! authentication phase, with no I/O.
//!
//! The adapter asks [`ClientSetup::next_step`] or [`ServerSetup::next_step`] what is needed and does it:
//! send a message, receive one and hand it to `on_message`, or ask its (async) auth hook and
//! hand the answer back. The same loop runs on tokio, in a browser and on a blocking device.
//!
//! ```text
//! client -> Text("<name> <version> t2")
//! server -> Text("PROTOCOL_ACCEPTED") | Text("PROTOCOL_REJECTED <version>")
//! Noise XX: -> e   <- e, ee, s, es   -> s, se
//! client -> Auth(Hello, payload)
//! server -> Auth(Accepted | CredentialsRequired | Rejected, payload)
//!   after CredentialsRequired:
//!     client -> Auth(Credentials, payload)
//!     server -> Auth(Accepted | Rejected, payload)
//!   after Accepted:
//!     server -> Settings(limits)
//!     client -> Settings(limits)
//! ```

mod client;
mod server;

pub use client::{ClientNext, ClientSetup};
pub use server::{ServerNext, ServerSetup};

use crate::crypto::{NoiseHandshake, PublicKey, RxCipher, TxCipher};
use crate::error::Error;
use crate::frame::{ChunkHeader, ChunkKind, Limits, Priority, encode_chunk};
use crate::link::LinkMessage;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Transport wire version token appended to the version line.
pub const TRANSPORT_VERSION: &str = "t2";
/// The server's reply to a version it speaks.
pub const PROTOCOL_ACCEPTED: &str = "PROTOCOL_ACCEPTED";
/// The server's reply to a version it does not speak, followed by a space and its own version.
pub const PROTOCOL_REJECTED: &str = "PROTOCOL_REJECTED";

/// Client -> server message codes (first byte of an `Auth` chunk).
mod client_code {
    pub const HELLO: u8 = 1;
    pub const CREDENTIALS: u8 = 2;
}

/// Server -> client message codes (first byte of an `Auth` chunk).
mod server_code {
    pub const ACCEPTED: u8 = 1;
    pub const CREDENTIALS_REQUIRED: u8 = 2;
    pub const REJECTED: u8 = 3;
}

/// Decision of the server authentication hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    /// The device is authenticated; `payload` is delivered to the client and to the server code.
    Accepted { payload: Vec<u8> },
    /// The device key is unknown; login and password are required.
    CredentialsRequired,
    /// Authentication failed.
    Rejected { reason: Vec<u8> },
}

/// A finished setup: who the peer is, its limits and the channel to it.
pub struct Established {
    /// The peer's static key.
    pub peer_key: PublicKey,
    /// The payload of `AuthDecision::Accepted`.
    pub payload: Vec<u8>,
    /// The receiver limits the peer advertised in its `Settings` chunk.
    pub peer_limits: Limits,
    pub tx: TxCipher,
    pub rx: RxCipher,
}

impl core::fmt::Debug for Established {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Established")
            .field("peer_key", &self.peer_key)
            .field("payload_len", &self.payload.len())
            .field("peer_limits", &self.peer_limits)
            .finish_non_exhaustive()
    }
}

/// A keyed channel in its authentication phase.
struct Keyed {
    peer: PublicKey,
    tx: TxCipher,
    rx: RxCipher,
}

impl Keyed {
    /// The channel a finished Noise handshake gives.
    fn from_noise(handshake: NoiseHandshake) -> Result<Self, Error> {
        let peer = handshake.remote_static()?;
        let (tx, rx) = handshake.into_transport()?;
        Ok(Self {
            peer,
            tx: TxCipher::Noise(tx),
            rx: RxCipher::Noise(rx),
        })
    }

    /// The clear-text test channel to the peer whose key arrived in `message`.
    #[cfg(feature = "insecure-plain")]
    fn plain(message: LinkMessage) -> Result<Self, Error> {
        Ok(Self {
            peer: PublicKey::from_slice(&expect_binary(message)?)?,
            tx: TxCipher::Plain,
            rx: RxCipher::Plain,
        })
    }

    fn established(self, payload: Vec<u8>, peer_limits: Limits) -> Established {
        Established {
            peer_key: self.peer,
            payload,
            peer_limits,
            tx: self.tx,
            rx: self.rx,
        }
    }
}

/// Why a setup ended without a channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupError {
    /// The two sides speak different protocol versions.
    VersionMismatch { client: String, server: String },
    /// The server's key is not the pinned one.
    ServerKeyMismatch {
        expected: PublicKey,
        actual: PublicKey,
    },
    /// The server rejected the device or its credentials.
    Rejected { reason: Vec<u8> },
    /// The server asked for credentials and the client had none.
    NoCredentials,
    /// The peer broke the protocol, a key failed, or the setup was used after it ended.
    Failed(Error),
}

impl From<Error> for SetupError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

fn expect_text(message: LinkMessage) -> Result<String, Error> {
    match message {
        LinkMessage::Text(text) => Ok(text),
        LinkMessage::Binary(_) => Err(Error::Handshake("expected text message".into())),
    }
}

fn expect_binary(message: LinkMessage) -> Result<Vec<u8>, Error> {
    match message {
        LinkMessage::Binary(bytes) => Ok(bytes),
        LinkMessage::Text(_) => Err(Error::Handshake("expected binary message".into())),
    }
}

/// One sealed `Auth` chunk: `[code] ++ payload`, which must fit one chunk.
fn seal_auth(
    tx: &mut TxCipher,
    code: u8,
    payload: &[u8],
    chunk_size: usize,
) -> Result<LinkMessage, Error> {
    if payload.len() + 1 > chunk_size {
        return Err(Error::TooLarge { max: chunk_size });
    }
    let mut body = Vec::with_capacity(payload.len() + 1);
    body.push(code);
    body.extend_from_slice(payload);
    let header = ChunkHeader::new(ChunkKind::Auth, Priority::RealTime, 0, true);
    Ok(LinkMessage::Binary(tx.seal(&encode_chunk(&header, &body))?))
}

/// One sealed `Settings` chunk carrying the 12-byte encoded `Limits`.
fn seal_settings(tx: &mut TxCipher, limits: Limits) -> Result<LinkMessage, Error> {
    let header = ChunkHeader::new(ChunkKind::Settings, Priority::RealTime, 0, true);
    let encoded = limits.encode();
    Ok(LinkMessage::Binary(
        tx.seal(&encode_chunk(&header, &encoded))?,
    ))
}

/// Open a single-chunk control frame of `expected` kind; a `Close` chunk means the peer left.
fn open_control(
    rx: &mut RxCipher,
    message: LinkMessage,
    expected: ChunkKind,
    name: &str,
) -> Result<Vec<u8>, Error> {
    let plain = rx.open(&expect_binary(message)?)?;
    let (header, body) = ChunkHeader::parse(&plain)?;
    if header.kind == ChunkKind::Close {
        return Err(Error::Closed);
    }
    if header.kind != expected || !header.fin {
        return Err(Error::Protocol(format!(
            "expected {name} chunk, got {:?}",
            header.kind
        )));
    }
    Ok(body.to_vec())
}

/// The code and payload of one received `Auth` chunk; a `Close` chunk means the peer left.
fn open_auth(rx: &mut RxCipher, message: LinkMessage) -> Result<(u8, Vec<u8>), Error> {
    let body = open_control(rx, message, ChunkKind::Auth, "auth")?;
    let (&code, rest) = body
        .split_first()
        .ok_or_else(|| Error::Protocol("empty auth message".into()))?;
    Ok((code, rest.to_vec()))
}

/// The decoded limits of one received `Settings` chunk; a `Close` chunk means the peer left.
fn open_settings(rx: &mut RxCipher, message: LinkMessage) -> Result<Limits, Error> {
    let body = open_control(rx, message, ChunkKind::Settings, "settings")?;
    Limits::decode(&body)
}

/// Complete setup after receiving the peer's `Settings` chunk.
fn finish_settings(
    mut keyed: Keyed,
    payload: Vec<u8>,
    message: LinkMessage,
) -> Result<Established, SetupError> {
    let peer_limits = open_settings(&mut keyed.rx, message)?;
    Ok(keyed.established(payload, peer_limits))
}

/// Read the peer's Noise message and queue the reply to it.
fn answer_noise(
    handshake: &mut NoiseHandshake,
    message: LinkMessage,
    outbox: &mut VecDeque<LinkMessage>,
) -> Result<(), Error> {
    handshake.read(&expect_binary(message)?)?;
    outbox.push_back(LinkMessage::Binary(handshake.write()?));
    Ok(())
}

/// The next state, or a failure that waits until what is already queued has gone out.
fn after_sending<T, S: From<SetupError>>(result: Result<T, Error>, next: impl FnOnce(T) -> S) -> S {
    match result {
        Ok(value) => next(value),
        Err(error) => S::from(SetupError::from(error)),
    }
}

/// A failed call ends the setup: nothing queued goes out after it.
fn end_on_error(
    outbox: &mut VecDeque<LinkMessage>,
    result: Result<(), SetupError>,
) -> Result<(), SetupError> {
    if result.is_err() {
        outbox.clear();
    }
    result
}

/// The error for a call made after the setup ended or out of turn.
fn out_of_turn(call: &str) -> SetupError {
    SetupError::Failed(Error::Protocol(format!("{call} out of turn")))
}

#[cfg(test)]
pub(crate) mod tests;
