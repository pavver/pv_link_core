//! The two halves of an established channel: one seals what goes out, one opens what comes in.

use super::{NoiseReceiver, NoiseSender};
use crate::error::Error;
use alloc::vec::Vec;

/// Encrypting half of an established channel.
pub enum TxCipher {
    Noise(NoiseSender),
    /// No encryption (tests only).
    #[cfg(feature = "insecure-plain")]
    Plain,
}

impl TxCipher {
    pub fn seal(&mut self, chunk: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Noise(noise) => noise.encrypt(chunk),
            #[cfg(feature = "insecure-plain")]
            Self::Plain => Ok(chunk.to_vec()),
        }
    }
}

/// Decrypting half of an established channel.
pub enum RxCipher {
    Noise(NoiseReceiver),
    /// No encryption (tests only).
    #[cfg(feature = "insecure-plain")]
    Plain,
}

impl RxCipher {
    pub fn open(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Noise(noise) => noise.decrypt(data),
            #[cfg(feature = "insecure-plain")]
            Self::Plain => Ok(data.to_vec()),
        }
    }
}
