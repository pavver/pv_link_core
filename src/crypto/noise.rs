use super::keys::{KEY_LEN, Keypair, PublicKey};
use crate::error::Error;
use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use snow::{HandshakeState, StatelessTransportState, params::NoiseParams};

/// Noise pattern used by all NotifiApp connections.
pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2b";

/// AEAD tag length.
pub const TAG_LEN: usize = 16;

/// Longest XX handshake message with an empty payload: the second one, an ephemeral key,
/// the encrypted static key and the tag of the empty payload.
const HANDSHAKE_MESSAGE_MAX: usize = KEY_LEN + (KEY_LEN + TAG_LEN) + TAG_LEN;

pub(crate) fn params() -> Result<NoiseParams, Error> {
    NOISE_PATTERN
        .parse()
        .map_err(|e: snow::Error| Error::Handshake(format!("noise params: {e}")))
}

fn hs_err(e: snow::Error) -> Error {
    Error::Handshake(format!("noise: {e}"))
}

/// Noise XX handshake in progress.
pub struct NoiseHandshake {
    state: Box<HandshakeState>,
}

impl NoiseHandshake {
    /// Client side (`-> e`, `<- e, ee, s, es`, `-> s, se`).
    pub fn initiator(local: &Keypair) -> Result<Self, Error> {
        let state = snow::Builder::new(params()?)
            .local_private_key(local.secret.as_bytes())
            .map_err(hs_err)?
            .build_initiator()
            .map_err(hs_err)?;
        Ok(Self {
            state: Box::new(state),
        })
    }

    /// Server side.
    pub fn responder(local: &Keypair) -> Result<Self, Error> {
        let state = snow::Builder::new(params()?)
            .local_private_key(local.secret.as_bytes())
            .map_err(hs_err)?
            .build_responder()
            .map_err(hs_err)?;
        Ok(Self {
            state: Box::new(state),
        })
    }

    /// Produce the next handshake message.
    pub fn write(&mut self) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0u8; HANDSHAKE_MESSAGE_MAX];
        let len = self.state.write_message(&[], &mut buf).map_err(hs_err)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Consume the next handshake message from the peer.
    pub fn read(&mut self, message: &[u8]) -> Result<(), Error> {
        // The payload is never longer than the message that carries it.
        let mut buf = vec![0u8; message.len()];
        self.state.read_message(message, &mut buf).map_err(hs_err)?;
        Ok(())
    }

    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Static key of the peer (known after the second message on the client,
    /// after the third on the server); an error before that.
    pub fn remote_static(&self) -> Result<PublicKey, Error> {
        let key = self
            .state
            .get_remote_static()
            .ok_or_else(|| Error::Handshake("peer sent no static key".into()))?;
        PublicKey::from_slice(key)
    }

    /// Switch to transport mode, producing independent send / receive halves.
    pub fn into_transport(self) -> Result<(NoiseSender, NoiseReceiver), Error> {
        if !self.state.is_handshake_finished() {
            return Err(Error::Handshake("noise handshake not finished".into()));
        }
        let state = Arc::new(self.state.into_stateless_transport_mode().map_err(hs_err)?);
        Ok((
            NoiseSender {
                state: Arc::clone(&state),
                nonce: 0,
            },
            NoiseReceiver { state, nonce: 0 },
        ))
    }
}

/// Encrypting half (owned by the writer task).
pub struct NoiseSender {
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

impl NoiseSender {
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; plaintext.len() + TAG_LEN];
        let len = self
            .state
            .write_message(self.nonce, plaintext, &mut out)
            .map_err(|e| Error::Protocol(format!("noise encrypt: {e}")))?;
        self.nonce = self.nonce.wrapping_add(1);
        out.truncate(len);
        Ok(out)
    }
}

/// Decrypting half (owned by the reader task).
pub struct NoiseReceiver {
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

impl NoiseReceiver {
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; ciphertext.len()];
        let len = self
            .state
            .read_message(self.nonce, ciphertext, &mut out)
            .map_err(|e| Error::Protocol(format!("noise decrypt: {e}")))?;
        self.nonce = self.nonce.wrapping_add(1);
        out.truncate(len);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{HEADER_LEN, MAX_CHUNK_SIZE, MAX_LINK_MESSAGE};

    #[test]
    fn xx_handshake_exchanges_static_keys() -> Result<(), Error> {
        let client_keys = Keypair::generate()?;
        let server_keys = Keypair::generate()?;
        let mut client = NoiseHandshake::initiator(&client_keys)?;
        let mut server = NoiseHandshake::responder(&server_keys)?;

        server.read(&client.write()?)?;
        assert!(matches!(server.remote_static(), Err(Error::Handshake(_))));
        client.read(&server.write()?)?;
        assert_eq!(client.remote_static()?, server_keys.public);
        server.read(&client.write()?)?;
        assert_eq!(server.remote_static()?, client_keys.public);

        let (mut c_tx, mut c_rx) = client.into_transport()?;
        let (mut s_tx, mut s_rx) = server.into_transport()?;
        for i in 0..3u8 {
            let sealed = c_tx.encrypt(&[i; 10])?;
            assert_eq!(s_rx.decrypt(&sealed)?, vec![i; 10]);
            let sealed = s_tx.encrypt(&[i; 20])?;
            assert_eq!(c_rx.decrypt(&sealed)?, vec![i; 20]);
        }
        Ok(())
    }

    #[test]
    fn tampered_message_fails() -> Result<(), Error> {
        let mut client = NoiseHandshake::initiator(&Keypair::generate()?)?;
        let mut server = NoiseHandshake::responder(&Keypair::generate()?)?;
        server.read(&client.write()?)?;
        client.read(&server.write()?)?;
        server.read(&client.write()?)?;
        let (mut c_tx, _) = client.into_transport()?;
        let (_, mut s_rx) = server.into_transport()?;
        let mut sealed = c_tx.encrypt(b"secret")?;
        sealed[0] ^= 1;
        assert!(s_rx.decrypt(&sealed).is_err());
        Ok(())
    }

    #[test]
    fn the_handshake_is_finished_after_three_messages_on_both_sides() -> Result<(), Error> {
        let mut client = NoiseHandshake::initiator(&Keypair::generate()?)?;
        let mut server = NoiseHandshake::responder(&Keypair::generate()?)?;
        assert!(!client.is_finished() && !server.is_finished());
        server.read(&client.write()?)?;
        client.read(&server.write()?)?;
        assert!(!server.is_finished());
        server.read(&client.write()?)?;
        assert!(client.is_finished() && server.is_finished());
        Ok(())
    }

    #[test]
    fn the_largest_chunk_fills_one_noise_message_and_no_more() -> Result<(), Error> {
        let mut client = NoiseHandshake::initiator(&Keypair::generate()?)?;
        let mut server = NoiseHandshake::responder(&Keypair::generate()?)?;
        server.read(&client.write()?)?;
        client.read(&server.write()?)?;
        server.read(&client.write()?)?;
        let (mut tx, _) = client.into_transport()?;
        let largest = vec![0u8; HEADER_LEN + MAX_CHUNK_SIZE];
        assert_eq!(tx.encrypt(&largest)?.len(), MAX_LINK_MESSAGE);
        assert!(
            tx.encrypt(&vec![0u8; HEADER_LEN + MAX_CHUNK_SIZE + 1])
                .is_err()
        );
        Ok(())
    }
}
