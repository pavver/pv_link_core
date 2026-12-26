//! The client side of connection setup.

use super::{
    Established, Keyed, PROTOCOL_ACCEPTED, PROTOCOL_REJECTED, SetupError, TRANSPORT_VERSION,
    after_sending, answer_noise, client_code, end_on_error, expect_text, finish_settings,
    open_auth, out_of_turn, seal_auth, seal_settings, server_code,
};
use crate::crypto::{Keypair, NoiseHandshake, PublicKey};
use crate::error::Error;
use crate::frame::Limits;
use crate::link::LinkMessage;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::mem;

/// What the client adapter must do next.
#[derive(Debug)]
pub enum ClientNext {
    /// Send this message.
    Send(LinkMessage),
    /// Receive the next message and pass it to [`ClientSetup::on_message`].
    Receive,
    /// Pass the hello payload of the auth hook to [`ClientSetup::hello`].
    Hello,
    /// The server asks for credentials: pass them, or `None`, to [`ClientSetup::credentials`].
    Credentials,
    /// The setup is done; nothing is left to send.
    Done(Established),
}

enum State {
    AwaitVersion,
    AwaitNoise2(NoiseHandshake),
    #[cfg(feature = "insecure-plain")]
    AwaitPlainKey,
    NeedHello(Keyed),
    AwaitAuth {
        keyed: Keyed,
        credentials_sent: bool,
    },
    NeedCredentials(Keyed),
    AwaitSettings {
        keyed: Keyed,
        payload: Vec<u8>,
    },
    Done(Established),
    /// Ends with this error once the queued messages are out.
    Fail(SetupError),
    Over,
}

impl From<SetupError> for State {
    fn from(error: SetupError) -> Self {
        Self::Fail(error)
    }
}

/// Client setup over one link, from the version line to an authenticated channel.
pub struct ClientSetup<'k> {
    state: State,
    outbox: VecDeque<LinkMessage>,
    version: String,
    key: &'k Keypair,
    pinned: Option<PublicKey>,
    limits: Limits,
    #[cfg(feature = "insecure-plain")]
    plain: bool,
}

impl<'k> ClientSetup<'k> {
    /// `key` is the device's static key; `pinned` the server key it must present, if known
    /// (none: trust on first use). `limits` are advertised in `Settings`; auth messages must fit
    /// `limits.max_chunk`.
    pub fn new(
        protocol_name: &str,
        protocol_version: &str,
        key: &'k Keypair,
        pinned: Option<PublicKey>,
        limits: Limits,
    ) -> Self {
        let mut outbox = VecDeque::new();
        outbox.push_back(LinkMessage::Text(format!(
            "{protocol_name} {protocol_version} {TRANSPORT_VERSION}"
        )));
        Self {
            state: State::AwaitVersion,
            outbox,
            version: protocol_version.to_string(),
            key,
            pinned,
            limits,
            #[cfg(feature = "insecure-plain")]
            plain: false,
        }
    }

    /// Exchange static keys in clear text instead of Noise (tests only; the server must agree).
    #[cfg(feature = "insecure-plain")]
    pub fn insecure_plain(mut self) -> Self {
        self.plain = true;
        self
    }

    /// What to do next; an error ends the setup.
    pub fn next_step(&mut self) -> Result<ClientNext, SetupError> {
        if let Some(message) = self.outbox.pop_front() {
            return Ok(ClientNext::Send(message));
        }
        match mem::replace(&mut self.state, State::Over) {
            State::Done(established) => Ok(ClientNext::Done(established)),
            State::Fail(error) => Err(error),
            State::Over => Err(out_of_turn("next_step")),
            state => {
                let next = match &state {
                    State::NeedHello(_) => ClientNext::Hello,
                    State::NeedCredentials(_) => ClientNext::Credentials,
                    _ => ClientNext::Receive,
                };
                self.state = state;
                Ok(next)
            }
        }
    }

    /// A message from the server.
    pub fn on_message(&mut self, message: LinkMessage) -> Result<(), SetupError> {
        let result = self.on_message_step(message);
        end_on_error(&mut self.outbox, result)
    }

    fn on_message_step(&mut self, message: LinkMessage) -> Result<(), SetupError> {
        let next = match mem::replace(&mut self.state, State::Over) {
            State::AwaitVersion => self.on_version(message),
            State::AwaitNoise2(hs) => self.on_noise2(hs, message),
            #[cfg(feature = "insecure-plain")]
            State::AwaitPlainKey => self.on_plain_key(message),
            State::AwaitAuth {
                keyed,
                credentials_sent,
            } => self.on_auth(keyed, message, credentials_sent),
            State::AwaitSettings { keyed, payload } => {
                finish_settings(keyed, payload, message).map(State::Done)
            }
            _ => Err(out_of_turn("on_message")),
        };
        self.state = next?;
        Ok(())
    }

    /// The payload of the first auth message.
    pub fn hello(&mut self, payload: &[u8]) -> Result<(), SetupError> {
        let result = self.hello_step(payload);
        end_on_error(&mut self.outbox, result)
    }

    fn hello_step(&mut self, payload: &[u8]) -> Result<(), SetupError> {
        let State::NeedHello(mut keyed) = mem::replace(&mut self.state, State::Over) else {
            return Err(out_of_turn("hello"));
        };
        let chunk = self.limits.max_chunk as usize;
        let message = seal_auth(&mut keyed.tx, client_code::HELLO, payload, chunk)?;
        self.outbox.push_back(message);
        self.state = State::AwaitAuth {
            keyed,
            credentials_sent: false,
        };
        Ok(())
    }

    /// The credentials the server asked for; `None` ends the setup with `NoCredentials`.
    pub fn credentials(&mut self, credentials: Option<&[u8]>) -> Result<(), SetupError> {
        let result = self.credentials_step(credentials);
        end_on_error(&mut self.outbox, result)
    }

    fn credentials_step(&mut self, credentials: Option<&[u8]>) -> Result<(), SetupError> {
        let State::NeedCredentials(mut keyed) = mem::replace(&mut self.state, State::Over) else {
            return Err(out_of_turn("credentials"));
        };
        let credentials = credentials.ok_or(SetupError::NoCredentials)?;
        let code = client_code::CREDENTIALS;
        let chunk = self.limits.max_chunk as usize;
        let message = seal_auth(&mut keyed.tx, code, credentials, chunk)?;
        self.outbox.push_back(message);
        self.state = State::AwaitAuth {
            keyed,
            credentials_sent: true,
        };
        Ok(())
    }

    fn on_version(&mut self, message: LinkMessage) -> Result<State, SetupError> {
        let reply = expect_text(message)?;
        if reply.trim() == PROTOCOL_ACCEPTED {
            return self.start_keys();
        }
        match reply.strip_prefix(PROTOCOL_REJECTED) {
            Some(server) => Err(SetupError::VersionMismatch {
                client: self.version.clone(),
                server: server.trim().to_string(),
            }),
            None => Err(Error::Handshake(format!("unexpected reply {reply:?}")).into()),
        }
    }

    fn start_keys(&mut self) -> Result<State, SetupError> {
        #[cfg(feature = "insecure-plain")]
        if self.plain {
            let own = self.key.public.as_bytes().to_vec();
            self.outbox.push_back(LinkMessage::Binary(own));
            return Ok(State::AwaitPlainKey);
        }
        let mut hs = NoiseHandshake::initiator(self.key)?;
        self.outbox.push_back(LinkMessage::Binary(hs.write()?));
        Ok(State::AwaitNoise2(hs))
    }

    fn on_noise2(
        &mut self,
        mut hs: NoiseHandshake,
        message: LinkMessage,
    ) -> Result<State, SetupError> {
        answer_noise(&mut hs, message, &mut self.outbox)?;
        Ok(after_sending(Keyed::from_noise(hs), |keyed| {
            self.keyed(keyed)
        }))
    }

    #[cfg(feature = "insecure-plain")]
    fn on_plain_key(&self, message: LinkMessage) -> Result<State, SetupError> {
        Ok(self.keyed(Keyed::plain(message)?))
    }

    /// The server's key is known: check the pin (after the last Noise message has gone out).
    fn keyed(&self, keyed: Keyed) -> State {
        match self.pinned {
            Some(expected) if expected != keyed.peer => {
                State::Fail(SetupError::ServerKeyMismatch {
                    expected,
                    actual: keyed.peer,
                })
            }
            _ => State::NeedHello(keyed),
        }
    }
    /// The server's answer to the hello or to the credentials.
    fn on_auth(
        &mut self,
        mut keyed: Keyed,
        message: LinkMessage,
        credentials_sent: bool,
    ) -> Result<State, SetupError> {
        let (code, body) = open_auth(&mut keyed.rx, message)?;
        match code {
            server_code::CREDENTIALS_REQUIRED if !credentials_sent => {
                Ok(State::NeedCredentials(keyed))
            }
            server_code::ACCEPTED => {
                self.outbox
                    .push_back(seal_settings(&mut keyed.tx, self.limits)?);
                Ok(State::AwaitSettings {
                    keyed,
                    payload: body,
                })
            }
            server_code::REJECTED => Err(SetupError::Rejected { reason: body }),
            other => Err(Error::Protocol(format!("unexpected auth code {other}")).into()),
        }
    }
}
