//! The server side of connection setup.

use super::{
    AuthDecision, Established, Keyed, PROTOCOL_ACCEPTED, PROTOCOL_REJECTED, SetupError,
    TRANSPORT_VERSION, after_sending, answer_noise, client_code, end_on_error, expect_binary,
    expect_text, finish_settings, open_auth, out_of_turn, seal_auth, seal_settings, server_code,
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

/// What the server adapter must do next.
#[derive(Debug)]
pub enum ServerNext {
    /// Send this message.
    Send(LinkMessage),
    /// Receive the next message and pass it to [`ServerSetup::on_message`].
    Receive,
    /// Ask the auth hook about this hello and pass its decision to [`ServerSetup::decide`].
    Hello {
        peer_key: PublicKey,
        payload: Vec<u8>,
    },
    /// Ask the auth hook about these credentials and pass its decision to
    /// [`ServerSetup::decide`].
    Credentials {
        peer_key: PublicKey,
        payload: Vec<u8>,
    },
    /// The setup is done; nothing is left to send.
    Done(Established),
}

/// Which auth message a decision answers.
#[derive(Clone, Copy)]
enum Stage {
    Hello,
    Credentials,
}

enum State {
    AwaitVersion,
    AwaitNoise1(NoiseHandshake),
    AwaitNoise3(NoiseHandshake),
    #[cfg(feature = "insecure-plain")]
    AwaitPlainKey,
    AwaitAuth {
        keyed: Keyed,
        stage: Stage,
    },
    /// The auth hook has to see `payload`.
    Ask {
        keyed: Keyed,
        stage: Stage,
        payload: Vec<u8>,
    },
    Deciding {
        keyed: Keyed,
        stage: Stage,
    },
    AwaitSettings {
        keyed: Keyed,
        payload: Vec<u8>,
    },
    /// Done once the queued messages are out.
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

/// Server setup over one link, from the version line to an authenticated channel.
pub struct ServerSetup<'k> {
    state: State,
    outbox: VecDeque<LinkMessage>,
    name: String,
    version: String,
    key: &'k Keypair,
    limits: Limits,
    #[cfg(feature = "insecure-plain")]
    plain: bool,
}

impl<'k> ServerSetup<'k> {
    /// `key` is the server's static key. `limits` are advertised in `Settings`; auth messages must
    /// fit `limits.max_chunk`.
    pub fn new(
        protocol_name: &str,
        protocol_version: &str,
        key: &'k Keypair,
        limits: Limits,
    ) -> Self {
        Self {
            state: State::AwaitVersion,
            outbox: VecDeque::new(),
            name: protocol_name.to_string(),
            version: protocol_version.to_string(),
            key,
            limits,
            #[cfg(feature = "insecure-plain")]
            plain: false,
        }
    }

    /// Exchange static keys in clear text instead of Noise (tests only; the client must agree).
    #[cfg(feature = "insecure-plain")]
    pub fn insecure_plain(mut self) -> Self {
        self.plain = true;
        self
    }

    /// What to do next; an error ends the setup.
    pub fn next_step(&mut self) -> Result<ServerNext, SetupError> {
        if let Some(message) = self.outbox.pop_front() {
            return Ok(ServerNext::Send(message));
        }
        match mem::replace(&mut self.state, State::Over) {
            State::Done(established) => Ok(ServerNext::Done(established)),
            State::Fail(error) => Err(error),
            State::Over => Err(out_of_turn("next_step")),
            State::Ask {
                keyed,
                stage,
                payload,
            } => Ok(self.ask(keyed, stage, payload)),
            State::Deciding { .. } => Err(out_of_turn("next_step before decide")),
            state => {
                self.state = state;
                Ok(ServerNext::Receive)
            }
        }
    }

    /// A message from the client.
    pub fn on_message(&mut self, message: LinkMessage) -> Result<(), SetupError> {
        let result = self.on_message_step(message);
        end_on_error(&mut self.outbox, result)
    }

    fn on_message_step(&mut self, message: LinkMessage) -> Result<(), SetupError> {
        let next = match mem::replace(&mut self.state, State::Over) {
            State::AwaitVersion => self.on_version(message),
            State::AwaitNoise1(hs) => self.on_noise1(hs, message),
            State::AwaitNoise3(hs) => on_noise3(hs, message),
            #[cfg(feature = "insecure-plain")]
            State::AwaitPlainKey => self.on_plain_key(message),
            State::AwaitAuth { keyed, stage } => on_auth(keyed, stage, message),
            State::AwaitSettings { keyed, payload } => {
                finish_settings(keyed, payload, message).map(State::Done)
            }
            _ => Err(out_of_turn("on_message")),
        };
        self.state = next?;
        Ok(())
    }

    /// Show the hook what the client sent, and wait for its decision.
    fn ask(&mut self, keyed: Keyed, stage: Stage, payload: Vec<u8>) -> ServerNext {
        let peer_key = keyed.peer;
        self.state = State::Deciding { keyed, stage };
        match stage {
            Stage::Hello => ServerNext::Hello { peer_key, payload },
            Stage::Credentials => ServerNext::Credentials { peer_key, payload },
        }
    }

    fn on_noise1(
        &mut self,
        mut hs: NoiseHandshake,
        message: LinkMessage,
    ) -> Result<State, SetupError> {
        answer_noise(&mut hs, message, &mut self.outbox)?;
        Ok(State::AwaitNoise3(hs))
    }

    #[cfg(feature = "insecure-plain")]
    fn on_plain_key(&mut self, message: LinkMessage) -> Result<State, SetupError> {
        let own = self.key.public.as_bytes().to_vec();
        self.outbox.push_back(LinkMessage::Binary(own));
        Ok(after_sending(Keyed::plain(message), |keyed| {
            State::AwaitAuth {
                keyed,
                stage: Stage::Hello,
            }
        }))
    }

    /// The auth hook's decision on the hello or the credentials it was shown.
    ///
    /// Asking again for credentials after they were given counts as a rejection.
    pub fn decide(&mut self, decision: AuthDecision) -> Result<(), SetupError> {
        let result = self.decide_step(decision);
        end_on_error(&mut self.outbox, result)
    }

    fn decide_step(&mut self, decision: AuthDecision) -> Result<(), SetupError> {
        let State::Deciding { mut keyed, stage } = mem::replace(&mut self.state, State::Over)
        else {
            return Err(out_of_turn("decide"));
        };
        let chunk = self.limits.max_chunk as usize;
        let decision = match (stage, decision) {
            (Stage::Credentials, AuthDecision::CredentialsRequired) => {
                AuthDecision::Rejected { reason: Vec::new() }
            }
            (_, decision) => decision,
        };
        self.state = match decision {
            AuthDecision::CredentialsRequired => {
                let code = server_code::CREDENTIALS_REQUIRED;
                self.outbox
                    .push_back(seal_auth(&mut keyed.tx, code, &[], chunk)?);
                State::AwaitAuth {
                    keyed,
                    stage: Stage::Credentials,
                }
            }
            AuthDecision::Accepted { payload } => {
                let code = server_code::ACCEPTED;
                self.outbox
                    .push_back(seal_auth(&mut keyed.tx, code, &payload, chunk)?);
                self.outbox
                    .push_back(seal_settings(&mut keyed.tx, self.limits)?);
                State::AwaitSettings { keyed, payload }
            }
            AuthDecision::Rejected { reason } => {
                let code = server_code::REJECTED;
                self.outbox
                    .push_back(seal_auth(&mut keyed.tx, code, &reason, chunk)?);
                State::Fail(SetupError::Rejected { reason })
            }
        };
        Ok(())
    }

    fn on_version(&mut self, message: LinkMessage) -> Result<State, SetupError> {
        let hello = expect_text(message)?;
        let mut parts = hello.trim().split(' ');
        let name = parts.next().unwrap_or("");
        let version = parts.next().unwrap_or("");
        let token = parts.next();
        let extra = parts.next();
        if name != self.name
            || version != self.version
            || token != Some(TRANSPORT_VERSION)
            || extra.is_some()
        {
            let reply = format!("{PROTOCOL_REJECTED} {}", self.version);
            self.outbox.push_back(LinkMessage::Text(reply));
            return Ok(State::Fail(SetupError::VersionMismatch {
                client: version.to_string(),
                server: self.version.clone(),
            }));
        }
        self.outbox
            .push_back(LinkMessage::Text(PROTOCOL_ACCEPTED.to_string()));
        #[cfg(feature = "insecure-plain")]
        if self.plain {
            return Ok(State::AwaitPlainKey);
        }
        Ok(after_sending(
            NoiseHandshake::responder(self.key),
            State::AwaitNoise1,
        ))
    }
}

fn on_noise3(mut hs: NoiseHandshake, message: LinkMessage) -> Result<State, SetupError> {
    hs.read(&expect_binary(message)?)?;
    Ok(State::AwaitAuth {
        keyed: Keyed::from_noise(hs)?,
        stage: Stage::Hello,
    })
}

/// The client's hello or credentials, which the hook has to see next.
fn on_auth(mut keyed: Keyed, stage: Stage, message: LinkMessage) -> Result<State, SetupError> {
    let (code, payload) = open_auth(&mut keyed.rx, message)?;
    let (expected, what) = match stage {
        Stage::Hello => (client_code::HELLO, "expected auth hello"),
        Stage::Credentials => (client_code::CREDENTIALS, "expected credentials"),
    };
    if code != expected {
        return Err(Error::Protocol(what.into()).into());
    }
    Ok(State::Ask {
        keyed,
        stage,
        payload,
    })
}
