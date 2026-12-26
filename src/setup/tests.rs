use super::*;
use crate::crypto::{Keypair, NoiseHandshake, RxCipher, TxCipher};
use crate::frame::{ChunkHeader, ChunkKind, Limits, Priority, encode_chunk};
use alloc::collections::VecDeque;
use alloc::format;
use alloc::vec;

const CLIENT_LIMITS: Limits = Limits {
    max_chunk: 1024,
    max_message: 16 * 1024,
    max_partial: 8,
};

const SERVER_LIMITS: Limits = Limits {
    max_chunk: 4096,
    max_message: 64 * 1024,
    max_partial: 16,
};

/// How one side of a setup ended.
#[derive(Debug)]
enum Outcome {
    Done(Established),
    Failed(SetupError),
    /// Still waiting: for a message that never came, or (server) for the hook's answer.
    Waiting,
}

impl Outcome {
    fn done(self) -> Established {
        match self {
            Self::Done(established) => established,
            other => panic!("expected a finished setup, got {other:?}"),
        }
    }

    fn error(self) -> SetupError {
        match self {
            Self::Failed(error) => error,
            other => panic!("expected a failed setup, got {other:?}"),
        }
    }
}

/// Which auth message the server hook is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    Hello,
    Credentials,
}

struct Run {
    client: Outcome,
    server: Outcome,
    /// Every message in the order it was sent; `true` for client -> server.
    sent: Vec<(bool, LinkMessage)>,
    /// What the server hook was shown.
    asked: Vec<(Asked, Vec<u8>)>,
}

/// What one turn of a side did.
enum Turn {
    /// It acted; call it again.
    Acted,
    /// It needs a message that has not come yet.
    Blocked,
    /// It is done or failed.
    Ended(Outcome),
}

impl Turn {
    fn after(step: Result<(), SetupError>) -> Self {
        match step {
            Ok(()) => Self::Acted,
            Err(error) => Self::Ended(Outcome::Failed(error)),
        }
    }
}

fn client_turn(
    client: &mut ClientSetup,
    hello: &[u8],
    credentials: Option<&[u8]>,
    inbox: &mut VecDeque<LinkMessage>,
    sent: &mut Vec<(bool, LinkMessage)>,
) -> Turn {
    match client.next_step() {
        Ok(ClientNext::Send(message)) => {
            sent.push((true, message));
            Turn::Acted
        }
        Ok(ClientNext::Receive) => match inbox.pop_front() {
            Some(message) => Turn::after(client.on_message(message)),
            None => Turn::Blocked,
        },
        Ok(ClientNext::Hello) => Turn::after(client.hello(hello)),
        Ok(ClientNext::Credentials) => Turn::after(client.credentials(credentials)),
        Ok(ClientNext::Done(established)) => Turn::Ended(Outcome::Done(established)),
        Err(error) => Turn::Ended(Outcome::Failed(error)),
    }
}

fn server_turn(
    server: &mut ServerSetup,
    hook: &mut impl FnMut(Asked, &[u8]) -> Option<AuthDecision>,
    inbox: &mut VecDeque<LinkMessage>,
    run: &mut Run,
) -> Turn {
    let (asked, payload) = match server.next_step() {
        Ok(ServerNext::Send(message)) => {
            run.sent.push((false, message));
            return Turn::Acted;
        }
        Ok(ServerNext::Receive) => {
            return match inbox.pop_front() {
                Some(message) => Turn::after(server.on_message(message)),
                None => Turn::Blocked,
            };
        }
        Ok(ServerNext::Hello { payload, .. }) => (Asked::Hello, payload),
        Ok(ServerNext::Credentials { payload, .. }) => (Asked::Credentials, payload),
        Ok(ServerNext::Done(established)) => return Turn::Ended(Outcome::Done(established)),
        Err(error) => return Turn::Ended(Outcome::Failed(error)),
    };
    run.asked.push((asked, payload.clone()));
    match hook(asked, &payload) {
        Some(decision) => Turn::after(server.decide(decision)),
        None => Turn::Ended(Outcome::Waiting),
    }
}

/// Run both sides in memory until each is done, failed or waiting with nothing to read.
fn run(
    client: &mut ClientSetup,
    server: &mut ServerSetup,
    credentials: Option<&[u8]>,
    hook: impl FnMut(Asked, &[u8]) -> Option<AuthDecision>,
) -> Run {
    run_with_hello(client, server, b"hi", credentials, hook)
}

fn run_with_hello(
    client: &mut ClientSetup,
    server: &mut ServerSetup,
    hello: &[u8],
    credentials: Option<&[u8]>,
    mut hook: impl FnMut(Asked, &[u8]) -> Option<AuthDecision>,
) -> Run {
    let mut out = Run {
        client: Outcome::Waiting,
        server: Outcome::Waiting,
        sent: Vec::new(),
        asked: Vec::new(),
    };
    let (mut to_server, mut to_client) = (VecDeque::new(), VecDeque::new());
    let (mut client_open, mut server_open) = (true, true);
    while client_open || server_open {
        let mut acted = false;
        while client_open {
            let before = out.sent.len();
            match client_turn(client, hello, credentials, &mut to_client, &mut out.sent) {
                Turn::Acted => acted = true,
                Turn::Blocked => break,
                Turn::Ended(outcome) => (out.client, client_open) = (outcome, false),
            }
            to_server.extend(out.sent[before..].iter().map(|(_, m)| m.clone()));
        }
        while server_open {
            let before = out.sent.len();
            match server_turn(server, &mut hook, &mut to_server, &mut out) {
                Turn::Acted => acted = true,
                Turn::Blocked => break,
                Turn::Ended(outcome) => (out.server, server_open) = (outcome, false),
            }
            to_client.extend(out.sent[before..].iter().map(|(_, m)| m.clone()));
        }
        if !acted {
            return out;
        }
    }
    out
}

/// Run a default client (no pinned key) against a default server, both speaking "TEST 1".
fn default_run(
    credentials: Option<&[u8]>,
    hook: impl FnMut(Asked, &[u8]) -> Option<AuthDecision>,
) -> Run {
    let (device, server_key) = keys();
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS);
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
    run(&mut client, &mut server, credentials, hook)
}

fn accept(_: Asked, _: &[u8]) -> Option<AuthDecision> {
    Some(AuthDecision::Accepted {
        payload: b"welcome".to_vec(),
    })
}

/// Run a full client/server Noise setup in memory and return both established channels.
pub(crate) fn establish() -> (Established, Established) {
    let out = default_run(None, accept);
    (out.client.done(), out.server.done())
}

fn keys() -> (Keypair, Keypair) {
    (
        Keypair::generate().expect("test keys"),
        Keypair::generate().expect("test keys"),
    )
}

#[test]
fn both_sides_learn_each_other_and_share_a_channel() {
    let (device, server_key) = keys();
    let mut client = ClientSetup::new("TEST", "1", &device, Some(server_key.public), CLIENT_LIMITS);
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
    let out = run(&mut client, &mut server, None, accept);
    let (mut c, mut s) = (out.client.done(), out.server.done());
    assert_eq!(c.peer_key, server_key.public);
    assert_eq!(s.peer_key, device.public);
    assert_eq!(c.peer_limits, SERVER_LIMITS);
    assert_eq!(s.peer_limits, CLIENT_LIMITS);
    assert_eq!(
        (c.payload.as_slice(), s.payload.as_slice()),
        (&b"welcome"[..], &b"welcome"[..])
    );
    assert_eq!(out.asked, vec![(Asked::Hello, b"hi".to_vec())]);
    let shown = format!("{c:?}");
    assert!(shown.contains("payload_len: 7"), "{shown}");
    let sealed = c.tx.seal(b"ping").expect("seal");
    assert_eq!(s.rx.open(&sealed).expect("open"), b"ping");
    let sealed = s.tx.seal(b"pong").expect("seal");
    assert_eq!(c.rx.open(&sealed).expect("open"), b"pong");
}

#[test]
fn the_wire_starts_with_the_version_lines_and_the_three_noise_messages() {
    let out = default_run(None, accept);
    let shape: Vec<(bool, Option<&str>, usize)> = out
        .sent
        .iter()
        .map(|(up, m)| match m {
            LinkMessage::Text(t) => (*up, Some(t.as_str()), t.len()),
            LinkMessage::Binary(b) => (*up, None, b.len()),
        })
        .collect();
    // Noise XX sizes: e = 32; e, ee, s, es = 32 + (32 + 16) + 16; s, se = (32 + 16) + 16.
    // Auth: 8-byte header + code + payload + 16-byte tag.
    // Settings: 8-byte header + 12-byte Limits + 16-byte tag.
    assert_eq!(
        shape,
        vec![
            (true, Some("TEST 1 t2"), 9),
            (false, Some("PROTOCOL_ACCEPTED"), 17),
            (true, None, 32),
            (false, None, 96),
            (true, None, 64),
            (true, None, 8 + 1 + 2 + 16),
            (false, None, 8 + 1 + 7 + 16),
            (false, None, 8 + 12 + 16),
            (true, None, 8 + 12 + 16),
        ]
    );
}

#[test]
fn another_version_or_name_is_refused_with_the_server_version() {
    let (device, server_key) = keys();
    // (client name, client version): the server speaks "TEST 1 t2".
    for (name, version) in [("TEST", "2"), ("OTHER", "1")] {
        let mut client = ClientSetup::new(name, version, &device, None, CLIENT_LIMITS);
        let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
        let out = run(&mut client, &mut server, None, accept);
        let mismatch = SetupError::VersionMismatch {
            client: version.into(),
            server: "1".into(),
        };
        assert_eq!(out.client.error(), mismatch);
        assert_eq!(out.server.error(), mismatch);
        assert_eq!(
            out.sent[1],
            (false, LinkMessage::Text("PROTOCOL_REJECTED 1".into()))
        );
    }
}

#[test]
fn version_line_without_t2_or_wrong_token_is_version_mismatch() {
    let server_key = keys().1;
    for bad in ["TEST 1", "TEST 1 t1", "TEST 1 t3", "TEST 1 t2 extra"] {
        let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
        assert!(matches!(server.next_step(), Ok(ServerNext::Receive)));
        server
            .on_message(LinkMessage::Text(bad.into()))
            .expect("queued reject");
        assert_eq!(
            server.next_step().ok().and_then(|n| match n {
                ServerNext::Send(m) => Some(m),
                _ => None,
            }),
            Some(LinkMessage::Text("PROTOCOL_REJECTED 1".into())),
            "bad line: {bad:?}"
        );
        assert_eq!(
            server.next_step().err(),
            Some(SetupError::VersionMismatch {
                client: "1".into(),
                server: "1".into(),
            }),
            "bad line: {bad:?}"
        );
    }
}

#[test]
fn a_server_with_another_key_is_refused_after_the_noise_handshake() {
    let (device, server_key) = keys();
    let pinned = Keypair::generate().expect("test key").public;
    let mut client = ClientSetup::new("TEST", "1", &device, Some(pinned), CLIENT_LIMITS);
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
    let out = run(&mut client, &mut server, None, accept);
    assert_eq!(
        out.client.error(),
        SetupError::ServerKeyMismatch {
            expected: pinned,
            actual: server_key.public,
        }
    );
    // The last Noise message still went out; no hello followed.
    assert_eq!(out.sent.iter().filter(|(up, _)| *up).count(), 3);
    assert!(matches!(out.server, Outcome::Waiting));
}

#[test]
fn an_unknown_device_logs_in_with_credentials() {
    let out = default_run(Some(b"user:pass"), |asked, _| match asked {
        Asked::Hello => Some(AuthDecision::CredentialsRequired),
        Asked::Credentials => Some(AuthDecision::Accepted {
            payload: b"ok".to_vec(),
        }),
    });
    assert_eq!(out.client.done().payload, b"ok");
    assert_eq!(out.server.done().payload, b"ok");
    assert_eq!(
        out.asked,
        vec![
            (Asked::Hello, b"hi".to_vec()),
            (Asked::Credentials, b"user:pass".to_vec())
        ]
    );
}

#[test]
fn without_credentials_the_client_stops() {
    let out = default_run(None, |_, _| Some(AuthDecision::CredentialsRequired));
    assert_eq!(out.client.error(), SetupError::NoCredentials);
    assert!(matches!(out.server, Outcome::Waiting));
}

#[test]
fn a_rejection_reaches_both_sides_with_its_reason() {
    let out = default_run(None, |_, _| {
        Some(AuthDecision::Rejected {
            reason: b"no".to_vec(),
        })
    });
    let rejected = SetupError::Rejected {
        reason: b"no".to_vec(),
    };
    assert_eq!(out.client.error(), rejected);
    assert_eq!(out.server.error(), rejected);
}

#[test]
fn asking_for_credentials_twice_is_a_rejection() {
    let out = default_run(Some(b"user:pass"), |_, _| {
        Some(AuthDecision::CredentialsRequired)
    });
    let rejected = SetupError::Rejected { reason: Vec::new() };
    assert_eq!(out.client.error(), rejected);
    assert_eq!(out.server.error(), rejected);
}

#[test]
fn a_hello_must_fit_one_chunk_with_its_code() {
    let (device, server_key) = keys();
    let small = Limits {
        max_chunk: 64,
        ..CLIENT_LIMITS
    };
    for (len, fits) in [(63, true), (64, false)] {
        let mut client = ClientSetup::new("TEST", "1", &device, None, small);
        let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
        let hello = vec![b'h'; len];
        let out = run_with_hello(&mut client, &mut server, &hello, None, accept);
        if fits {
            out.client.done();
        } else {
            assert_eq!(
                out.client.error(),
                SetupError::Failed(Error::TooLarge { max: 64 })
            );
        }
    }
}

#[test]
fn a_message_of_the_wrong_kind_or_an_unknown_reply_fails() {
    let (device, server_key) = keys();
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS);
    assert!(matches!(client.next_step(), Ok(ClientNext::Send(_))));
    assert_eq!(
        client.on_message(LinkMessage::Binary(vec![1])),
        Err(SetupError::Failed(Error::Handshake(
            "expected text message".into()
        )))
    );
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS);
    assert_eq!(
        client.on_message(LinkMessage::Text("HELLO?".into())),
        Err(SetupError::Failed(Error::Handshake(
            "unexpected reply \"HELLO?\"".into()
        )))
    );
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
    assert!(matches!(server.next_step(), Ok(ServerNext::Receive)));
    assert_eq!(
        server.on_message(LinkMessage::Text("TEST 1 t2".into())),
        Ok(())
    );
    assert!(matches!(server.next_step(), Ok(ServerNext::Send(_))));
    assert_eq!(
        server.on_message(LinkMessage::Text("again".into())),
        Err(SetupError::Failed(Error::Handshake(
            "expected binary message".into()
        )))
    );
}

#[test]
fn calls_out_of_turn_end_the_setup() {
    let (device, server_key) = keys();
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS);
    assert_eq!(client.hello(b"hi"), Err(out_of_turn("hello")));
    assert_eq!(client.next_step().err(), Some(out_of_turn("next_step")));
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS);
    assert_eq!(client.credentials(None), Err(out_of_turn("credentials")));
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
    assert_eq!(
        server.decide(AuthDecision::CredentialsRequired),
        Err(out_of_turn("decide"))
    );
    assert_eq!(server.next_step().err(), Some(out_of_turn("next_step")));
}

#[test]
fn a_finished_setup_has_nothing_more_to_do() {
    let (device, server_key) = keys();
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS);
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
    let out = run(&mut client, &mut server, None, accept);
    out.client.done();
    out.server.done();
    assert_eq!(client.next_step().err(), Some(out_of_turn("next_step")));
    assert_eq!(server.next_step().err(), Some(out_of_turn("next_step")));
}

#[cfg(feature = "insecure-plain")]
#[test]
fn the_plain_test_channel_sends_keys_in_clear_text() {
    let (device, server_key) = keys();
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS).insecure_plain();
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS).insecure_plain();
    let out = run(&mut client, &mut server, None, accept);
    assert_eq!(out.client.done().peer_key, server_key.public);
    assert_eq!(out.server.done().peer_key, device.public);
    assert_eq!(
        out.sent[2],
        (true, LinkMessage::Binary(device.public.as_bytes().to_vec()))
    );
    assert_eq!(
        out.sent[3],
        (
            false,
            LinkMessage::Binary(server_key.public.as_bytes().to_vec())
        )
    );
}

/// The two halves of a fresh Noise channel: what `tx` seals, `rx` opens.
fn noise_channel() -> (TxCipher, RxCipher) {
    let (a, b) = keys();
    let mut i = NoiseHandshake::initiator(&a).expect("initiator");
    let mut r = NoiseHandshake::responder(&b).expect("responder");
    r.read(&i.write().expect("e")).expect("read e");
    i.read(&r.write().expect("e, ee, s, es"))
        .expect("read e, ee, s, es");
    r.read(&i.write().expect("s, se")).expect("read s, se");
    let (tx, _) = i.into_transport().expect("initiator transport");
    let (_, rx) = r.into_transport().expect("responder transport");
    (TxCipher::Noise(tx), RxCipher::Noise(rx))
}

pub(crate) fn sealed_chunk(
    tx: &mut TxCipher,
    kind: ChunkKind,
    fin: bool,
    body: &[u8],
) -> LinkMessage {
    let header = ChunkHeader::new(kind, Priority::RealTime, 0, fin);
    LinkMessage::Binary(tx.seal(&encode_chunk(&header, body)).expect("seal"))
}

#[test]
fn an_auth_chunk_gives_its_code_and_payload() {
    let (mut tx, mut rx) = noise_channel();
    let message = seal_auth(&mut tx, 7, b"abc", 1024).expect("fits");
    assert_eq!(open_auth(&mut rx, message), Ok((7, b"abc".to_vec())));
}

#[test]
fn a_settings_chunk_round_trips_and_rejects_bad_chunks() {
    let (mut tx, mut rx) = noise_channel();
    let message = seal_settings(&mut tx, CLIENT_LIMITS).expect("seal");
    assert_eq!(open_settings(&mut rx, message), Ok(CLIENT_LIMITS));

    let close = sealed_chunk(&mut tx, ChunkKind::Close, true, &[0]);
    assert_eq!(open_settings(&mut rx, close), Err(Error::Closed));

    let ping = sealed_chunk(&mut tx, ChunkKind::Ping, true, &[0; 12]);
    assert!(matches!(
        open_settings(&mut rx, ping),
        Err(Error::Protocol(_))
    ));

    let partial = sealed_chunk(&mut tx, ChunkKind::Settings, false, &CLIENT_LIMITS.encode());
    assert!(matches!(
        open_settings(&mut rx, partial),
        Err(Error::Protocol(_))
    ));

    let short = sealed_chunk(&mut tx, ChunkKind::Settings, true, &[1, 2, 3]);
    assert!(matches!(
        open_settings(&mut rx, short),
        Err(Error::Protocol(_))
    ));
}

#[test]
fn a_close_chunk_during_auth_means_the_peer_left() {
    let (mut tx, mut rx) = noise_channel();
    let message = sealed_chunk(&mut tx, ChunkKind::Close, true, &[0]);
    assert_eq!(open_auth(&mut rx, message), Err(Error::Closed));
}

#[test]
fn only_a_whole_non_empty_auth_chunk_is_an_auth_message() {
    let (mut tx, mut rx) = noise_channel();
    let ping = sealed_chunk(&mut tx, ChunkKind::Ping, true, &[1]);
    assert!(matches!(open_auth(&mut rx, ping), Err(Error::Protocol(_))));
    let partial = sealed_chunk(&mut tx, ChunkKind::Auth, false, &[1]);
    assert!(matches!(
        open_auth(&mut rx, partial),
        Err(Error::Protocol(_))
    ));
    let empty = sealed_chunk(&mut tx, ChunkKind::Auth, true, &[]);
    assert_eq!(
        open_auth(&mut rx, empty),
        Err(Error::Protocol("empty auth message".into()))
    );
}

#[test]
fn the_server_waits_for_the_hook_before_anything_else() {
    let (device, server_key) = keys();
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS);
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS);
    let out = run(&mut client, &mut server, None, |_, _| None);
    assert_eq!(out.asked, vec![(Asked::Hello, b"hi".to_vec())]);
    assert_eq!(
        server.next_step().err(),
        Some(out_of_turn("next_step before decide"))
    );
    assert_eq!(
        server.decide(AuthDecision::CredentialsRequired),
        Err(out_of_turn("decide"))
    );
}

#[cfg(feature = "insecure-plain")]
#[test]
fn a_second_request_for_credentials_is_a_protocol_error() {
    let (device, server_key) = keys();
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS).insecure_plain();
    let ask = || auth_chunk(server_code::CREDENTIALS_REQUIRED, b"");
    let replies = [
        LinkMessage::Text(PROTOCOL_ACCEPTED.into()),
        LinkMessage::Binary(server_key.public.as_bytes().to_vec()),
        ask(),
    ];
    let mut replies = replies.into_iter();
    loop {
        match client.next_step().expect("client") {
            ClientNext::Send(_) => {}
            ClientNext::Receive => match replies.next() {
                Some(reply) => client.on_message(reply).expect("reply"),
                None => break,
            },
            ClientNext::Hello => client.hello(b"hi").expect("hello"),
            ClientNext::Credentials => client.credentials(Some(b"x")).expect("credentials"),
            ClientNext::Done(_) => panic!("accepted without an answer"),
        }
    }
    assert_eq!(
        client.on_message(ask()),
        Err(SetupError::Failed(Error::Protocol(
            "unexpected auth code 2".into()
        )))
    );
}

/// An `Auth` chunk as the plain test channel carries it.
#[cfg(feature = "insecure-plain")]
fn auth_chunk(code: u8, payload: &[u8]) -> LinkMessage {
    let header = ChunkHeader::new(ChunkKind::Auth, Priority::RealTime, 0, true);
    let mut body = vec![code];
    body.extend_from_slice(payload);
    LinkMessage::Binary(encode_chunk(&header, &body))
}

/// A `Settings` chunk as the plain test channel carries it.
#[cfg(feature = "insecure-plain")]
fn settings_chunk(payload: &[u8]) -> LinkMessage {
    let header = ChunkHeader::new(ChunkKind::Settings, Priority::RealTime, 0, true);
    LinkMessage::Binary(encode_chunk(&header, payload))
}

#[cfg(feature = "insecure-plain")]
fn plain_run(
    credentials: Option<&[u8]>,
    hook: impl FnMut(Asked, &[u8]) -> Option<AuthDecision>,
) -> Run {
    let (device, server_key) = keys();
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS).insecure_plain();
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS).insecure_plain();
    run(&mut client, &mut server, credentials, hook)
}

#[cfg(feature = "insecure-plain")]
#[test]
fn the_auth_codes_on_the_wire_stay_as_shipped() {
    let out = plain_run(Some(b"user:pass"), |asked, _| match asked {
        Asked::Hello => Some(AuthDecision::CredentialsRequired),
        Asked::Credentials => Some(AuthDecision::Accepted {
            payload: b"ok".to_vec(),
        }),
    });
    let auth: Vec<_> = out.sent[4..].to_vec();
    assert_eq!(
        auth,
        vec![
            (true, auth_chunk(1, b"hi")),
            (false, auth_chunk(2, b"")),
            (true, auth_chunk(2, b"user:pass")),
            (false, auth_chunk(1, b"ok")),
            (false, settings_chunk(&SERVER_LIMITS.encode())),
            (true, settings_chunk(&CLIENT_LIMITS.encode())),
        ]
    );
    let out = plain_run(None, |_, _| {
        Some(AuthDecision::Rejected {
            reason: b"no".to_vec(),
        })
    });
    assert_eq!(out.sent.last(), Some(&(false, auth_chunk(3, b"no"))));
}

#[cfg(feature = "insecure-plain")]
#[test]
fn malformed_or_missing_settings_fails_the_setup() {
    let (device, server_key) = keys();
    let bad_settings = [
        settings_chunk(&[1, 2, 3]),
        settings_chunk(
            &Limits {
                max_chunk: 32,
                max_message: 1024,
                max_partial: 4,
            }
            .encode(),
        ),
        auth_chunk(client_code::HELLO, b"unexpected"),
        LinkMessage::Text("not binary".into()),
    ];
    for bad in bad_settings {
        let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS).insecure_plain();
        for msg in [
            LinkMessage::Text("TEST 1 t2".into()),
            LinkMessage::Binary(device.public.as_bytes().to_vec()),
            auth_chunk(client_code::HELLO, b"hi"),
        ] {
            server.on_message(msg).expect("step");
            while let Ok(ServerNext::Send(_)) = server.next_step() {}
        }
        server
            .decide(AuthDecision::Accepted {
                payload: b"ok".to_vec(),
            })
            .expect("decide");
        while let Ok(ServerNext::Send(_)) = server.next_step() {}
        assert!(
            matches!(server.on_message(bad.clone()), Err(SetupError::Failed(_))),
            "server should reject {bad:?}"
        );

        let mut client =
            ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS).insecure_plain();
        for msg in [
            LinkMessage::Text(PROTOCOL_ACCEPTED.into()),
            LinkMessage::Binary(server_key.public.as_bytes().to_vec()),
        ] {
            while let Ok(ClientNext::Send(_)) = client.next_step() {}
            client.on_message(msg).expect("step");
        }
        while let Ok(ClientNext::Send(_)) = client.next_step() {}
        client.hello(b"hi").expect("hello");
        while let Ok(ClientNext::Send(_)) = client.next_step() {}
        client
            .on_message(auth_chunk(server_code::ACCEPTED, b"ok"))
            .expect("accepted");
        while let Ok(ClientNext::Send(_)) = client.next_step() {}
        assert!(
            matches!(client.on_message(bad.clone()), Err(SetupError::Failed(_))),
            "client should reject {bad:?}"
        );
    }
}

#[cfg(feature = "insecure-plain")]
#[test]
fn the_server_sends_its_key_before_it_refuses_a_bad_one() {
    let server_key = keys().1;
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS).insecure_plain();
    server
        .on_message(LinkMessage::Text("TEST 1 t2".into()))
        .expect("version");
    assert!(matches!(server.next_step(), Ok(ServerNext::Send(_))));
    assert!(matches!(server.next_step(), Ok(ServerNext::Receive)));
    server
        .on_message(LinkMessage::Binary(vec![1, 2]))
        .expect("queued");
    let own = LinkMessage::Binary(server_key.public.as_bytes().to_vec());
    assert!(matches!(server.next_step(), Ok(ServerNext::Send(m)) if m == own));
    assert!(matches!(server.next_step(), Err(SetupError::Failed(_))));
}

#[cfg(feature = "insecure-plain")]
#[test]
fn a_server_wants_a_hello_first_and_a_client_known_codes() {
    let (device, server_key) = keys();
    let mut server = ServerSetup::new("TEST", "1", &server_key, SERVER_LIMITS).insecure_plain();
    for message in [
        LinkMessage::Text("TEST 1 t2".into()),
        LinkMessage::Binary(device.public.as_bytes().to_vec()),
    ] {
        server.on_message(message).expect("setup");
        while let Ok(ServerNext::Send(_)) = server.next_step() {}
    }
    assert_eq!(
        server.on_message(auth_chunk(client_code::CREDENTIALS, b"x")),
        Err(SetupError::Failed(Error::Protocol(
            "expected auth hello".into()
        )))
    );
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS).insecure_plain();
    for message in [
        LinkMessage::Text(PROTOCOL_ACCEPTED.into()),
        LinkMessage::Binary(server_key.public.as_bytes().to_vec()),
    ] {
        while let Ok(ClientNext::Send(_)) = client.next_step() {}
        client.on_message(message).expect("setup");
    }
    while let Ok(ClientNext::Send(_)) = client.next_step() {}
    client.hello(b"hi").expect("hello");
    assert_eq!(
        client.on_message(auth_chunk(9, b"")),
        Err(SetupError::Failed(Error::Protocol(
            "unexpected auth code 9".into()
        )))
    );
}

#[test]
fn a_decision_must_fit_one_chunk_with_its_code() {
    let (device, server_key) = keys();
    let small = Limits {
        max_chunk: 64,
        ..SERVER_LIMITS
    };
    let mut client = ClientSetup::new("TEST", "1", &device, None, CLIENT_LIMITS);
    let mut server = ServerSetup::new("TEST", "1", &server_key, small);
    let out = run(&mut client, &mut server, None, |_, _| {
        Some(AuthDecision::Accepted {
            payload: vec![b'a'; 64],
        })
    });
    assert_eq!(
        out.server.error(),
        SetupError::Failed(Error::TooLarge { max: 64 })
    );
}
