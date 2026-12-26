use super::*;
use crate::frame::{HEADER_LEN, Limits};
use crate::setup::tests::{establish, sealed_chunk};
use alloc::vec;

const T0: Timestamp = Timestamp::from_micros(1_000_000);

fn config() -> SessionConfig {
    SessionConfig {
        chunk_size: 16,
        queue_capacity: 64,
        max_message_size: 1024,
        flow_window: 0,
        max_partial_messages: 8,
        heartbeat_interval: Duration::from_secs(10),
        heartbeat_timeout: Duration::from_secs(5),
    }
}

fn limits_of(cfg: SessionConfig) -> Limits {
    Limits {
        max_chunk: cfg.chunk_size as u32,
        max_message: cfg.max_message_size as u32,
        max_partial: cfg.max_partial_messages as u32,
    }
}

fn pair(client_cfg: SessionConfig, server_cfg: SessionConfig) -> (Session, Session) {
    let (c, s) = establish();
    (
        Session::new(c.tx, c.rx, client_cfg, limits_of(server_cfg), T0),
        Session::new(s.tx, s.rx, server_cfg, limits_of(client_cfg), T0),
    )
}

fn msg(kind: ChunkKind, priority: Priority, id: u32, payload: Vec<u8>) -> Message {
    Message {
        kind,
        priority,
        id,
        payload,
    }
}

/// Drain every pending transmit from `from` and deliver it to `to` at `now`.
fn pump_one_way(from: &mut Session, to: &mut Session, now: Timestamp) -> Vec<Transmit> {
    let mut sent = Vec::new();
    while let Some(tx) = from.poll_transmit(now).expect("seal") {
        let bytes = match &tx {
            Transmit::Chunk { bytes, .. } | Transmit::Last(bytes) => bytes.clone(),
        };
        to.on_message(LinkMessage::Binary(bytes), now)
            .expect("valid chunk");
        sent.push(tx);
    }
    sent
}

/// Move all queued transmits back and forth until both sides are idle.
fn pump(a: &mut Session, b: &mut Session, now: Timestamp) {
    loop {
        let ab = pump_one_way(a, b, now);
        let ba = pump_one_way(b, a, now);
        if ab.is_empty() && ba.is_empty() {
            break;
        }
    }
}

fn drain_events(session: &mut Session) -> Vec<Event> {
    core::iter::from_fn(|| session.poll_event()).collect()
}

#[test]
fn single_and_multi_chunk_messages_arrive_on_the_peer() {
    let cfg = config();
    let (mut client, mut server) = pair(cfg, cfg);

    let small = msg(ChunkKind::Request, Priority::Normal, 1, b"hello".to_vec());
    assert_eq!(client.push(small.clone()), Ok(Push::Queued));
    let sent = pump_one_way(&mut client, &mut server, T0);
    assert_eq!(sent.len(), 1);
    assert!(matches!(sent[0], Transmit::Chunk { freed: true, .. }));
    assert_eq!(drain_events(&mut server), vec![Event::Message(small)]);

    let big_payload: Vec<u8> = (0..60).collect();
    let big = msg(ChunkKind::Response, Priority::Normal, 1, big_payload);
    assert_eq!(server.push(big.clone()), Ok(Push::Queued));
    let sent = pump_one_way(&mut server, &mut client, T0);
    assert_eq!(sent.len(), 4);
    assert!(
        sent.iter()
            .all(|t| matches!(t, Transmit::Chunk { freed: true, .. }))
    );
    assert_eq!(drain_events(&mut client), vec![Event::Message(big)]);
}

#[test]
fn oversized_inbound_message_emits_too_large() {
    let sender_cfg = config();
    let mut receiver_cfg = config();
    receiver_cfg.max_message_size = 20;
    let (c, s) = establish();
    // Client ignores the receiver's smaller limit; the receiver's reassembler must still enforce it.
    let mut client = Session::new(c.tx, c.rx, sender_cfg, limits_of(sender_cfg), T0);
    let mut server = Session::new(s.tx, s.rx, receiver_cfg, limits_of(sender_cfg), T0);

    let big = msg(ChunkKind::Request, Priority::Normal, 7, vec![9u8; 40]);
    assert_eq!(client.push(big), Ok(Push::Queued));
    pump(&mut client, &mut server, T0);
    assert_eq!(
        drain_events(&mut server),
        vec![Event::TooLarge {
            kind: ChunkKind::Request,
            id: 7,
        }]
    );
    assert!(server.is_open());
}

#[test]
fn sender_cuts_chunks_to_smaller_peer_max_chunk() {
    let mut sender_cfg = config();
    sender_cfg.chunk_size = 1024;
    sender_cfg.max_message_size = 4096;
    let mut peer_cfg = sender_cfg;
    peer_cfg.chunk_size = 128;
    let (mut client, mut server) = pair(sender_cfg, peer_cfg);

    let payload: Vec<u8> = (0..300).map(|i| (i % 251) as u8).collect();
    let message = msg(ChunkKind::Request, Priority::Normal, 1, payload);
    assert_eq!(client.push(message.clone()), Ok(Push::Queued));

    let sent = pump_one_way(&mut client, &mut server, T0);
    // 300 bytes cut at 128 -> 3 chunks: 128, 128, 44 payload bytes (+ 8-byte header + 16-byte AEAD tag).
    let lengths: Vec<usize> = sent
        .iter()
        .map(|tx| match tx {
            Transmit::Chunk { bytes, .. } => bytes.len(),
            Transmit::Last(bytes) => bytes.len(),
        })
        .collect();
    assert_eq!(
        lengths,
        vec![
            HEADER_LEN + 128 + 16,
            HEADER_LEN + 128 + 16,
            HEADER_LEN + 44 + 16
        ]
    );
    assert_eq!(drain_events(&mut server), vec![Event::Message(message)]);
}

#[test]
fn sender_refuses_message_above_peer_max_message() {
    let mut sender_cfg = config();
    sender_cfg.chunk_size = 256;
    sender_cfg.max_message_size = 4096;
    let mut peer_cfg = sender_cfg;
    peer_cfg.max_message_size = 200;
    let (mut client, _server) = pair(sender_cfg, peer_cfg);

    let fits = msg(ChunkKind::Request, Priority::Normal, 1, vec![1u8; 200]);
    assert_eq!(client.push(fits), Ok(Push::Queued));

    let too_big = msg(ChunkKind::Request, Priority::Normal, 2, vec![2u8; 201]);
    assert_eq!(client.push(too_big), Err(Error::TooLarge { max: 200 }));
}

#[test]
fn heartbeat_ping_carries_ms_timestamp_and_pong_measures_rtt() {
    let cfg = config();
    let ping_time = T0 + cfg.heartbeat_interval;

    // Inspect the raw plaintext Ping chunk on the wire.
    let (c, mut s) = establish();
    let mut probe = Session::new(c.tx, c.rx, cfg, limits_of(cfg), T0);
    probe.on_timeout(ping_time);
    let Transmit::Chunk { bytes, freed } = probe
        .poll_transmit(ping_time)
        .expect("seal")
        .expect("ping chunk")
    else {
        panic!("expected Transmit::Chunk for Ping");
    };
    assert!(!freed);
    let plain = s.rx.open(&bytes).expect("open ping");
    let (header, payload) = ChunkHeader::parse(&plain).expect("parse ping");
    assert_eq!(header.kind, ChunkKind::Ping);
    assert!(header.fin);
    assert_eq!(header.priority, Priority::RealTime);
    assert_eq!(payload, (ping_time.as_micros() / 1000).to_le_bytes());

    // End-to-end RTT measurement between two sessions.
    let (mut client, mut server) = pair(cfg, cfg);
    client.on_timeout(ping_time);
    let sent = pump_one_way(&mut client, &mut server, ping_time);
    assert_eq!(sent.len(), 1);
    let delay = Duration::from_millis(42);
    let pong_time = ping_time + delay;
    let reply = pump_one_way(&mut server, &mut client, pong_time);
    assert_eq!(reply.len(), 1);
    assert!(matches!(reply[0], Transmit::Chunk { freed: false, .. }));
    assert_eq!(drain_events(&mut client), vec![Event::Rtt(delay)]);
    assert_eq!(client.rtt(), Some(delay));
    assert!(client.is_open());
}

#[test]
fn heartbeat_timeout_closes_silent_peer_and_traffic_resets_it() {
    let cfg = config();
    let ping_time = T0 + cfg.heartbeat_interval;
    let timeout_time = ping_time + cfg.heartbeat_timeout;

    // Silent peer: no reply within heartbeat_timeout aborts with Timeout.
    let (mut client, _server) = pair(cfg, cfg);
    client.on_timeout(ping_time);
    assert!(client.poll_transmit(ping_time).expect("seal").is_some());
    assert_eq!(client.next_timeout(), Some(timeout_time));
    client.on_timeout(timeout_time);
    let expected = CloseInfo {
        reason: CloseReason::Timeout,
        by_peer: false,
    };
    assert_eq!(
        drain_events(&mut client),
        vec![Event::Closed(Some(expected))]
    );
    assert!(client.is_closed());
    assert!(!client.is_open());
    assert_eq!(client.close_info(), Some(expected));
    assert_eq!(client.next_timeout(), None);

    // Any received binary message in time clears the pending ping and prevents timeout.
    let (mut client, mut server) = pair(cfg, cfg);
    client.on_timeout(ping_time);
    assert!(client.poll_transmit(ping_time).expect("seal").is_some());
    let rx_time = ping_time + (cfg.heartbeat_timeout - Duration::from_millis(10));
    let note = msg(ChunkKind::Event, Priority::Normal, 0, b"alive".to_vec());
    assert_eq!(server.push(note.clone()), Ok(Push::Queued));
    pump_one_way(&mut server, &mut client, rx_time);
    client.on_timeout(timeout_time);
    assert!(client.is_open());
    assert_eq!(drain_events(&mut client), vec![Event::Message(note)]);
    assert_eq!(
        client.next_timeout(),
        Some(rx_time + cfg.heartbeat_interval)
    );
}

#[test]
fn graceful_close_flushes_queued_data_before_last_close_chunk() {
    let cfg = config();
    let (mut client, mut server) = pair(cfg, cfg);

    let data = msg(ChunkKind::Event, Priority::Normal, 3, vec![7u8; 40]);
    assert_eq!(client.push(data.clone()), Ok(Push::Queued));
    client.close(CloseReason::Shutdown, T0);
    assert!(!client.is_open());
    assert!(!client.is_closed());
    assert_eq!(
        client.push(msg(ChunkKind::Event, Priority::Normal, 4, vec![1])),
        Err(Error::Closed)
    );

    let sent = pump_one_way(&mut client, &mut server, T0);
    assert_eq!(sent.len(), 4);
    assert!(
        sent[..3]
            .iter()
            .all(|t| matches!(t, Transmit::Chunk { freed: true, .. }))
    );
    assert!(matches!(sent[3], Transmit::Last(_)));

    let local = CloseInfo {
        reason: CloseReason::Shutdown,
        by_peer: false,
    };
    let remote = CloseInfo {
        reason: CloseReason::Shutdown,
        by_peer: true,
    };
    assert_eq!(drain_events(&mut client), vec![Event::Closed(Some(local))]);
    assert!(client.is_closed());
    assert_eq!(client.close_info(), Some(local));
    assert_eq!(client.next_timeout(), None);
    assert_eq!(
        client.push(msg(ChunkKind::Event, Priority::Normal, 5, vec![1])),
        Err(Error::Closed)
    );

    assert_eq!(
        drain_events(&mut server),
        vec![Event::Message(data), Event::Closed(Some(remote))]
    );
    assert!(server.is_closed());
    assert_eq!(server.close_info(), Some(remote));
    assert_eq!(server.next_timeout(), None);
}

#[test]
fn graceful_close_terminates_at_deadline_when_peer_stops_reading() {
    let cfg = config();
    let (mut client, _server) = pair(cfg, cfg);

    assert_eq!(
        client.push(msg(ChunkKind::Event, Priority::Normal, 1, vec![1; 32])),
        Ok(Push::Queued)
    );
    let close_at = T0 + Duration::from_secs(2);
    let deadline = close_at + cfg.heartbeat_timeout;
    client.close(CloseReason::Normal, close_at);
    assert_eq!(client.next_timeout(), Some(deadline));

    client.on_timeout(close_at + (cfg.heartbeat_timeout - Duration::from_millis(1)));
    assert!(!client.is_closed());

    client.on_timeout(deadline);
    let expected = CloseInfo {
        reason: CloseReason::Normal,
        by_peer: false,
    };
    assert_eq!(
        drain_events(&mut client),
        vec![Event::Closed(Some(expected))]
    );
    assert!(client.is_closed());
    assert_eq!(client.next_timeout(), None);
}

#[test]
fn protocol_violations_abort_with_protocol_error() {
    let cfg = config();
    let expected = CloseInfo {
        reason: CloseReason::ProtocolError,
        by_peer: false,
    };
    let cases: [fn(&mut TxCipher) -> LinkMessage; 5] = [
        |_| LinkMessage::Text("unexpected".into()),
        |tx| sealed_chunk(tx, ChunkKind::Auth, true, &[1]),
        |tx| sealed_chunk(tx, ChunkKind::Settings, true, &[0; 12]),
        |tx| sealed_chunk(tx, ChunkKind::WindowUpdate, true, &[1, 2]),
        |_| LinkMessage::Binary(vec![0xFF; 32]),
    ];

    for make_bad in cases {
        let (mut c, s) = establish();
        let mut server = Session::new(s.tx, s.rx, cfg, limits_of(cfg), T0);
        let bad = make_bad(&mut c.tx);
        assert!(server.on_message(bad, T0).is_err());
        assert_eq!(
            drain_events(&mut server),
            vec![Event::Closed(Some(expected))]
        );
        assert!(server.is_closed());
        assert_eq!(server.close_info(), Some(expected));
        assert_eq!(server.next_timeout(), None);
    }
}

#[test]
fn flow_window_blocks_low_priority_until_window_update() {
    let mut cfg = config();
    cfg.flow_window = 32;
    let (mut client, mut server) = pair(cfg, cfg);

    let bulk = msg(ChunkKind::StreamItem, Priority::Bulk, 9, vec![42u8; 64]);
    assert_eq!(client.push(bulk.clone()), Ok(Push::Queued));

    // Only 2 chunks (32 bytes) fit in the initial window before any WindowUpdate.
    let mut first_batch = Vec::new();
    while let Some(tx) = client.poll_transmit(T0).expect("seal") {
        first_batch.push(tx);
    }
    assert_eq!(first_batch.len(), 2);

    // Deliver the first two chunks to the server; it queues a WindowUpdate.
    for tx in first_batch {
        let Transmit::Chunk { bytes, .. } = tx else {
            panic!("expected data chunk");
        };
        server
            .on_message(LinkMessage::Binary(bytes), T0)
            .expect("valid chunk");
    }
    let acks = pump_one_way(&mut server, &mut client, T0);
    assert_eq!(acks.len(), 1);
    assert!(matches!(acks[0], Transmit::Chunk { freed: false, .. }));

    // With the window released, the remaining chunks flow and reassemble.
    pump(&mut client, &mut server, T0);
    assert_eq!(drain_events(&mut server), vec![Event::Message(bulk)]);
}

#[test]
fn abort_and_link_lost_emit_closed_once_and_first_reason_wins() {
    let cfg = config();

    let (mut client, _) = pair(cfg, cfg);
    client.close(CloseReason::Replaced, T0);
    client.abort(CloseReason::Shutdown);
    client.abort(CloseReason::Timeout);
    client.link_lost();
    let expected = CloseInfo {
        reason: CloseReason::Replaced,
        by_peer: false,
    };
    assert_eq!(
        drain_events(&mut client),
        vec![Event::Closed(Some(expected))]
    );
    assert_eq!(client.poll_event(), None);
    assert_eq!(client.close_info(), Some(expected));

    let (mut lost, _) = pair(cfg, cfg);
    lost.link_lost();
    lost.link_lost();
    assert_eq!(drain_events(&mut lost), vec![Event::Closed(None)]);
    assert_eq!(lost.poll_event(), None);
    assert_eq!(lost.close_info(), None);
    assert!(lost.is_closed());
    assert_eq!(lost.next_timeout(), None);
}

#[test]
fn early_on_timeout_changes_nothing() {
    let cfg = config();
    let (mut client, _) = pair(cfg, cfg);
    let ping_due = T0 + cfg.heartbeat_interval;
    assert_eq!(client.next_timeout(), Some(ping_due));

    client.on_timeout(T0 + (cfg.heartbeat_interval - Duration::from_millis(1)));
    assert!(client.is_open());
    assert_eq!(client.poll_transmit(ping_due), Ok(None));
    assert_eq!(client.poll_event(), None);
    assert_eq!(client.next_timeout(), Some(ping_due));

    client.on_timeout(ping_due);
    let timeout_due = ping_due + cfg.heartbeat_timeout;
    assert_eq!(client.next_timeout(), Some(timeout_due));

    client.on_timeout(ping_due + (cfg.heartbeat_timeout - Duration::from_millis(1)));
    assert!(client.is_open());
    assert_eq!(client.poll_event(), None);
    assert_eq!(client.next_timeout(), Some(timeout_due));
}

#[test]
fn a_second_close_keeps_the_first_reason_and_deadline() {
    let cfg = config();
    let (mut client, _server) = pair(cfg, cfg);
    assert_eq!(
        client.push(msg(ChunkKind::Event, Priority::Normal, 1, vec![1; 32])),
        Ok(Push::Queued)
    );
    client.close(CloseReason::Normal, T0);
    client.close(CloseReason::Shutdown, T0 + Duration::from_secs(3));
    assert_eq!(client.next_timeout(), Some(T0 + cfg.heartbeat_timeout));
    assert_eq!(
        client.close_info().map(|info| info.reason),
        Some(CloseReason::Normal)
    );
}

#[test]
fn a_control_frame_reaches_the_peer() {
    let cfg = config();
    let (mut client, mut server) = pair(cfg, cfg);
    client
        .send_control(ChunkKind::Cancel, 7, b"x")
        .expect("queued");
    pump(&mut client, &mut server, T0);
    assert_eq!(
        drain_events(&mut server),
        vec![Event::Message(msg(
            ChunkKind::Cancel,
            Priority::RealTime,
            7,
            b"x".to_vec()
        ))]
    );
}

#[test]
fn a_normal_message_overtakes_queued_bulk_data() {
    let mut cfg = config();
    // Small sizes keep the test fast under miri; only the chunk count matters.
    cfg.chunk_size = 256;
    cfg.max_message_size = 64 * 1024;
    cfg.queue_capacity = 512;
    cfg.flow_window = 0;
    let (mut client, mut server) = pair(cfg, cfg);

    let bulk_size = 48 * 1024; // 192 chunks of 256 bytes
    let bulk_chunks = bulk_size / cfg.chunk_size;
    let bulk = msg(
        ChunkKind::StreamItem,
        Priority::Bulk,
        1,
        vec![0xAB; bulk_size],
    );
    assert_eq!(client.push(bulk.clone()), Ok(Push::Queued));

    // Start sending the bulk message so it is already in flight.
    let mut now = T0;
    let first = client
        .poll_transmit(now)
        .expect("seal")
        .expect("bulk chunk");
    let Transmit::Chunk { bytes, .. } = first else {
        panic!("expected data chunk");
    };
    server
        .on_message(LinkMessage::Binary(bytes), now)
        .expect("valid chunk");

    let normal = msg(ChunkKind::Request, Priority::Normal, 2, b"urgent".to_vec());
    assert_eq!(client.push(normal.clone()), Ok(Push::Queued));

    // WFQ weights are RealTime 8 / Normal 4 / Stream 2 / Bulk 1.
    // With only Bulk and Normal queued, at most `Priority::Bulk.weight()` (1) bulk chunk can go
    // before Normal gets a turn, so a 1-chunk Normal message arrives within `Bulk.weight() + 1` (2) chunks.
    let max_chunks_for_normal = Priority::Bulk.weight() + 1;
    let mut chunks_after_normal = 0;
    let mut normal_at = None;
    let mut bulk_arrived = false;

    while let Some(tx) = client.poll_transmit(now).expect("seal") {
        now = now + Duration::from_millis(1);
        let Transmit::Chunk { bytes, .. } = tx else {
            panic!("expected data chunk");
        };
        server
            .on_message(LinkMessage::Binary(bytes), now)
            .expect("valid chunk");
        chunks_after_normal += 1;

        for ev in drain_events(&mut server) {
            match ev {
                Event::Message(m) if m == normal => {
                    assert!(!bulk_arrived, "bulk arrived before normal");
                    normal_at = Some(chunks_after_normal);
                }
                Event::Message(m) if m == bulk => bulk_arrived = true,
                other => panic!("unexpected event: {other:?}"),
            }
        }
    }

    let arrived_after = normal_at.expect("normal message never arrived");
    assert!(
        arrived_after <= max_chunks_for_normal,
        "normal arrived after {arrived_after} chunks, expected <= {max_chunks_for_normal}"
    );
    assert!(arrived_after < bulk_chunks);
    assert!(bulk_arrived);
}
