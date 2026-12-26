# src

The crate root: the public surface of the core and its error type.

- `lib.rs` - crate docs and re-exports
- `error.rs` - the core error: protocol violation, closed connection, oversized message, handshake or key failure
- `time.rs` - timestamps the adapters hand in, since the core reads no clock
- `ids.rs` - request id allocation and ownership by parity (dialer odd, acceptor even)
- `frame/` - chunk header, splitting of messages into chunks, reassembly
- `mux/` - outgoing queue: WFQ over chunks, bounded levels, control frames, delay-based flow window
- `session/` - established connection as a state machine: mux, reassembly, heartbeat, RTT and close
- `crypto/` - Noise XX handshake and transport halves, static keys, fingerprints
- `setup/` - connection setup as state machines: version exchange, Noise XX, server key check, auth
- `link.rs` - the WebSocket message the core reads and writes: text or binary
