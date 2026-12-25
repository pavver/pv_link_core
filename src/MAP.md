# src

The crate root: the public surface of the core and its error type.

- `lib.rs` - crate docs and re-exports
- `error.rs` - the core error: protocol violation, closed connection, oversized message, handshake or key failure
- `time.rs` - timestamps the adapters hand in, since the core reads no clock
- `frame/` - chunk header, splitting of messages into chunks, reassembly
- `mux/` - outgoing queue: WFQ over chunks, bounded levels, control frames, delay-based flow window
- `crypto/` - Noise XX handshake and transport halves, static keys, fingerprints
