# src

The crate root: the public surface of the core and its error type.

- `lib.rs` - crate docs and re-exports
- `error.rs` - the core error: protocol violation, handshake or key failure
- `frame/` - chunk header, splitting of messages into chunks, reassembly
- `crypto/` - Noise XX handshake and transport halves, static keys, fingerprints
