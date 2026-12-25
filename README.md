# pv_link_core

The sans-IO core of the pv_link transport. It frames and reassembles messages, orders outgoing chunks
(WFQ by priority, bounded queues, a delay-based flow window) and runs the Noise XX handshake, and it
never touches a socket, a clock or a runtime: the adapter passes the time in as a `Timestamp` and wakes
its own tasks. The adapters in
[pv_link](https://github.com/pavver/pv_link) (tokio, browser, ESP-IDF) feed it bytes and take bytes back,
so a device, a browser and a server all run the same protocol code.

`no_std` + `alloc`, no `unsafe`.

## Wire format

- One WebSocket binary message carries one Noise transport message, which carries one chunk.
- A chunk is an 8-byte header (`kind`, `flags` with FIN, `priority`, reserved byte, `id: u32` LE) and a
  payload. A logical message is split into chunks and reassembled by `(kind, priority, id)`.
- Encryption: `Noise_XX_25519_ChaChaPoly_BLAKE2b`, a persistent static key on each side.
- Priorities: RealTime, Normal, Stream, Bulk, sent by weights 8/4/2/1; Stream and Bulk wait for the
  peer's `WindowUpdate`.

The format is a promise once devices ship with it: a change gets a new version, never an edit in place.

## Randomness

Keys come from `getrandom`. ESP-IDF and every OS work as they are; in a browser the adapter enables
`getrandom`'s `wasm_js` feature.

## Origin

Split from `notifiapp-transport` (same author, MIT), with its history.
The wire format is unchanged. The API differs: the crate has its own `Error`,
`NoiseHandshake::remote_static` returns a `Result`, and the public `MAX_NOISE_MESSAGE` is gone
(handshake buffers are sized to the XX messages).

## License

MIT
