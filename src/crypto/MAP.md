# crypto

Noise XX and the static keys of both sides. Storage of keys belongs to the adapters.

- `mod.rs` - re-exports
- `keys.rs` - public, secret and key pair types, fingerprints for people
- `noise.rs` - the XX handshake and the sending and receiving halves after it
- `cipher.rs` - sealing and opening halves of an established channel (Noise, or plain in tests)
