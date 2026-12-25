# setup

Connection setup without I/O: from the version line to an authenticated channel, for both sides.
Timeouts, sockets and the auth hooks belong to the adapters; the machines only say what to do next.

- `mod.rs` - shared parts: reply texts, auth codes, decisions, the result, errors, the sealed auth chunk
- `client.rs` - the client machine: version line, Noise initiator, server key pin, hello and credentials
- `server.rs` - the server machine: version check, Noise responder, asking the hook, sending its decision
- `tests.rs` - both machines wired in memory
