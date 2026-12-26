# setup

Connection setup without I/O: from the version line to an authenticated channel, for both sides.
Timeouts, sockets and the auth hooks belong to the adapters; the machines only say what to do next.

- `mod.rs` - shared parts: version token, reply texts, auth codes, decisions, result, errors, sealed auth/settings
- `client.rs` - the client machine: version line, Noise initiator, server key pin, hello, credentials and settings
- `server.rs` - the server machine: version check, Noise responder, asking the hook, decision and settings
- `tests.rs` - both machines wired in memory
