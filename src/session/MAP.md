# session

Established connection without I/O: mux, reassembly, heartbeat, RTT and close as one state machine.
Sockets, clocks and task waking belong to the adapters; the session only says what to send and when to wake.

- `mod.rs` - the session machine, its config, close info, events and outgoing transmits
- `tests.rs` - two sessions wired in memory over a real Noise channel with a simulated clock
