# pv_link_core

The sans-IO core of the pv_link transport: chunk framing, reassembly, the outgoing mux and the Noise XX handshake.
It owns the wire format; it does not own sockets, clocks, tasks or key storage (those are in `pv_link`).

- `src/` - the crate: frames, mux, Noise and keys, time, errors
- `tools/` - agent tools (ub-mode checks)
