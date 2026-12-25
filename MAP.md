# pv_link_core

The sans-IO core of the pv_link transport: framing, reassembly, the outgoing mux, Noise XX and connection setup.
It owns the wire format; it does not own sockets, clocks, tasks or key storage (those are in `pv_link`).

- `src/` - the crate: frames, mux, Noise and keys, connection setup, link messages, time, errors
- `tools/` - agent tools (ub-mode checks)
