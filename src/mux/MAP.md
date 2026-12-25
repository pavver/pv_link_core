# mux

The outgoing multiplexer: messages queue per priority and are cut into chunks as they go.
It owns the order and the flow window; it does not wake writers or senders (its adapter does).

- `mod.rs` - WFQ over chunks, bounded queues, control frames out of band
- `delay.rs` - delay-based flow window for Stream and Bulk (LEDBAT-like)
