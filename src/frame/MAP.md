# frame

The chunk wire format: one chunk per link message, an 8-byte header, logical messages split and reassembled.

- `mod.rs` - limits, error and close codes
- `header.rs` - chunk header and kinds, priorities, encoding and splitting of a message
- `reassembly.rs` - collects chunks into messages under size and partial-count limits
