# Next

v0.3 is done: `cargo run -- hex <hex>` parses the packet, loads `layerwall.toml` and prints the verdict.

Take a short break first. v0.4 has the hardest concepts.

**v0.4: pcap reader + conntrack.** Start with the concept: the pcap file format, then the TCP state machine.

Pieces in v0.4:
- pcap reader by hand: 24-byte global header, 16-byte header per packet, skip the 14-byte Ethernet header when link type = 1.
- `cargo run -- pcap capture.pcap`: run every packet through `check()`.
- Capture a real `.pcap` (a few curl requests) for `tests/fixtures`.
- Conntrack: a table keyed by 5-tuple (src ip, src port, dst ip, dst port, proto).
- TCP states: handshake (SYN, SYN-ACK, ACK), established, teardown (FIN, RST).
- Drop packets that don't fit a connection, and NULL / Xmas / SYN+FIN / SYN+RST flags.

Decisions to make first: which states to track, when a connection is forgotten (timeouts), what to do with a packet in the middle of an unknown connection.

Also: read the v0.3 part of `LEARNED.md` and rewrite it in my own words.
