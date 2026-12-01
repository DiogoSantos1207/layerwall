# Next

**v0.2 — hand-written IPv4 parser.**

Goal: `parse(&[u8]) -> Result<Packet, ParseError>` in `src/parser.rs`.
Input bytes come from `input::hex::readhex` (v0.1) and later from `.pcap` / NFQUEUE. The parser must not know the source.

Before coding, read:
- RFC 791 §3.1 (IPv4 header fields and layout).
- Rust Book ch. 6 (enums + `match`) and ch. 9 (`Result`, `?`).

Scope for v0.2:
- Parse an IPv4 header into a `Packet` struct: version, IHL, total length, TTL, protocol, src/dst addresses.
- Then parse the inner TCP or UDP header based on the protocol field.
- Return a `ParseError` enum for: too short, bad version, bad IHL, truncated payload.
- Unit tests in `tests/fixtures/` using real captured packets (hex) + a few malformed ones.

Out of scope here: IP options, fragmentation, IPv6, checksums.
