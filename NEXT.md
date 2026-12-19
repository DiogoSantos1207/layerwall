# Next

**v0.2: join the parsers.** If `protocol` is 6, pass `&bytes[ihl * 4 .. total_length]` to `parse_tcp_header`.

Left in v0.2 after that:
- UDP header (protocol 17).
- `Packet` struct and `parse(&[u8]) -> Result<Packet, ParseError>`.
- `ParseError` enum instead of `String`: too short, bad version, bad IHL, truncated, fragmented.
- Real captured packets in `tests/fixtures/*.hex`.

Out of scope here: IP options, fragmentation, IPv6, checksums.
