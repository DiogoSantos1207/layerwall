# Next

**v0.3: stateless rules.** Start with the concept: how a firewall rule matches a packet, and in what order rules are checked.

Pieces in v0.3:
- `Verdict` enum: `Accept` / `Drop`.
- Load `layerwall.toml` (serde + toml): rules, allowlist, default verdict.
- `check(&Packet, &Config) -> Verdict`: match on IP/CIDR (`ipnet`), port, protocol.
- Origin lockdown: ports 80/443 only from Cloudflare IP ranges.
- Unit tests for every rule type, reusing `tests/fixtures`.

Decisions to make first: rule order (first match wins?), default verdict, what happens to parse errors and fragments.

Also: start `LEARNED.md` with what I learned in v0.2.
