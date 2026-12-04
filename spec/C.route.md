# §C.route — routing and DNS (ticket 14)

Part of SPEC.md §C (index there).
- Effective routes = pushed routes, replaced by Profile `routes` if set, minus `exclude`. Default route among them → Full tunnel, else Split Tunnel. (T12: minus = CIDR subtraction, remainder as covering prefixes; Full/Split decided before subtraction, so Full stays Full.) Admission checks effective routes.
- IPv4-only Full tunnel: `::/0` routed into Tunnel interface (blackhole), journalled; `ipv6_leak = "allow"` disables. Split Tunnels never touch IPv6. (T20: IPv4-only Full = Full + no `::/0` among routes; specific IPv6 routes change nothing. Blackhole = `::/0` minus `exclude` (CIDR subtraction, as IPv4). IPv6 `gateway_addr` (no pin, IPv4 uplinks only v1) → no blackhole + log, else Engine transport enters tun. Applied after routes, held while `reconnecting`, reverted with them.)
- Full-tunnel DNS primary by routing (macOS `OverridePrimary`; resolved per-link `~.` + default-route). Split Tunnels' exact match-domains still win.
- Split DNS: domains = pushed split-DNS ∪ Profile `dns_domains`. Empty → install no DNS + `dns_unused` warning. `dns_servers` replaces pushed servers. (T20: `dns_unused` = Split + DNS servers known + no DNS installed (no match-domains, or Platform `Unsupported`); no servers → no warning. Set with plan → on `up` event; held while `reconnecting`; cleared by revert or new plan.)
- IPsec: after phase 2, every effective route checked against negotiated traffic selectors; any outside → `failed routes_outside_policy` naming them. No silent trim. (T23: selectors = union of remote TS over CHILD_SAs; check against effective routes, not IPv6 blackhole; Daemon warn log names routes + selectors, event = reason only. Pushed DNS for IPsec via strongSwan patch (§C.engine).)
- No detection of Gateways that route nothing; importer/docs suggest `routes` for FortiGate IPsec.
- Routes + DNS stay applied during `reconnecting`; reverted on `failed` and at once on `disconnect`.
- `up` only after routes + DNS applied; pushed routes/DNS conflict-checked during `configuring`.
