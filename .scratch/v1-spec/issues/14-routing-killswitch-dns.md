# Routing, kill-switch and DNS-leak semantics

Labels: wayfinder:grilling
Type: grilling
Status: open
Assignee: noomz

## Question

What does v1 promise about traffic that should not leave outside a Tunnel?

- **Kill-switch.** When a full Tunnel (0.0.0.0/0) drops or reconnects, does the Daemon block non-Tunnel traffic? Is it off, opt-in per Profile, or on by default? If it exists, how is it built (PF anchor on macOS, nftables table on Linux) and how is it undone by the state journal ("Daemon architecture and privilege model")?
- **DNS leaks.** For a full Tunnel, are the Tunnel's resolvers exclusive, or may the system resolvers still answer? For split Tunnels, which domains go where when the Gateway pushes no split-DNS domains?
- **Gateways that route nothing.** KWI pushes no split networks yet routes no internet traffic, so a 0.0.0.0/0 Tunnel leaves the machine offline except for KWI ("Probe KWI with Homebrew strongSwan"). Does the Profile override the pushed routes (user-given split networks), does the Daemon detect it, or neither?
- **Pre-login and always-on.** Both are ruled out for v1, because they need a Daemon-owned secret store ("Credential storage and secret flows"). Confirm that "always-on" is also out as an auto-reconnect-at-boot mode, or name what remains of it.

Already fixed, not reopened here ("Daemon ↔ Client API"): a full tunnel may run alongside split Tunnels, split routes win by longest prefix and match-domain, and the Daemon pins host routes to each Gateway. The answer sets which routing and DNS fields a Profile needs ("Profile format and import").
