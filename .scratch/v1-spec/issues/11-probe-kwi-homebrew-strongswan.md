# Probe KWI with Homebrew strongSwan

Labels: wayfinder:task
Type: task
Status: open

## Question

Does stock Homebrew strongSwan 6.1.0 (IKEv1 enabled) on macOS bring up a working Tunnel to the KWI FortiGate, using the swanctl block from the KWI note (aggressive, PSK + XAuth, modp8192, Mode Config, NAT-T)? Record the result: phase 1/2 up, a virtual IP assigned, routes/DNS working, which `local.id` worked, whether DH18 was accepted, and whether any Fortinet-specific XAuth round appeared. HITL: run it by hand with the credentials from the KWI access pack. Keep the credentials out of this repo, use one clean attempt only, and stop on the first auth failure (see "Lab gateways for testing").

If this probe fails on a Fortinet-specific XAuth round, reopen "Build vs. wrap per protocol" for FortiGate IPsec only.
