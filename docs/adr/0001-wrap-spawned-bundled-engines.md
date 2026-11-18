# Wrap spawned, self-built Engines; freeze strongSwan for IKEv1

Status: accepted · 2026-11-14

tunnelkeeper implements no VPN protocol itself in v1. Each Protocol runs on an existing open-source Engine:
- openvpn2 for OpenVPN;
- openconnect for GlobalProtect and Forti SSL-VPN;
- strongSwan charon for FortiGate IPsec.

The Daemon spawns each Engine as a supervised child process and drives it over its control channel. It never links them in. tunnelkeeper ships its own pinned build of each Engine inside the package, so the user installs one thing. When upstream strongSwan removes IKEv1, the IKEv1 Engine freezes on the last capable release and receives only security backports.

## Considered options

- **Write our own protocol stacks.** This would remove the Engines, but it means months of crypto-protocol work, aimed first at IKEv1, a protocol that is being deprecated. Kept as a post-v1 hedge for IKEv1 only, triggered when backporting to the frozen fork becomes impractical.
- **Link libopenconnect / libcharon.** This gives finer control over login prompts, but it ties the Daemon's language and process to C libraries, pulls GPL code in-process, and lets an Engine crash take down the Daemon.
- **Depend on system or Homebrew Engines.** Less build work, but a distro or Homebrew can switch strongSwan to ≥6.1 defaults at any time, which turns IKEv1 off. That would silently break the FortiGate IKEv1 case the project exists for.

## Consequences

- We maintain a build pipeline for three C Engines on macOS and Linux, and eventually a frozen strongSwan fork.
- Spawned Engines rule out the macOS NetworkExtension path for v1. The macOS Daemon runs as a root process using utun.
- The decision is conditional: a Fortinet-specific XAuth round that charon cannot complete reopens it for FortiGate IPsec.

## Amendment · 2026-11-18

"Engine build pipeline" changed these details. The decision itself stands.
- **No system-binary override.** Only the bundled Engines run, openvpn2 and openconnect included.
- **strongSwan build.** `kernel-libipsec` is dropped, because the KWI probe showed that kernel ESP (`kernel-pfkey`) works. The DNS and route plugins (`osx-attr`, `resolve`, `attr`, `updown`) are left out, because only the Daemon applies routes and DNS. Plugins are compiled into one static charon.
- **One charon for now.** It serves IKEv1 and IKEv2 until an upstream release drops IKEv1.
- **Engines are self-contained.** Each one links only OS libraries dynamically. openconnect uses OpenSSL, not GnuTLS, unless the lab gates fail.
