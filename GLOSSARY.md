# tunnelkeeper

A VPN agent that keeps tunnels to corporate gateways up on macOS and Linux, across several vendor protocols, from one daemon.

## Language

**Agent**:
The whole tunnelkeeper system as installed on one machine: the Daemon plus its Clients.
_Avoid_: app, service

**Daemon**:
The privileged background process that owns every Tunnel and is the single source of truth for their state.
_Avoid_: server, helper, service

**Client**:
Any front end that talks to the Daemon through its API; v1 has the CLI and the GUI, with equal powers.
_Avoid_: frontend, UI

**Profile**:
A named, file-based description of how to reach one Gateway with one Protocol, excluding secrets.
_Avoid_: config, connection, account

**Gateway**:
The remote VPN endpoint a Profile points at (e.g. a FortiGate, a GlobalProtect portal/gateway, an OpenVPN server).
_Avoid_: server, peer, concentrator

**Protocol**:
The wire protocol family a Profile speaks: OpenVPN, GlobalProtect, FortiGate IPsec (IKEv1 or IKEv2), or Forti SSL-VPN.
_Avoid_: vendor, type

**Engine**:
The program that actually speaks a Protocol on the wire, shipped inside the Agent and run under the Daemon's control. Users never install, run or configure an Engine directly.
_Avoid_: backend, driver, plugin, dependency

**Tunnel**:
One live, Daemon-owned connection from a Profile to its Gateway, from connecting through to torn down.
_Avoid_: session, connection, link

**Prompt**:
A request from the Daemon for input that only the user can give (a password, OTP, XAuth answer or SAML login) before a Tunnel can proceed. Any Client may answer it, and the first answer wins.
_Avoid_: dialog, challenge, popup

**FortiGate IPsec**:
FortiClient's IPsec dial-up mode; in v1 the anchor case is IKEv1 Aggressive with PSK + XAuth + Mode Config.
_Avoid_: FortiClient (names the vendor app, not the protocol)

**Forti SSL-VPN**:
FortiGate's PPP-over-TLS protocol, distinct from FortiGate IPsec; removed from FortiOS 7.6.3 tunnel mode.
_Avoid_: FortiClient VPN
