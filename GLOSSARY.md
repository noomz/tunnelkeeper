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
A named, file-based description of how to reach one Gateway with one Protocol. It is shared by every user of the Agent and holds nothing per-user: no secrets and no username.
_Avoid_: config, connection, account

**Import**:
Turning a foreign config (an `.ovpn` file, a FortiClient export) into a Profile. Any secrets and the username in it move into the importing user's own keychain, never into the Profile.
_Avoid_: convert, migrate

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

**Full tunnel**:
A Tunnel whose effective routes include the default route, so all traffic not claimed by a more specific route goes through it. At most one runs at a time.
_Avoid_: full VPN, default-route VPN

**Split Tunnel**:
A Tunnel whose effective routes cover only specific networks; everything else keeps using the normal network.
_Avoid_: partial tunnel

**Effective routes**:
The networks a Tunnel actually carries: the routes the Gateway pushed, replaced by the Profile's own list if it has one, minus the Profile's exclusions. Whether a Tunnel is full or split follows from them, never from a separate setting.
_Avoid_: pushed routes (only the Gateway's part), split networks

**Prompt**:
A request from the Daemon for input that only the user can give (a password, OTP, XAuth answer or SAML login) before a Tunnel can proceed. Any Client may answer it, and the first answer wins.
_Avoid_: dialog, challenge, popup

**FortiGate IPsec**:
FortiClient's IPsec dial-up mode; in v1 the anchor case is IKEv1 Aggressive with PSK + XAuth + Mode Config.
_Avoid_: FortiClient (names the vendor app, not the protocol)

**Forti SSL-VPN**:
FortiGate's PPP-over-TLS protocol, distinct from FortiGate IPsec; removed from FortiOS 7.6.3 tunnel mode.
_Avoid_: FortiClient VPN
