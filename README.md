# tunnelkeeper

Tunnelkeeper is an open-source VPN agent for macOS and Linux. One privileged Daemon owns every Tunnel. A command-line tool and a tray/menubar app are equal Clients of that Daemon. You install only tunnelkeeper: the programs that speak each VPN protocol (the Engines) ship inside it.

**Status: early.** The apt repository has version 0.1.3. Homebrew install works again from version 0.1.4; the AUR packages are not published yet.

## Protocols

| Protocol | State |
|---|---|
| OpenVPN (community server, Access Server) | Tested in CI against OpenVPN servers. |
| FortiGate IPsec, IKEv1 Aggressive + PSK + XAuth | Tested in CI against an open-source IKEv1 responder. |
| FortiGate IPsec, IKEv2 (PSK + EAP) | **FortiGate IKEv2: unverified** |
| GlobalProtect | **GP: tunnel unverified** |
| Forti SSL-VPN | **Forti SSL: tunnel unverified** |

What the labels mean:

- **FortiGate IKEv2: unverified** — tested against a strongSwan responder only, never against a real FortiGate.
- **GP: tunnel unverified** and **Forti SSL: tunnel unverified** — login and the Gateway certificate check are tested against stand-in servers. The data tunnel that follows login has never been tested against a real Gateway.

A label goes away after the first report of a working Tunnel against a real Gateway. If one of these works for you, or does not, please open an issue and name the Gateway software version. Do not include addresses or credentials.

## Platforms

- macOS 26 or later, Apple Silicon.
- Ubuntu 24.04, Debian 13, Arch Linux; x86_64 and aarch64.

## Install

### macOS

These commands work from version 0.1.4, the next release.

```sh
brew tap noomz/tunnelkeeper https://github.com/noomz/tunnelkeeper
brew trust noomz/tunnelkeeper
brew install --cask tunnelkeeper
```

Open Tunnelkeeper.app once after you install it. It registers the Daemon. The first time, approve it in System Settings → General → Login Items & Extensions.

### Ubuntu and Debian

```sh
curl -fsSL https://noomz.github.io/tunnelkeeper/apt/tunnelkeeper-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/tunnelkeeper-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/tunnelkeeper-archive-keyring.gpg] https://noomz.github.io/tunnelkeeper/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/tunnelkeeper.list
sudo apt update
sudo apt install tunnelkeeper tunnelkeeper-gui
sudo usermod -aG tunnelkeeper "$USER"
```

Log out and in again, so that your session is in the `tunnelkeeper` group. The package `tunnelkeeper` holds the Daemon, the command-line tool and the Engines. `tunnelkeeper-gui` is the tray app and is optional.

The repository is signed with this key (also in [`packaging/linux/tunnelkeeper-archive-keyring.asc`](packaging/linux/tunnelkeeper-archive-keyring.asc)):

```
49C1 A48F 3CB9 5A61 7692  4A90 5B0D DB88 89B0 1E26
```

On Debian with GNOME the tray icon needs one more step: see [docs/usage.md](docs/usage.md#tray-icon-on-debian-gnome).

### Arch Linux

Not published yet: once they are, install `tunnelkeeper-bin` from the AUR, and `tunnelkeeper-gui-bin` for the tray app. The package does not start the Daemon:

```sh
sudo systemctl enable --now tunnelkeeper
sudo usermod -aG tunnelkeeper "$USER"
```

Then log out and in again.

## First Tunnel

A Profile describes how to reach one Gateway. It holds no username and no secret; those go into your own keychain.

Import a config you already have (`.ovpn`, FortiClient `vpn.plist`, or a FortiClient XML export):

```sh
tunnelkeeper profile import office.ovpn --name office
```

Or add a GlobalProtect portal:

```sh
tunnelkeeper profile add work --protocol globalprotect --portal vpn.example.com
```

Then:

```sh
tunnelkeeper connect office
tunnelkeeper status
tunnelkeeper disconnect <tunnel-id>
```

`tunnelkeeper status` shows the id of each Tunnel. The tray app does the same from its menu.

More in [docs/usage.md](docs/usage.md): FortiGate IPsec routes, removing saved credentials, the tray on Debian GNOME.

## Build from source

See [docs/development.md](docs/development.md).

## Not affiliated

Tunnelkeeper is an independent project. It is not affiliated with, endorsed by, or sponsored by Fortinet, Palo Alto Networks, or OpenVPN Inc. FortiGate, FortiClient, GlobalProtect and OpenVPN are trademarks of their owners. The names are used here only to say which Gateways tunnelkeeper talks to.

## Licence

Tunnelkeeper's own code is licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

The bundled Engines keep their own licences: OpenVPN (GPL-2.0 with an OpenSSL exception), strongSwan (GPL-2.0-or-later) and OpenConnect (LGPL-2.1). Each release ships their sources and a `THIRD-PARTY-LICENSES` file.

Contributions need a `Signed-off-by` line (`git commit -s`); there is no CLA.
