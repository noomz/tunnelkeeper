# Usage notes

Words with a capital letter (Profile, Gateway, Tunnel, Daemon) are defined in [GLOSSARY.md](../GLOSSARY.md).

## FortiGate IPsec: set `routes`

Many FortiGate IPsec setups push no routes to the client. The Tunnel then comes up, but no traffic goes through it. Tunnelkeeper cannot detect this.

If that happens, list the networks behind the Gateway in the Profile:

```sh
tunnelkeeper profile edit office
```

```toml
version = 1
protocol = "ipsec"
gateway = "vpn.example.com"
routes = ["10.20.0.0/16", "192.168.50.0/24"]

[ipsec]
ike = "v1"
mode = "aggressive"
auth = "psk+xauth"
ike_proposals = ["aes256-sha256-modp2048"]
esp_proposals = ["aes256-sha256-modp2048"]
```

Rules:

- `routes` replaces any routes the Gateway pushes. `exclude` removes networks from the result.
- Every route must be inside what the Gateway agreed to carry. If one is not, the Tunnel fails with `routes_outside_policy`; tunnelkeeper does not drop the route silently. Ask the Gateway's administrator which networks the policy allows.
- When you import a FortiClient config that has no networks, the importer prints the same hint.

## Remove saved credentials

When a Tunnel comes up, tunnelkeeper offers to save what you typed in your keychain: the login keychain on macOS, the Secret Service (GNOME Keyring, KWallet, KeePassXC) on Linux. One-time codes are never saved.

To remove everything saved for one Profile:

```sh
tunnelkeeper forget office
```

The tray app has the same action: "Forget saved credentials…" in the Profile's menu.

Nothing removes these items automatically. They stay when you delete the Profile and when you uninstall tunnelkeeper. To remove them by hand, look for the service name `space.noomz.tunnelkeeper.<profile>`:

- macOS: open Keychain Access and search for `space.noomz.tunnelkeeper`.
- Linux: `secret-tool clear service space.noomz.tunnelkeeper.office`

## Tray icon on Debian GNOME

The tray app uses the AppIndicator (StatusNotifierItem) interface. Stock GNOME on Debian 13 does not show such icons until you add an extension:

```sh
sudo apt install gnome-shell-extension-appindicator
```

Log out and in again, then:

```sh
gnome-extensions enable ubuntu-appindicators@ubuntu.com
```

Ubuntu ships this extension turned on. KDE Plasma shows the icon without it.

The command-line tool does everything the tray app does, so the tray is optional.

## The Daemon cannot be reached

- Linux: your user must be in the `tunnelkeeper` group (`sudo usermod -aG tunnelkeeper "$USER"`, then log out and in), and the service must run (`systemctl status tunnelkeeper`).
- macOS: open Tunnelkeeper.app once. If the menu says the Daemon waits for approval, turn it on in System Settings → General → Login Items & Extensions.

## Updates

- macOS: the app checks for updates by itself unless you turn that off in Settings, under Updates, and it installs an update only after you approve it. Connected Tunnels go down while the update installs and connect again after it.
- macOS, versions 0.1.0 and 0.1.1: these have no updater in the app. Upgrade them once with Homebrew, naming the cask: `brew upgrade --cask tunnelkeeper`. A plain `brew upgrade` skips Tunnelkeeper, because the cask marks the app as one that updates itself. After this one upgrade, updates come through the app.
- Linux: update with your package manager (`sudo apt update && sudo apt upgrade`, or your AUR helper). The tray app can tell you when a new version is out: turn on "Tell me when a new version is out" in Settings.
