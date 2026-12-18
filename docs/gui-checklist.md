# GUI manual checklist

Level L4 (see [development.md](development.md)): run this once per release, by hand, on both desktops below. It covers what the L0 tests cannot see: real windows, the macOS approval flow, the tray, notifications and a real SAML login.

Words with a capital letter (Profile, Gateway, Tunnel, Daemon) are defined in [GLOSSARY.md](../GLOSSARY.md).

## Before you start

- Use the release candidate: the notarized `.dmg` and the `.deb` / AUR packages of the version you are about to publish, not a development build.
- macOS 27, Apple Silicon, on a machine or VM where Tunnelkeeper was never installed or where you removed it with `tunnelkeeper uninstall`.
- Omarchy (Arch Linux, Hyprland, waybar) with the AUR packages `tunnelkeeper-bin` and `tunnelkeeper-gui-bin`.
- Two Profiles you can connect: one that asks for a password (OpenVPN or FortiGate IPsec) and one that signs in with SAML (GlobalProtect or Forti SSL). Use a test account, never your own.
- Run each window check in light mode and in dark mode. A window that looks wrong in either mode fails the item.
- Write down the date, the version, the OS build, and the result of every item. Keep addresses, user names and screenshots of the desktop out of the repository; crop a screenshot to the window before you attach it anywhere.

## macOS 27

### approval + moved bundle

Checks that the app judges the Daemon by whether its socket answers, never by what `SMAppService` reports, and that it guides the user through moving and approving.

- [ ] Open `Tunnelkeeper.app` straight from the mounted `.dmg`. The "Move to Applications" window opens. Choose Move: the app relaunches from `/Applications`, and the copy on the `.dmg` stays where it is.
- [ ] The menu shows "Set Up the Daemon…". Choose it. macOS shows its Login Items notice, and the menu changes to "Open Login Items…".
- [ ] Choose "Open Login Items…" and turn Tunnelkeeper on under "Login Items & Extensions". Within a few seconds, and without restarting the app, the menu lists your Profiles.
- [ ] Copy `Tunnelkeeper.app` from `/Applications` to another folder (for example `~/Desktop`), quit the running app, and open the copy. It offers "Move to Applications…" and does not show the Daemon as broken while the Daemon still answers.
- [ ] Stop the Daemon while its Login Items entry stays on: `sudo launchctl kill SIGTERM system/space.noomz.tunnelkeeper.daemon`. While launchd restarts it, the menu shows "Daemon not reachable", then lists the Profiles again once the socket answers. If the Daemon stays down, the menu offers "Repair", and Repair brings it back.
- [ ] Restart the Mac. After login the Daemon is up and the menu lists the Profiles with no further approval.

### Menu and tray icon

- [ ] Idle: the menubar icon is the helmet outline with the lamp off.
- [ ] Connecting: dim lamp with dots. Up: filled helmet, lamp lit. Waiting for input: badge on the icon.
- [ ] The icon follows the menubar colour in light and dark mode (template image).
- [ ] Each Profile row shows its Tunnel state, and Connect / Disconnect work from the row.
- [ ] "About Tunnelkeeper" sits above "Quit Tunnelkeeper" in every Daemon state. The About window shows the version, the non-affiliation note and the licence line; "Website" opens the project page in the default browser.

### Prompt window

- [ ] Connect the password Profile from the menu. The prompt takes focus. Its title is the Profile name, its subtitle "Password needed to connect" (or the kind the Gateway asks for), and the deadline counts down as "Expires in m:ss".
- [ ] Connect the same Profile from the command line instead (`tunnelkeeper connect <profile>`). The GUI does not steal focus: it shows the badge and a notification, and the badge menu item opens the prompt.
- [ ] After a successful connect, the offer to save credentials appears; accept it. The next connect from the menu brings the Tunnel up without a prompt.
- [ ] The window size fits its content; nothing is cut off, and there is no empty band at the bottom.

### Notifications

- [ ] On first run macOS asks whether Tunnelkeeper may send notifications. Allow.
- [ ] A notification appears for: Tunnel up; Tunnel dropped (disconnect it from the command line); reconnecting (turn Wi-Fi off and on while a Tunnel is up); failed.

### SAML window

Checks the built-in SAML window: a fresh data store for every login, no JavaScript bridge to the app, https only (except the Gateway's final redirect), and only the cookie goes to the Daemon.

- [ ] Connect the SAML Profile. A window titled "Sign in — <Profile>" opens and shows the identity provider's login page.
- [ ] Sign in. The window closes by itself, and the Tunnel comes up.
- [ ] Disconnect and connect again. The identity provider asks for your credentials again: no session, cookie or "remember me" state survived the first window.
- [ ] Inside the window, follow a plain `http://` link (or ask the identity provider page to open one). It is refused; the window does not load it.
- [ ] A link that opens a popup does not open a new window.
- [ ] Right-click the page: there is no "Inspect Element".
- [ ] Close the window before you finish signing in. Nothing is sent to the Daemon, and the Tunnel does not come up.
- [ ] In `/Library/Logs/tunnelkeeper/launchd.log`, the cookie and the user name appear only as a length, never as their value.

### Local windows load together

Checks that every local window (prompt, Forget, Move, result, About, status, Settings) loads its own page, whatever other windows are open and whatever was opened or closed before. Run it on macOS and on Linux, in one GUI process (quit and start the app first).

- [ ] Open About, then Settings beside it. Both show their page; neither stays blank or shows "The URL can't be shown".
- [ ] Close both, then open each again. Each loads.
- [ ] Connect a Profile from the menu: the status window opens; when it asks for a password, the prompt window opens beside it. Both load.
- [ ] Start a SAML Profile from the command line (`tunnelkeeper connect <profile>`) and open its SAML window from the menu, before any other window. Then open About and Settings beside it. All three load.
- [ ] Close every window, open About and Settings again, then the SAML window again. All load.

### Forget saved credentials

- [ ] "Forget saved credentials…" in the Profile's menu opens a confirm window with a red Forget button. Forget, then check that Keychain Access no longer lists `space.noomz.tunnelkeeper.<profile>`.
- [ ] The next connect asks for the password again.

### Command-line tool

- [ ] "Install Command-Line Tool…" asks for an administrator password once, then `tunnelkeeper status` works in a new terminal.
- [ ] Choose it again: it reports that the tool is already installed.

### Start at login

- [ ] "Start at login" is on after the first run. Log out and in: the menubar icon comes back.
- [ ] Turn it off, log out and in: the app does not start. Turn it on again.

## Omarchy (Arch Linux, Hyprland)

- [ ] After `sudo systemctl enable --now tunnelkeeper`, adding your user to the `tunnelkeeper` group and logging in again, the tray icon appears in waybar.
- [ ] The tray icon changes for idle, connecting, up and waiting for input (grey, amber, green, grey with a red badge).
- [ ] The tray menu lists the Profiles; Connect and Disconnect work from it.
- [ ] Prompt window: the same checks as on macOS. The window follows the desktop theme and is fully readable in dark mode.
- [ ] Opening a second window (for example "About Tunnelkeeper" after a prompt) loads its page; no window stays blank.
- [ ] Notifications appear for up, dropped, reconnecting and failed.
- [ ] SAML window: the same checks as on macOS. The Daemon log (`journalctl -u tunnelkeeper`) shows the cookie and the user name only as a length.
- [ ] "Website" in the About window opens the default browser. Without `xdg-utils` installed, the window shows the address as text instead.
- [ ] "Forget saved credentials…" removes the items (`secret-tool search service space.noomz.tunnelkeeper.<profile>` finds nothing).
- [ ] "Start at login" off writes `~/.config/autostart/tunnelkeeper-gui.desktop` with `Hidden=true`; on removes it. Log out and in to check each.
