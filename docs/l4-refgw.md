# L4: acceptance run against REFGW

Level L4 (see [development.md](development.md)): one clean run by hand against a FortiGate you may test (called REFGW here), before each release that needs it. It is the only test against a real FortiGate for IKEv1 Aggressive mode with PSK, XAuth and Mode Config.

When it is needed (from the release gates in `spec/C.test.md`): every normal release, and every release that changes charon, including a backport. A CVE release needs it only when charon changed.

Do the [GUI manual checklist](gui-checklist.md) in the same release; it is also part of L4.

## Rules

- **Bundled charon only.** The run counts only when the Tunnel runs on the charon inside the release bundle. A Homebrew or system strongSwan on the same Mac must not be running.
- **Dedicated test user.** Use the account the Gateway's administrator made for this test. Never use a personal account.
- **Agreed window.** Agree the date and time with the Gateway's administrator before you start, and stay inside it.
- **No failed-credential tests.** Do not type a wrong password, PSK or user name on purpose. A failed login can lock the account. If a login fails by accident, stop and talk to the administrator before you try again.
- **Nothing private in the repository.** The Profile, its address, the user name and the logs stay on the test machine. Record results without them.

## Before the window

- [ ] The release candidate `.dmg` (notarized, built from the release tag) is ready.
- [ ] A macOS 27 machine on Apple Silicon, on a network from which the Gateway is reachable.
- [ ] The REFGW Profile is on that machine, outside the repository: the FortiClient config you got from the administrator, ready for `tunnelkeeper profile import`.
- [ ] `spec/B.md` has no open row that names this Gateway. An open one is a known failure: fix it first.
- [ ] Write down the network state before the Tunnel: `netstat -rn -f inet > before-routes.txt` and `scutil --dns > before-dns.txt`.

## Run

### Install

- [ ] Install the `.dmg`, open the app from `/Applications`, and approve the Daemon under "Login Items & Extensions". The menu lists Profiles (or "No Profiles").
- [ ] `tunnelkeeper profile import <file> --name refgw` succeeds, and `tunnelkeeper profile show refgw` shows IKE version 1, aggressive mode and `psk+xauth`, and the proposals FortiClient had.

### Connect

- [ ] Connect `refgw` from the menu. Answer the PSK and XAuth prompts with the test account. The Tunnel reaches `up`.
- [ ] `tunnelkeeper status` shows the Tunnel `up` with no warning in DETAIL.

### Bundled charon

- [ ] `pgrep -lf charon` lists exactly one process, `/var/run/tunnelkeeper/engines/charon` (the Daemon's copy of the bundled Helper).
- [ ] The copy and the bundled Helper are the same file: `sudo shasum -a 256 /var/run/tunnelkeeper/engines/charon /Applications/Tunnelkeeper.app/Contents/Helpers/charon` prints one hash twice.
- [ ] `codesign -dv /Applications/Tunnelkeeper.app/Contents/Helpers/charon` shows identifier `space.noomz.tunnelkeeper.engine.charon` and the same team as the app.

### Traffic

- [ ] The Tunnel's `utun` interface has the address from Mode Config (`ifconfig`).
- [ ] `netstat -rn -f inet` shows the Profile's routes (or the pushed ones) through that `utun`, and a host route to the Gateway through the physical interface.
- [ ] `scutil --dns` shows the Gateway's DNS servers for the Tunnel (or no change, when the Gateway pushes none).
- [ ] A host behind the Gateway that the administrator named answers: ping it, and open one TCP connection to it (for example with `nc -vz <host> <port>`).
- [ ] A name inside the Gateway's domain resolves through the Tunnel (when the Gateway pushes DNS).

### Saved credentials

- [ ] After the first `up`, accept the offer to save credentials.
- [ ] Disconnect from the menu and connect again: the Tunnel comes up with no prompt.

### Disconnect

- [ ] `tunnelkeeper disconnect <tunnel-id>` removes the Tunnel. `pgrep charon` finds nothing a few seconds later.
- [ ] Routes and DNS are back as before: `netstat -rn -f inet | diff before-routes.txt -` and `scutil --dns | diff before-dns.txt -` show no Tunnel entries (a changed lease or interface counter is fine).

### Logs

- [ ] `/Library/Logs/tunnelkeeper/daemon.log` has no PSK, password or user name in clear text: search it for each value you typed.

## After the run

- [ ] `tunnelkeeper forget refgw` removes the saved credentials if the test machine is shared.
- [ ] Tell the administrator the run has ended.
- [ ] Record the result in the release notes: date, tunnelkeeper version, macOS build, pass or fail per section. No address, user name, serial number or log line.
- [ ] A failure blocks the release. Record it as a bug in the spec (`spec/B.md`), with the log lines redacted, before you change any code.
