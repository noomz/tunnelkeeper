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

For a release, follow the standard L4 checklist through Logs, then go to [After the run](#after-the-run). For the separately authorized, one-time T70 run, start at [the standalone checklist](#refgw-standalone-acceptance). The rules above apply to both.

## Before the window

- [ ] The release candidate `.dmg` (notarized, built from the release tag) is ready.
- [ ] A macOS 27 machine on Apple Silicon, on a network from which the Gateway is reachable.
- [ ] The REFGW Profile is on that machine, outside the repository: the FortiClient config you got from the administrator, ready for `tunnelkeeper profile import`.
- [ ] `spec/B.md` has no open row that names this Gateway. An open one is a known failure: fix it first.
- [ ] Write down the network state before the Tunnel: `netstat -rn -f inet > before-routes.txt` and `scutil --dns > before-dns.txt`.

## Standard L4 run

### Install

- [ ] Install the `.dmg`, open the app from `/Applications`, and approve the Daemon under "Login Items & Extensions". The menu lists Profiles (or "No Profiles").
- [ ] `tunnelkeeper profile import <file> --name refgw` succeeds, and `tunnelkeeper profile show refgw` shows IKE version 1, aggressive mode and `psk+xauth`, and the proposals FortiClient had.

### Connect

- [ ] Connect `refgw` from the menu. Answer the PSK and XAuth prompts with the test account. The Tunnel reaches `up`.
- [ ] `tunnelkeeper status` shows the Tunnel `up` with no warning in DETAIL.

### Bundled charon

- [ ] `pgrep -lf charon` lists exactly one process, `/var/run/tunnelkeeper/engines/charon.<n>.<n>` (the Daemon's copy of the bundled Helper; the numbers change with each Daemon and each start).
- [ ] The copy and the bundled Helper are the same file: `sudo shasum -a 256 "$(pgrep -lf /var/run/tunnelkeeper/engines/charon | awk '{print $2}')" /Applications/Tunnelkeeper.app/Contents/Helpers/charon` prints one hash twice.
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

- [ ] `/Library/Logs/tunnelkeeper/launchd.log` has no PSK, password or user name in clear text: search it for each value you typed.

## REFGW standalone acceptance

**T70 only.** Get explicit operator approval before starting. These extra checks do not apply to recurring L4. Consider a separately authorized rerun after changes to IPsec or the connection lifecycle.

Use the same signed candidate, administrator-approved Profile, test user, private TCP endpoint and network across cases. Run one session at a time. Stop immediately on login failure. Never quit an app, reboot or interrupt an existing Tunnel on the operator's machine without explicit permission.

### Clean control

- [ ] Use macOS 27 on a physical Apple Silicon Mac or a fresh bridged guest. Confirm that FortiClient was never installed or provisioned and that no vendor helpers or restored vendor state exist. Reject NAT guests and any alternate VPN path, including one through the host.
- [ ] Install and approve the candidate as in [Install](#install). Use an administrator-supplied file or an approved Tunnelkeeper Profile named `refgw`. Check the Profile settings without accessing another client's secret store.
- [ ] With no Tunnel, save the [routes and DNS baseline](#before-the-window) locally. Run `nc -vz <private-ip> <port>` against the approved service. If it connects, the control is invalid. Stop. Repeat this baseline after reboot.

### Checks for each clean session

- [ ] Check `tunnelkeeper status`, [bundled charon](#bundled-charon), the Mode Config address, Tunnel routes and Gateway host route. Use `route -n get <private-ip>` to confirm the selected interface is the Tunnel's `utun`.
- [ ] Run `/usr/sbin/netstat -s -p ipsec` before and after a fresh `nc -vz <private-ip> <port>` connection. Require TCP success and increases in both inbound and outbound packets processed successfully. These host-wide counters corroborate traffic but cannot identify the Tunnel. Neither `up`, a cached response nor an existing socket proves connectivity.
- [ ] If internal DNS is configured, check the expected scoped resolver with `scutil --dns`, verify the name resolves to the expected address and open a fresh connection with `nc -vz <internal-name> <port>`. If no DNS is expected, verify DNS is unchanged and record why the name check does not apply.
- [ ] After every disconnect, repeat [Disconnect](#disconnect) checks against this boot's baseline. Confirm charon exits, Tunnel routes and DNS disappear and the private TCP service is unreachable again.

### Required clean sessions

1. **Cold connect.** Connect from the menu. After the Gateway accepts the answers, save reusable fields in the macOS login Keychain through Tunnelkeeper. Run the session checks, disconnect and verify cleanup.
2. **CLI reconnect.** Run `tunnelkeeper connect refgw`. Answer one-time challenges only. Run the session checks, disconnect and verify cleanup.
3. **After reboot.** Reboot the isolated Mac or guest. Repeat the disconnected baseline, then connect from the menu. Answer one-time challenges only. Run the session checks, disconnect and verify cleanup. Check [Logs](#logs).

Retyping any saved field fails either reconnect. Stop on failure and record the first failing stage. T70 passes only with evidence for the valid clean control and all three clean sessions, including cleanup. Missing evidence blocks acceptance.

### Optional coexistence diagnostic

Use a separate authorized Mac with FortiClient installed. This comparison cannot prove standalone operation or block T70 or a release.

- [ ] With both VPNs disconnected, check the same private TCP service. If reachable, record an invalid control and stop this case. If another daemon owns the IKE ports, record the conflict and stop this case. Do not stop vendor services.
- [ ] With FortiClient idle, verify Tunnelkeeper traffic. Quit only the FortiClient GUI. Note remaining helpers, Tunnel status and fresh TCP results by IP and, when expected, DNS name. Disconnect, reconnect with FortiClient closed and repeat. Disconnect and check cleanup. Record the outcome or why you skipped this case.

## After the run

- [ ] `tunnelkeeper forget refgw` removes the saved credentials if the test machine is shared.
- [ ] Tell the administrator the run has ended.
- [ ] Append one dated block per run to [the REFGW evidence record](evidence/refgw-standalone.md). Use the template below. Never overwrite earlier runs. In release notes, link to the standard L4 run's block instead of copying results.
- [ ] A failed standard L4 check blocks the release. For T70, run `bash ci/invariant_xref.sh` as well. It checks coverage, not live acceptance. Record confirmed bugs in `spec/B.md` before changing code.

### Blank evidence template

Copy this block into the record. Choose one run type and add one row per section or case, including cleanup. Use a unique heading for each run. Omit site details, secrets, raw output and machine identifiers.

```markdown
## YYYY-MM-DD | standard L4 or standalone | run N

| Date | Tunnelkeeper build | macOS version and build | Case and condition | Result | First failing stage or reason skipped |
|---|---|---|---|---|---|
| | | | | | |
```
