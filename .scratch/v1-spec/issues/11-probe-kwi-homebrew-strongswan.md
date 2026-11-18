# Probe KWI with Homebrew strongSwan

Labels: wayfinder:task
Type: task
Status: resolved
Assignee: noomz

## Question

Does stock Homebrew strongSwan 6.1.0 (IKEv1 enabled) on macOS bring up a working Tunnel to the KWI FortiGate, using the swanctl block from the KWI note (aggressive, PSK + XAuth, modp8192, Mode Config, NAT-T)? Record the result: phase 1/2 up, a virtual IP assigned, routes/DNS working, which `local.id` worked, whether DH18 was accepted, and whether any Fortinet-specific XAuth round appeared. HITL: run it by hand with the credentials from the KWI access pack. Keep the credentials out of this repo, use one clean attempt only, and stop on the first auth failure (see "Lab gateways for testing").

If this probe fails on a Fortinet-specific XAuth round, reopen "Build vs. wrap per protocol" for FortiGate IPsec only.

## Runbook (prepared 2026-11-16, HITL: run by hand)

Done AFK: `brew install strongswan` (6.1.0_1). Its build includes `--enable-ikev1`, `kernel-pfkey` (kernel ESP), `kernel-pfroute`, `osx-attr` (DNS), `unity` and `xauth-generic`. It has no `kernel-libipsec`, so if macOS 26 refuses the ESP SAs, this probe shows it.

**Substitution:** this probe uses `charon-cmd` (same build), not `swanctl`. The swanctl block in the KWI note is the parameter spec. Why: `charon-cmd` asks for the PSK and XAuth password at the terminal, so no secrets file is written. It hardcodes `keyingtries = 1`, so one run is exactly one attempt. It requests a virtual IP through Mode Config and proposes `0.0.0.0/0` (full tunnel). DPD is 30 s. It does not set the phase 1/2 lifetimes (IKE rekey is 10 h), so this probe does not test lifetime strictness.

The FortiClient guide in the access pack sets no Local ID, so FortiClient sends its default ID, which is its own IP address. This runbook sends the local IPv4 address as `--identity`. It also accepts any gateway ID (`--remote-identity %any`), so a gateway-ID mismatch cannot use up the attempt. The PSK still authenticates the gateway.

### 1. Pre-flight

1. [ ] Quit FortiClient (menu bar → Shutdown FortiClient) and Sophos Connect. Sophos runs its own `charon`, which holds the IKE ports.
2. [ ] Run `sudo lsof -nP -iUDP:500 -iUDP:4500`. It must print nothing.
3. [ ] Know the risk: this is a full tunnel. If the gateway does not route internet traffic, other sessions (including Claude Code) lose network until step 4.
4. [ ] Record the baseline:
   ```sh
   mkdir -p ~/Library/Logs/tunnelkeeper-probe && cd ~/Library/Logs/tunnelkeeper-probe
   netstat -rn -f inet > routes-before.txt; scutil --dns > dns-before.txt; ifconfig -l > ifs-before.txt
   ipconfig getifaddr en0   # local IP for --identity; use your active interface if not en0
   ```

### 2. The one attempt

Keep the PSK and the XAuth username/password from `~/Projects/DigiHelix/KWI/docs/local/access/` ready. Do not paste them anywhere else. Keep `--debug` at 2. Level 3 and above can log decrypted payloads, including the XAuth password.

```sh
cd ~/Library/Logs/tunnelkeeper-probe
sudo /opt/homebrew/bin/charon-cmd \
  --host 61.91.15.242 \
  --profile ikev1-xauth-psk-am \
  --identity "$(ipconfig getifaddr en0)" \
  --remote-identity %any \
  --xauth-username '<XAuth user from the access pack>' \
  --ike-proposal aes256-aes128-sha256-modp8192 \
  --esp-proposal aes256-aes128-sha256-modp8192 \
  --debug 2 2>&1 | tee charon-cmd.log
```

Answer the `Preshared Key:` prompt and then the XAuth password prompt.

**Stop rules:**
- Auth failure (`XAuth authentication ... failed`, `AUTHENTICATION_FAILED`, `INVALID_ID_INFORMATION` after the password): stop. Do not run it again.
- Failure before auth (no response, `NO_PROPOSAL_CHOSEN`, `no shared key found`): stop and report it. A second attempt needs a fresh decision on this ticket.
- **A second XAuth prompt** (OTP, `XAUTH_PASSCODE`, `XAUTH_NEXT_PIN`, `XAUTH_MESSAGE` text): write down its exact text. Answer it only if you have the OTP it asks for. Otherwise press Ctrl-C.

### 3. While it is up (second terminal)

```sh
cd ~/Library/Logs/tunnelkeeper-probe
ifconfig > ifconfig-during.txt; netstat -rn -f inet > routes-during.txt; scutil --dns > dns-during.txt
ping -c3 <an internal KWI host IP>
dscacheutil -q host -a name <an internal KWI host name>
curl -s https://ifconfig.me; echo    # egress IP: through the tunnel or not
```

### 4. Teardown

Press Ctrl-C in the `charon-cmd` terminal. Then check that nothing is left behind:

```sh
cd ~/Library/Logs/tunnelkeeper-probe
netstat -rn -f inet | diff routes-before.txt -; scutil --dns | diff dns-before.txt -; ifconfig -l | diff ifs-before.txt -
```

Restart FortiClient and Sophos Connect if you need them.

### 5. Report back (becomes the resolution)

- Phase 1 (aggressive) up? Was DH18/`modp8192` accepted? Which cipher was chosen?
- XAuth: a single round, or extra Fortinet rounds (exact text)?
- Phase 2 up? ESP SAs installed in the kernel (`kernel-pfkey`), or an error such as `unable to add SAD entry`?
- The virtual IP, and the utun/tun interface it landed on.
- Routes: was a host route pinned to 61.91.15.242? Was the default route captured? Was a split route pushed by Unity?
- DNS: did `osx-attr` install the KWI DNS servers? Did internal names resolve?
- Did teardown leave anything behind (routes, DNS, interfaces)?
- The `--identity` that worked.
- Log: `~/Library/Logs/tunnelkeeper-probe/charon-cmd.log`. It stays outside this repo. Grep it for the username before you quote any part of it.

## Answer

Resolved on 2026-11-18 (HITL, run by the maintainer, guided). **Yes: stock Homebrew strongSwan 6.1.0_1 brings up a working Tunnel to the KWI FortiGate on macOS 27.2.1** (Apple Silicon, not the macOS 26 in the question), using `kernel-pfkey` (kernel ESP). No auth failure happened, so the stop rule never fired. "Build vs. wrap per protocol" stays closed: there is no Fortinet-specific XAuth round.

**Attempts.** Five `charon-cmd` runs; the maintainer approved each retry. No password was ever rejected.
1. Phase 1 stalled. `charon-cmd` uses random local ports by default. After a long wait at the hidden PSK prompt, it sent Aggressive Mode message 3 from a different source port than message 1. The gateway ignored it and kept retransmitting. **Fix:** pin `charon-cmd.port = 500` and `port_nat_t = 4500` (STRONGSWAN_CONF override).
2. Phase 1, XAuth and Mode Config succeeded. Quick Mode got `NO_PROPOSAL_CHOSEN` for `aes256-aes128-sha256-modp8192`, although it contains the gateway's AES128/SHA256/DH18.
3. and 4. With exactly `aes128-sha256-modp8192`, the CHILD_SA was established. The SA showed 0 bytes in: only internet traffic was sent, and KWI does not answer it.
5. Same as 3, plus a packet capture and probes to KWI's DNS by IP: **traffic flows**.

**Findings (the questions asked)**
- **Phase 1:** Aggressive Mode is up. **DH18 (MODP_8192) is accepted.** The gateway chose AES_CBC_256 / HMAC_SHA2_256 / PRF_HMAC_SHA2_256. NAT-T (RFC 3947), DPD, XAuth and fragmentation vendor IDs were received. The client is behind NAT, so everything ran over UDP 4500.
- **`local.id`:** the local IPv4 address (the FortiClient default) works. The gateway ID was accepted with `%any`.
- **XAuth:** **a single round** (`X_TYPE`, `X_USER`, `X_PASSWORD`, then `X_STATUS` OK). There were no OTP or `XAUTH_MESSAGE` rounds. `charon-cmd` labels the XAuth prompt "EAP password".
- **Mode Config:** virtual IP `10.200.25.2`; DNS `10.200.6.11` and `10.200.6.12` (installed by `osx-attr`, removed at teardown). **No Unity split networks** were pushed.
- **Phase 2:** **only an exact proposal is accepted**: `aes128-sha256-modp8192` (PFS DH18). That matches the first of FortiClient's gateway-pushed Phase2Proposals (`AES128|SHA256,AES256|SHA1`, PFS 18, lifetime 43200 s). The mixed proposal was refused. TS `10.200.25.2/32 === 0.0.0.0/0` was accepted.
- **Kernel ESP on macOS:** works. SAD entries and policies were installed through PF_KEY. `net.inet.ipsec.esp_port` was already 4500. The capture shows UDP-encapsulated ESP in both directions, and the SA counted inbound bytes (684 in during the probe). This closes the "unconfirmed kernel ESP on macOS 26" risk from "IKEv1 Aggressive+XAuth on macOS" for macOS 27. macOS 26 itself was not tested.
- **Routes:** a host route pinned to 61.91.15.242 via the physical gateway; the default route was captured on `utun12` (strongSwan's VIP TUN device).
- **Traffic:** `ping 10.200.6.11` 5/5. DNS over UDP and TCP to `10.200.6.11` answered. **Internet traffic sent into the full tunnel gets no reply**, so KWI does not route internet egress for this tunnel. With a 0.0.0.0/0 policy, the machine is effectively offline except for KWI networks.
- **DNS:** works by IP through the tunnel. Resolving an internal host name was not tested (none was at hand). The Mac's Wi-Fi has fixed DNS servers that list `10.200.6.11` first.
- **Teardown:** routes, DNS and interfaces were back to the baseline after every run.

**Consequences for the spec** (to be picked up where they belong, not decided here)
- The Daemon drives charon over VICI with fixed IKE ports, so the random-port stall is a `charon-cmd` artefact. Still, the Engine must bind 500/4500, which means no other IKE daemon (Sophos Connect's `charon`, FortiClient) may hold those ports.
- Profiles must carry the gateway's exact phase 2 proposals. FortiClient's `vpn.plist` has them (`Phase2Proposals`, `Phase2DHGroup`), which supports importing from it.
- A "full" Tunnel to a gateway that does not route the internet needs split routes the gateway never pushes. This belongs to the kill-switch and split-tunnel work.
- Kernel ESP over NAT-T on macOS works, so `kernel-libipsec` is not needed for v1.

**Process notes.** `charon-cmd` echoes the PSK at its prompt. A screenshot shared during the session captured it, so the KWI group PSK should be treated as exposed outside this repo. Logs, config and capture stay in `~/Library/Logs/tunnelkeeper-probe/`, outside this repo; they contain the XAuth username.
