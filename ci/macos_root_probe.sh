#!/usr/bin/env bash
# T2 spike: can a root process on this Mac create a utun, route through it
# (PF_ROUTE via route(8)) and publish DNS through SCDynamicStore (scutil)?
# Prints one PASS/FAIL line per capability; exits non-zero if any fails.
# Usage: sudo ci/macos_root_probe.sh
set -euo pipefail

[ "$(uname -s)" = Darwin ] || { echo "macos_root_probe: macOS only" >&2; exit 2; }
sw_vers

exec python3 -I - <<'PY'
import socket, subprocess, sys, time

LOCAL, PEER = "192.0.2.1", "192.0.2.2"      # TEST-NET-1
ROUTE_NET, ROUTE_HOST = "203.0.113.0/24", "203.0.113.10"  # TEST-NET-3
DNS_KEY = "State:/Network/Service/tunnelkeeper-probe/DNS"
DNS_DOMAIN = "tunnelkeeper-probe.invalid"
UTUN_OPT_IFNAME = 2

results = {}

def run(*cmd, stdin=None):
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr

def report(name, ok, detail):
    results[name] = ok
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail.strip()}", flush=True)

def scutil(script):
    return run("scutil", stdin=script)

sock = ifname = None
try:
    try:
        sock = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
        sock.connect("com.apple.net.utun_control")  # name -> CTLIOCGINFO, unit 0 = next free
        ifname = sock.getsockopt(socket.SYSPROTO_CONTROL, UTUN_OPT_IFNAME, 32).rstrip(b"\0").decode()
        rc, out = run("ifconfig", ifname, LOCAL, PEER, "up")
        report("utun", rc == 0, f"{ifname} {LOCAL}->{PEER}" if rc == 0 else f"ifconfig {ifname}: {out}")
    except OSError as e:
        report("utun", False, f"{type(e).__name__}: {e}")

    if ifname and results.get("utun"):
        rc, out = run("route", "-n", "add", "-net", ROUTE_NET, "-interface", ifname)
        if rc != 0:
            report("pf_route", False, f"route add: {out}")
        else:
            rc, out = run("route", "-n", "get", ROUTE_HOST)
            ok = rc == 0 and f"interface: {ifname}" in out
            report("pf_route", ok, f"{ROUTE_NET} via {ifname}" if ok else f"route get: {out}")
            run("route", "-n", "delete", "-net", ROUTE_NET, "-interface", ifname)
    else:
        report("pf_route", False, "skipped: no utun")

    rc, out = scutil(
        "d.init\n"
        f"d.add ServerAddresses * {PEER}\n"
        f"d.add SupplementalMatchDomains * {DNS_DOMAIN}\n"
        f"set {DNS_KEY}\n"
        f"show {DNS_KEY}\n"
    )
    if rc != 0 or DNS_DOMAIN not in out:
        report("scdynamicstore", False, f"set/show {DNS_KEY}: {out}")
    else:
        resolved = ""
        for _ in range(20):
            _, resolved = run("scutil", "--dns")
            if DNS_DOMAIN in resolved:
                break
            time.sleep(0.5)
        ok = DNS_DOMAIN in resolved
        report("scdynamicstore", ok,
               f"{DNS_KEY} set, resolver for {DNS_DOMAIN} visible in scutil --dns" if ok
               else f"{DNS_KEY} set but no resolver for {DNS_DOMAIN} in scutil --dns")
finally:
    scutil(f"remove {DNS_KEY}\n")
    if sock is not None:
        sock.close()

sys.exit(0 if results and all(results.values()) else 1)
PY
