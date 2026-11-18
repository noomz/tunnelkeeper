#!/usr/bin/env bash
# T3 spike: is a utun usable by openvpn2 run with --ifconfig-noexec and
# --route-noexec, while the Daemon (this script) applies address + routes?
# Runs a local openvpn server (fake Gateway) and client on 127.0.0.1.
# Prints one PASS/FAIL/INFO line per check; exits non-zero if any FAIL.
# Usage: sudo ci/macos_openvpn_utun_probe.sh /path/to/openvpn
# Uses 198.18.0.0/15 (benchmarking range) only; no redirect-gateway.
set -euo pipefail

[ "$(uname -s)" = Darwin ] || { echo "macos_openvpn_utun_probe: macOS only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "macos_openvpn_utun_probe: run as root" >&2; exit 2; }
OPENVPN=${1:?usage: $0 /path/to/openvpn}
OPENSSL=${OPENSSL:-$(brew --prefix openssl@3 2>/dev/null)/bin/openssl}
[ -x "$OPENSSL" ] || OPENSSL=openssl
sw_vers
"$OPENVPN" --version | head -1

exec python3 -I - "$OPENVPN" "$OPENSSL" <<'PY'
import os, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time

OPENVPN, OPENSSL = sys.argv[1], sys.argv[2]
PORT = 11940
SRV_VIP, CLI_VIP = "198.18.0.1", "198.18.0.2"
PUSHED_NET, PUSHED_HOST = "198.19.200.0/24", "198.19.200.1"   # pushed to client
IROUTE_NET, IROUTE_HOST = "198.19.100.0/24", "198.19.100.1"   # behind client
DNS_DOMAIN = "tk-probe.invalid"

results = {}
procs = []
client_routes = []

def report(name, ok, detail, info=False):
    if not info:
        results[name] = ok
    tag = "INFO" if info else ("PASS" if ok else "FAIL")
    print(f"{tag} {name}: {detail.strip()}", flush=True)

def run(*cmd, stdin=None):
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr

def utun_units():
    _, out = run("ifconfig", "-l")
    return {int(m) for m in re.findall(r"\butun(\d+)\b", out)}

def has_inet(ifname):
    rc, out = run("ifconfig", ifname)
    return rc == 0, re.search(r"^\s+inet ", out, re.M) is not None

def route_iface(host):
    _, out = run("route", "-n", "get", host)
    m = re.search(r"interface: (\S+)", out)
    return m.group(1) if m else None

def dns_has_domain():
    _, out = run("scutil", "--dns")
    return DNS_DOMAIN in out

class Mgmt:
    """Line reader on the openvpn management unix socket."""
    def __init__(self, path, timeout=20):
        end = time.time() + timeout
        while True:
            try:
                self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.s.connect(path)
                break
            except OSError:
                self.s.close()
                if time.time() > end:
                    raise
                time.sleep(0.2)
        self.lines, self.lock = [], threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()
    def _read(self):
        buf = b""
        while True:
            try:
                chunk = self.s.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                with self.lock:
                    self.lines.append(line.decode(errors="replace").rstrip("\r"))
    def send(self, cmd):
        self.s.sendall(cmd.encode() + b"\n")
    def wait(self, pred, timeout, start=0):
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                for i, l in enumerate(self.lines[start:], start):
                    if pred(l):
                        return i, l
            time.sleep(0.1)
        return None, None
    def count(self):
        with self.lock:
            return len(self.lines)

def make_pki(work):
    def ossl(*a):
        rc, out = run(OPENSSL, *a)
        if rc != 0:
            raise RuntimeError(f"openssl {a[0]}: {out}")
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    ossl("req", "-x509", *ec, "-keyout", f"{work}/ca.key", "-out", f"{work}/ca.crt",
         "-days", "2", "-subj", "/CN=tk-probe-ca",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name, eku in (("server", "serverAuth"), ("client", "clientAuth")):
        ossl("req", *ec, "-keyout", f"{work}/{name}.key", "-out", f"{work}/{name}.csr",
             "-subj", f"/CN={name}")
        with open(f"{work}/{name}.ext", "w") as f:
            f.write(f"basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={eku}\n")
        ossl("x509", "-req", "-in", f"{work}/{name}.csr", "-CA", f"{work}/ca.crt", "-CAkey", f"{work}/ca.key",
             "-CAcreateserial", "-days", "2", "-extfile", f"{work}/{name}.ext", "-out", f"{work}/{name}.crt")
    os.chmod(work, 0o755)

def start(args, log):
    p = subprocess.Popen([OPENVPN, *args], stdout=open(log, "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p

def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()

def tcpdump_sees(ifname, host, trigger, timeout=10):
    td = subprocess.Popen(["tcpdump", "-n", "-l", "-c", "1", "-i", ifname, f"host {host}"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1.5)
    trigger()
    try:
        out, err = td.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        td.kill()
        out, err = td.communicate()
    tail = (out + err).strip().splitlines()[-1:] or [""]
    return td.returncode == 0 and host in out, tail[0]

def client_args(work, unit, mgmt, extra):
    # --persist-key: after --user nobody the restart cannot re-read key files.
    return ["--client", "--dev", "tun", "--dev-node", f"utun{unit}", "--proto", "udp4",
            "--remote", "127.0.0.1", str(PORT), "--nobind", "--remote-cert-tls", "server",
            "--ca", f"{work}/ca.crt", "--cert", f"{work}/client.crt", "--key", f"{work}/client.key",
            "--ifconfig-noexec", "--route-noexec",
            "--management", mgmt, "unix", "--management-hold",
            "--user", "nobody", "--group", "nobody", "--persist-tun", "--persist-key",
            "--verb", "3", *extra]

def connect(m, timeout=40):
    mark = m.count()
    for c in ("state on", "log on all", "bytecount 1", "hold release"):
        m.send(c)
    return m.wait(lambda l: l.startswith(">STATE:") and ",CONNECTED,SUCCESS," in l, timeout, mark)

work = tempfile.mkdtemp(prefix="tk-ovpn-probe-", dir="/private/tmp")
try:
    make_pki(work)
    os.makedirs(f"{work}/ccd")
    with open(f"{work}/ccd/client", "w") as f:
        f.write(f"iroute {IROUTE_NET.split('/')[0]} 255.255.255.0\n")
    used = utun_units()
    base = (max(used) + 10) if used else 10
    srv_unit, cli_a_unit, cli_unit = base, base + 1, base + 2
    srv_if, ifname = f"utun{srv_unit}", f"utun{cli_unit}"

    srv = start(["--mode", "server", "--tls-server", "--dev", "tun", "--dev-node", srv_if,
                 "--proto", "udp4", "--local", "127.0.0.1", "--port", str(PORT),
                 "--topology", "subnet", "--server", "198.18.0.0", "255.255.255.0",
                 "--ca", f"{work}/ca.crt", "--cert", f"{work}/server.crt", "--key", f"{work}/server.key",
                 "--dh", "none", "--client-config-dir", f"{work}/ccd",
                 "--route", IROUTE_NET.split('/')[0], "255.255.255.0",
                 "--push", f"route {PUSHED_NET.split('/')[0]} 255.255.255.0",
                 "--push", f"dhcp-option DNS {SRV_VIP}",
                 "--push", f"dhcp-option DOMAIN {DNS_DOMAIN}",
                 "--keepalive", "2", "10", "--verb", "3"], f"{work}/server.log")
    time.sleep(2)
    if srv.poll() is not None:
        report("server", False, "server exited at start")
        raise SystemExit

    # Phase A: openvpn defaults for DNS (no --dns-updown flag). Finding only.
    dns_before = dns_has_domain()
    mgmt_a = f"{work}/mgmt-a.sock"
    a = start(client_args(work, cli_a_unit, mgmt_a, []), f"{work}/client-a.log")
    _, st = connect(Mgmt(mgmt_a))
    if st is None:
        report("dns_updown_default", False, "phase A client never CONNECTED", info=True)
    else:
        changed = False
        for _ in range(10):
            if dns_has_domain() and not dns_before:
                changed = True
                break
            time.sleep(0.5)
        report("dns_updown_default", not changed,
               ("default --dns-updown CHANGED DNS (" + DNS_DOMAIN + " in scutil --dns): Daemon must pass --dns-updown disable")
               if changed else "default --dns-updown left DNS untouched", info=True)
    stop(a)
    time.sleep(1)

    # Phase B: the shape the Daemon would ship.
    mgmt_b = f"{work}/mgmt.sock"
    c = start(client_args(work, cli_unit, mgmt_b, ["--dns-updown", "disable"]), f"{work}/client.log")
    m = Mgmt(mgmt_b)
    _, st = connect(m)
    if st is None:
        report("connect", False, "phase B client never CONNECTED")
        raise SystemExit
    report("connect", True, st)

    # (3) device name: pinned by --dev-node and confirmed in the mgmt log.
    _, opened = m.wait(lambda l: "utun" in l and ("Opened utun device" in l or "TUN/TAP device" in l), 2)
    exists, inet = has_inet(ifname)
    report("device_name", exists and opened is not None and ifname in opened,
           f"--dev-node {ifname} honoured; log: {opened}")

    # (1) noexec holds before any apply.
    time.sleep(2)
    exists, inet = has_inet(ifname)
    rif = route_iface(PUSHED_HOST)
    dns = dns_has_domain() and not dns_before
    report("noexec_holds", exists and not inet and rif != ifname and not dns,
           f"{ifname}: inet={'yes' if inet else 'none'}, route {PUSHED_HOST} via {rif}, resolver {DNS_DOMAIN}={'yes' if dns else 'none'}")

    # (2) push data over mgmt.
    _, push = m.wait(lambda l: "PUSH_REPLY" in l, 5)
    need = [f"route {PUSHED_NET.split('/')[0]} 255.255.255.0", f"ifconfig {CLI_VIP}",
            f"dhcp-option DNS {SRV_VIP}", f"dhcp-option DOMAIN {DNS_DOMAIN}"]
    missing = [n for n in need if push is None or n not in push]
    vip_in_state = CLI_VIP in st
    report("push_via_mgmt", push is not None and not missing and vip_in_state,
           f">LOG PUSH_REPLY carries route, ifconfig, dhcp-option; >STATE carries VIP {CLI_VIP}"
           if push and not missing and vip_in_state else f"missing={missing} vip_in_state={vip_in_state} line={push}")

    # (4) Daemon-style apply, then data both ways.
    rc1, o1 = run("ifconfig", ifname, CLI_VIP, CLI_VIP, "netmask", "255.255.255.255", "up")
    rc2, o2 = run("route", "-n", "add", "-net", PUSHED_NET, "-interface", ifname)
    if rc2 == 0:
        client_routes.append(PUSHED_NET)
    report("daemon_apply", rc1 == 0 and rc2 == 0 and route_iface(PUSHED_HOST) == ifname,
           f"ifconfig {ifname} {CLI_VIP}; route {PUSHED_NET} -interface {ifname}" if rc1 == 0 and rc2 == 0 else o1 + o2)
    ping = lambda host: (lambda: run("ping", "-c", "3", "-t", "3", host))
    ok, last = tcpdump_sees(srv_if, PUSHED_HOST, ping(PUSHED_HOST))
    report("data_client_to_server", ok, f"ping {PUSHED_HOST} via {ifname} seen on {srv_if}: {last}")
    ok, last = tcpdump_sees(ifname, IROUTE_HOST, ping(IROUTE_HOST))
    report("data_server_to_client", ok, f"ping {IROUTE_HOST} via {srv_if} (iroute) seen on {ifname}: {last}")

    # (5) internal restart keeps the utun and the Daemon's apply.
    mark = m.count()
    c.send_signal(signal.SIGUSR1)
    # --management-hold re-arms on every restart: the Daemon paces reconnects.
    _, held = m.wait(lambda l: l.startswith(">HOLD:"), 20, mark)
    report("hold_on_restart", held is not None, f"after SIGUSR1: {held}", info=True)
    m.send("hold release")
    _, st2 = m.wait(lambda l: l.startswith(">STATE:") and ",CONNECTED,SUCCESS," in l, 40, mark)
    exists, inet = has_inet(ifname)
    rif = route_iface(PUSHED_HOST)
    report("persist_tun_restart", st2 is not None and exists and inet and rif == ifname,
           f"after SIGUSR1: reconnected={st2 is not None}, {ifname} exists={exists} inet={inet}, route via {rif}")
    ok, last = tcpdump_sees(srv_if, PUSHED_HOST, ping(PUSHED_HOST))
    report("data_after_restart", ok, f"ping {PUSHED_HOST} seen on {srv_if}: {last}")
except SystemExit:
    pass
finally:
    for net in client_routes:
        run("route", "-n", "delete", "-net", net)
    for p in reversed(procs):
        stop(p)
    if not results or not all(results.values()):
        for f in ("server.log", "client-a.log", "client.log"):
            path = f"{work}/{f}"
            if os.path.exists(path):
                print(f"--- {f} (tail)", flush=True)
                print("".join(open(path).readlines()[-40:]), flush=True)
    shutil.rmtree(work, ignore_errors=True)

sys.exit(0 if results and all(results.values()) else 1)
PY
