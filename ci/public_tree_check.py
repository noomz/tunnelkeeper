#!/usr/bin/env python3
"""V54: nothing private in what this repository publishes.

Reads every file version, path and message reachable from any ref, plus the index, because a public
repository serves old commits too. Fails on:
  - scratch, planning or agent folders (PRIVATE_DIRS)
  - a home directory with a real user name
  - a public IP address outside the documentation ranges
  - a tailnet host name
  - any pattern of a private deny list (--deny)

Prints where, never what: a CI log is public. Binary files are counted, not read. It does not decode
base64 or hex, does not join split strings, and cannot judge what a text gives away: read that yourself.

Usage: ci/public_tree_check.py [--deny <file>] [repo]
  --deny  one case-insensitive regex per line, '#' comments. For names and addresses that must not
          appear in this script either; keep the file untracked (.planning/ is ignored).
"""
import argparse
import ipaddress
import re
import subprocess
import sys

PRIVATE_DIRS = {".scratch", ".planning", ".archify", ".omc", ".claude", ".codex"}
PLACEHOLDER_USERS = {"a", "x", "user", "you", "runner"}
SEP = r"(?:\\{0,2}/|\\{1,2}|%2F)"  # also Windows, JSON-escaped and URL-encoded
HOME = re.compile(rf"(?<![\w.]){SEP}(?:Users|home){SEP}(\w[\w.-]*)|-Users-([\w.]+)-", re.I)
TAILNET = re.compile(r"[\w-]+\\*\.ts\\*\.net\b", re.I)
# after a dot only behind a word ("gw.192…"): SVG paths hold "c.5.5.4.4"
IPV4 = re.compile(r"(?<!\d)(?<![^A-Za-z]\.)(?<![^A-Za-z][A-Za-z]\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
IPV6 = re.compile(r"(?<![0-9A-Fa-f])(?<![0-9A-Fa-f]{4}:)[0-9A-Fa-f]{4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
PRINTABLE = bytes(range(32, 127)) + b"\t\r\n"
OPEN_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "224.0.0.0/3",
    # public resolvers and a dummy used in tests, half of the default route
    "1.1.1.1/32", "8.8.8.8/32", "1.2.3.4/32", "128.0.0.0/32",
)]
GLOBAL_V6 = ipaddress.ip_network("2000::/3")
# the first entry is how the range above is written
OPEN_V6 = [ipaddress.ip_network(n) for n in ("2000::/128", "2001:db8::/32", "3fff::/20")]


def git(repo, *args, stdin=None):
    return subprocess.run(["git", "-C", repo, *args], input=stdin, stdout=subprocess.PIPE, check=True).stdout


def real_user(m):
    name = (m.group(1) or m.group(2)).rstrip(".")
    return name not in PLACEHOLDER_USERS


def public_v4(m):
    try:
        ip = ipaddress.ip_address(m.group())
    except ValueError:
        return False
    return not any(ip in n for n in OPEN_NETS)


def public_v6(m):
    try:
        ip = ipaddress.ip_address(m.group())
    except ValueError:
        return False
    return ip in GLOBAL_V6 and not any(ip in n for n in OPEN_V6)


RULES = [
    ("home directory of a real user", HOME, real_user),
    ("public IPv4 address", IPV4, public_v4),
    ("public IPv6 address", IPV6, public_v6),
    ("tailnet host name", TAILNET, lambda m: True),
]


def deny_rules(path):
    rules = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if line and not line.startswith("#"):
                rules.append((f"deny list line {n}", re.compile(line, re.I), lambda m: True))
    if not rules:
        sys.exit(f"public_tree_check: FAIL. deny list {path} has no pattern")
    return rules


def objects(repo):
    """id → a path it was stored under ('' for commits and tags)."""
    found = {}
    # HEAD too: CI checks out a merge commit that no ref names.
    for line in git(repo, "rev-list", "--objects", "--all", "HEAD").splitlines():
        oid, _, path = line.partition(b" ")
        found.setdefault(oid, path.decode(errors="replace"))
    for line in git(repo, "for-each-ref", "--format=%(objectname)").splitlines():
        found.setdefault(line, "")
    for entry in git(repo, "ls-files", "-s", "-z").split(b"\0"):
        if entry and not entry.startswith(b"160000"):
            meta, _, path = entry.partition(b"\t")
            found.setdefault(meta.split()[1], path.decode(errors="replace"))
    return found


def paths(repo):
    names = git(repo, "log", "--all", "HEAD", "-m", "--root", "--format=", "--name-only", "-z")
    names += b"\0" + git(repo, "ls-files", "-z")
    return {n.decode(errors="replace").lstrip("\n") for n in names.split(b"\0")} - {""}


def contents(repo, ids):
    data = git(repo, "cat-file", "--batch", stdin=b"\n".join(ids) + b"\n")
    at = 0
    for _ in ids:
        end = data.index(b"\n", at)
        oid, kind, size = data[at:end].split()
        body = data[end + 1:end + 1 + int(size)]
        at = end + 2 + int(size)
        yield oid, kind.decode(), body


def as_text(body):
    """The text of a blob, or None for a binary file. UTF-16 and stray NUL bytes still count as text."""
    if body.startswith((b"\xff\xfe", b"\xfe\xff")):
        return body.decode("utf-16", errors="replace")
    if b"\0" not in body:
        return body.decode(errors="replace")
    plain = body.replace(b"\0", b"")
    if len(plain.translate(None, PRINTABLE)) * 20 > len(plain):
        return None
    return plain.decode(errors="replace")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--deny")
    p.add_argument("repo", nargs="?", default=".")
    a = p.parse_args()
    if git(a.repo, "rev-parse", "--is-shallow-repository").strip() == b"true":
        sys.exit("public_tree_check: FAIL. shallow clone: older commits would go unread (fetch-depth: 0)")
    rules = RULES + (deny_rules(a.deny) if a.deny else [])
    bad = set()

    def broken(text):
        return [what for what, rx, hit in rules if any(hit(m) for m in rx.finditer(text))]

    def shown(path):
        return "a path (not shown)" if broken(path) else path

    names = paths(a.repo)
    for name in names:
        parts = name.split("/")
        for i, part in enumerate(parts[:-1]):
            if part.lower() in PRIVATE_DIRS:
                bad.add(f"{shown('/'.join(parts[:i + 1]))}: private folder")
        for what in broken(name):
            bad.add(f"a path (not shown): {what}")
    for ref in git(a.repo, "for-each-ref", "--format=%(refname)").decode(errors="replace").splitlines():
        for what in broken(ref):
            bad.add(f"a ref name (not shown): {what}")

    found = objects(a.repo)
    read = binary = 0
    for oid, kind, body in contents(a.repo, list(found)):
        if kind == "tree":
            continue
        text = as_text(body)
        if text is None:
            binary += 1
            continue
        read += 1
        short = oid.decode()[:10]
        where = shown(found[oid]) if kind == "blob" else f"{kind} message"
        for what, rx, hit in rules:
            for m in rx.finditer(text):
                if hit(m):
                    bad.add(f"{where}:{text.count(chr(10), 0, m.start()) + 1} ({short}): {what}")

    for line in sorted(bad):
        print(f"public_tree_check: FAIL. {line}", file=sys.stderr)
    if bad:
        sys.exit(1)
    print(f"public_tree_check: ok ({read} file versions and messages, {len(names)} paths; "
          f"{binary} binary files not read)")


main()
