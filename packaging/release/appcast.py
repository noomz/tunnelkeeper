"""Sparkle appcast for Tunnelkeeper (SPEC §C.pkg, T63): one item per release, written in full.

Called by packaging/release/appcast.sh (sourced by publish-local.sh); run with python3 -I.

  appcast.py notes <file>
      Check the release notes file and print them, one note per line. Notes are plain text, one per
      line; a leading "-", "*" or "•" is dropped; empty lines are skipped. 1 to 20 notes (the GUI shows
      at most 20), no control characters.

  appcast.py merge <feed|-> <out> --feed-url U --version V --short S --min M --date ISO
                   --url U --length N --signature SIG --notes <file>
      Read the published feed (- = none yet), add or check the item for V, write the whole feed to
      <out>. Every item the feed holds must be one this script wrote; anything else is refused.
      exit 0  <out> written; it differs from the feed (new item, or same build with new notes)
      exit 3  the feed already holds this exact item; <out> not written
      exit 4  the feed holds V with another build (url, length, signature, versions): refused
      exit 2  bad input, or a feed this script cannot read
"""

import argparse
import email.utils
import html
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

SPARKLE = "http://www.andymatuschak.org/xml-namespaces/sparkle"
NOTES_MAX = 20
FIELDS = ("version", "short", "min", "date", "url", "length", "signature")


def fail(code, msg):
    print(f"appcast.py: {msg}", file=sys.stderr)
    sys.exit(code)


def read_notes(path):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        fail(2, f"release notes {path}: {e}")
    notes = []
    for line in text.splitlines():
        line = re.sub(r"^[-*•]\s*", "", line.strip())
        if not line:
            continue
        if any(ord(c) < 32 or ord(c) == 127 for c in line):
            fail(2, f"release notes {path}: control character in {line!r}")
        notes.append(" ".join(line.split()))
    if not notes:
        fail(2, f"release notes {path}: no notes (one per line)")
    if len(notes) > NOTES_MAX:
        fail(2, f"release notes {path}: {len(notes)} notes, at most {NOTES_MAX} (the GUI shows {NOTES_MAX})")
    return notes


def description(notes):
    return "<ul>" + "".join(f"<li>{html.escape(n, quote=False)}</li>" for n in notes) + "</ul>"


def notes_of(desc):
    items = re.findall(r"<li>(.*?)</li>", desc or "", flags=re.S)
    return [html.unescape(i) for i in items]


def rfc2822(iso):
    try:
        d = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        fail(2, f"date {iso!r} is not YYYY-MM-DDTHH:MM:SSZ (gh release view publishedAt)")
    return email.utils.format_datetime(d)  # "Sat, 12 Dec 2026 10:00:00 -0000"; Sparkle reads it


def parse_feed(path):
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as e:
        fail(2, f"published feed {path}: {e}")
    channel = root.find("channel")
    if root.tag != "rss" or channel is None:
        fail(2, "published feed: not an RSS feed with a channel")
    items = []
    for it in channel.findall("item"):
        enc = it.find("enclosure")
        get = lambda tag: (it.findtext(f"{{{SPARKLE}}}{tag}") or "").strip()  # noqa: E731
        item = {
            "version": get("version"),
            "short": get("shortVersionString"),
            "min": get("minimumSystemVersion"),
            "date": (it.findtext("pubDate") or "").strip(),
            "url": enc.get("url", "") if enc is not None else "",
            "length": enc.get("length", "") if enc is not None else "",
            "signature": enc.get(f"{{{SPARKLE}}}edSignature", "") if enc is not None else "",
            "notes": notes_of(it.findtext("description")),
        }
        missing = [k for k in FIELDS if not item[k]] + ([] if item["notes"] else ["notes"])
        if missing:
            fail(2, f"published feed: item {item['version'] or '?'} lacks {', '.join(missing)}: not written by this script, fix appcast.xml by hand")
        items.append(item)
    versions = [i["version"] for i in items]
    if len(set(versions)) != len(versions):
        fail(2, "published feed: a version appears twice: fix appcast.xml by hand")
    return items


def render(feed_url, items):
    q = lambda s: html.escape(s, quote=True)  # noqa: E731
    out = [
        '<?xml version="1.0" encoding="utf-8"?>',
        f'<rss version="2.0" xmlns:sparkle="{SPARKLE}">',
        "  <channel>",
        "    <title>Tunnelkeeper</title>",
        f"    <link>{q(feed_url)}</link>",
        "    <description>Tunnelkeeper for macOS: updates</description>",
        "    <language>en</language>",
    ]
    for i in items:
        out += [
            "    <item>",
            f"      <title>Tunnelkeeper {q(i['short'])}</title>",
            f"      <pubDate>{q(i['date'])}</pubDate>",
            f"      <sparkle:version>{q(i['version'])}</sparkle:version>",
            f"      <sparkle:shortVersionString>{q(i['short'])}</sparkle:shortVersionString>",
            f"      <sparkle:minimumSystemVersion>{q(i['min'])}</sparkle:minimumSystemVersion>",
            f"      <description>{q(description(i['notes']))}</description>",
            f'      <enclosure url="{q(i["url"])}" length="{q(i["length"])}" type="application/octet-stream" sparkle:edSignature="{q(i["signature"])}"/>',
            "    </item>",
        ]
    out += ["  </channel>", "</rss>", ""]
    return "\n".join(out)


def merge(a):
    if not re.fullmatch(r"[0-9]+", a.length) or a.length == "0":
        fail(2, f"length {a.length!r} is not a positive byte count")
    if not a.url.startswith(("https://", "http://127.0.0.1:")):
        fail(2, f"url {a.url!r}: https only (http://127.0.0.1 in tests)")
    new = {
        "version": a.version, "short": a.short, "min": a.min, "date": rfc2822(a.date),
        "url": a.url, "length": a.length, "signature": a.signature, "notes": read_notes(a.notes),
    }
    items = [] if a.feed == "-" else parse_feed(a.feed)
    old = next((i for i in items if i["version"] == a.version), None)
    if old is not None:
        differ = [k for k in ("short", "min", "url", "length", "signature") if old[k] != new[k]]
        if differ:
            fail(4, f"the feed already holds version {a.version} with another build ({', '.join(differ)} differ): "
                    "a published update is never replaced; release a new version")
        if old["notes"] == new["notes"]:
            print(f"appcast.py: the feed already holds this build of {a.version}")
            sys.exit(3)
        old["notes"] = new["notes"]  # same build: only the notes change; its date stays
        print(f"appcast.py: same build of {a.version}, notes replaced")
    else:
        items.insert(0, new)
        print(f"appcast.py: item {a.version} added ({len(items)} in the feed)")
    text = render(a.feed_url, items)
    ET.fromstring(text.encode())  # what we write must parse
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(text)


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "notes":
        if len(sys.argv) != 3:
            fail(2, "usage: appcast.py notes <file>")
        print("\n".join(read_notes(sys.argv[2])))
        return
    p = argparse.ArgumentParser(prog="appcast.py merge")
    p.add_argument("cmd", choices=["merge"])
    p.add_argument("feed")
    p.add_argument("out")
    for f in ("feed-url", "version", "short", "min", "date", "url", "length", "signature", "notes"):
        p.add_argument(f"--{f}", required=True)
    a = p.parse_args()
    if not a.signature or not a.version or not a.short or not a.min:
        fail(2, "empty --signature, --version, --short or --min")
    merge(a)


if __name__ == "__main__":
    main()
