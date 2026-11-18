#!/usr/bin/env bash
# V14, V35: tunnelkeeper-daemon's dependency graph holds no foreign-format,
# HTML, XML, plist, keychain or libsecret crate, for every target platform.
set -euo pipefail

denied='^(tunnelkeeper-import|tunnelkeeper-keychain|security-framework(-sys)?|keyring|secret-service|oo7|libsecret.*|plist|quick-xml|xml-rs|xml5ever|xmlparser|roxmltree|serde-xml-rs|serde_xml_rs|minidom|html5ever|markup5ever.*|scraper|kuchiki.*|select|tl|lol_html)$'

tree=$(cargo tree -p tunnelkeeper-daemon --target all -e normal,build --prefix none --format '{p}')
hits=$(printf '%s\n' "$tree" | awk '{print $1}' | sort -u | grep -E "$denied" || true)

if [ -n "$hits" ]; then
  echo "daemon_crate_graph: FAIL. tunnelkeeper-daemon depends on denied crates:" >&2
  printf '%s\n' "$hits" | sed 's/^/  /' >&2
  echo "Inverse tree for the first hit:" >&2
  cargo tree -p tunnelkeeper-daemon --target all -e normal,build -i "$(printf '%s\n' "$hits" | head -1)" >&2 || true
  exit 1
fi
echo "daemon_crate_graph: ok"
