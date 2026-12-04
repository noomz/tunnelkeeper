# §C.lic — licence (ticket 10)

Part of SPEC.md §C (index there).
- Own code `MIT OR Apache-2.0`. Engines = mere aggregation (openvpn2 GPLv2+OpenSSL exception, strongSwan GPLv2+ +OpenSSL exception, openconnect LGPL-2.1). Source duty met by shipping sources with each release; no written offer.
- `cargo-deny` allowlist: MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, 0BSD, CC0-1.0, Unicode-3.0, Unicode-DFS-2016, CDLA-Permissive-2.0, MPL-2.0. All else denied; exceptions per crate in `deny.toml` with reason. Sources crates.io only; git dep needs explicit entry.
- DCO `Signed-off-by`, inbound = outbound, no CLA.
- Vendor names descriptive only; README + app carry non-affiliation note (Fortinet, Palo Alto Networks, OpenVPN Inc.); no vendor logos or look-alike branding.
- Repo never holds REFGW credentials, Gateway addresses, Developer ID identity/team details, notarytool profile secrets.
