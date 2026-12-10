# L1 fake (SPEC §C.test, T28): OpenVPN community server. Built by ci/l1/run.sh as tk-l1-openvpn.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends openvpn openssl \
 && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh auth.sh connect.sh server.conf /fake/
ENTRYPOINT ["/fake/entrypoint.sh"]
