# L1 fake (SPEC §C.test, T28): libreswan IKEv1 responder, Aggressive Mode + PSK + XAuth +
# Mode Config (address, DNS), like a FortiGate / KWI dial-up. Built by ci/l1/run.sh as tk-l1-libreswan.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends libreswan iproute2 openssl \
 && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /fake/
ENTRYPOINT ["/fake/entrypoint.sh"]
