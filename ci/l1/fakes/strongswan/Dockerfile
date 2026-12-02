# L1 fake (SPEC §C.test, T28): strongSwan IKEv2 responder, PSK (Gateway) + EAP-MSCHAPv2 (user),
# like a FortiGate "psk+eap" dial-up. Built by ci/l1/run.sh as tk-l1-strongswan.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends strongswan-charon strongswan-swanctl \
      libcharon-extra-plugins libcharon-extauth-plugins libstrongswan-extra-plugins iproute2 \
 && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /fake/
COPY strongswan.conf /etc/strongswan.conf
ENTRYPOINT ["/fake/entrypoint.sh"]
