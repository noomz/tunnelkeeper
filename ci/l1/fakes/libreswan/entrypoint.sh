#!/bin/sh
# ipsec.conf from env: FAKE_PSK, FAKE_USER / FAKE_PASS (XAuth), FAKE_IKE / FAKE_ESP (proposals,
# libreswan syntax). Host 10.10.0.1 on lo sits behind the tunnel (ping through it).
set -eu
# pluto's listen needs the veth the harness moves in (gw0 10.231.0.1, crate tunnelkeeper-l1).
while [ ! -e /tk-l1-net-ready ]; do sleep 0.2; done
ip addr add 10.10.0.1/32 dev lo
cat > /etc/ipsec.conf <<EOF
config setup
    ikev1-policy=accept
    logfile=/dev/stderr
    plutodebug=none

conn l1
    keyexchange=ikev1
    aggressive=yes
    authby=secret
    ike=${FAKE_IKE:-aes256-sha2_256;modp2048}
    esp=${FAKE_ESP:-aes256-sha2_256}
    pfs=no
    left=10.231.0.1
    leftid=@gw.l1.test
    # IKEv1 has no traffic-selector narrowing: dial-up Gateways (FortiGate) answer 0.0.0.0/0.
    leftsubnet=0.0.0.0/0
    leftxauthserver=yes
    leftmodecfgserver=yes
    right=%any
    rightid=%any
    rightxauthclient=yes
    rightmodecfgclient=yes
    rightaddresspool=10.30.0.10-10.30.0.200
    modecfgpull=yes
    modecfgdns=10.30.0.53
    xauthby=file
    rekey=no
    auto=add
EOF
printf '%%any %%any : PSK "%s"\n' "${FAKE_PSK:-l1-psk}" > /etc/ipsec.secrets
hash=$(openssl passwd -5 "${FAKE_PASS:-l1-pass}")
printf '%s:%s:l1\n' "${FAKE_USER:-alice}" "$hash" > /etc/ipsec.d/passwd
ipsec initnss >/dev/null 2>&1 || true
mkdir -p /run/pluto
ipsec pluto --config /etc/ipsec.conf --nofork --stderrlog &
pluto=$!
i=0
until ipsec whack --listen >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 100 ] || { echo "pluto did not start" >&2; exit 1; }
  sleep 0.1
done
ipsec whack --listen >/dev/null
echo "L1 responder ready"
wait "$pluto"
