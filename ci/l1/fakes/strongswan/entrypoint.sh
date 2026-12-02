#!/bin/sh
# swanctl.conf from env: FAKE_PSK (Gateway PSK), FAKE_USER / FAKE_PASS (EAP), FAKE_IKE / FAKE_ESP
# (proposals). Hosts 10.10.0.1 + 10.11.0.1 on lo (behind the tunnel, for a ping through it).
set -eu
ip addr add 10.10.0.1/32 dev lo
ip addr add 10.11.0.1/32 dev lo
mkdir -p /etc/swanctl/conf.d
conn() { # name, local id
cat <<EOF
    $1 {
        version = 2
        proposals = ${FAKE_IKE:-aes256-sha256-ecp256}
        pools = vpool
        unique = never
        send_certreq = no
        local {
            auth = psk
            id = $2
        }
        remote {
            auth = eap-mschapv2
            eap_id = %any
        }
        children {
            net {
                local_ts = 10.10.0.0/24,10.11.0.0/24
                esp_proposals = ${FAKE_ESP:-aes256-sha256}
            }
        }
    }
EOF
}
# Two Gateway identities (picked by the IDr the client sends): IPsec Tunnels coexist only with
# distinct remote_id (§C.arch engine_busy rule).
{
echo "connections {"
conn rw gw.l1.test
conn rw2 gw2.l1.test
echo "}"
cat <<EOF
pools {
    vpool {
        addrs = 10.20.0.0/24
        dns = 10.20.0.53
    }
}
secrets {
    ike-gw {
        id-1 = gw.l1.test
        id-2 = gw2.l1.test
        secret = "${FAKE_PSK:-l1-psk}"
    }
    eap-user {
        id = ${FAKE_USER:-alice}
        secret = "${FAKE_PASS:-l1-pass}"
    }
}
EOF
} > /etc/swanctl/conf.d/l1.conf
/usr/lib/ipsec/charon &
charon=$!
i=0
while [ ! -S /var/run/charon.vici ]; do
  i=$((i + 1))
  [ "$i" -lt 100 ] || { echo "no vici socket" >&2; exit 1; }
  sleep 0.1
done
swanctl --load-all
echo "L1 responder ready"
wait "$charon"
