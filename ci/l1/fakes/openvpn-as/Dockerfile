# L1 fake (SPEC §C.test, T28): OpenVPN Access Server (free tier: 2 connections). Built by
# ci/l1/run.sh as tk-l1-openvpn-as. Its first-run setup needs the network, so it waits for the
# veth the harness moves in (marker /tk-l1-net-ready), then runs the image's own entrypoint.
FROM openvpn/openvpn-as@sha256:b5091b2b5dbebd302c1a61fe8154453e3ff84bd9df7894e530d45e22c76dcdf8
COPY wait-net.sh /tk-l1/wait-net.sh
ENTRYPOINT ["/tk-l1/wait-net.sh"]
CMD ["/usr/local/openvpn_as/scripts/openvpnas", "--nodaemon", "--pidfile=/ovpn/tmp/openvpn.pid"]
