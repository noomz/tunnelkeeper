# L1 fake (SPEC §C.test, T28): openconnect's own fake-gp-server.py + fake-fortinet-server.py
# (openconnect 9.21 tarball from the Engines bundle, sha256 = engines/engines.lock). Auth only: the fake keeps its session inside
# one openconnect process, so the tunnel stage never comes up. Built by ci/l1/run.sh as
# tk-l1-openconnect.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-flask openssl \
 && rm -rf /var/lib/apt/lists/*
# From the Engines bundle's sources/ (ci/l1/run.sh: --build-context engine-sources=...).
COPY --from=engine-sources openconnect-9.21.tar.gz /tmp/oc.tar.gz
RUN echo "5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58  /tmp/oc.tar.gz" | sha256sum -c - \
 && mkdir -p /fake \
 && tar xzf /tmp/oc.tar.gz -C /tmp openconnect-9.21/tests/fake-gp-server.py openconnect-9.21/tests/fake-fortinet-server.py \
 && mv /tmp/openconnect-9.21/tests/fake-*.py /fake/ \
 && rm -rf /tmp/oc.tar.gz /tmp/openconnect-9.21
COPY entrypoint.sh /fake/
ENTRYPOINT ["/fake/entrypoint.sh"]
