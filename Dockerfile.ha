# The digest names the exact image. Take the newest one of the same tag now and then:
# it carries the operating system's fixes, and servers get it with the next update.
FROM postgres:17-bookworm@sha256:b05ed042e6779f57c6a9b67eb475035c254a7ac8b6dfb1280491aa5bd83da3b8
ARG TARGETARCH
COPY requirements-ha.lock /opt/
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv ca-certificates curl haproxy keepalived iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/ha \
    && /opt/ha/bin/pip install --no-cache-dir --require-hashes -r /opt/requirements-ha.lock
RUN case "$TARGETARCH" in \
      amd64) sha=3482439e0971c6f538b477356fc86825c3a792d2a8d5e67b15550b552e35f3cb ;; \
      arm64) sha=99804bec39d07ab315e28e37c0428d6da995908d81b8a21a5cfd91b2f3a5c577 ;; \
      *) exit 1 ;; esac \
    && curl -fsSL --retry 3 "https://github.com/etcd-io/etcd/releases/download/v3.6.18/etcd-v3.6.18-linux-$TARGETARCH.tar.gz" -o /tmp/etcd.tgz \
    && echo "$sha  /tmp/etcd.tgz" | sha256sum -c - \
    && tar -xzf /tmp/etcd.tgz --strip-components=1 -C /usr/local/bin "etcd-v3.6.18-linux-$TARGETARCH/etcd" \
    && rm /tmp/etcd.tgz
ENV PATH=/opt/ha/bin:$PATH PYTHONDONTWRITEBYTECODE=1
COPY ha_runtime.py ha_boot.py edge.cfg /opt/
ENTRYPOINT []
