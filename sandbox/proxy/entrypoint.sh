#!/bin/sh
# Proxy container entrypoint: Squid only (the DNS logger runs in its own container).
# Squid's access log is written to a file and tailed to the container's stdout so
# `docker logs` and the mounted file both show it.
set -e

mkdir -p /var/log/atp
: > /var/log/atp/proxy.jsonl
chmod 0666 /var/log/atp/proxy.jsonl || true

tail -n +1 -F /var/log/atp/proxy.jsonl &

exec squid -N -f /etc/squid/squid.conf
