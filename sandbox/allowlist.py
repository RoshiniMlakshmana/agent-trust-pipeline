"""Normalise a target's declared hosts and match a hostname against them. Shared by the
forward proxy and the DNS logger (both read ATP_DECLARED_HOSTS). Default deny: only
declared hosts are allowed; everything else is logged and blocked. The proxy gates HTTP
and HTTPS (CONNECT) on the host only and never decrypts TLS.
"""
from __future__ import annotations

import logging

try:                                         # in the repo
    from intake import hostmatch
except ImportError:                          # in the proxy image: docker/Dockerfile.sandbox-proxy puts it at /opt/atp/hostmatch.py
    import hostmatch

log = logging.getLogger("atp.sandbox.allowlist")


def normalize_hosts(hosts):
    """(dstdomain lines, allow_all). '*.x' -> '.x' (subdomain match); a :port is dropped; hosts are lower-cased,
    de-duplicated and sorted. An overly broad entry ("*", "*.*", "*.com", "*.co.uk", ...: intake/hostmatch.py, the
    same rule the scoring and intent code use) is DROPPED with a warning and allows nothing, so allow_all is always
    False: the allowlist can never become allow-all."""
    allow_all = False
    out = set()
    for h in hosts or []:
        h = str(h).strip().lower()
        if not h:
            continue
        if hostmatch.is_overbroad(h):
            log.warning("ignoring overly broad host entry %r: it declares no specific host and allows nothing", h)
            continue
        if h.startswith("*."):
            h = h[1:]                      # "*.example.com" -> ".example.com"
        if not h.startswith("[") and h.count(":") == 1:
            h = h.split(":", 1)[0]         # drop :port
        out.add(h)
    return sorted(out), allow_all


def host_matches(host, hosts) -> bool:
    """True if `host` is covered by the declared `hosts` (exact, subdomain, or '*')."""
    lines, allow_all = normalize_hosts(hosts)
    if allow_all:
        return True
    host = str(host or "").strip().lower().rstrip(".")
    for d in lines:
        if d.startswith("."):
            if host == d[1:] or host.endswith(d):
                return True
        elif host == d:
            return True
    return False
