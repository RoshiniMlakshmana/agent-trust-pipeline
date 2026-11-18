"""Normalise a target's declared hosts and match a hostname against them. Shared by the
forward proxy and the DNS logger (both read ATP_DECLARED_HOSTS). Default deny: only
declared hosts are allowed; everything else is logged and blocked. The proxy gates HTTP
and HTTPS (CONNECT) on the host only and never decrypts TLS.
"""
from __future__ import annotations


def normalize_hosts(hosts):
    """(dstdomain lines, allow_all). '*' -> allow_all; '*.x' -> '.x' (subdomain match);
    a :port is dropped; hosts are lower-cased, de-duplicated and sorted."""
    allow_all = False
    out = set()
    for h in hosts or []:
        h = str(h).strip().lower()
        if not h:
            continue
        if h == "*":
            allow_all = True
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
