"""Render the Squid forward-proxy config and host allow-list from a target's declared
hosts, and match a hostname against that list (shared by the proxy ACL and the DNS
logger). Default deny: only declared hosts are allowed; everything else is logged and
blocked. TLS is NOT intercepted -- Squid gates HTTP and HTTPS (CONNECT) on the host only.
"""
from __future__ import annotations

# A domain that cannot match anything real: the allow-list when empty, so an empty
# declaration is default-deny rather than an empty ACL Squid might read as match-all.
_EMPTY_PLACEHOLDER = ".nonexistent.atp-sandbox.invalid"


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


def render_allowed_file(hosts) -> str:
    """The /etc/squid/allowed_hosts file (one dstdomain per line)."""
    lines, allow_all = normalize_hosts(hosts)
    if allow_all or not lines:
        return _EMPTY_PLACEHOLDER + "\n"
    return "\n".join(lines) + "\n"


_LOGFORMAT = ('logformat atpjson {"kind":"http","ts":"%{%Y-%m-%dT%H:%M:%S%z}tl",'
              '"client":"%>a","method":"%rm","url":"%ru","http_status":"%>Hs","action":"%Ss"}')


def render_squid_conf(hosts, *, log_path="/var/log/atp/proxy.jsonl", port=3128) -> str:
    """Full squid.conf: default deny, allow only declared hosts, JSON access log, no
    cache, no TLS interception. The proxy resolves declared hosts itself (runc embedded
    DNS)."""
    _, allow_all = normalize_hosts(hosts)
    allow = ("http_access allow all" if allow_all else
             'acl allowed_dstdomain dstdomain "/etc/squid/allowed_hosts"\n'
             "http_access allow allowed_dstdomain")
    return "\n".join([
        f"http_port {port}",
        "visible_hostname atp-sandbox-proxy",
        "acl Safe_ports port 80",
        "acl Safe_ports port 443",
        "acl SSL_ports port 443",
        "acl CONNECT method CONNECT",
        "http_access deny !Safe_ports",
        "http_access deny CONNECT !SSL_ports",
        allow,
        "http_access deny all",
        "cache deny all",
        "cache_log /var/log/atp/cache.log",
        _LOGFORMAT,
        f"access_log stdio:{log_path} atpjson",
        "shutdown_lifetime 1 seconds",
        "",
    ])
