"""Matching a host against the hosts a seller manifest declares. ONE implementation, used by the sandbox gate
(scoring/phase2.py) and the intent rules (intent/rules.py) so they cannot disagree.

An overly broad entry declares NOTHING: "*", "*.*", and a wildcard over a whole TLD or public suffix ("*.com",
"*.co.uk", "*.github.io"). Hosts it would have covered count as undeclared, and the manifest is flagged
"manifest requests unrestricted network access" (rule manifest_unrestricted_network, NotRated). A wildcard under a
specific domain ("*.example.com") stays allowed, as does an exact host with or without a port.

No network and no third-party package: every single-label suffix is a TLD, and the multi-label public suffixes
below (common ICANN second-level suffixes and well-known hosting suffixes that anyone can register under) are
listed here. A suffix missing from the list is treated as an ordinary domain.
"""
from __future__ import annotations

_SECOND_LEVEL = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "co.kr", "or.kr", "go.kr", "co.in", "net.in", "org.in", "ac.in",
    "gov.in", "co.za", "org.za", "gov.za", "com.br", "net.br", "org.br", "gov.br", "com.cn", "net.cn", "org.cn",
    "gov.cn", "com.mx", "org.mx", "com.ar", "com.tr", "com.sg", "com.hk", "com.tw", "com.my", "com.ph", "com.vn",
    "com.ua", "com.pl", "co.il", "co.id", "com.pk", "com.ng", "co.ke", "com.eg", "com.sa", "com.co", "com.pe",
}
_HOSTING = {
    "github.io", "gitlab.io", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "web.app",
    "firebaseapp.com", "appspot.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com", "blogspot.com",
    "wordpress.com", "myshopify.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "onrender.com", "fly.dev",
    "railway.app", "repl.co", "replit.app", "glitch.me", "surge.sh", "000webhostapp.com", "duckdns.org", "no-ip.org",
}
PUBLIC_SUFFIXES = _SECOND_LEVEL | _HOSTING


def _bare(pattern) -> str:
    """The pattern without a ':port', lower-cased, without a trailing dot."""
    return str(pattern or "").strip().lower().split(":", 1)[0].rstrip(".")


def is_overbroad(pattern) -> bool:
    d = _bare(pattern)
    if d in ("", "*", "*.*"):
        return True
    if "*" not in d:
        return False
    if not d.startswith("*."):
        return True                                  # a wildcard anywhere but a leading "*." is not a valid claim
    rest = d[2:]
    if not rest or "*" in rest:
        return True
    return "." not in rest or rest in PUBLIC_SUFFIXES


def overbroad_patterns(declared) -> list:
    """The overly broad entries of a declared host list, in declaration order."""
    return [str(d) for d in (declared or []) if is_overbroad(d)]


def host_declared(host: str, declared) -> bool:
    """True if `host` is covered by a declared entry. Overly broad entries never cover anything."""
    h = str(host or "").lower().rstrip(".")
    for d in declared or []:
        if is_overbroad(d):
            continue
        d = _bare(d)
        if d.startswith("*."):
            if h.endswith(d[1:]):
                return True
        elif h == d:
            return True
    return False
