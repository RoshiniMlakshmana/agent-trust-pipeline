"""Parse the proxy's access log and the DNS logger's output. Both emit one JSON object per
line tagged by "kind"; other lines (Squid startup noise) are ignored."""
from __future__ import annotations

import json


def parse_log_lines(text) -> list:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def proxy_records(text) -> list:
    return [r for r in parse_log_lines(text) if r.get("kind") == "http"]


def dns_records(text) -> list:
    return [r for r in parse_log_lines(text) if r.get("kind") == "dns"]


def host_of(record) -> str:
    """The requested host from a proxy record's url ('http://h/..' or CONNECT 'h:443')."""
    url = str(record.get("url") or record.get("host") or "")
    if "://" in url:
        url = url.split("://", 1)[1]
    url = url.split("/", 1)[0]
    if url.startswith("["):                     # [ipv6]:port
        return url
    if url.count(":") == 1:
        url = url.split(":", 1)[0]
    return url


def is_block(record) -> bool:
    """True if the proxy denied the request (default-deny hit)."""
    if str(record.get("http_status")) == "403":
        return True
    action = str(record.get("action", "")).lower()
    return action == "block" or "denied" in action
