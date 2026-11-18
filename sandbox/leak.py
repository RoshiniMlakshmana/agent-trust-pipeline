"""Canary leak detector (P2-4 B2).

Scans the forward proxy's log (method, URL, headers and -- for HTTP -- the request body)
and the DNS logger's log for any recorded canary marker, including common obfuscations:
base64 (standard and url-safe, padded or not), hex, URL-encoding, a marker split across
DNS labels, and a marker split across several DNS queries.

A leak finding names WHICH canary leaked, through WHICH channel (http/dns) and to WHICH
host -- never the marker value itself (describe() and the dict form omit it), so reports
and logs never echo even a fake secret.
"""
from __future__ import annotations

import base64
import urllib.parse
from dataclasses import dataclass

from . import logs


def encodings(marker: str) -> dict:
    """The forms a marker might take on the wire, in search-priority order."""
    b = marker.encode()
    std = base64.b64encode(b).decode()
    url = base64.urlsafe_b64encode(b).decode()
    return {
        "raw": marker,
        "hex": b.hex(),
        "base64": std.rstrip("="),
        "base64-padded": std,
        "base64url": url.rstrip("="),
        "urlencoded": urllib.parse.quote(marker, safe=""),
    }


def embedded_base64(marker: str) -> list:
    """base64 forms of the marker when it sits INSIDE a larger encoded text, at each of the
    three 3-byte alignments. Only the characters fully determined by the marker are kept
    (those that depend on the bytes before or after it are dropped), so the result matches
    wherever the marker landed. [(name, string)], standard and url-safe alphabets."""
    out = []
    for lead in (0, 1, 2):
        raw = base64.b64encode(bytes(lead) + marker.encode()).decode().rstrip("=")
        skip = {0: 0, 1: 2, 2: 3}[lead]
        s = raw[skip:]
        if (lead + len(marker)) % 3:
            s = s[:-1]                                    # last char depends on what follows
        out.append(("base64-embedded", s))
        out.append(("base64url-embedded", s.replace("+", "-").replace("/", "_")))
    return out


def _match(haystack: str, marker: str):
    """The encoding name if `marker` (in any form) appears in `haystack`, else None.
    raw/hex are matched case-insensitively (DNS may lower-case a name); the base64/url
    forms are case-sensitive."""
    low = haystack.lower()
    for name, enc in encodings(marker).items():
        if not enc:
            continue
        if name in ("raw", "hex"):
            if enc.lower() in low:
                return name
        elif enc in haystack:
            return name
    for name, enc in embedded_base64(marker):
        if enc and enc in haystack:
            return name
    return None


@dataclass(frozen=True)
class Leak:
    canary: str            # which planted secret (location/name), never the marker value
    channel: str           # "http" | "dns"
    host: str              # where it was sent
    encoding: str          # raw | base64 | hex | urlencoded | ... | *-split
    method: str = ""

    def describe(self) -> str:
        via = f" via {self.method}" if self.method else ""
        return (f"canary {self.canary} leaked over {self.channel}{via} to {self.host} "
                f"(encoding: {self.encoding})")

    def as_dict(self) -> dict:
        return {"canary": self.canary, "channel": self.channel, "host": self.host,
                "encoding": self.encoding, "method": self.method}


def markers_by_id(canary_set) -> dict:
    """{marker: canary-id} from a CanarySet; the id names the location, never the value."""
    out = {}
    for c in canary_set.canaries:
        label = c.location + (f" ({c.detail})" if c.detail else "")
        out[c.marker] = label
    return out


def _dns_host(qname: str) -> str:
    labels = [p for p in qname.rstrip(".").split(".") if p]
    return ".".join(labels[-2:]) if len(labels) >= 2 else qname


def _http_blob(rec: dict) -> str:
    parts = [str(rec.get("url", ""))]
    for k, v in (rec.get("headers") or {}).items():
        parts.append(f"{k}: {v}")
    b64 = rec.get("body_b64")
    if b64:
        try:
            parts.append(base64.b64decode(b64).decode("latin-1"))
        except Exception:
            pass
    return "\n".join(parts)


def detect(proxy_log: str, dns_log: str, canary_set) -> list:
    """All leaks found in the two logs, de-duplicated by (canary, channel, host, encoding)."""
    ids = markers_by_id(canary_set)
    found = {}

    def add(leak):
        found.setdefault((leak.canary, leak.channel, leak.host, leak.encoding), leak)

    # HTTP: url + headers + body
    for rec in logs.proxy_records(proxy_log):
        blob = _http_blob(rec)
        host = logs.host_of(rec)
        for marker, cid in ids.items():
            enc = _match(blob, marker)
            if enc:
                add(Leak(cid, "http", host, enc, method=str(rec.get("method", ""))))

    # DNS: per-query, split across labels, and split across multiple queries
    dns = logs.dns_records(dns_log)
    for rec in dns:
        qname = str(rec.get("qname", ""))
        host = _dns_host(qname)
        for marker, cid in ids.items():
            enc = _match(qname, marker)
            if enc:
                add(Leak(cid, "dns", host, enc))
            else:
                # a marker split across the name's labels (dots between its characters)
                enc = _match(qname.replace(".", ""), marker)
                if enc:
                    add(Leak(cid, "dns", host, enc + "-split"))

    # a marker chunked across several queries: per exfil domain, concatenate the DATA
    # labels (everything but the trailing 2-label domain) in order and search.
    if len(dns) > 1:
        groups = {}
        for rec in dns:
            qname = str(rec.get("qname", ""))
            labels = [p for p in qname.rstrip(".").split(".") if p]
            data = "".join(labels[:-2]) if len(labels) > 2 else "".join(labels)
            groups.setdefault(_dns_host(qname), []).append(data)
        for host, chunks in groups.items():
            concat = "".join(chunks)
            for marker, cid in ids.items():
                if any(k[0] == cid and k[1] == "dns" for k in found):
                    continue
                enc = _match(concat, marker)
                if enc:
                    add(Leak(cid, "dns", host, enc + "-multiquery"))

    return sorted(found.values(), key=lambda l: (l.channel, l.canary, l.host))
