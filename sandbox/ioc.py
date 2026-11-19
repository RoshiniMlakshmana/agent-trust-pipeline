"""The known-bad host (IOC) list as the sandbox and scoring consume it.

Standard library only, because the proxy and DNS-logger containers import it too. A list is used
ONLY when it is approved: intel/approved.json names the file and holds its SHA-256, the file says
status "approved", and the bytes still hash to that value. A draft, an edited file, a pointer that
names a path outside the folder, or anything malformed means no list at all (never a partial one).

Each indicator has a class: attacker_infra (the default for domains), abused_service (a legitimate
service attackers abuse), compromised_site (a legitimate site that was compromised) or ip. Only
attacker_infra is blocked outright; the others need review.

Each indicator expires: ip 90 days, everything else 365 days, counted from the NEWEST source post
that listed it (so a re-sighting in a newer post extends it). An expired indicator stays in the file
but is not enforced: match() skips it.

Matching: a domain IOC matches that name and every subdomain; an IP IOC matches exactly.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA_VERSION = "1"
POINTER_NAME = "approved.json"
INTEL_DIR = Path(__file__).resolve().parent.parent / "intel"
CLASSES = ("attacker_infra", "abused_service", "compromised_site", "ip")
IP_TTL_DAYS = 90
DOMAIN_TTL_DAYS = 365
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.)+(?:[a-z]{{2,24}}|xn--[a-z0-9-]{{1,59}})")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json")
_FRACTION = re.compile(r"(\.\d{6})\d+")


def normalize_host(value) -> str:
    """Lower-case host with brackets, a :port and a trailing dot removed ("" for None)."""
    if value is None:
        return ""
    h = str(value).strip().lower()
    if h.startswith("["):
        h = h[1:].split("]", 1)[0]
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h.rstrip(".") if not _is_ip(h) else h


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def valid_domain(h: str) -> bool:
    return len(h) <= 253 and _DOMAIN.fullmatch(h) is not None


# ---- time -----------------------------------------------------------------------------------------------

def parse_ts(value):
    """A timezone-aware UTC datetime from an ISO 8601 string (date or date-time, 'Z' or offset,
    any number of fractional digits), or None."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value.strip():
        return None
    s = _FRACTION.sub(r"\1", value.strip().replace("Z", "+00:00"))
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def fmt_ts(dt) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now(now):
    return parse_ts(now) if now is not None else datetime.now(timezone.utc)


def last_seen(sources):
    """The newest source-post date, or None when no source has a usable date."""
    dates = [d for d in (parse_ts(s.get("date")) for s in sources if isinstance(s, dict)) if d]
    return max(dates) if dates else None


def compute_expiry(kind: str, sources, fallback=None):
    """ISO expiry: newest source post (else `fallback`) + 90 days for an ip, 365 days otherwise;
    None if there is no date at all."""
    base = last_seen(sources) or (parse_ts(fallback) if fallback is not None else None)
    if base is None:
        return None
    return fmt_ts(base + timedelta(days=IP_TTL_DAYS if kind == "ip" else DOMAIN_TTL_DAYS))


def default_class(kind: str) -> str:
    return "ip" if kind == "ip" else "attacker_infra"


class IocList:
    def __init__(self, doc: dict):
        self.version = doc["version"]
        self.status = doc["status"]
        self.created_at = doc.get("created_at")
        self.approved_at = doc.get("approved_at")
        self.sha256 = None
        self.path = None
        self._domains: dict = {}
        self._ips: dict = {}
        self._exp: dict = {}
        for e in doc["iocs"]:
            (self._ips if e["kind"] == "ip" else self._domains)[e["value"]] = e
            self._exp[e["value"]] = parse_ts(e.get("expires_at"))

    def __len__(self) -> int:
        return len(self._domains) + len(self._ips)

    def _live(self, rec, now) -> bool:
        exp = self._exp.get(rec["value"])
        return exp is None or now < exp

    def match(self, host, now=None):
        """The live (unexpired) IOC record covering `host`, or None."""
        h = normalize_host(host)
        if not h:
            return None
        now = _now(now)
        if _is_ip(h):
            rec = self._ips.get(str(ipaddress.ip_address(h)))
            return rec if rec is not None and self._live(rec, now) else None
        labels = h.split(".")
        for i in range(len(labels) - 1):
            rec = self._domains.get(".".join(labels[i:]))
            if rec is not None and self._live(rec, now):
                return rec
        return None

    def match_declared(self, pattern, now=None):
        """For a host a manifest DECLARES (may be '*.x' or 'x:port'): a hit if the pattern names a
        live IOC or one of its subdomains, or is a wildcard/parent that would cover a live IOC
        domain. A bare '*' (any host the user supplies) and a TLD-wide pattern are not claims."""
        p = str(pattern or "").strip().lower()
        if not p or p == "*":
            return None
        if p.startswith("*."):
            p = p[2:]
        p = normalize_host(p)
        now = _now(now)
        hit = self.match(p, now)
        if hit is not None:
            return hit
        if not _is_ip(p) and p.count(".") >= 1:
            for d, rec in self._domains.items():
                if (d == p or d.endswith("." + p)) and self._live(rec, now):
                    return rec
        return None

    def entries(self) -> list:
        return list(self._domains.values()) + list(self._ips.values())

    def counts(self, now=None) -> dict:
        """Totals: how many, per class, how many are expired (kept but not enforced)."""
        now = _now(now)
        by_class = dict.fromkeys(CLASSES, 0)
        expired = 0
        for rec in self.entries():
            by_class[rec["class"]] += 1
            expired += 0 if self._live(rec, now) else 1
        return {"total": len(self), "enforced": len(self) - expired, "expired": expired,
                "by_class": by_class}


def parse_list(doc) -> IocList:
    """Validate a decoded list document strictly; ValueError on anything off."""
    if not isinstance(doc, dict) or doc.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("not an IOC list (schema_version)")
    if not isinstance(doc.get("version"), str) or not _VERSION.fullmatch(doc["version"]):
        raise ValueError("bad list version")
    if doc.get("status") not in ("draft", "approved"):
        raise ValueError("bad list status")
    if not isinstance(doc.get("iocs"), list):
        raise ValueError("iocs must be a list")
    clean = {}
    for e in doc["iocs"]:
        if not isinstance(e, dict) or not isinstance(e.get("value"), str):
            raise ValueError("malformed IOC entry")
        kind = e.get("kind")
        value = normalize_host(e["value"])
        if kind == "ip":
            if not _is_ip(value):
                raise ValueError("bad IP IOC")
            value = str(ipaddress.ip_address(value))
        elif kind == "domain":
            if not valid_domain(value):
                raise ValueError("bad domain IOC")
        else:
            raise ValueError("bad IOC kind")
        cls = e.get("class") or default_class(kind)
        if cls not in CLASSES or (cls == "ip") != (kind == "ip"):
            raise ValueError("bad IOC class")
        sources = e.get("sources", [])
        if not isinstance(sources, list) or not all(isinstance(s, dict) for s in sources):
            raise ValueError("bad IOC sources")
        if e.get("expires_at") is not None:
            exp = parse_ts(e["expires_at"])
            if exp is None:
                raise ValueError("bad expires_at")
            expires = fmt_ts(exp)
        else:
            expires = compute_expiry(kind, sources, doc.get("created_at"))
        clean[(kind, value)] = {**e, "value": value, "class": cls, "sources": sources,
                                "expires_at": expires}
    return IocList({**doc, "iocs": list(clean.values())})


def load_list_file(path) -> IocList:
    data = Path(path).read_bytes()
    lst = parse_list(json.loads(data.decode("utf-8")))
    lst.sha256 = hashlib.sha256(data).hexdigest()
    lst.path = Path(path)
    return lst


def load_from_env(environ=None, name="ATP_IOC_LIST"):
    """The list the infra containers were given (a read-only file whose path is in ATP_IOC_LIST), or
    None. A file that cannot be read is reported on stderr and ignored: the host side re-checks every
    contacted host against the approved list when it scores, so this layer is best-effort."""
    path = (environ if environ is not None else os.environ).get(name)
    if not path:
        return None
    try:
        return load_list_file(path)
    except (OSError, ValueError):
        sys.stderr.write("ioc list could not be loaded; running without it\n")
        return None


def load_approved(intel_dir=None):
    """The approved list, or None. Needs the pointer, a matching SHA-256 and status 'approved'."""
    base = Path(intel_dir) if intel_dir else INTEL_DIR
    try:
        ptr = json.loads((base / POINTER_NAME).read_text(encoding="utf-8"))
        name = ptr["file"]
        if not isinstance(name, str) or not _FILE.fullmatch(name):
            return None
        lst = load_list_file(base / name)
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if lst.status != "approved" or lst.sha256 != ptr.get("sha256"):
        return None
    return lst


def approved_path(intel_dir=None):
    lst = load_approved(intel_dir)
    return lst.path if lst else None
