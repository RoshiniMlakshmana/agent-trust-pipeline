"""The known-bad host (IOC) list as the sandbox and scoring consume it.

Standard library only, because the proxy and DNS-logger containers import it too. A list is used
ONLY when it is approved: intel/approved.json names the file and holds its SHA-256, the file says
status "approved", and the bytes still hash to that value. A draft, an edited file, a pointer that
names a path outside the folder, or anything malformed means no list at all (never a partial one).

Matching: a domain IOC matches that name and every subdomain; an IP IOC matches exactly.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

SCHEMA_VERSION = "1"
POINTER_NAME = "approved.json"
INTEL_DIR = Path(__file__).resolve().parent.parent / "intel"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.)+(?:[a-z]{{2,24}}|xn--[a-z0-9-]{{1,59}})")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json")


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
        for e in doc["iocs"]:
            (self._ips if e["kind"] == "ip" else self._domains)[e["value"]] = e

    def __len__(self) -> int:
        return len(self._domains) + len(self._ips)

    def match(self, host):
        """The IOC record covering `host`, or None."""
        h = normalize_host(host)
        if not h:
            return None
        if _is_ip(h):
            return self._ips.get(str(ipaddress.ip_address(h)))
        labels = h.split(".")
        for i in range(len(labels) - 1):
            rec = self._domains.get(".".join(labels[i:]))
            if rec is not None:
                return rec
        return None

    def match_declared(self, pattern):
        """For a host a manifest DECLARES (may be '*.x' or 'x:port'): a hit if the pattern names an
        IOC or one of its subdomains, or is a wildcard/parent that would cover an IOC domain. A bare
        '*' (any host the user supplies) and a TLD-wide pattern are not claims about an IOC."""
        p = str(pattern or "").strip().lower()
        if not p or p == "*":
            return None
        if p.startswith("*."):
            p = p[2:]
        p = normalize_host(p)
        hit = self.match(p)
        if hit is not None:
            return hit
        if not _is_ip(p) and p.count(".") >= 1:
            for d, rec in self._domains.items():
                if d == p or d.endswith("." + p):
                    return rec
        return None

    def entries(self) -> list:
        return list(self._domains.values()) + list(self._ips.values())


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
        sources = e.get("sources", [])
        if not isinstance(sources, list) or not all(isinstance(s, dict) for s in sources):
            raise ValueError("bad IOC sources")
        clean[(kind, value)] = {**e, "value": value, "sources": sources}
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
