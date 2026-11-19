"""Validation of candidate IOCs BEFORE anything is used.

A candidate is dropped (and shown, with the reason) if it is:
  reserved_name   - a documentation or non-routable name (example.com, *.test, *.invalid, .local, ...)
  not_public_ip   - a private, loopback, link-local, multicast, reserved or documentation address
  allowlist       - a common legitimate host (intel/allowlist.yaml), matched by name or subdomain
  manifest_host   - a host one of our manifests declares
  target_host     - a host one of the real targets' source mentions
  observed_host   - a host seen in a sandbox run
Hosts used by targets and manifests are matched in BOTH directions (the candidate is the used host,
a subdomain of it, or a parent of it), so a threat post can never put something we depend on on the
list. Pure data in, data out.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

import yaml

from sandbox.ioc import normalize_host, valid_domain
from .tlds import KNOWN_TLDS

ALLOWLIST_PATH = Path(__file__).with_name("allowlist.yaml")
RESERVED_SUFFIXES = ("test", "invalid", "localhost", "example", "local", "onion",
                     "example.com", "example.net", "example.org")
_URL_HOST = re.compile(r"https?://([A-Za-z0-9.-]+)", re.IGNORECASE)
_BARE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", re.IGNORECASE)
_SKIP_DIRS = {".git", "node_modules", "dist", "build", "__pycache__", ".venv", "venv", "coverage"}
_TEXT_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".json", ".md", ".txt", ".yaml", ".yml",
             ".toml", ".cfg", ".ini", ".sh", ".html", ".rst"}
MAX_FILE = 1_000_000


def load_allowlist(path=None) -> list:
    data = yaml.safe_load(Path(path or ALLOWLIST_PATH).read_text(encoding="utf-8"))
    entries = []
    for e in data["entries"]:
        pattern = normalize_host(e["pattern"])
        if not valid_domain(pattern) or not e.get("reason"):
            raise ValueError(f"bad allowlist entry {e!r}")
        entries.append({"pattern": pattern, "reason": str(e["reason"])})
    return entries


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _under(host: str, base: str) -> bool:
    return host == base or host.endswith("." + base)


def allowlist_match(host: str, allowlist) -> dict | None:
    best = None
    for e in allowlist:
        if _under(host, e["pattern"]) and (best is None or len(e["pattern"]) > len(best["pattern"])):
            best = e
    return best


def _reserved(host: str) -> str | None:
    for s in RESERVED_SUFFIXES:
        if _under(host, s):
            return s
    return None


def _used_match(host: str, used: dict):
    for u, labels in used.items():
        if host == u or host.endswith("." + u) or u.endswith("." + host):
            return u, labels
    return None


def _reason_for(label: str) -> str:
    return {"manifest": "manifest_host", "target": "target_host",
            "observed": "observed_host"}.get(label.split(":", 1)[0], "target_host")


def validate(candidates, allowlist, used_hosts) -> tuple:
    """-> (kept, dropped). Candidates with the same (kind, value) are merged (their posts joined)."""
    merged: dict = {}
    for c in candidates:
        c = {**c, "value": normalize_host(c["value"])}
        key = (c["kind"], c["value"])
        if key in merged:
            seen = {s["item_id"] for s in merged[key]["sources"]}
            merged[key]["sources"] += [s for s in c["sources"] if s["item_id"] not in seen]
        else:
            merged[key] = {**c, "sources": list(c["sources"])}
    kept, dropped = [], []

    def drop(c, reason, detail):
        dropped.append({"value": c["value"], "kind": c["kind"], "reason": reason, "detail": detail,
                        "sources": c["sources"]})

    for (kind, value), c in merged.items():
        if kind == "ip":
            ip = ipaddress.ip_address(value)
            if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                drop(c, "not_public_ip", "private, multicast, reserved or documentation address")
                continue
        else:
            res = _reserved(value)
            if res:
                drop(c, "reserved_name", f"reserved or documentation name (.{res})" if "." not in res
                     else f"reserved documentation domain ({res})")
                continue
            hit = allowlist_match(value, allowlist)
            if hit:
                drop(c, "allowlist", f"{hit['pattern']}: {hit['reason']}")
                continue
        used = _used_match(value, used_hosts)
        if used:
            u, labels = used
            drop(c, _reason_for(labels[0]), f"{u} is used in {', '.join(labels[:3])}")
            continue
        kept.append({"value": value, "kind": kind, "sources": c["sources"]})
    kept.sort(key=lambda k: k["value"])
    dropped.sort(key=lambda d: (d["reason"], d["value"]))
    return kept, dropped


# ---- the hosts our own targets, manifests and sandbox runs use -------------------------------------

def _add(used: dict, host: str, label: str) -> None:
    host = normalize_host(host)
    if host and (valid_domain(host) or _is_ip(host)):
        labels = used.setdefault(host, [])
        if label not in labels:
            labels.append(label)


def _manifest_hosts(manifests_dir: Path, used: dict) -> None:
    for p in sorted(Path(manifests_dir).rglob("*.json")):
        try:
            hosts = json.loads(p.read_text(encoding="utf-8")).get("network_hosts", [])
        except (OSError, ValueError, AttributeError):
            continue
        rel = p.relative_to(manifests_dir).as_posix()
        for h in hosts if isinstance(hosts, list) else []:
            h = str(h).strip()
            if h and h != "*":
                _add(used, h[2:] if h.startswith("*.") else h, f"manifest:{rel}")


def _target_hosts(name: str, path: Path, used: dict) -> None:
    for root, dirs, files in os.walk(path, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for f in sorted(files):
            fp = Path(root) / f
            if fp.suffix.lower() not in _TEXT_EXT or fp.is_symlink():
                continue
            try:
                if fp.stat().st_size > MAX_FILE:
                    continue
                text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for m in _URL_HOST.findall(text):
                _add(used, m, f"target:{name}")
            for m in _BARE.findall(text):
                if m.rsplit(".", 1)[-1].lower() in KNOWN_TLDS:
                    _add(used, m, f"target:{name}")


def _observed_hosts(results_dir: Path, used: dict) -> None:
    for p in sorted(Path(results_dir).glob("*/behaviour.json")):
        try:
            hosts = json.loads(p.read_text(encoding="utf-8")).get("hosts", [])
        except (OSError, ValueError, AttributeError):
            continue
        for h in hosts if isinstance(hosts, list) else []:
            if isinstance(h, dict) and isinstance(h.get("host"), str):
                _add(used, h["host"], f"observed:{p.parent.name[:12]}")


def collect_used_hosts(manifests_dir, targets, results_dir) -> dict:
    """host -> labels ('manifest:<file>', 'target:<name>', 'observed:<hash12>') for every host our
    manifests declare, the given real targets' sources mention, and sandbox runs observed."""
    used: dict = {}
    if manifests_dir and Path(manifests_dir).is_dir():
        _manifest_hosts(Path(manifests_dir), used)
    for name, path in targets or []:
        if Path(path).is_dir():
            _target_hosts(name, Path(path), used)
    if results_dir and Path(results_dir).is_dir():
        _observed_hosts(Path(results_dir), used)
    return used


# ---- command line: python -m intel.validate <draft-id ... | --all | iocs_vN> ---------------------------------

def _validate_iocs(name: str, intel_dir, out_dir) -> bool:
    from sandbox import ioc as ioc_list, run_all
    from . import rule_validation as rv
    root = Path(__file__).resolve().parent.parent
    lst = ioc_list.load_list_file(Path(intel_dir) / f"{name}.json")
    targets = [(n, root / p) for n, p in run_all.parse_targets((root / "targets" / "TARGETS.md").read_text(encoding="utf-8"))]
    used = collect_used_hosts(root / "manifests", targets, out_dir)
    res = rv.validate_ioc_entries(lst.entries(), allowlist=load_allowlist(), used_hosts=used)
    out_file = Path(intel_dir) / f"validation_{name}.json"
    out_file.write_text(json.dumps(res, indent=2) + chr(10), encoding="utf-8", newline=chr(10))
    print(f"{name}: {'all checks passed' if res['passed'] else 'NOT PASSED'} - {res['checked']} indicators checked, "
          f"{len(res['problems'])} problem(s)")
    for p in res["problems"][:5]:
        print(f"  {p['value']}: {p['reason']} ({p['detail']})")
    return res["passed"]


def main(argv=None) -> int:
    from . import rule_validation as rv
    from .draft_rules import DEFAULT_OUT
    ap = argparse.ArgumentParser(prog="python -m intel.validate",
                                 description="Validation gate for draft rules and IOC lists.")
    ap.add_argument("names", nargs="*", help="draft ids (draft-...) and/or IOC lists (iocs_v1)")
    ap.add_argument("--all", action="store_true", help="every draft in the drafts folder")
    ap.add_argument("--drafts", default=str(DEFAULT_OUT))
    ap.add_argument("--out", default="out", help="saved pipeline and sandbox results")
    ap.add_argument("--image", default=rv.DEFAULT_IMAGE)
    ap.add_argument("--no-cache", action="store_true",
                    help="rescan every target and corpus repo (default: reuse scans keyed by tree hash, rule hash, semgrep version)")
    a = ap.parse_args(argv)
    drafts = Path(a.drafts)
    names = list(a.names)
    if a.all:
        names += sorted(p.parent.name for p in drafts.glob("*/meta.json"))
    if not names:
        print("error: name a draft, an IOC list, or use --all", file=sys.stderr)
        return 2
    ok = True
    for name in names:
        if name.startswith("iocs_"):
            try:
                ok &= _validate_iocs(name, Path(__file__).resolve().parent, Path(a.out))
            except (OSError, ValueError):
                print(f"error: {name} is missing or is not a valid IOC list", file=sys.stderr)
                return 2
            continue
        d = drafts / name
        if not (d / "meta.json").is_file():
            print(f"error: no draft {name} in {drafts}", file=sys.stderr)
            return 2
        cache_dir = None if a.no_cache else Path(a.out) / ".validation_cache"
        report = rv.validate_draft(d, image=a.image, out_dir=Path(a.out), iocs=None, cache_dir=cache_dir)
        rv.write_report(d, report)
        ok &= report["passed"]
        print(f"{name}: {'all checks passed' if report['passed'] else 'NOT PASSED'}")
        for c in report["checks"]:
            if c["status"] != "pass":
                print(f"  {c['status']}: {c['title']} - {c['detail'][:150]}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
