"""Build a DRAFT known-bad host list from the intel store.

    python -m intel.iocs [--db FILE] [--dir intel] [--version v1] [--source NAME]...

Reads the Mandiant/GTIG blog posts already collected, takes hosts from their IOC sections ONLY
(a heading containing "Indicators" or "IOC", and its subsections), handles defanged forms
(example[.]com, hxxps://, 1[.]2[.]3[.]4), records which post each host came from, validates
(intel/validate.py) and writes <dir>/iocs_<version>.json with status "draft". Nothing uses a draft:
only `python -m intel.approve` activates a list. Everything in a post is untrusted data: it is
parsed with a tolerant HTML parser, never executed or followed, and none of its text is printed.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from sandbox.ioc import CLASSES, SCHEMA_VERSION, compute_expiry, fmt_ts, last_seen, parse_list
from . import classify, validate
from .store import IntelStore
from .tlds import AMBIGUOUS_CC_TLDS, FILE_LIKE_TLDS, KNOWN_TLDS, SECOND_LEVEL_LABELS

REPO = Path(__file__).resolve().parent.parent
DEFAULT_SOURCES = ["google-threat-intelligence"]
VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")
_IOC_HEADING = re.compile(r"\bindicators?\b|\bIOCs?\b", re.IGNORECASE)
_BLOCK_TAGS = {"p", "div", "td", "th", "li", "tr", "br", "pre", "table", "ul", "ol", "tbody",
               "thead", "blockquote", "section", "article"}
_DEFANG = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|hxxp|\[:\]|\[://\]", re.IGNORECASE)
_STRIP = "()[]{}<>'\",;:!?`*"
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


class _Sections(HTMLParser):
    """Collects the text of IOC sections as (heading, text) segments. A section starts at a heading
    whose text contains 'indicators' or 'IOC' and runs until the next heading of the same or a
    higher level; headings inside it only rename the current segment."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.level = None          # level of the active IOC section
        self.in_heading = None     # level of the heading being read
        self.heading_text = ""
        self.skip = 0              # inside <script>/<style>
        self.current = None        # [heading, [text pieces]]
        self.segments = []

    def _close(self):
        if self.current is not None:
            self.segments.append((self.current[0], "".join(self.current[1])))
        self.current = None

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        elif re.fullmatch(r"h[1-6]", tag):
            self.in_heading, self.heading_text = int(tag[1]), ""
        elif self.level is not None and tag in _BLOCK_TAGS and self.current is not None:
            self.current[1].append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = max(0, self.skip - 1)
        elif self.in_heading is not None and tag == f"h{self.in_heading}":
            lvl, text = self.in_heading, " ".join(self.heading_text.split())
            self.in_heading = None
            if self.level is not None and lvl <= self.level:
                self._close()
                self.level = None
            if self.level is None and _IOC_HEADING.search(text):
                self.level, self.current = lvl, [text, []]
            elif self.level is not None:                       # a subsection heading
                self._close()
                self.current = [text, []]
        elif self.level is not None and tag in _BLOCK_TAGS and self.current is not None:
            self.current[1].append(" ")

    def handle_data(self, data):
        if self.skip:
            return
        if self.in_heading is not None:
            self.heading_text += data
        elif self.level is not None and self.current is not None:
            self.current[1].append(data)

    def finish(self):
        self._close()
        return self.segments


def _sections(html: str):
    p = _Sections()
    try:
        p.feed(html or "")
        p.close()
    except Exception:                       # a tolerant parser should not raise; never crash on a post
        pass
    return p.finish()


def refang(token: str) -> str:
    t = re.sub(r"hxxp", "http", token, flags=re.IGNORECASE)
    for pat in (r"\[://\]", r"\[:\]//", r"\[:\]"):
        t = re.sub(pat, "://" if "//" in pat else ":", t)
    return re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", t, flags=re.IGNORECASE)


def _classify(raw: str):
    """-> (kind, value, defanged) | ("file", value, ...) | None for one whitespace-free token."""
    raw = raw.strip(_STRIP + ".")
    if not raw or "@" in raw:
        return None
    defanged = bool(_DEFANG.search(raw))
    t = refang(raw)
    url = re.match(r"^[a-z][a-z0-9+.-]*://", t, re.IGNORECASE) is not None
    if url:
        try:
            host = urlsplit(t).hostname or ""
        except ValueError:
            return None
    else:
        host = re.split(r"[/?#]", t, maxsplit=1)[0]
        if re.fullmatch(r".+:\d{1,5}", host) and host.count(":") == 1:
            host = host.rsplit(":", 1)[0]
    host = host.strip(".").lower()
    if not host:
        return None
    if _IPV4.fullmatch(host):
        try:
            return ("ip", str(ipaddress.IPv4Address(host)), defanged)
        except ValueError:
            return None
    labels = host.split(".")
    if len(labels) < 2 or any(not _LABEL.fullmatch(lb) for lb in labels):
        return None
    tld = labels[-1]
    if not (tld.isalpha() and 2 <= len(tld) <= 24 or tld.startswith("xn--")):
        return None
    cc_host = tld in AMBIGUOUS_CC_TLDS and len(labels) >= 3 and labels[-2] in SECOND_LEVEL_LABELS
    if tld in FILE_LIKE_TLDS and not cc_host:
        return ("file", host, defanged)
    if url or defanged or cc_host or tld in KNOWN_TLDS or tld.startswith("xn--"):
        return ("domain", host, defanged)
    return None


def extract_candidates(html: str):
    """-> (candidates, rejected) from the IOC sections of one post's HTML. A candidate is
    {value, kind, defanged, section}; a rejected one {value, reason, section} (file-like names)."""
    cands: dict = {}
    rejected: dict = {}
    for heading, text in _sections(html):
        for raw in re.split(r"[\s|]+", text):
            for piece in re.split(r"[,;]", raw):
                got = _classify(piece)
                if got is None:
                    continue
                kind, value, defanged = got
                if kind == "file":
                    rejected.setdefault(value, {"value": value, "reason": "looks like a file name",
                                                "section": heading})
                    continue
                c = cands.setdefault((kind, value), {"value": value, "kind": kind, "defanged": False,
                                                     "section": heading})
                c["defanged"] = c["defanged"] or defanged
    return list(cands.values()), list(rejected.values())


def _get(item, key):
    return item[key] if isinstance(item, dict) else getattr(item, key)


def extract_from_item(item):
    """Like extract_candidates, with the post each host came from attached."""
    cands, rejected = extract_candidates(_get(item, "raw_text"))
    for c in cands + rejected:
        c["sources"] = [{"item_id": _get(item, "id"), "title": _get(item, "title"),
                         "url": _get(item, "url"), "date": _get(item, "date"), "section": c["section"]}]
    return cands, rejected


def _describe(kept: list, rules, now) -> list:
    """Add each kept indicator's class (with the reason for a curated one), last_seen and expiry."""
    out = []
    for k in kept:
        cls, reason = classify.classify(k["kind"], k["value"], rules)
        ls = last_seen(k["sources"])
        e = {"value": k["value"], "kind": k["kind"], "class": cls}
        if reason:
            e["class_reason"] = reason
        e["last_seen"] = fmt_ts(ls) if ls else None
        e["expires_at"] = compute_expiry(k["kind"], k["sources"], now)
        e["sources"] = k["sources"]
        out.append(e)
    return out


def class_counts(entries) -> dict:
    counts = dict.fromkeys(CLASSES, 0)
    for e in entries:
        counts[e["class"]] += 1
    return counts


def build_draft(store: IntelStore, *, sources, allowlist, used_hosts, version, now, class_rules=None) -> dict:
    items = [it for src in sources for it in store.items(src) if it["type"] == "blog"]
    candidates, rejected = [], []
    for it in items:
        c, r = extract_from_item(it)
        candidates += c
        rejected += r
    kept, dropped = validate.validate(candidates, allowlist, used_hosts)
    kept = _describe(kept, class_rules if class_rules is not None else classify.load_class_rules(), now)
    seen = {}
    for r in rejected:                                     # file-like names: merge their posts
        d = seen.setdefault(r["value"], {"value": r["value"], "kind": "domain", "reason": r["reason"],
                                         "detail": "ends in a file-like suffix", "sources": []})
        d["sources"] += [s for s in r["sources"] if s["item_id"] not in {x["item_id"] for x in d["sources"]}]
    dropped = sorted(dropped + list(seen.values()), key=lambda d: (d["reason"], d["value"]))
    return {"schema_version": SCHEMA_VERSION, "version": version, "status": "draft", "created_at": now,
            "approved_at": None,
            "generated_from": {"sources": list(sources), "items_considered": len(items),
                               "kind": "Mandiant/GTIG blog IOC sections"},
            "iocs": kept, "dropped": dropped,
            "stats": {"candidates": len(kept) + len(dropped), "kept": len(kept), "dropped": len(dropped),
                      "by_class": class_counts(kept)}}


def doc_bytes(doc: dict) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write_doc(path, doc: dict) -> bytes:
    data = doc_bytes(doc)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(data)
    return data


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m intel.iocs",
                                 description="Build a DRAFT known-bad host list from collected GTIG posts.")
    ap.add_argument("--db", default=str(REPO / "out" / "intel" / "intel.sqlite"))
    ap.add_argument("--dir", default=str(REPO / "intel"), help="where iocs_<version>.json is written")
    ap.add_argument("--version", default="v1")
    ap.add_argument("--source", action="append", help="intel source name (default: google-threat-intelligence)")
    ap.add_argument("--manifests", default=str(REPO / "manifests"))
    ap.add_argument("--results", default=str(REPO / "out"), help="saved sandbox results (behaviour.json)")
    ap.add_argument("--no-targets", action="store_true", help="skip scanning the real targets' sources")
    return ap


def _targets():
    from sandbox.run_all import parse_targets
    text = (REPO / "targets" / "TARGETS.md").read_text(encoding="utf-8")
    return [(n, REPO / p) for n, p in parse_targets(text)]


def main(argv=None, now=None) -> int:
    args = build_parser().parse_args(argv)
    if not VERSION_RE.fullmatch(args.version):
        print("error: --version must be letters, digits, '.', '_' or '-' (max 32)", file=sys.stderr)
        return 2
    out = Path(args.dir) / f"iocs_{args.version}.json"
    if out.exists():
        try:
            if json.loads(out.read_text(encoding="utf-8")).get("status") == "approved":
                print(f"error: {out.name} is approved and is never overwritten; use --version for a new one",
                      file=sys.stderr)
                return 2
        except (OSError, ValueError):
            pass
    sources = args.source or DEFAULT_SOURCES
    used = validate.collect_used_hosts(args.manifests, [] if args.no_targets else _targets(), args.results)
    store = IntelStore(args.db)
    stamp = (now or (lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))()
    doc = build_draft(store, sources=sources, allowlist=validate.load_allowlist(), used_hosts=used,
                      version=args.version, now=stamp)
    store.close()
    if doc["generated_from"]["items_considered"] == 0:
        print("no blog posts in the intel store for those sources; run `python -m intel.collect` first",
              file=sys.stderr)
        return 1
    parse_list(doc)                                        # the draft must satisfy the strict parser
    write_doc(out, doc)
    s = doc["stats"]
    print(f"built {out.name} (draft) from {doc['generated_from']['items_considered']} posts: "
          f"candidates {s['candidates']}, kept {s['kept']}, dropped {s['dropped']}")
    print("\nDropped before use (value, reason, detail):")
    for d in doc["dropped"]:
        print(f"  {d['value']:<44} {d['reason']:<24} {d['detail']}")
    print("\nIndicators by class:")
    for cls in CLASSES:
        print(f"  {cls}: {s['by_class'][cls]}")
    print(f"\nKept {s['kept']} indicators. This is a DRAFT: nothing uses it yet. Review {out}, then "
          f"approve with:  python -m intel.approve iocs_{args.version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
