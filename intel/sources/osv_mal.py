"""OSV.dev malicious-package entries (MAL- ids) for one ecosystem (PyPI or npm).

OSV publishes, per ecosystem, a listing `<ecosystem>/modified_id.csv` ("<modified>,<id>", newest
first) and one JSON record per id at `<ecosystem>/<id>.json`. We read the listing, keep only ids
that match MAL-YYYY-N exactly (an id is used to build a URL, so it is validated first), take the
newest `max_items`, and fetch a record only when its modified stamp is new. The record JSON is
stored verbatim as the item's raw text."""
from __future__ import annotations

import json
import re

from ..fetch import FetchError
from ..item import Item, make_item
from .base import ConfigError, SourceResult, check_name, https_host

DEFAULT_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = ("PyPI", "npm")
_MAL_ID = re.compile(r"MAL-\d{4}-\d{1,9}")
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T[0-9:.]+Z")


def valid_mal_id(value) -> bool:
    return isinstance(value, str) and _MAL_ID.fullmatch(value) is not None


def parse_modified_csv(text: str) -> list:
    """[(modified, id)] for valid MAL- ids only, newest first. Other lines are ignored."""
    rows = []
    for line in text.splitlines():
        modified, sep, item_id = line.strip().partition(",")
        if sep and _STAMP.fullmatch(modified) and valid_mal_id(item_id):
            rows.append((modified, item_id))
    rows.sort(key=lambda r: r[0], reverse=True)
    return rows


def record_to_item(text: str, *, expected_id: str, source: str, ecosystem: str, base_url: str,
                   fetched_at: str) -> Item:
    rec = json.loads(text)
    if not isinstance(rec, dict) or rec.get("id") != expected_id:
        raise ValueError("record id does not match the requested id")
    date = rec.get("published") or rec.get("modified")
    summary = rec.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        pkgs = [a.get("package", {}).get("name") for a in rec.get("affected", [])
                if isinstance(a, dict) and isinstance(a.get("package"), dict)]
        name = next((p for p in pkgs if isinstance(p, str)), "unknown package")
        summary = f"{expected_id}: malicious package {name} ({ecosystem})"
    return make_item(source=source, id=expected_id, date=date if isinstance(date, str) else None,
                     title=summary, type="malicious-package", raw_text=text,
                     url=f"{base_url}/{ecosystem}/{expected_id}.json", fetched_at=fetched_at)


class OsvMalSource:
    kind = "osv_mal"

    def __init__(self, name, ecosystem, max_items=200, base_url=DEFAULT_BASE):
        if ecosystem not in ECOSYSTEMS:
            raise ConfigError(f"ecosystem must be one of {', '.join(ECOSYSTEMS)}")
        self.name, self.ecosystem, self.max_items = name, ecosystem, int(max_items)
        self.base_url = str(base_url).rstrip("/")
        self.allowed_hosts = [https_host(self.base_url, "base_url")]

    def collect(self, fetch, store, now) -> SourceResult:
        r = SourceResult()
        try:
            listing = fetch(f"{self.base_url}/{self.ecosystem}/modified_id.csv")
        except FetchError:
            r.errors = 1
            return r
        rows = parse_modified_csv(listing.decode("utf-8", errors="replace"))[:self.max_items]
        for modified, item_id in rows:
            if store.seen_modified(self.name, item_id) == modified:
                r.unchanged += 1
                continue
            try:
                raw = fetch(f"{self.base_url}/{self.ecosystem}/{item_id}.json")
                item = record_to_item(raw.decode("utf-8", errors="replace"), expected_id=item_id,
                                      source=self.name, ecosystem=self.ecosystem,
                                      base_url=self.base_url, fetched_at=now)
            except (FetchError, ValueError):
                r.errors += 1
                continue
            r.fetched += 1
            if store.add(item):
                r.new += 1
            else:
                r.duplicates += 1
            store.mark_seen(self.name, item_id, modified)
        return r


def from_config(cfg: dict) -> OsvMalSource:
    return OsvMalSource(check_name(cfg), cfg.get("ecosystem"), cfg.get("max_items", 200),
                        cfg.get("base_url", DEFAULT_BASE))
