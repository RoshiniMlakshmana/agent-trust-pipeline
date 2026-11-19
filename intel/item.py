"""One collected item and its content hash."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

MAX_ID = 300
MAX_TITLE = 500
MAX_URL = 1000
MAX_RAW = 2_000_000          # characters of raw text kept per item


@dataclass(frozen=True)
class Item:
    source: str
    id: str
    date: str | None          # ISO 8601 UTC, or None when the source gave no usable date
    title: str
    type: str
    raw_text: str
    url: str
    fetched_at: str
    hash: str


def compute_hash(source: str, item_id: str, raw_text: str) -> str:
    """SHA-256 over source, id and raw text. The same content seen again has the same hash and
    is skipped; changed content under the same id is a new row."""
    return hashlib.sha256("\0".join([source, item_id, raw_text]).encode("utf-8")).hexdigest()


def make_item(*, source, id, date, title, type, raw_text, url="", fetched_at) -> Item:
    """Build an Item, capping field lengths (text is cut, never dropped)."""
    item_id = str(id)[:MAX_ID]
    raw = str(raw_text or "")[:MAX_RAW]
    return Item(source=str(source), id=item_id, date=date, title=str(title or "")[:MAX_TITLE],
                type=str(type), raw_text=raw, url=str(url or "")[:MAX_URL],
                fetched_at=fetched_at, hash=compute_hash(str(source), item_id, raw))
