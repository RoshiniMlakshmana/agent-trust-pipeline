"""RSS 2.0 source (the Google Threat Intelligence blog feed).

The feed is untrusted XML. DOCTYPE and ENTITY declarations are refused outright (no entity tricks,
no external DTDs), the parse is size-bounded by the fetcher, and item text is stored verbatim as
data: HTML is never rendered, links are never followed, nothing is run."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import timezone
from email.utils import parsedate_to_datetime

from ..fetch import FetchError
from ..item import Item, make_item
from .base import SourceResult, check_name, https_host

CONTENT_ENCODED = "{http://purl.org/rss/1.0/modules/content/}encoded"
_FORBIDDEN = re.compile(rb"<!DOCTYPE|<!ENTITY", re.IGNORECASE)


class FeedError(Exception):
    pass


def _iso(value):
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError, IndexError):
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(el):
    return (el.text or "") if el is not None else ""


def parse_rss(data: bytes, *, source: str, item_type: str, fetched_at: str,
              max_items: int | None = None) -> list:
    if not data or not data.strip():
        raise FeedError("empty feed")
    if _FORBIDDEN.search(data):
        raise FeedError("feed declares a DOCTYPE or ENTITY, which is refused")
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise FeedError("malformed feed") from None
    if root.tag != "rss":
        raise FeedError("not an RSS 2.0 feed")
    out: list[Item] = []
    for el in root.iter("item"):
        guid, link = _text(el.find("guid")).strip(), _text(el.find("link")).strip()
        item_id = guid or link
        if not item_id:
            continue
        raw = _text(el.find(CONTENT_ENCODED)) or _text(el.find("description"))
        out.append(make_item(source=source, id=item_id, date=_iso(_text(el.find("pubDate"))),
                             title=_text(el.find("title")).strip(), type=item_type,
                             raw_text=raw, url=link, fetched_at=fetched_at))
        if max_items and len(out) >= max_items:
            break
    return out


class RssSource:
    kind = "rss"

    def __init__(self, name, url, item_type="blog", allowed_hosts=None, max_items=None):
        self.name, self.url, self.item_type, self.max_items = name, url, item_type, max_items
        host = https_host(url)
        self.allowed_hosts = list(allowed_hosts) if allowed_hosts else [host]

    def collect(self, fetch, store, now) -> SourceResult:
        r = SourceResult()
        try:
            data = fetch(self.url)
            items = parse_rss(data, source=self.name, item_type=self.item_type, fetched_at=now,
                              max_items=self.max_items)
        except (FetchError, FeedError):
            r.errors = 1
            return r
        r.fetched = len(items)
        for it in items:
            if store.add(it):
                r.new += 1
            else:
                r.duplicates += 1
        return r


def from_config(cfg: dict) -> RssSource:
    return RssSource(check_name(cfg), cfg.get("url", ""), cfg.get("item_type", "blog"),
                     cfg.get("allowed_hosts"), cfg.get("max_items"))
