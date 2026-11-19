"""Source registry. A source is built from a config entry and has `name`, `allowed_hosts` and
`collect(fetch, store, now) -> SourceResult`. Add a new kind with register_source_kind() and a
sources.yaml entry; nothing else in the collector changes."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class ConfigError(Exception):
    pass


@dataclass
class SourceResult:
    fetched: int = 0       # items parsed / records fetched
    new: int = 0           # rows written
    duplicates: int = 0    # same hash already stored
    unchanged: int = 0     # skipped without fetching (modified stamp unchanged)
    errors: int = 0


_KINDS: dict = {}


def register_source_kind(kind: str, factory) -> None:
    """factory(cfg: dict) -> source"""
    _KINDS[kind] = factory


def check_name(cfg: dict) -> str:
    name = cfg.get("name")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ConfigError("a source needs a name of letters, digits, '.', '_' or '-'")
    return name


def https_host(url, what="url") -> str:
    parts = urlsplit(str(url))
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:
        raise ConfigError(f"{what} must be a plain https URL")
    return parts.hostname.lower()


def build_source(cfg: dict):
    if not isinstance(cfg, dict):
        raise ConfigError("each source must be a mapping")
    check_name(cfg)
    kind = cfg.get("kind")
    if kind not in _KINDS:
        raise ConfigError(f"unknown source kind {str(kind)[:40]!r}")
    return _KINDS[kind](cfg)
