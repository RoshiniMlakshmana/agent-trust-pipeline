"""python -m intel.collect  --  collect enabled sources into the local SQLite store.

    python -m intel.collect [--config FILE] [--db FILE] [--source NAME]... [--limit N]

Prints counts per source only: nothing from an item (title, text, id of a blog post) is ever
echoed, because it is untrusted. Exit code: 0 all sources ok, 1 a source had errors, 2 usage or
config error."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .fetch import make_fetcher
from .sources import ConfigError, build_source
from .store import IntelStore

DEFAULT_CONFIG = Path(__file__).with_name("sources.yaml")
DEFAULT_DB = Path(__file__).resolve().parent.parent / "out" / "intel" / "intel.sqlite"


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m intel.collect",
                                 description="Collect threat-intel items into a local SQLite store.")
    ap.add_argument("--config", default=str(DEFAULT_CONFIG), help="sources file (default: intel/sources.yaml)")
    ap.add_argument("--db", default=str(DEFAULT_DB), help="SQLite file (default: out/intel/intel.sqlite)")
    ap.add_argument("--source", action="append", help="only this source name (repeatable)")
    ap.add_argument("--limit", type=int, help="override max_items for the sources that have one")
    return ap


def load_config(path) -> list:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        raise ConfigError("config must be a mapping with a 'sources' list")
    return data["sources"]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None, fetch_factory=None, now=None) -> int:
    args = build_parser().parse_args(argv)
    now = now or _now
    try:
        entries = load_config(args.config)
        sources = [build_source(c) for c in entries if not isinstance(c, dict) or c.get("enabled", True)]
        if args.source:
            known = {s.name for s in sources}
            unknown = [n for n in args.source if n not in known]
            if unknown:
                raise ConfigError("unknown source name(s): " + ", ".join(unknown))
            sources = [s for s in sources if s.name in args.source]
    except (ConfigError, OSError, yaml.YAMLError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    if args.limit is not None:
        for s in sources:
            if hasattr(s, "max_items"):
                s.max_items = args.limit
    factory = fetch_factory or (lambda src: make_fetcher(src.allowed_hosts))
    store = IntelStore(args.db)
    failed = False
    try:
        for src in sources:
            try:
                r = src.collect(factory(src), store, now())
            except Exception as exc:                         # one source must not stop the others
                print(f"{src.name}: failed ({type(exc).__name__})")
                failed = True
                continue
            print(f"{src.name}: fetched={r.fetched} new={r.new} duplicates={r.duplicates} "
                  f"unchanged={r.unchanged} errors={r.errors}")
            failed = failed or r.errors > 0
        print(f"store: {store.count()} items in {args.db}")
    finally:
        store.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
