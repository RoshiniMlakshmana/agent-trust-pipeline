"""The local SQLite store. Every statement is parameterised: item text is untrusted and is only
ever bound as a value, never spliced into SQL."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from .item import Item

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    pk         INTEGER PRIMARY KEY AUTOINCREMENT,
    source     TEXT NOT NULL,
    id         TEXT NOT NULL,
    date       TEXT,
    title      TEXT NOT NULL,
    type       TEXT NOT NULL,
    raw_text   TEXT NOT NULL,
    url        TEXT,
    fetched_at TEXT NOT NULL,
    hash       TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS items_source_id ON items (source, id);
CREATE TABLE IF NOT EXISTS seen (
    source   TEXT NOT NULL,
    id       TEXT NOT NULL,
    modified TEXT NOT NULL,
    PRIMARY KEY (source, id)
);
"""


class IntelStore:
    def __init__(self, path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def add(self, item: Item) -> bool:
        """Insert unless an item with the same hash exists. True if a new row was written."""
        cur = self.db.execute(
            "INSERT OR IGNORE INTO items (source, id, date, title, type, raw_text, url, fetched_at, hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (item.source, item.id, item.date, item.title, item.type, item.raw_text, item.url,
             item.fetched_at, item.hash))
        self.db.commit()
        return cur.rowcount == 1

    def count(self, source: str | None = None) -> int:
        if source is None:
            return self.db.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        return self.db.execute("SELECT COUNT(*) FROM items WHERE source = ?", (source,)).fetchone()[0]

    def items(self, source: str | None = None) -> list:
        sql = "SELECT source, id, date, title, type, raw_text, url, fetched_at, hash FROM items"
        args: tuple = ()
        if source is not None:
            sql, args = sql + " WHERE source = ?", (source,)
        return [dict(r) for r in self.db.execute(sql + " ORDER BY pk", args)]

    def seen_modified(self, source: str, item_id: str):
        row = self.db.execute("SELECT modified FROM seen WHERE source = ? AND id = ?",
                              (source, item_id)).fetchone()
        return row["modified"] if row else None

    def mark_seen(self, source: str, item_id: str, modified: str) -> None:
        self.db.execute("INSERT INTO seen (source, id, modified) VALUES (?, ?, ?) "
                        "ON CONFLICT(source, id) DO UPDATE SET modified = excluded.modified",
                        (source, item_id, modified))
        self.db.commit()

    def close(self) -> None:
        self.db.close()
