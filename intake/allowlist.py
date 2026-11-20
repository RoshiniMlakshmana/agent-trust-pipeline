"""File-type allowlist and classification.

Phase 1 reads text source only. Files whose extension is not on the allowlist, or
whose bytes are not decodable text, are recorded in intake's rejected_files and never
unpacked, imported or run (CLAUDE.md rule 1).
"""
from __future__ import annotations

# Extensions we accept as scannable text (from CLAUDE.md).
ALLOWED_EXTENSIONS = frozenset(
    {".md", ".py", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".txt", ".sh", ".html", ".htm", ".svg"}
)

# Archives: recorded, never unpacked.
ARCHIVE_EXTENSIONS = frozenset(
    {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".rar",
     ".jar", ".war", ".whl", ".egg"}
)


def reject_reason_for_extension(ext: str) -> str | None:
    """Reason to reject based on extension alone, or None if the extension is allowed."""
    ext_l = ext.lower()
    if ext_l in ALLOWED_EXTENSIONS:
        return None
    if ext_l == ".pyc":
        return "compiled Python bytecode (.pyc); recorded, not analysed"
    if ext_l in ARCHIVE_EXTENSIONS:
        return f"archive file type '{ext_l}'; recorded, not unpacked"
    if not ext_l:
        return "no file extension; not on the allowlist"
    return f"disallowed file type '{ext_l}'; not on the allowlist"


def looks_binary(data: bytes) -> bool:
    """True if the bytes are not decodable UTF-8 text or contain a NUL byte."""
    if b"\x00" in data:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False if data == b"" else True
    return False
