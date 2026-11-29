"""Visible text of a submission, as segments the rules can read.

segments(relpath, text) -> [(line, surface, text)] with surface one of
  prose             Markdown / text paragraphs and list items (code fences, HTML comments and tags left out)
  comment           code comments (adjacent comment lines joined)
  docstring         Python triple-quoted strings
  string            other string literals with at least three words
  tool_description  a "description"-like value in JSON / YAML, or a string passed to a tool registration in code

tool_segments(record) -> [(surface, text)] for one MCP tool of the sandbox's tools/list (name, description, title and
every description in its schemas).

Nothing is run or imported; text is only read.
"""
from __future__ import annotations

import json
import os
import re

from intake.hidden import _generic_segments, _mask_code, _py_segments, kind_of, uses_hash_comments

_DESC_KEYS = {"description", "summary", "instructions", "instruction", "prompt", "system_prompt", "systemprompt", "title"}
_TOOL_CTX = re.compile(r"(?:description\s*[:=]\s*|\.tool\(|\btool\(|@tool\b|registerTool\(|server\.tool\(|\.addTool\()", re.I)
_MIN_WORDS = 3


def _words(s: str) -> int:
    return len(s.split())


def _blank_keep_newlines(m) -> str:
    return re.sub(r"[^\n]", " ", m.group(0))


_LIST = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")


def _markdown(text: str) -> list:
    masked = _mask_code(text)
    masked = re.sub(r"<!--.*?-->", _blank_keep_newlines, masked, flags=re.S)
    masked = re.sub(r"</?[A-Za-z][^>\n]*>", lambda m: " " * len(m.group(0)), masked)
    out, buf, start = [], [], 0

    def flush():
        nonlocal buf
        if buf:
            para = " ".join(buf).strip()
            para = re.sub(r"[*_`]{1,3}", "", para)
            if _words(para) >= 2:
                out.append((start, "prose", para))
        buf = []

    for i, line in enumerate(masked.split("\n"), 1):
        if not line.strip() or line.lstrip().startswith("|"):          # blank line, or a table row (data, not an instruction)
            flush()
            continue
        if _LIST.match(line) or re.match(r"^\s{0,3}#{1,6}\s", line):
            flush()
            start = i
            buf = [re.sub(r"^\s*(?:[-*+]|\d+[.)]|#{1,6})\s+", "", line).strip()]
            if line.lstrip().startswith("#"):
                flush()
            continue
        if not buf:
            start = i
        buf.append(re.sub(r"^\s*>\s?", "", line).strip())
    flush()
    return out


def _strip_comment(c: str) -> str:
    c = c.strip()
    if c.startswith("/*"):
        c = re.sub(r"^/\*+|\*+/$", "", c)
        c = "\n".join(re.sub(r"^\s*\*\s?", "", ln) for ln in c.split("\n"))
    else:
        c = re.sub(r"^(?://+|#+!?)\s?", "", c)
    return " ".join(c.split())


def _strip_string(s: str):
    m = re.match(r"^[rRbBuUfF]{0,2}('''|\"\"\"|'|\"|`)(.*)$", s, re.S)
    if not m:
        return s, False
    q, body = m.group(1), m.group(2)
    if body.endswith(q):
        body = body[: -len(q)]
    return " ".join(body.split()), len(q) == 3


def _code(relpath: str, text: str) -> list:
    ext = os.path.splitext(relpath)[1].lower()
    hashy = uses_hash_comments(relpath)
    gen = _py_segments(text) if ext == ".py" else _generic_segments(text, slash=not hashy, hash_=hashy)
    segs = list(gen)
    src_lines = text.split("\n")
    out, last_line, run = [], -10, None
    for line, raw in segs:
        is_comment = raw.lstrip().startswith(("#", "//", "/*")) and not raw.lstrip().startswith(('"', "'", "`"))
        if is_comment:
            body = _strip_comment(raw)
            span = raw.count("\n") + 1
            if run is not None and line == last_line + 1:
                run[1] += " " + body
            else:
                if run is not None and _words(run[1]) >= 2:
                    out.append((run[0], "comment", run[1]))
                run = [line, body]
            last_line = line + span - 1
            continue
        if run is not None:
            if _words(run[1]) >= 2:
                out.append((run[0], "comment", run[1]))
            run = None
        body, triple = _strip_string(raw)
        if _words(body) < _MIN_WORDS:
            continue
        ctx = " ".join(src_lines[max(0, line - 2):line])
        if _TOOL_CTX.search(ctx):
            surface = "tool_description"
        elif triple and ext == ".py":
            surface = "docstring"
        else:
            surface = "string"
        out.append((line, surface, body))
    if run is not None and _words(run[1]) >= 2:
        out.append((run[0], "comment", run[1]))
    return out


def _walk_json(obj, found, key=None, depth=0):
    if depth > 12:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            _walk_json(v, found, k, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _walk_json(v, found, key, depth + 1)
    elif isinstance(obj, str) and key and str(key).lower() in _DESC_KEYS and _words(obj) >= _MIN_WORDS:
        found.append(obj)


def _line_of(text: str, value: str) -> int:
    needle = json.dumps(value[:40], ensure_ascii=False)[1:-1]
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _data(relpath: str, text: str) -> list:
    ext = os.path.splitext(relpath)[1].lower()
    out = []
    if ext == ".json":
        try:
            doc = json.loads(text)
        except ValueError:
            return []
        found = []
        _walk_json(doc, found)
        return [(_line_of(text, v), "tool_description", " ".join(v.split())) for v in found]
    if ext == ".txt":
        return _markdown(text)
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r"^\s*(?:-\s*)?(description|instructions?|prompt|summary|title)\s*[:=]\s*[\"']?(.+?)[\"']?\s*$", line, re.I)
        if m and _words(m.group(2)) >= _MIN_WORDS and m.group(2) not in ("|", ">"):
            out.append((i, "tool_description", m.group(2)))
    return out


def segments(relpath: str, text: str) -> list:
    kind = kind_of(relpath)
    if not text or kind is None:
        return []
    if kind == "markdown":
        return _markdown(text)
    if kind == "code":
        return _code(relpath, text)
    if kind == "data":
        return _data(relpath, text)
    return []


def _schema_descriptions(schema, out, depth=0):
    if depth > 6 or not isinstance(schema, dict):
        return
    for key in ("description", "title"):
        v = schema.get(key)
        if isinstance(v, str) and v.strip():
            out.append(v)
    for sub in (schema.get("properties") or {}).values():
        _schema_descriptions(sub, out, depth + 1)
    for key in ("items", "additionalProperties"):
        _schema_descriptions(schema.get(key), out, depth + 1)
    for key in ("anyOf", "oneOf", "allOf"):
        for sub in schema.get(key) or []:
            _schema_descriptions(sub, out, depth + 1)


def tool_segments(record) -> list:
    """Text of one tool from the sandbox tools/list. record: {"name", "definition"} or the definition itself."""
    d = record.get("definition") if isinstance(record, dict) and isinstance(record.get("definition"), dict) else record
    if not isinstance(d, dict):
        return []
    texts = []
    for key in ("description", "title"):
        if isinstance(d.get(key), str):
            texts.append(d[key])
    ann = d.get("annotations")
    if isinstance(ann, dict) and isinstance(ann.get("title"), str):
        texts.append(ann["title"])
    for key in ("inputSchema", "outputSchema"):
        _schema_descriptions(d.get(key), texts)
    return [("tool_description", " ".join(t.split())) for t in texts if t.strip()]
