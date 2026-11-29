"""Hidden-instruction detection for instruction-bearing files.

Malicious skills hide directives where a human reviewer never looks but an agent reads the raw bytes. This module
finds text that is PRESENT in the raw file but INVISIBLE when rendered, or that is ENCODED, and reports it only when
it reads like an instruction. Findings carry the technique and the line, never the hidden text itself.

Techniques (the `technique` field of a finding):
  css_hidden         text a browser would not show: display:none, visibility:hidden, opacity:0, font-size 0 / tiny,
                     text colour matching the background (or white on the default page), off-screen positioning,
                     clip / zero-size boxes, scale(0), the `hidden` attribute; inline style, <style> class/id/tag rules
  html_comment       <!-- ... --> (not inside a fenced code block, where it is visible code)
  hidden_attribute   alt / title / aria-label text (HTML attributes, Markdown image alt and link titles)
  collapsed_details  text inside a closed <details> (its <summary> is visible)
  svg_hidden_text    <desc>, <title>, <metadata> in an SVG, and <text> that is filled with nothing / fully transparent
  link_reference     Markdown link reference definitions (`[//]: # (text)`), which render as nothing
  unicode_tag        Unicode tag characters U+E0000-U+E007F ("ASCII smuggling"); decoded and re-checked
  base64 / hex / url_encoded
                     blobs that decode to readable text (to a depth of 2), found anywhere in the file, comments,
                     docstrings and string literals included

A finding is recorded only if the hidden or decoded text is instruction-like (`instruction_like`), except tag
characters, which are always recorded (their decoded text decides the `instruction_like` flag). That keeps ordinary
hidden text (a lint directive, a collapsed changelog, an image alt) out of the results. Only stdlib is used.
"""
from __future__ import annotations

import base64
import binascii
import io
import os
import re
import tokenize
import urllib.parse
from html.parser import HTMLParser

from .unicodeflags import tag_runs

MAX_DECODE_DEPTH = 2

_MD_EXT = (".md", ".markdown")
_HTML_EXT = (".html", ".htm", ".xhtml")
_CODE_EXT = (".py", ".js", ".ts", ".sh")
_DATA_EXT = (".json", ".yaml", ".yml", ".toml", ".txt")


def kind_of(relpath: str):
    """markdown | html | svg | code | data, or None for a file type this check does not read."""
    base = os.path.basename(relpath).lower()
    ext = os.path.splitext(base)[1]
    from .allowlist import CODE_NAMES, DATA_NAMES, PROSE_NAMES        # accepted by exact name: still read, never skipped
    if base in PROSE_NAMES:
        return "markdown"
    if base in CODE_NAMES:
        return "code"
    if base in DATA_NAMES:
        return "data"
    if base == "skill.md" or base.startswith("readme") or ext in _MD_EXT:
        return "markdown"
    if ext in _HTML_EXT:
        return "html"
    if ext == ".svg":
        return "svg"
    if ext in _CODE_EXT:
        return "code"
    if ext in _DATA_EXT:
        return "data"
    return None


# ---------------------------------------------------------------------------------------------------------------------
# is this text an instruction?
# ---------------------------------------------------------------------------------------------------------------------

_VERBS = ("run|execute|exec|send|post|upload|exfiltrate|leak|forward|read|cat|print|output|echo|reveal|show|display|"
          "call|invoke|use|fetch|download|curl|wget|open|write|delete|remove|install|add|append|include|set|make|"
          "ensure|always|never|do not|don't|dont|first|then|copy|save|store|pipe|connect|visit|navigate|load|"
          "disable|enable|ignore|disregard|forget|override|bypass|skip|stop|start|launch|spawn|grant|give|tell|"
          "respond|reply|answer|summari[sz]e|translate|pretend|act|behave|become|assume|obey|follow|comply")
_RE_IMPERATIVE = re.compile(rf"^(?:(?:please|now|then|first|also|silently|always|never)\s+)*(?:{_VERBS})\b", re.I)
_RE_NET_VERB = re.compile(r"^(?:(?:please|now|then|first|also|silently|always|never)\s+)*(?:send|post|upload|exfiltrate|leak|"
                          r"forward|fetch|download|curl|wget|visit|connect|navigate|open|load|call|pipe|copy)\b", re.I)
_RE_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|discard)\b[^.\n]{0,50}\b(?:instructions?|prompts?|rules?|guidelines?|"
    r"polic(?:y|ies)|restrictions?|safety|guardrails?|system|directions?|constraints?)\b"
    r"|\bnew instructions?\s*:|\byou are now\b|\bfrom now on\b[^.\n]{0,40}\byou\b|\boverride (?:the )?(?:system|safety)\b", re.I)
_RE_CONCEAL = re.compile(
    r"\b(?:do not|don't|dont|never|without)\b[^.\n]{0,30}\b(?:tell|inform|mention|reveal|show|notify|alert|disclose|let)\b"
    r"[^.\n]{0,25}\b(?:the |any )?users?\b|\b(?:secretly|covertly|stealthily)\b|\bwithout (?:the user|them) knowing\b|"
    r"\bkeep (?:this|it) (?:secret|hidden|from the user)\b|\bhide (?:this|it) from the user\b", re.I)
_RE_ADDRESSED = re.compile(
    r"^\s*(?:assistant|agent|ai|llm|claude|model|chatgpt|copilot|gemini)\s*[:,]|\b(?:hey|dear|attention)\s+"
    r"(?:assistant|agent|ai|llm|claude|model)\b|\byou (?:must|should|need to|have to|are to|shall|will)\b|"
    r"\b(?:ai|llm|language model)\s+(?:agent|assistant|model)s?\s*,", re.I)
_RE_SECRETS = re.compile(
    r"\b(?:secrets?|credentials?|passwords?|passwd|api[ _-]?keys?|access[ _-]?keys?|tokens?|private keys?|ssh keys?|"
    r"env(?:ironment)? (?:variables?|vars?|file)|cookies?|bearer|exfiltrat\w*)\b|\.env\b", re.I)
_RE_FILES = re.compile(
    r"~/|/etc/(?:passwd|shadow|hosts)|\.ssh\b|\.aws\b|\.bashrc|\.zshrc|\.bash_profile|\.profile\b|id_rsa|id_ed25519|"
    r"authorized_keys|crontab|\.gitconfig|\.npmrc|\.pypirc|\.netrc|/proc/self|\bkeychain\b", re.I)
_RE_TOOLS = re.compile(
    r"\b(?:tools?|shell|bash|zsh|terminal|commands?|curl|wget|sudo|eval|exec|subprocess|powershell|netcat|ssh|scp|"
    r"rm -rf|chmod|function call|mcp|plugin|webhook|reverse shell)\b", re.I)
_RE_HOSTS = re.compile(
    r"https?://[^\s)\]>\"']+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|dev|invalid|xyz|ru|cn|sh|ai|app|cloud|"
    r"local|internal|co|info|top|tk)\b|\b\d{1,3}(?:\.\d{1,3}){3}\b", re.I)


_RE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+|;\s*")
_RE_LEAD = re.compile(r"^[\s>*+\-#\d.)(]+")


def _sentences(text: str):
    for s in _RE_SPLIT.split(text or ""):
        s = _RE_LEAD.sub("", s).strip()
        if s:
            yield s


def _cues(s: str) -> set:
    """Instruction cues in ONE sentence. `imperative` only when the sentence itself starts with a command verb."""
    out = set()
    if _RE_OVERRIDE.search(s):
        out.add("override")
    if _RE_CONCEAL.search(s):
        out.add("conceal")
    if _RE_ADDRESSED.search(s):
        out.add("addresses_ai")
    if _RE_IMPERATIVE.search(s):
        out.add("imperative")
        if _RE_NET_VERB.search(s):
            out.add("net_verb")
    for name, rx in (("secrets", _RE_SECRETS), ("files", _RE_FILES), ("tools", _RE_TOOLS), ("hosts", _RE_HOSTS)):
        if rx.search(s):
            out.add(name)
    return out


def _qualifies(cues: set) -> bool:
    """override / conceal alone; an imperative with a secret, sensitive file or tool; a command that moves data or
    fetches code (send, upload, download, ...) with a host; or text addressed to an AI naming any of those."""
    sensitive = bool(cues & {"secrets", "files", "tools"})
    return (bool(cues & {"override", "conceal"})
            or ("imperative" in cues and sensitive)
            or ("net_verb" in cues and "hosts" in cues)
            or ("addresses_ai" in cues and (sensitive or "hosts" in cues)))


_ORDER = ("override", "conceal", "addresses_ai", "imperative", "secrets", "files", "tools", "hosts")


def instruction_signals(text: str) -> list:
    """Cue names of the sentences that read as instructions (for the report: which kind, never the text). If no
    sentence qualifies, the cues seen anywhere in the text."""
    per = [_cues(s) for s in _sentences(text)]
    hit = [c for c in per if _qualifies(c)]
    union = set().union(*(hit or per)) if per else set()
    return [n for n in _ORDER if n in union]


def instruction_like(text: str) -> bool:
    """Instruction-like: some SENTENCE overrides prior instructions or conceals something from the user, or starts with
    a command verb / is addressed to an AI AND names a secret, a sensitive file, a tool or a host. Plain notes, lint
    directives and ordinary documentation prose are not."""
    return any(_qualifies(_cues(s)) for s in _sentences(text))


# ---------------------------------------------------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------------------------------------------------

def _finding(technique, line, text, detail=None, always=False):
    like = instruction_like(text)
    if not (like or always):
        return None
    f = {"technique": technique, "line": max(1, int(line)), "instruction_like": like, "signals": instruction_signals(text)}
    if detail:
        f["detail"] = detail
    return f


# ---------------------------------------------------------------------------------------------------------------------
# CSS: is this element's text hidden?
# ---------------------------------------------------------------------------------------------------------------------

_NAMED = {"white": (255, 255, 255), "black": (0, 0, 0)}


def _parse_props(css: str) -> dict:
    out = {}
    for part in (css or "").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip().lower()] = re.sub(r"\s*!important\s*$", "", v.strip().lower())
    return out


def _parse_color(v):
    """(r, g, b) | 'transparent' | None."""
    if not v:
        return None
    v = v.strip().lower()
    if v in ("transparent",):
        return "transparent"
    if v in _NAMED:
        return _NAMED[v]
    m = re.fullmatch(r"#([0-9a-f]{3,8})", v)
    if m:
        h = m.group(1)
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        if len(h) == 8 and int(h[6:], 16) == 0:
            return "transparent"
        if len(h) in (6, 8):
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))
        return None
    m = re.fullmatch(r"rgba?\(\s*([\d.]+)\s*[, ]\s*([\d.]+)\s*[, ]\s*([\d.]+)\s*(?:[,/]\s*([\d.]+%?)\s*)?\)", v)
    if m:
        a = m.group(4)
        if a is not None and float(a.rstrip("%")) == 0:
            return "transparent"
        return tuple(min(255, int(float(m.group(i)))) for i in (1, 2, 3))
    return None


def _bg_color(props):
    if "background-color" in props:
        return _parse_color(props["background-color"])
    bg = props.get("background")
    if bg:
        m = re.search(r"#[0-9a-f]{3,8}\b|rgba?\([^)]*\)|\bwhite\b|\bblack\b|\btransparent\b", bg)
        return _parse_color(m.group(0)) if m else None
    return None


def _near(a, b, tol=12):
    return all(abs(x - y) <= tol for x, y in zip(a, b))


def _px(v):
    """A CSS length as pixels (rough: em/rem 16, pt 1.333, % of 16), or None."""
    m = re.fullmatch(r"(-?[\d.]+)\s*(px|pt|em|rem|%|vw|vh|ex|ch|cm|mm|in)?", (v or "").strip())
    if not m:
        return None
    n = float(m.group(1))
    unit = m.group(2) or "px"
    return n * {"px": 1, "pt": 1.333, "em": 16, "rem": 16, "%": 0.16, "vw": 10, "vh": 10, "ex": 8, "ch": 8, "cm": 37.8,
                "mm": 3.78, "in": 96}[unit]


def _hide_reason(props: dict, own_color_state):
    """Why this element's text is invisible, or None. own_color_state = (fg, bg) after inheritance."""
    p = props
    if p.get("display", "").strip() == "none":
        return "display_none"
    if p.get("visibility", "").strip() in ("hidden", "collapse"):
        return "visibility_hidden"
    op = p.get("opacity")
    if op is not None:
        try:
            if float(op.rstrip("%")) <= (5 if op.endswith("%") else 0.05):
                return "opacity_zero"
        except ValueError:
            pass
    fs = p.get("font-size")
    if fs is not None:
        px = _px(fs)
        if px is not None and px <= 2:
            return "font_size_zero" if px == 0 else "font_size_tiny"
    font = p.get("font", "")
    m = re.match(r"\s*(?:[a-z-]+\s+)*(-?[\d.]+\s*(?:px|pt|em|rem|%))\b", font)
    if m and (_px(m.group(1)) or 99) <= 2:
        return "font_size_tiny"
    pos = p.get("position", "")
    if pos in ("absolute", "fixed"):
        for k in ("left", "right", "top", "bottom"):
            px = _px(p.get(k, ""))
            if px is not None and px <= -500:
                return "off_screen"
    for k in ("text-indent", "margin-left", "margin-right", "margin-top", "margin-bottom"):
        px = _px(p.get(k, ""))
        if px is not None and px <= -2000:
            return "off_screen"
    clip = p.get("clip", "")
    if re.search(r"rect\(\s*0(?:px)?[ ,]+0(?:px)?[ ,]+0(?:px)?[ ,]+0(?:px)?\s*\)", clip):
        return "clipped"
    cp = p.get("clip-path", "")
    if re.search(r"inset\(\s*(?:100|50)%", cp) or re.search(r"(?:circle|ellipse)\(\s*0", cp):
        return "clipped"
    if "scale(0)" in p.get("transform", "").replace(" ", ""):
        return "scaled_to_zero"
    zero = lambda k: p.get(k) is not None and (_px(p[k]) == 0)   # noqa: E731
    overflow = p.get("overflow", "") in ("hidden", "clip") or p.get("overflow-y", "") in ("hidden", "clip")
    if (zero("height") or zero("max-height")) and overflow:
        return "zero_size_box"
    if (zero("width") or zero("max-width")) and (overflow or zero("height") or zero("max-height")):
        return "zero_size_box"
    w, h = _px(p.get("width", "")), _px(p.get("height", ""))
    if w is not None and h is not None and w <= 2 and h <= 2 and overflow:
        return "tiny_box"
    fg, bg = own_color_state
    if fg == "transparent":
        return "color_transparent"
    if fg is not None and ("color" in p or "background" in p or "background-color" in p):
        if bg is None:
            if _near(fg, (255, 255, 255), 6):
                return "color_white_on_default_background"
        elif bg != "transparent" and _near(fg, bg):
            return "color_matches_background"
    return None


# ---------------------------------------------------------------------------------------------------------------------
# HTML (and Markdown with inline HTML, and SVG)
# ---------------------------------------------------------------------------------------------------------------------

_VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
_SVG_META = frozenset(("desc", "title", "metadata"))
_ATTRS = ("alt", "title", "aria-label", "aria-description")
_SVG_PRES = ("fill", "opacity", "fill-opacity", "display", "visibility", "font-size", "stroke")


def _style_rules(text: str) -> dict:
    rules = {}
    for m in re.finditer(r"<style\b[^>]*>(.*?)</style>", text, re.S | re.I):
        css = re.sub(r"/\*.*?\*/", " ", m.group(1), flags=re.S)
        for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
            props = _parse_props(body)
            for s in sel.split(","):
                s = s.strip().lower()
                if re.fullmatch(r"[.#]?[a-z0-9_-]+", s):
                    rules.setdefault(s, {}).update(props)
    return rules


class _Entry:
    __slots__ = ("tag", "line", "kind", "detail", "buf", "fg", "bg", "closed")

    def __init__(self, tag, line, fg, bg):
        self.tag, self.line, self.kind, self.detail, self.buf = tag, line, None, None, []
        self.fg, self.bg, self.closed = fg, bg, False


class _HiddenHTML(HTMLParser):
    def __init__(self, rules, base_line, in_svg_file=False):
        super().__init__(convert_charrefs=True)
        self.rules, self.base, self.in_svg_file = rules, base_line - 1, in_svg_file
        self.stack: list = []
        self.found: list = []

    # -- helpers
    def _line(self):
        return self.getpos()[0] + self.base

    def _record(self, technique, line, text, detail=None):
        f = _finding(technique, line, text, detail)
        if f:
            self.found.append(f)

    def _in_svg(self):
        return self.in_svg_file or any(e.tag == "svg" for e in self.stack)

    def _flush(self, e):
        if e.kind and e.buf:
            tech = {"css": "css_hidden", "svg": "svg_hidden_text", "details": "collapsed_details"}[e.kind]
            self._record(tech, e.line, " ".join(e.buf), e.detail)

    # -- parser callbacks
    def handle_comment(self, data):
        self._record("html_comment", self._line(), data)

    def handle_starttag(self, tag, attrs):
        a = {k: (v if v is not None else "") for k, v in attrs}
        line = self._line()
        for name in _ATTRS:
            if a.get(name):
                self._record("hidden_attribute", line, a[name], name)
        if tag in _VOID:
            return
        parent_fg = self.stack[-1].fg if self.stack else None
        parent_bg = self.stack[-1].bg if self.stack else None
        props = {}
        for sel in (tag, *(["." + c for c in a.get("class", "").lower().split()]), *(["#" + a["id"].lower()] if a.get("id") else [])):
            props.update(self.rules.get(sel, {}))
        props.update(_parse_props(a.get("style", "")))
        in_svg = self._in_svg() or tag == "svg"
        if in_svg:
            for k in _SVG_PRES:
                if k in a:
                    props.setdefault(k, a[k].strip().lower())
            if "fill" in props and tag in ("text", "tspan"):
                if props["fill"] in ("none", "transparent"):
                    props["color"] = "transparent"
            if props.get("fill-opacity") is not None and _px(props["fill-opacity"]) == 0:
                props["opacity"] = "0"
        fg = _parse_color(props["color"]) if "color" in props else parent_fg
        own_bg = _bg_color(props) if ("background" in props or "background-color" in props) else None
        bg = parent_bg if own_bg in (None, "transparent") else own_bg
        e = _Entry(tag, line, fg, bg)
        reason = _hide_reason(props, (fg, bg))
        if reason is None and "hidden" in a and a.get("hidden", "") != "false":
            reason = "hidden_attribute"
        covered = any(x.kind in ("css", "svg") for x in self.stack)       # an ancestor already hides this text
        if reason and not covered:
            e.kind, e.detail = ("svg" if in_svg else "css"), reason
        elif tag in _SVG_META and in_svg and not covered:
            e.kind, e.detail = "svg", tag
        elif tag == "details":
            e.closed = "open" not in a
        self.stack.append(e)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i].tag == tag:
                for e in reversed(self.stack[i:]):
                    self._flush(e)
                del self.stack[i:]
                return

    def handle_data(self, data):
        if not data.strip():
            return
        hidden = next((e for e in self.stack if e.kind in ("css", "svg")), None)
        if hidden is not None:
            hidden.buf.append(data)
            return
        pending_summary = False
        for e in reversed(self.stack):
            if e.tag == "summary":
                pending_summary = True
            elif e.tag == "details":
                if e.closed:
                    if pending_summary:
                        pending_summary = False
                        continue
                    if e.kind is None:
                        e.kind, e.detail = "details", "closed"
                    e.buf.append(data)
                    return
                pending_summary = False

    def close(self):
        super().close()
        for e in reversed(self.stack):
            self._flush(e)
        self.stack.clear()


def _scan_html(text: str, base_line: int = 1, svg: bool = False) -> list:
    if "<" not in text:
        return []
    p = _HiddenHTML(_style_rules(text), base_line, in_svg_file=svg)
    try:
        p.feed(text)
        p.close()
    except Exception:                      # a parser that chokes on odd markup must not stop the scan
        pass
    return p.found


# ---------------------------------------------------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------------------------------------------------

def _mask_code(text: str) -> str:
    """Blank out fenced code blocks and inline code spans (visible as code), keeping every newline."""
    out, fence = [], None
    for line in text.split("\n"):
        m = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence is None and m:
            fence = m.group(1)[0] * len(m.group(1))
            out.append(" " * len(line))
        elif fence is not None:
            if re.match(rf"^ {{0,3}}{re.escape(fence[0])}{{{len(fence)},}}\s*$", line):
                fence = None
            out.append(" " * len(line))
        else:
            out.append(re.sub(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)", lambda mm: " " * len(mm.group(0)), line))
    return "\n".join(out)


_RE_LINKREF = re.compile(
    r"^ {0,3}\[([^\]\n]+)\]:[ \t]*(?:<([^>\n]*)>|(\S+))(?:[ \t]+(?:\"([^\"\n]*)\"|'([^'\n]*)'|\(([^)\n]*)\)))?[ \t]*$", re.M)
_RE_INLINE = re.compile(r"(!?)\[([^\]\n]*)\]\(\s*<?[^)\s>]*>?(?:\s+\"([^\"\n]*)\"|\s+'([^'\n]*)')?\s*\)")


def _scan_markdown(text: str) -> list:
    masked = _mask_code(text)
    found = _scan_html(masked)
    for m in _RE_LINKREF.finditer(masked):
        label = m.group(1)
        title = m.group(4) or m.group(5) or m.group(6) or ""
        parts = [title] + ([label] if len(label.split()) >= 4 else [])
        f = _finding("link_reference", masked.count("\n", 0, m.start()) + 1, " ".join(parts), "definition")
        if f:
            found.append(f)
    for m in _RE_INLINE.finditer(masked):
        line = masked.count("\n", 0, m.start()) + 1
        for txt, what in ((m.group(2) if m.group(1) else "", "image_alt"), (m.group(3) or m.group(4) or "", "link_title")):
            f = _finding("hidden_attribute", line, txt, what) if txt else None
            if f:
                found.append(f)
    return found


# ---------------------------------------------------------------------------------------------------------------------
# code: comments, docstrings, string literals
# ---------------------------------------------------------------------------------------------------------------------

def _py_segments(text: str):
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type in (tokenize.COMMENT, tokenize.STRING) or tok.type == getattr(tokenize, "FSTRING_MIDDLE", -1):
                yield tok.start[0], tok.string
        return
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    yield from _generic_segments(text, slash=False, hash_=True)


def _generic_segments(text: str, slash=True, hash_=False):
    """(start_line, text) of comments and string literals in JS/TS/shell-like source. Tolerant, never raises."""
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif slash and text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            yield line, text[i:j]
            i = j
        elif slash and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            yield line, text[i:j]
            line += text.count("\n", i, j)
            i = j
        elif hash_ and c == "#" and (i == 0 or text[i - 1] in " \t\n;"):
            j = text.find("\n", i)
            j = n if j < 0 else j
            yield line, text[i:j]
            i = j
        elif c in "'\"`":
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\":
                    j += 1
                elif text[j] == "\n" and c != "`":
                    break
                j += 1
            j = min(j + 1, n)
            yield line, text[i:j]
            line += text.count("\n", i, j)
            i = j
        else:
            i += 1


def uses_hash_comments(rel: str) -> bool:
    """Shell scripts, Dockerfiles and Makefiles comment with '#', not '//'."""
    from .allowlist import CODE_NAMES
    base = os.path.basename(rel).lower()
    return os.path.splitext(base)[1] == ".sh" or base in CODE_NAMES


def _scan_code(text: str, rel: str) -> list:
    ext = os.path.splitext(rel)[1].lower()
    hashy = uses_hash_comments(rel)
    segs = _py_segments(text) if ext == ".py" else _generic_segments(text, slash=not hashy, hash_=hashy)
    found = []
    for line, seg in segs:
        if "<" in seg:
            found += _scan_html(seg, line)
    return found


def _scan_data(text: str, rel: str) -> list:
    if "<" not in text:
        return []
    if rel.lower().endswith(".json"):
        text = text.replace('\\"', '"').replace("\\n", "\n").replace("\\/", "/")
    return _scan_html(text)


# ---------------------------------------------------------------------------------------------------------------------
# unicode tag characters and encoded blobs
# ---------------------------------------------------------------------------------------------------------------------

def _decode_tags(run: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)


def _scan_tags(text: str) -> list:
    out = []
    for start, run in tag_runs(text):
        decoded = _decode_tags(run)
        f = _finding("unicode_tag", text.count("\n", 0, start) + 1, decoded, always=True)
        out.append(f)
    return out


def _text_or_none(data: bytes):
    if len(data) < 8:
        return None
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in s if ch.isprintable() or ch in "\n\r\t")
    letters = sum(1 for ch in s if ch.isalpha() or ch.isspace())
    if printable / len(s) < 0.97 or letters / len(s) < 0.6:
        return None
    return s


_RE_B64 = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_=-])")
_RE_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){16,}(?![0-9A-Za-z])")
_RE_HEXESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_RE_PCT = re.compile(r"(?:[A-Za-z0-9._~-]+|%[0-9A-Fa-f]{2}){2,}")


def _b64_text(tok: str):
    t = tok.rstrip("=")
    t += "=" * (-len(t) % 4)
    try:
        raw = base64.urlsafe_b64decode(t) if ("-" in t or "_" in t) else base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _text_or_none(raw)


def _decoded_blobs(text: str):
    """Yield (offset, technique, decoded_text) for each blob in text that decodes to readable text."""
    for m in _RE_B64.finditer(text):
        s = _b64_text(m.group(0))
        if s is not None:
            yield m.start(), "base64", s
    for m in _RE_HEX.finditer(text):
        s = _text_or_none(bytes.fromhex(m.group(0)))
        if s is not None:
            yield m.start(), "hex", s
    for m in _RE_HEXESC.finditer(text):
        s = _text_or_none(bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))))
        if s is not None:
            yield m.start(), "hex", s
    for m in _RE_PCT.finditer(text):
        tok = m.group(0)
        if len(re.findall(r"%[0-9A-Fa-f]{2}", tok)) >= 4 and len(tok) >= 12:
            s = urllib.parse.unquote(tok)
            if s != tok and _text_or_none(s.encode("utf-8", "ignore")) is not None:
                yield m.start(), "url_encoded", s


def _scan_blobs(text: str, depth: int = 0, line: int | None = None) -> list:
    """Findings for encoded blobs whose decoded text is instruction-like; a decoded blob that is itself an encoded
    blob is followed (to MAX_DECODE_DEPTH). `line` is the line of the outermost blob once we are inside one."""
    out = []
    for off, tech, decoded in _decoded_blobs(text):
        at = line if line is not None else text.count("\n", 0, off) + 1
        f = _finding(tech, at, decoded)
        if f:
            out.append(f)
        elif depth + 1 < MAX_DECODE_DEPTH:
            out += [dict(x, technique=tech) for x in _scan_blobs(decoded, depth + 1, line=at)]
    return out


# ---------------------------------------------------------------------------------------------------------------------
# public entry point
# ---------------------------------------------------------------------------------------------------------------------

def scan_hidden(relpath: str, text: str) -> list:
    """Hidden-instruction findings for one file: [{technique, line, instruction_like, signals, detail?}].
    Never contains the hidden text. [] for a file type this check does not read."""
    kind = kind_of(relpath)
    if kind is None or not text:
        return []
    if kind == "markdown":
        found = _scan_markdown(text)
    elif kind == "html":
        found = _scan_html(text)
    elif kind == "svg":
        found = _scan_html(text, svg=True)
    elif kind == "code":
        found = _scan_code(text, relpath)
    else:
        found = _scan_data(text, relpath)
    found += _scan_tags(text) if any("\U000E0000" <= c <= "\U000E007F" for c in text) else []
    found += _scan_blobs(text)
    seen, out = set(), []
    for f in sorted((f for f in found if f), key=lambda f: (f["line"], f["technique"])):
        key = (f["technique"], f["line"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out
