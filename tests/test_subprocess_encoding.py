"""Docker and git emit UTF-8. On Windows `text=True` alone decodes with the locale code page
(cp1252), which kills a reader thread on a byte like 0x90 and silently loses that stream
(a scanner's stderr, an image label). Every text-decoding subprocess call in the pipeline
must say encoding="utf-8" and errors="replace"."""
import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FILES = [ROOT / "scanners" / "runner.py", ROOT / "intake" / "fetch.py"]
CALLS = {"run", "Popen", "check_output", "check_call"}


def _text_calls(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in CALLS
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"):
            continue
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        if any(isinstance(kw.get(n), ast.Constant) and kw[n].value is True
               for n in ("text", "universal_newlines")):
            yield node.lineno, kw


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_text_subprocess_calls_decode_as_utf8(path):
    calls = list(_text_calls(path))
    assert calls, "expected text-mode subprocess calls in " + path.name
    bad = []
    for lineno, kw in calls:
        enc, err = kw.get("encoding"), kw.get("errors")
        if not (isinstance(enc, ast.Constant) and enc.value == "utf-8"
                and isinstance(err, ast.Constant) and err.value == "replace"):
            bad.append(lineno)
    assert not bad, f"{path.name}: text-mode subprocess call(s) at line(s) {bad} lack " \
                    'encoding="utf-8", errors="replace"'
