"""CI installs exactly what the local test image installs, so an upstream release cannot turn CI red on its own.

2026-12-04: CI resolved unpinned transitive dependencies from pyproject and picked up opentelemetry-api 1.46.0, which
breaks fastapi 0.162.0's telemetry hook (162 web tests failed with a get_logger() TypeError on a docs-only commit).
The UI and docker/Dockerfile.test already install the hash-locked set docker/locks/ui.txt (opentelemetry-api 1.45.2).
"""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CI = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
DOCKERFILE = (REPO / "docker" / "Dockerfile.test").read_text(encoding="utf-8")


def _pins(text):
    return set(re.findall(r"\b([A-Za-z0-9_.-]+==[0-9][A-Za-z0-9_.]*)", text))


def test_ci_installs_the_hash_locked_ui_set():
    assert "--require-hashes -r docker/locks/ui.txt" in CI


def test_ci_installs_the_project_without_resolving_its_dependencies_again():
    assert re.search(r"pip install[^\n]*--no-deps[^\n]*-e \.", CI)
    assert '".[ui,dev]"' not in CI and "'.[ui,dev]'" not in CI


def test_ci_test_tool_pins_match_the_local_test_image():
    want = {p for p in _pins(DOCKERFILE) if p.split("==")[0] in ("pytest", "jsonschema", "pyyaml", "httpx")}
    assert len(want) == 4
    assert want <= _pins(CI)


def test_the_pip_cache_key_follows_the_lock():
    assert "docker/locks/ui.txt" in CI.split("cache-dependency-path:", 1)[1].split("\n- ")[0]
