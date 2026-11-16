"""Shared test setup: tool versions come from the scanner image's metadata.

The pipeline reads tool versions and the Grype DB build date from the image label
`org.agent-trust.versions` via `docker image inspect` (no container). Tests never touch
docker: this autouse fixture serves that label from the real version outputs captured in
tests/golden/versions/ (parsed by docker/collect_versions.py, as at image build time).

A test can change or remove the metadata through the `image_meta` fixture:
    image_meta["tools"]["gitleaks"] = "9.9.9"   # bump a version
    image_meta.clear()                           # label missing
"""
import importlib.util
import json
from pathlib import Path

import pytest

from scanners import runner

REPO = Path(__file__).resolve().parent.parent
GOLDEN_VERSIONS = REPO / "tests" / "golden" / "versions"


def _collect_versions_module():
    spec = importlib.util.spec_from_file_location(
        "collect_versions", REPO / "docker" / "collect_versions.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def golden_metadata() -> dict:
    """The metadata collect_versions.py builds from the golden version outputs."""
    cv = _collect_versions_module()
    return cv.build_metadata(lambda key: (GOLDEN_VERSIONS / f"{key}.txt").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def image_meta(monkeypatch):
    meta = golden_metadata()
    runner._IMAGE_META.clear()

    def fake_inspect_labels(image):
        if not meta:
            return {}
        return {runner.VERSIONS_LABEL: json.dumps(meta)}

    monkeypatch.setattr(runner, "_inspect_labels", fake_inspect_labels)
    yield meta
    runner._IMAGE_META.clear()
