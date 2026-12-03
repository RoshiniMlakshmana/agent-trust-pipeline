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
    monkeypatch.setattr(runner, "image_id", lambda image: "sha256:" + "0" * 64)      # no `docker image inspect` in unit tests
    yield meta
    runner._IMAGE_META.clear()


# ---- CI guard: the fast tests (everything not marked `integration`) never touch the network, Docker or a real key --------
# `pytest -m "not integration"` is what GitHub Actions runs. A test that really needs a Docker image, gVisor, ClamAV/YARA or the
# network carries @pytest.mark.integration and is run locally: `pytest -m integration` (see QUICKSTART). Any other test that
# tries a non-loopback connection or starts `docker` FAILS, so a missing marker is caught, not silently skipped.
import shutil  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402

_LOCAL_HOSTS = {None, "", "localhost", "127.0.0.1", "::1", "0.0.0.0"}


def pytest_configure(config):
    config.addinivalue_line("markers", "integration: needs a Docker image, gVisor, ClamAV/YARA or the network; "
                                       "run locally with `pytest -m integration` (CI skips it)")


def _is_local(address) -> bool:
    if isinstance(address, (str, bytes)):                       # AF_UNIX path
        return True
    host = address[0] if isinstance(address, tuple) and address else address
    return host in _LOCAL_HOSTS or str(host).startswith("127.")


@pytest.fixture(autouse=True)
def _fast_tests_stay_offline_and_dockerless(request, monkeypatch):
    if request.node.get_closest_marker("integration"):
        yield
        return
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)         # the judge tests use fakes; a real key is never needed
    attempts = []
    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex
    real_getaddrinfo, real_popen_init = socket.getaddrinfo, subprocess.Popen.__init__

    def connect(self, address):
        if not _is_local(address):
            attempts.append(f"network connect to {address!r}")
            raise OSError("real network is not allowed in a fast test (mark it integration)")
        return real_connect(self, address)

    def connect_ex(self, address):
        if not _is_local(address):
            attempts.append(f"network connect to {address!r}")
            return 111
        return real_connect_ex(self, address)

    def getaddrinfo(host, *a, **kw):
        if host not in _LOCAL_HOSTS:
            attempts.append(f"DNS lookup of {host!r}")
            raise socket.gaierror("real network is not allowed in a fast test (mark it integration)")
        return real_getaddrinfo(host, *a, **kw)

    def popen_init(self, args, *a, **kw):
        first = args if isinstance(args, (str, bytes)) else (args[0] if args else "")
        if str(first).replace("\\", "/").rsplit("/", 1)[-1].split(" ")[0] in ("docker", "docker.exe"):
            attempts.append(f"docker command {args!r}")
            raise OSError("docker is not available in a fast test (mark it integration)")
        return real_popen_init(self, args, *a, **kw)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(subprocess.Popen, "__init__", popen_init)
    yield
    assert not attempts, "a fast test used the network or docker (mark it @pytest.mark.integration): " + "; ".join(attempts[:3])
