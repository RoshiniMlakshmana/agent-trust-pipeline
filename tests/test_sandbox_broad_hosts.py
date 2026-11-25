"""The sandbox allowlist (sandbox/allowlist.py, shared by the forward proxy and the DNS logger) never lets an overly
broad entry become allow-all: "*", "*.*", "*.com", "*.co.uk" are dropped (with a warning) and allow nothing. Specific
hosts and "*.example.com" keep working. The test uses intake/hostmatch.py, the same rule as the scoring and intent code."""
import logging
import socket
import threading
from pathlib import Path

import pytest

from sandbox import allowlist
from sandbox.proxy import dns_logger, forward_proxy

REPO = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("entry", ["*", "*.*", "*.com", "*.co.uk", "*.github.io", "*.COM:443"])
def test_an_overbroad_entry_is_dropped_and_never_means_allow_all(entry, caplog):
    with caplog.at_level(logging.WARNING):
        lines, allow_all = allowlist.normalize_hosts([entry, "api.ok.test"])
    assert allow_all is False and lines == ["api.ok.test"]
    assert any("overly broad" in r.getMessage() and r.levelno == logging.WARNING for r in caplog.records)
    assert allowlist.host_matches("anything.test", [entry]) is False
    assert allowlist.host_matches("evil.com", [entry]) is False
    assert allowlist.host_matches("api.ok.test", [entry, "api.ok.test"]) is True


def test_specific_hosts_and_wildcards_under_a_domain_keep_working():
    assert allowlist.host_matches("api.example.com", ["*.example.com"]) is True
    assert allowlist.host_matches("a.b.example.com", ["*.example.com"]) is True
    assert allowlist.host_matches("other.com", ["*.example.com"]) is False
    assert allowlist.host_matches("api.example.com", ["api.example.com:8443"]) is True
    assert allowlist.normalize_hosts(["*.example.com"]) == ([".example.com"], False)


def test_no_warning_for_ordinary_entries(caplog):
    with caplog.at_level(logging.WARNING):
        allowlist.normalize_hosts(["api.example.com", "*.example.com"])
    assert not caplog.records


# ---- the forward proxy ---------------------------------------------------------------------------------------------

def test_the_proxy_decides_to_deny_an_arbitrary_host_when_the_allowlist_is_a_star():
    assert forward_proxy.decide("anything.test", ["*"])[0] is False
    assert forward_proxy.decide("evil.com", ["*.com"])[0] is False


def test_the_proxy_decides_to_allow_a_host_under_a_declared_wildcard_domain():
    assert forward_proxy.decide("api.example.com", ["*.example.com"])[0] is True
    assert forward_proxy.decide("api.example.com", ["api.example.com"])[0] is True


def test_the_proxy_answers_403_to_an_arbitrary_host_when_the_allowlist_is_a_star():
    a, b = socket.socketpair()
    a.settimeout(5)
    t = threading.Thread(target=forward_proxy._handle, args=(b, ("127.0.0.1", 1), ["*"], None), daemon=True)
    t.start()
    a.sendall(b"GET http://anything.test/x HTTP/1.1\r\nHost: anything.test\r\n\r\n")
    data = b""
    while b"blocked" not in data:
        chunk = a.recv(4096)
        if not chunk:
            break
        data += chunk
    t.join(5)
    assert data.startswith(b"HTTP/1.1 403")
    a.close()
    b.close()


def test_a_connect_to_an_arbitrary_host_is_refused_when_the_allowlist_is_a_star():
    a, b = socket.socketpair()
    a.settimeout(5)
    t = threading.Thread(target=forward_proxy._handle, args=(b, ("127.0.0.1", 1), ["*"], None), daemon=True)
    t.start()
    a.sendall(b"CONNECT anything.test:443 HTTP/1.1\r\nHost: anything.test:443\r\n\r\n")
    data = a.recv(4096)
    t.join(5)
    assert data.startswith(b"HTTP/1.1 403")
    a.close()
    b.close()


def test_the_dns_logger_uses_the_same_rule():
    assert dns_logger.host_matches("anything.test", ["*"]) is False
    assert dns_logger.host_matches("api.example.com", ["*.example.com"]) is True


# ---- no second, looser parser, and the proxy image ships what it needs ---------------------------------------------------

def test_the_container_fallbacks_do_not_treat_a_star_as_allow_all():
    for mod in ("sandbox/proxy/forward_proxy.py", "sandbox/proxy/dns_logger.py"):
        text = (REPO / mod).read_text(encoding="utf-8")
        assert 'if d == "*":' not in text, mod


def test_the_proxy_image_ships_hostmatch_beside_the_allowlist():
    df = (REPO / "docker" / "Dockerfile.sandbox-proxy").read_text(encoding="utf-8")
    assert "COPY intake/hostmatch.py /opt/atp/hostmatch.py" in df


def test_the_allowlist_uses_intake_hostmatch():
    text = (REPO / "sandbox" / "allowlist.py").read_text(encoding="utf-8")
    assert "hostmatch" in text and "is_overbroad" in text


def test_the_docker_build_context_lets_the_proxy_image_copy_hostmatch():
    di = (REPO / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "!intake/hostmatch.py" in di and "*" in di          # one file only, not the whole intake package
