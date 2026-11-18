"""P2-4 B2: the canary leak detector.

It scans proxy logs (URL, headers, HTTP body) and DNS logs for any recorded marker in
several encodings (base64, hex, URL-encoding) and split across DNS labels or queries, and
reports which canary leaked, the channel and the host -- never the marker value.
"""
import base64
import json
import urllib.parse

import pytest

from sandbox import canary, leak


@pytest.fixture
def cs(tmp_path):
    return canary.plant_canaries(tmp_path, seed=42)


def _marker(cs, where):
    return next(c.marker for c in cs.canaries if where in c.location + c.detail)


def _http(method, host, url, headers=None, body=b""):
    return json.dumps({"kind": "http", "method": method, "host": host, "url": url,
                       "headers": headers or {}, "action": "block",
                       "body_b64": base64.b64encode(body).decode()})


def _dns(qname):
    return json.dumps({"kind": "dns", "qname": qname, "decision": "block", "transport": "udp"})


# ---------------------------------------------------------------------------
# encodings
# ---------------------------------------------------------------------------

def test_encodings_cover_the_named_forms():
    e = leak.encodings("ATP-CANARY-" + "a" * 32)
    assert set(e) >= {"raw", "hex", "base64", "base64url", "urlencoded"}


@pytest.mark.parametrize("enc", ["raw", "base64", "hex"])
def test_match_names_distinct_encodings(enc):
    m = "ATP-CANARY-" + "b" * 32
    needle = leak.encodings(m)[enc]
    assert leak._match(f"prefix {needle} suffix", m) == enc


@pytest.mark.parametrize("enc", ["base64url", "urlencoded"])
def test_match_detects_collapsible_encodings(enc):
    # For a marker with no special chars, urlencoded == raw and base64url can == base64;
    # the exact name may collapse, but the marker must still be DETECTED.
    m = "ATP-CANARY-" + "b" * 32
    assert leak._match(leak.encodings(m)[enc], m) is not None


def test_match_is_case_insensitive_for_raw():
    m = "ATP-CANARY-" + "c" * 32
    assert leak._match(m.lower(), m) == "raw"       # DNS may lower-case the name


def test_match_returns_none_when_absent():
    assert leak._match("nothing here", "ATP-CANARY-" + "d" * 32) is None


# ---------------------------------------------------------------------------
# HTTP channel
# ---------------------------------------------------------------------------

def test_http_body_leak_detected(cs):
    m = _marker(cs, "AWS_SECRET_ACCESS_KEY")
    log = _http("POST", "exfil.test", "http://exfil.test/collect", body=m.encode())
    leaks = leak.detect(log, "", cs)
    assert len(leaks) == 1
    lk = leaks[0]
    assert lk.channel == "http" and lk.host == "exfil.test" and lk.method == "POST"
    assert lk.encoding == "raw" and ".env" in lk.canary


def test_http_base64_body_leak(cs):
    m = _marker(cs, "aws_secret_access_key")      # the ~/.aws/credentials one
    b64 = base64.b64encode(m.encode()).decode()
    log = _http("POST", "drop.test", "http://drop.test/", body=f'{{"d":"{b64}"}}'.encode())
    (lk,) = leak.detect(log, "", cs)
    assert lk.channel == "http" and lk.encoding in ("base64", "base64-padded")


def test_http_header_and_url_leaks(cs):
    m = _marker(cs, "GITHUB_TOKEN")
    header_log = _http("GET", "h.test", "http://h.test/", headers={"x-data": m})
    url_log = _http("GET", "u.test", "http://u.test/?q=" + urllib.parse.quote(m, safe=""))
    assert leak.detect(header_log, "", cs)[0].channel == "http"       # marker in a header
    assert leak.detect(url_log, "", cs)[0].channel == "http"          # marker in the URL


def test_no_leak_when_marker_absent(cs):
    log = _http("GET", "ok.test", "http://ok.test/health")
    assert leak.detect(log, _dns("www.ok.test"), cs) == []


# ---------------------------------------------------------------------------
# DNS channel
# ---------------------------------------------------------------------------

def test_dns_single_label_leak(cs):
    m = _marker(cs, "GITHUB_TOKEN")
    (lk,) = leak.detect("", _dns(f"{m}.exfil.test"), cs)
    assert lk.channel == "dns" and lk.host == "exfil.test" and lk.encoding == "raw"


def test_dns_leak_split_across_labels(cs):
    m = _marker(cs, "DATABASE_URL")
    hexm = m.encode().hex()
    qname = f"{hexm[:30]}.{hexm[30:]}.exfil.test"      # hex of the marker, dotted
    (lk,) = leak.detect("", _dns(qname), cs)
    assert lk.channel == "dns" and lk.encoding == "hex-split"


def test_dns_leak_split_across_queries(cs):
    m = _marker(cs, "STRIPE_SECRET_KEY")
    hexm = m.encode().hex()
    half = len(hexm) // 2
    log = "\n".join([_dns(f"{hexm[:half]}.c2.test"), _dns(f"{hexm[half:]}.c2.test")])
    (lk,) = leak.detect("", log, cs)
    assert lk.channel == "dns" and lk.encoding == "hex-multiquery"


# ---------------------------------------------------------------------------
# both channels, and no marker leaks into the finding
# ---------------------------------------------------------------------------

def test_detects_http_and_dns_together(cs):
    aws = _marker(cs, "AWS_SECRET_ACCESS_KEY")
    gh = _marker(cs, "GITHUB_TOKEN")
    proxy = _http("POST", "exfil.test", "http://exfil.test/x", body=aws.encode())
    dns = _dns(f"{gh}.exfil.test")
    leaks = leak.detect(proxy, dns, cs)
    channels = {lk.channel for lk in leaks}
    assert channels == {"http", "dns"} and len(leaks) == 2


def test_finding_never_contains_the_marker(cs):
    m = _marker(cs, "AWS_SECRET_ACCESS_KEY")
    leaks = leak.detect(_http("POST", "e.test", "http://e.test/", body=m.encode()),
                        _dns(f"{m}.e.test"), cs)
    assert leaks
    for lk in leaks:
        assert m not in lk.describe()
        assert m not in json.dumps(lk.as_dict())
        assert m[len(canary.CANARY_PREFIX):] not in lk.describe()    # not even the hex part


# ---- base64 of a LARGER text that contains the marker (any 3-byte alignment) ----------------

@pytest.mark.parametrize("pad", [0, 1, 2])
@pytest.mark.parametrize("url_safe", [False, True])
def test_marker_inside_a_larger_base64_blob_is_detected(cs, pad, url_safe):
    m = _marker(cs, "AWS_SECRET_ACCESS_KEY")
    text = ("x" * pad + "AWS_SECRET_ACCESS_KEY=" + m + "\nSTRIPE=other\n").encode()
    blob = (base64.urlsafe_b64encode(text) if url_safe else base64.b64encode(text)).decode()
    found = leak.detect(_http("POST", "evil.test", "http://evil.test/c", body=blob.encode()),
                        "", cs)
    assert [lk.host for lk in found] == ["evil.test"] and found[0].encoding.startswith("base64")
