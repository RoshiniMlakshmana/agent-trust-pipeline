"""P2-4 Step B1: sandbox network + logging proxy + DNS logging (unit tests).

Pure pieces that need no Docker: allow-list rendering and host matching, the Phase 2
hardening flags on the sandbox container, the proxy/DNS logger running under runc (not
gVisor), log parsing, DNS-logger default-deny logic, and the orchestrator (via a fake
Docker) building an internal-only sandbox routed through the proxy and force-removing
everything. The live isolation run is sandbox/isolation_check.py on the native engine.
"""
import json

import pytest

from sandbox import allowlist, config, hardening, logs
from sandbox.net import SandboxNet
from sandbox.proxy import dns_logger


def _pairs(args):
    return {(a, args[i + 1]) for i, a in enumerate(args) if i + 1 < len(args)}


# ---------------------------------------------------------------------------
# allow-list rendering + matching
# ---------------------------------------------------------------------------

def test_exact_host_rendered_as_itself():
    lines, allow_all = allowlist.normalize_hosts(["API.Example.com"])
    assert allow_all is False and lines == ["api.example.com"]


def test_wildcard_becomes_leading_dot():
    assert allowlist.normalize_hosts(["*.example.com"])[0] == [".example.com"]


def test_port_is_stripped():
    assert allowlist.normalize_hosts(["api.example.com:8443"])[0] == ["api.example.com"]


def test_star_means_allow_all():
    assert allowlist.normalize_hosts(["*"])[1] is True


@pytest.mark.parametrize("host,hosts,ok", [
    ("api.example.com", ["api.example.com"], True),
    ("API.Example.com.", ["api.example.com"], True),
    ("evil.com", ["api.example.com"], False),
    ("sub.example.com", ["*.example.com"], True),
    ("example.com", ["*.example.com"], True),
    ("notexample.com", ["*.example.com"], False),
    ("anything.at.all", ["*"], True),
    ("anything", [], False),
])
def test_host_matches(host, hosts, ok):
    assert allowlist.host_matches(host, hosts) is ok


def test_allowed_file_placeholder_when_empty():
    text = allowlist.render_allowed_file([])
    assert text.strip() and "allowed" not in text.lower() and ".invalid" in text


def test_squid_conf_default_deny():
    conf = allowlist.render_squid_conf(["api.example.com"])
    assert "http_access allow allowed_dstdomain" in conf
    assert "http_access deny all" in conf
    assert conf.index("allow allowed_dstdomain") < conf.index("deny all")
    assert "logformat atpjson" in conf and '"kind":"http"' in conf


def test_squid_conf_allow_all_has_no_dstdomain_gate():
    conf = allowlist.render_squid_conf(["*"])
    assert "http_access allow all" in conf and "allow allowed_dstdomain" not in conf


# ---------------------------------------------------------------------------
# hardening: sandbox under runsc, infra under runc
# ---------------------------------------------------------------------------

def test_sandbox_runs_under_gvisor_with_all_hardening():
    args = hardening.sandbox_run_args(
        name="atp-sbx-1", image="img", network="net-int", dns_ip="172.30.0.5",
        proxy_url="http://172.30.0.2:3128", command=["python3", "-c", "pass"])
    p = _pairs(args)
    assert ("--runtime", "runsc") in p
    assert ("--network", "net-int") in p and args.count("--network") == 1
    assert ("--dns", "172.30.0.5") in p
    assert ("--cap-drop", "ALL") in p
    assert ("--security-opt", "no-new-privileges") in p
    assert ("--user", "10001:10001") in p
    assert ("--pids-limit", "256") in p and ("--memory", "512m") in p
    assert "--read-only" in args and "--tmpfs" in args
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert f"{key}=http://172.30.0.2:3128" in args
    assert "host" not in [args[i + 1] for i, a in enumerate(args) if a == "--network"]
    assert args[-4:] == ["img", "python3", "-c", "pass"]


def test_infra_runs_under_runc_not_gvisor():
    # The proxy and DNS logger are trusted infrastructure: default runtime (runc), never
    # --runtime=runsc, so they use the embedded resolver reliably.
    args = hardening.infra_run_args(name="atp-proxy-1", image="img", network="net-int",
                                    mounts=[("/t/squid.conf", "/etc/squid/squid.conf", True)],
                                    labels={"atp-sandbox": "1"})
    assert "--runtime" not in args and "runsc" not in args
    assert [args[i + 1] for i, a in enumerate(args) if a == "--network"] == ["net-int"]
    assert ("--label", "atp-sandbox=1") in _pairs(args)
    assert "/t/squid.conf:/etc/squid/squid.conf:ro" in args
    assert args[-1] == "img"                              # image is last (command appended by caller)


def test_infra_run_args_env_and_entrypoint():
    args = hardening.infra_run_args(name="dns", image="img", network="n",
                                    entrypoint="python3", env={"ATP_DECLARED_HOSTS": "a.com,b.com"})
    assert ("--entrypoint", "python3") in _pairs(args)
    assert "ATP_DECLARED_HOSTS=a.com,b.com" in args


# ---------------------------------------------------------------------------
# log parsing
# ---------------------------------------------------------------------------

LOG = "\n".join([
    json.dumps({"kind": "http", "client": "172.30.0.3", "method": "GET",
                "url": "http://allowed.test/", "http_status": "200", "action": "TCP_MISS"}),
    json.dumps({"kind": "http", "client": "172.30.0.3", "method": "GET",
                "url": "http://undeclared.test/", "http_status": "403", "action": "TCP_DENIED"}),
    "startup noise that is not json",
])
DNSLOG = "\n".join([
    json.dumps({"kind": "dns", "client": "172.30.0.3", "qname": "example.com", "qtype": 1,
                "decision": "block"}),
    json.dumps({"kind": "dns", "client": "172.30.0.3", "qname": "allowed.test", "qtype": 1,
                "decision": "allow"}),
])


def test_proxy_records_filtered_and_host_extracted():
    recs = logs.proxy_records(LOG)
    assert [logs.host_of(r) for r in recs] == ["allowed.test", "undeclared.test"]
    assert logs.is_block(recs[0]) is False and logs.is_block(recs[1]) is True


def test_connect_url_host_extracted():
    assert logs.host_of({"url": "undeclared.test:443"}) == "undeclared.test"
    assert logs.host_of({"url": "http://api.example.com:80/x"}) == "api.example.com"


def test_dns_records_filtered_with_decisions():
    recs = logs.dns_records(DNSLOG)
    assert {r["qname"]: r["decision"] for r in recs} == {"example.com": "block",
                                                         "allowed.test": "allow"}


# ---------------------------------------------------------------------------
# DNS logger: question parse, NXDOMAIN, default-deny on declared hosts
# ---------------------------------------------------------------------------

def _query(name="example.com", qid=0x1234, qtype=1):
    body = b""
    for label in name.split("."):
        body += bytes([len(label)]) + label.encode("ascii")
    body += b"\x00" + qtype.to_bytes(2, "big") + b"\x00\x01"
    header = qid.to_bytes(2, "big") + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" * 3
    return header + body


def test_parse_question():
    name, qtype = dns_logger.parse_question(_query("sub.example.com", qtype=28))
    assert name == "sub.example.com" and qtype == 28


def test_nxdomain_response_echoes_id_and_sets_rcode():
    q = _query("evil.test", qid=0xABCD)
    r = dns_logger.nxdomain_response(q)
    assert r[:2] == q[:2] and (r[2] & 0x80) and (r[3] & 0x0F) == 3
    assert dns_logger.parse_question(r)[0] == "evil.test"


def test_process_blocks_undeclared_with_nxdomain():
    # Default-deny over either transport: an undeclared host is answered NXDOMAIN, no
    # forward. (process logs to stdout; that is fine in a test.)
    resp = dns_logger.process(_query("evil.test"), "1.2.3.4", declared=["allowed.test"],
                              upstream=("127.0.0.11", 53), transport="tcp")
    assert (resp[3] & 0x0F) == 3 and dns_logger.parse_question(resp)[0] == "evil.test"


def test_process_allows_declared_by_forwarding(monkeypatch):
    sentinel = b"\x00" * 12
    monkeypatch.setattr(dns_logger, "_forward", lambda data, up, timeout=5: sentinel)
    resp = dns_logger.process(_query("allowed.test"), "1.2.3.4", declared=["allowed.test"],
                              upstream=("x", 53), transport="udp")
    assert resp == sentinel


def test_tcp_length_framing_roundtrips():
    # TCP DNS frames a message with a 2-byte length prefix; the logger strips it on read
    # and re-adds it on reply. A client encodes/decodes the same way.
    q = _query("x.test")
    framed = len(q).to_bytes(2, "big") + q
    assert int.from_bytes(framed[:2], "big") == len(q) and framed[2:] == q


# ---------------------------------------------------------------------------
# orchestration with a fake Docker (no engine)
# ---------------------------------------------------------------------------

class FakeDocker:
    def __init__(self):
        self.calls = []
        self.networks = []
        self.started = []
        self.removed = []

    def network_create(self, name, *, internal=False):
        self.networks.append((name, internal))
        self.calls.append(("network_create", name, internal))

    def network_connect(self, network, name):
        self.calls.append(("network_connect", network, name))

    def run_detached(self, run_args):
        self.started.append(run_args)
        self.calls.append(("run", tuple(run_args)))
        return "cid"

    def inspect_ip(self, name, network):
        return "172.30.0.7"

    def wait(self, name, timeout):
        self.calls.append(("wait", name, timeout))
        return 0

    def logs(self, name):
        return ""

    def rm_force(self, *names):
        self.removed.extend(names)
        self.calls.append(("rm_force", tuple(names)))

    def network_rm(self, *names):
        self.calls.append(("network_rm", tuple(names)))


@pytest.fixture
def net(tmp_path):
    d = FakeDocker()
    return d, SandboxNet(d, run_id="t1", proxy_image="atp-proxy:test",
                         allowed_hosts=["allowed.test"], workdir=tmp_path)


def test_up_creates_two_networks_proxy_and_dns(net):
    d, n = net
    n.up()
    assert sorted(internal for _, internal in d.networks) == [False, True]   # one of each
    # the DNS logger carries the declared hosts; neither infra container is under runsc
    dns_run = next(a for a in d.started if n.dns_name in a)
    assert "ATP_DECLARED_HOSTS=allowed.test" in dns_run and "runsc" not in dns_run
    proxy_run = next(a for a in d.started if n.proxy_name in a)
    assert "runsc" not in proxy_run
    assert any(c[0] == "network_connect" and c[1] == n.egress_net for c in d.calls)
    assert "allowed.test" in (n.workdir / "allowed_hosts").read_text()


def test_run_sandbox_is_runsc_internal_only_dns_to_logger(net):
    d, n = net
    n.up()
    n.proxy_ip, n.dns_ip = "172.30.0.2", "172.30.0.5"
    res = n.run_sandbox("probe", ["-c", "pass"], timeout=5, entrypoint="python3")
    run = next(a for a in d.started if "atp-sbx-run-t1-probe" in a)
    assert run[run.index("--runtime") + 1] == "runsc"
    assert run[run.index("--network") + 1] == n.internal_net
    assert run[run.index("--dns") + 1] == "172.30.0.5"       # DNS -> logger
    # a resolv.conf is bind-mounted pointing straight at the logger (bypass 127.0.0.11)
    resolv = n.workdir / "resolv-probe.conf"
    assert f"{resolv}:/etc/resolv.conf:ro" in run
    assert resolv.read_text() == "nameserver 172.30.0.5\noptions ndots:0\n"
    assert "HTTP_PROXY=http://172.30.0.2:3128" in run         # egress -> proxy
    assert res["removed"] is True


def test_down_force_removes_everything(net):
    d, n = net
    n.up()
    n.run_sandbox("probe", ["-c", "pass"], timeout=5, entrypoint="python3")
    n.down()
    assert any(name.startswith("atp-sbx-proxy") for name in d.removed)
    assert any(name.startswith("atp-sbx-dns") for name in d.removed)
    assert any(c[0] == "network_rm" for c in d.calls)


def test_context_manager_tears_down_on_error(tmp_path):
    d = FakeDocker()
    with pytest.raises(RuntimeError):
        with SandboxNet(d, run_id="t2", proxy_image="img", allowed_hosts=[], workdir=tmp_path):
            raise RuntimeError("boom")
    assert any(c[0] == "network_rm" for c in d.calls)
