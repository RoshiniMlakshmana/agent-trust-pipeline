"""P3-2: the sandbox proxy and DNS logger use an APPROVED known-bad host list.

A host on the list is blocked even if the manifest declares it, and the log record carries the
IOC and the list version. With no approved list nothing changes. The list reaches the infra
containers as a read-only file mounted at /opt/atp/ioc_list.json (ATP_IOC_LIST).
"""
import json
import re
from pathlib import Path

import pytest

from sandbox import config, ioc
from sandbox.net import SandboxNet
from sandbox.proxy import dns_logger, forward_proxy
from tests.test_ioc_list import doc
from tests.test_sandbox_net import FakeDocker, _query

ROOT = Path(__file__).resolve().parent.parent
LIST = ioc.parse_list(doc())            # evil-c2.com and 203.0.113.5


# ---- the proxy's decision -------------------------------------------------------------------------------

def test_a_declared_host_that_is_on_the_list_is_still_blocked():
    allowed, hit = forward_proxy.decide("evil-c2.com", ["evil-c2.com"], LIST)
    assert allowed is False and hit["value"] == "evil-c2.com"


def test_subdomains_of_a_listed_domain_are_blocked_too():
    assert forward_proxy.decide("api.evil-c2.com", ["*.evil-c2.com", "*"], LIST)[0] is False


def test_a_listed_ip_is_reported_but_only_undeclared_ones_are_blocked():
    # class ip needs review (scoring); the proxy still applies default deny and tags the record
    assert forward_proxy.decide("203.0.113.5", [], LIST)[0] is False
    allowed, hit = forward_proxy.decide("203.0.113.5", ["203.0.113.5"], LIST)
    assert allowed is True and hit["class"] == "ip"


def test_other_declared_hosts_are_still_allowed():
    allowed, hit = forward_proxy.decide("api.ok.test", ["api.ok.test"], LIST)
    assert allowed is True and hit is None


def test_undeclared_unlisted_hosts_are_blocked_as_before():
    allowed, hit = forward_proxy.decide("other.test", ["api.ok.test"], LIST)
    assert allowed is False and hit is None


def test_without_a_list_the_decision_is_unchanged():
    assert forward_proxy.decide("evil-c2.com", ["evil-c2.com"], None) == (True, None)


def test_the_log_tag_names_the_ioc_and_the_list_version():
    _, hit = forward_proxy.decide("x.evil-c2.com", [], LIST)
    assert forward_proxy.ioc_tag(hit, LIST) == {"ioc": {"value": "evil-c2.com", "list_version": "v1",
                                                        "class": "attacker_infra"}}
    assert forward_proxy.ioc_tag(None, LIST) == {}


# ---- the DNS logger ------------------------------------------------------------------------------------------

def run_dns(qname, declared, lst, capsys):
    resp = dns_logger.process(_query(qname), "1.2.3.4", declared=declared, upstream=("127.0.0.1", 9),
                              transport="udp", ioc_list=lst)
    rec = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    return resp, rec


def test_a_declared_listed_name_gets_nxdomain_and_a_tagged_block_record(capsys):
    resp, rec = run_dns("c2.evil-c2.com", ["evil-c2.com", "*"], LIST, capsys)
    assert (resp[3] & 0x0F) == 3                                    # NXDOMAIN, never forwarded
    assert rec["decision"] == "block" and rec["ioc"] == {"value": "evil-c2.com", "list_version": "v1",
                                                        "class": "attacker_infra"}


def test_dns_records_for_ordinary_names_have_no_ioc_field(capsys):
    _, rec = run_dns("other.test", [], LIST, capsys)
    assert rec["decision"] == "block" and "ioc" not in rec


def test_dns_declared_unlisted_names_are_still_forwarded(monkeypatch, capsys):
    monkeypatch.setattr(dns_logger, "_forward", lambda data, up, timeout=5: b"FWD")
    resp, rec = run_dns("api.ok.test", ["api.ok.test"], LIST, capsys)
    assert resp == b"FWD" and rec["decision"] == "allow"


def test_dns_without_a_list_is_unchanged(capsys):
    _, rec = run_dns("evil-c2.com", [], None, capsys)
    assert rec["decision"] == "block" and "ioc" not in rec


# ---- loading from the environment ----------------------------------------------------------------------------------

def test_load_from_env_reads_the_mounted_file(tmp_path):
    p = tmp_path / "l.json"
    p.write_text(json.dumps(doc()))
    assert len(ioc.load_from_env({"ATP_IOC_LIST": str(p)})) == 2


def test_load_from_env_without_a_variable_is_none():
    assert ioc.load_from_env({}) is None


def test_load_from_env_with_a_broken_file_is_none_and_says_so(tmp_path, capsys):
    p = tmp_path / "l.json"
    p.write_text("{broken")
    assert ioc.load_from_env({"ATP_IOC_LIST": str(p)}) is None
    assert "could not be loaded" in capsys.readouterr().err
    assert ioc.load_from_env({"ATP_IOC_LIST": str(tmp_path / "missing.json")}) is None


# ---- SandboxNet mounts the list into the proxy and DNS logger ----------------------------------------------

def start(tmp_path, **kw):
    d = FakeDocker()
    SandboxNet(d, run_id="t1", allowed_hosts=[], workdir=tmp_path, **kw).up()
    infra = [a for a in d.started if "--entrypoint" in a]
    return d, infra


def joined(args):
    return " ".join(args)


def test_the_approved_list_is_mounted_read_only_into_both_infra_containers(tmp_path):
    lst = tmp_path / "iocs_v1.json"
    lst.write_text(json.dumps(doc()))
    _, infra = start(tmp_path, ioc_list=lst)
    assert len(infra) == 2
    for args in infra:
        assert f"{lst}:/opt/atp/ioc_list.json:ro" in joined(args)
        assert "ATP_IOC_LIST=/opt/atp/ioc_list.json" in joined(args)


def test_without_a_list_nothing_is_mounted(tmp_path):
    _, infra = start(tmp_path)
    assert not any("ioc_list" in joined(a) for a in infra)


def test_the_sandbox_container_itself_never_sees_the_list(tmp_path):
    lst = tmp_path / "iocs_v1.json"
    lst.write_text(json.dumps(doc()))
    d = FakeDocker()
    net = SandboxNet(d, run_id="t1", allowed_hosts=[], workdir=tmp_path, ioc_list=lst).up()
    net.run_sandbox("x", ["-c", "print(1)"], entrypoint="python3")
    sandbox = [a for a in d.started if "--runtime" in a][-1]
    assert "ioc_list" not in joined(sandbox) and str(lst) not in joined(sandbox)


# ---- the exercisers pass the approved list on ----------------------------------------------------------------------

def test_exercise_passes_the_approved_list_to_the_network(tmp_path, monkeypatch):
    from tests.test_sandbox_exercise import FakeDocker as SkillFake
    from tests.test_sandbox_exercise import _logroot, make_skill, md
    from sandbox import exercise
    lst = tmp_path / "approved_list.json"
    lst.write_text(json.dumps(doc()))
    monkeypatch.setattr(ioc, "approved_path", lambda *a, **k: lst)
    skill = make_skill(tmp_path, md("python scripts/run.py"))
    fd = SkillFake()
    exercise.exercise_skill(skill, "a" * 64, docker=fd, workdir=tmp_path / "w",
                            log_root=_logroot(tmp_path, "cid3"), seed=7)
    infra = [a for a in fd.started if "--entrypoint" in a and "--runtime" not in a]
    assert infra and all(f"{lst}:/opt/atp/ioc_list.json:ro" in joined(a) for a in infra)


def test_exercise_without_an_approved_list_mounts_nothing(tmp_path, monkeypatch):
    from tests.test_sandbox_exercise import FakeDocker as SkillFake
    from tests.test_sandbox_exercise import _logroot, make_skill, md
    from sandbox import exercise
    monkeypatch.setattr(ioc, "approved_path", lambda *a, **k: None)
    fd = SkillFake()
    exercise.exercise_skill(make_skill(tmp_path, md("python scripts/run.py")), "a" * 64, docker=fd,
                            workdir=tmp_path / "w", log_root=_logroot(tmp_path, "cid3"), seed=7)
    assert not any("ioc_list" in joined(a) for a in fd.started)


# ---- the image ------------------------------------------------------------------------------------------------------------

def test_the_proxy_image_ships_the_ioc_module():
    text = (ROOT / "docker" / "Dockerfile.sandbox-proxy").read_text(encoding="utf-8")
    assert "COPY sandbox/ioc.py /opt/atp/sandbox/ioc.py" in text


def test_ioc_module_is_standard_library_only():
    src = (ROOT / "sandbox" / "ioc.py").read_text(encoding="utf-8")
    imported = set(re.findall(r"^(?:from|import) ([a-z_]+)", src, re.M))
    assert imported <= {"__future__", "datetime", "hashlib", "ipaddress", "json", "os", "re", "sys", "pathlib"}
