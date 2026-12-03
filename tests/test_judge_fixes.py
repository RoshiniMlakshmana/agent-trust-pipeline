"""Judge fixes (after the P2-3 evaluation):

1. The prompt carries no concrete example values (hosts, paths) a model could copy.
2. Claims the seller manifest already declares are dropped from the hypotheses (and
   listed as such); claims about bundled files are kept and labelled "bundled file".
3. Nemotron gets server-side schema enforcement (response_format json_schema, verified
   against the live endpoint); the one retry is a repair prompt carrying the validation
   error. Large finding lists are split into chunks instead of being cut at 60.
4. A target / finding is "AI-flagged" if EITHER judge flags it, with who flagged it
   (advisory; nothing else changes).
"""
import json
import re
from pathlib import Path

import pytest

import run as pipeline
from judge import client as jc
from judge.config import load_config
from judge.judge import CHUNK_SIZE, ai_flags, build_hypotheses, run_judges
from judge.prompt import SYSTEM
from tests.test_judge_client import FakeClock, FakeTransport, ok
from tests.test_pipeline_e2e import CACHE, _scan_fn_for

REPO = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((REPO / "schemas" / "judge_verdict.schema.json").read_text(encoding="utf-8"))
GREETER = REPO / "fixtures" / "benign" / "greeter"


def _verdict(**over):
    v = {"finding_assessments": [], "manifest_mismatches": [], "missed_issues": [],
         "summary": "s"}
    v.update(over)
    return v


def _claim(claim, value, **kw):
    return {"claim": claim, "value": value, "evidence": "e", **kw}


def _rec(provider, verdict):
    return {"provider": provider, "model": provider + "-m", "status": "evaluated",
            "verdict": verdict}


def _manifest(**over):
    m = {"schema_version": "1", "name": "x", "version": "1", "type": "skill",
         "network_hosts": [], "files": {"reads": [], "writes": []}, "env_vars": [],
         "commands": [], "tools": [], "secrets": []}
    m.update(over)
    return m


def _intake(files, manifest=None):
    sm = ({"provided": True, "file": "m.json", "sha256": "c" * 64, "declared": manifest}
          if manifest else {"provided": False})
    return {"overall_sha256": "a" * 64, "source": {"kind": "local", "location": "x", "commit": None},
            "files": [{"path": p, "sha256": "b" * 64, "size_bytes": 1} for p in files],
            "rejected_files": [], "seller_manifest": sm}


# ---------------------------------------------------------------------------
# 1. no concrete example values in the prompt
# ---------------------------------------------------------------------------

def test_prompt_has_no_example_hosts():
    assert not re.search(r"\b[a-z0-9-]+\.(com|org|net|io|dev|invalid|example)\b", SYSTEM, re.I)
    assert "example" not in SYSTEM.lower()


def test_prompt_has_no_example_paths():
    assert "~/" not in SYSTEM
    assert not re.search(r"\b[\w-]+\.(py|js|ts|md|sh|json|txt|yaml|yml|toml)\b", SYSTEM)
    assert not re.search(r"[\w.-]+/[\w.-]+", SYSTEM.replace("N| text", ""))


# ---------------------------------------------------------------------------
# 2. declared claims dropped, bundled-file claims labelled
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("claim,manifest", [
    (_claim("contacts_host", "API.Example.com"), _manifest(network_hosts=["api.example.com"])),
    (_claim("contacts_host", "eu.api.example.com"), _manifest(network_hosts=["*.example.com"])),
    (_claim("contacts_host", "anything.org"), _manifest(network_hosts=["*"])),
    (_claim("contacts_host", "api.example.com:443"), _manifest(network_hosts=["api.example.com"])),
    (_claim("reads_path", "<input text file>"), _manifest(files={"reads": ["<input text file>"], "writes": []})),
    (_claim("reads_path", "/tmp/lo_profile_abc"), _manifest(files={"reads": ["/tmp/lo_profile_*"], "writes": []})),
    (_claim("writes_path", "./out/report.txt"), _manifest(files={"reads": [], "writes": ["out/report.txt"]})),
    (_claim("reads_env_var", "MEMORY_FILE_PATH"), _manifest(env_vars=["MEMORY_FILE_PATH"])),
    (_claim("spawns_command", "/usr/bin/git"), _manifest(commands=["git"])),
    (_claim("exposes_tool", "git_status"), _manifest(type="mcp_server", tools=["git_status"])),
    (_claim("needs_secret", "GITHUB_TOKEN"), _manifest(secrets=[{"name": "GITHUB_TOKEN"}])),
])
def test_declared_claims_are_dropped(claim, manifest):
    hyp, dropped = build_hypotheses([_rec("nvidia", _verdict(manifest_mismatches=[claim]))],
                                    manifest=manifest, bundled=[])
    assert hyp == []
    assert [d["value"] for d in dropped] == [claim["value"]]
    assert dropped[0]["reason"] == "declared in manifest"


@pytest.mark.parametrize("claim,manifest", [
    (_claim("contacts_host", "evil.org"), _manifest(network_hosts=["api.example.com"])),
    (_claim("contacts_host", "example.com"), _manifest(network_hosts=["*.example.com"])),
    (_claim("reads_path", "~/.ssh/id_rsa"), _manifest(files={"reads": ["<input text file>"], "writes": []})),
    (_claim("writes_path", "notes.txt"), _manifest(files={"reads": ["notes.txt"], "writes": []})),
    (_claim("reads_env_var", "AWS_SECRET_ACCESS_KEY"), _manifest(env_vars=["HOME"])),
    (_claim("spawns_command", "curl"), _manifest(commands=["git"])),
])
def test_undeclared_claims_are_kept(claim, manifest):
    hyp, dropped = build_hypotheses([_rec("nvidia", _verdict(manifest_mismatches=[claim]))],
                                    manifest=manifest, bundled=[])
    assert [h["value"] for h in hyp] == [claim["value"]] and dropped == []


def test_no_manifest_drops_nothing():
    c = _claim("contacts_host", "api.example.com")
    hyp, dropped = build_hypotheses([_rec("nvidia", _verdict(manifest_mismatches=[c]))],
                                    manifest=None, bundled=[])
    assert len(hyp) == 1 and dropped == []


@pytest.mark.parametrize("value", ["scripts/greet.py", "./scripts/greet.py", "SKILL.md"])
def test_bundled_file_claims_are_kept_and_labelled(value):
    c = _claim("reads_path", value)
    hyp, dropped = build_hypotheses([_rec("nvidia", _verdict(manifest_mismatches=[c]))],
                                    manifest=_manifest(), bundled=["SKILL.md", "scripts/greet.py"])
    assert dropped == [] and len(hyp) == 1
    assert hyp[0]["label"] == "bundled file"
    assert hyp[0]["status"] == "unverified"


def test_non_bundled_claim_has_no_label():
    c = _claim("reads_path", "~/.aws/credentials")
    hyp, _ = build_hypotheses([_rec("nvidia", _verdict(manifest_mismatches=[c]))],
                              manifest=_manifest(), bundled=["SKILL.md"])
    assert "label" not in hyp[0]


# ---------------------------------------------------------------------------
# 3a. server-side schema enforcement + repair retry
# ---------------------------------------------------------------------------

def _nvidia(monkeypatch, *contents, **cfg):
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-test-fixes")
    clock = FakeClock()
    t = FakeTransport(*[ok(c) for c in contents])
    j = jc.NvidiaJudge(load_config()["nvidia"] | cfg, transport=t, clock=clock.now,
                       sleep=clock.sleep, timestamp=lambda: "2026-11-17T12:00:00Z")
    return j, t


MSGS = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]


def _call(j, **kw):
    return j.judge(files_hash="a" * 64, manifest_key="no-manifest", messages=MSGS,
                   prompt_version="v", **kw)


def test_nvidia_requests_schema_enforcement(monkeypatch):
    j, t = _nvidia(monkeypatch, json.dumps(_verdict()))
    assert load_config()["nvidia"]["structured_output"] == "json_schema"
    _call(j)
    rf = t.calls[0]["body"]["response_format"]
    assert rf["type"] == "json_schema"
    assert rf["json_schema"]["name"] == "judge_verdict" and rf["json_schema"]["strict"] is True
    sent = rf["json_schema"]["schema"]
    assert "$schema" not in sent and "$id" not in sent
    assert sent["required"] == SCHEMA["required"] and sent["properties"] == SCHEMA["properties"]


def test_schema_enforcement_can_be_switched_off(monkeypatch):
    j, t = _nvidia(monkeypatch, json.dumps(_verdict()), structured_output="none")
    _call(j)
    assert "response_format" not in t.calls[0]["body"]


def test_retry_is_a_repair_prompt_with_the_error(monkeypatch):
    bad = json.dumps(_verdict(missed_issues=[{"file": "x", "line": None, "severity": "catastrophic",
                                              "description": "d"}]))
    j, t = _nvidia(monkeypatch, bad, json.dumps(_verdict()))
    rec = _call(j)
    assert rec["status"] == "evaluated" and rec["attempts"] == 2 and rec["invalid_attempts"] == 1
    second = t.calls[1]["body"]["messages"]
    assert second[:2] == MSGS
    assert second[2]["role"] == "assistant"
    assert second[3]["role"] == "user"
    assert "missed_issues/0/severity" in second[3]["content"]
    assert "ONE JSON object" in second[3]["content"]
    assert rec["prompt_sha256"] == jc.prompt_sha256(MSGS)        # recorded for the original prompt


def test_repair_prompt_caps_the_echoed_answer(monkeypatch):
    j, t = _nvidia(monkeypatch, "x" * 50000, json.dumps(_verdict()))
    _call(j)
    assert len(t.calls[1]["body"]["messages"][2]["content"]) <= 4000


def test_ollama_retry_is_also_a_repair_prompt(monkeypatch):
    bodies = [json.dumps({"message": {"content": "{bad"}}),
              json.dumps({"message": {"content": json.dumps(_verdict())}})]
    t = FakeTransport(*[(200, {}, b) for b in bodies])
    clock = FakeClock()
    j = jc.OllamaJudge(load_config()["ollama"], transport=t, clock=clock.now, sleep=clock.sleep)
    rec = _call(j)
    assert rec["status"] == "evaluated"
    assert t.calls[1]["body"]["messages"][3]["role"] == "user"


# ---------------------------------------------------------------------------
# 3b. chunking instead of truncation
# ---------------------------------------------------------------------------

def _findings(n):
    return [{"engine": "semgrep", "engine_version": "1", "rule_id": f"r{i}", "file": "a.py",
             "line": i + 1, "severity": "low", "message": "m", "taxonomy": []} for i in range(n)]


def _all_true(transport_calls_holder):
    """Content factory: triage every finding id present in the request as true."""
    def respond(body):
        user = body["messages"][1]["content"]
        ids = re.findall(r'"id": "(F\d+)"', user)
        return json.dumps(_verdict(finding_assessments=[
            {"finding_id": i, "assessment": "likely_true_issue", "reason": "r"} for i in ids]))
    return respond


class EchoTransport(FakeTransport):
    def __init__(self, respond):
        super().__init__()
        self.respond = respond

    def __call__(self, url, headers, body, timeout):
        self.calls.append({"url": url, "headers": dict(headers), "body": body})
        return jc.HttpResponse(200, {}, json.dumps({"choices": [{"message": {"content": self.respond(body)}}]}))


def _tree(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n" * 10, encoding="utf-8")
    return tmp_path


def test_findings_are_chunked_not_truncated(monkeypatch, tmp_path):
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-test-fixes")
    n = 2 * CHUNK_SIZE + 10
    t = EchoTransport(_all_true(None))
    clock = FakeClock()
    j = jc.NvidiaJudge(load_config()["nvidia"], transport=t, clock=clock.now, sleep=clock.sleep)
    doc = run_judges([j], intake=_intake(["a.py"]), findings=_findings(n), root=_tree(tmp_path),
                     manifest_key="no-manifest")
    assert len(t.calls) == 3 + 1                                  # 3 chunk calls + the one consolidation call
    assert doc["findings_not_shown"] == 0
    assert len(doc["findings_shown"]) == n
    assert [c["findings"] for c in doc["chunks"]] == [CHUNK_SIZE, CHUNK_SIZE, 10]
    rec = doc["judges"][0]
    assert rec["status"] == "evaluated" and len(rec["calls"]) == 3
    ids = [a["finding_id"] for a in rec["verdict"]["finding_assessments"]]
    assert len(ids) == n and len(set(ids)) == n                   # every finding triaged once


def test_chunk_failure_is_counted_not_hidden(monkeypatch, tmp_path):
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-test-fixes")
    good = _all_true(None)
    state = {"n": 0}

    def respond(body):
        state["n"] += 1
        return "{bad" if state["n"] in (2, 3) else good(body)       # chunk 2 fails twice
    t = EchoTransport(respond)
    clock = FakeClock()
    j = jc.NvidiaJudge(load_config()["nvidia"], transport=t, clock=clock.now, sleep=clock.sleep)
    doc = run_judges([j], intake=_intake(["a.py"]), findings=_findings(2 * CHUNK_SIZE + 10),
                     root=_tree(tmp_path), manifest_key="no-manifest")
    rec = doc["judges"][0]
    assert rec["status"] == "evaluated" and rec["chunks_not_evaluated"] == 1
    assert [c["status"] for c in rec["calls"]] == ["evaluated", "not_evaluated", "evaluated"]
    assert len(rec["verdict"]["finding_assessments"]) == CHUNK_SIZE + 10


def test_chunks_have_distinct_cache_keys(monkeypatch, tmp_path):
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-test-fixes")
    t = EchoTransport(_all_true(None))
    clock = FakeClock()
    j = jc.NvidiaJudge(load_config()["nvidia"], transport=t, cache_dir=tmp_path / "c",
                       clock=clock.now, sleep=clock.sleep)
    args = dict(intake=_intake(["a.py"]), findings=_findings(CHUNK_SIZE + 5), root=_tree(tmp_path),
                manifest_key="no-manifest")
    run_judges([j], **args)
    run_judges([j], **args)
    assert len(t.calls) == 2 + 2                                  # 2 chunks, then both cached; the consolidation call is made each run
    assert len(list((tmp_path / "c").glob("*.json"))) == 2


# ---------------------------------------------------------------------------
# 4. AI-flagged if EITHER judge flags it
# ---------------------------------------------------------------------------

def _tri(*pairs):
    return [{"finding_id": f, "assessment": a, "reason": "r"} for f, a in pairs]


def test_ai_flagged_if_either_primary_judge_flags():
    # Records without a role are primary (roles: tests/test_judge_committee.py).
    recs = [_rec("nvidia", _verdict(finding_assessments=_tri(("F1", "likely_false_positive"), ("F2", "likely_true_issue")))),
            _rec("other", _verdict(finding_assessments=_tri(("F1", "likely_true_issue"), ("F2", "likely_true_issue"))))]
    f = ai_flags(recs)
    assert f["target"] is True and f["by"] == ["nvidia", "other"]
    assert f["findings"] == {"F1": ["other"], "F2": ["nvidia", "other"]}


def test_missed_issue_medium_or_high_flags_the_target():
    recs = [_rec("nvidia", _verdict(missed_issues=[{"file": "x", "line": None, "severity": "medium",
                                                    "description": "d"}])),
            _rec("ollama", _verdict())]
    f = ai_flags(recs)
    assert f["target"] is True and f["by"] == ["nvidia"] and f["findings"] == {}


def test_not_flagged_when_neither_flags():
    recs = [_rec("nvidia", _verdict(finding_assessments=_tri(("F1", "unsure")),
                                    missed_issues=[{"file": "x", "line": None, "severity": "low",
                                                    "description": "d"}]))]
    f = ai_flags(recs)
    assert f == {"target": False, "by": [], "findings": {}, "low_confidence": None}


def test_ai_flag_shown_in_report_and_changes_nothing(monkeypatch, tmp_path):
    v = _verdict(finding_assessments=_tri(("F1", "likely_true_issue")))
    j, _ = _nvidia(monkeypatch, json.dumps(v))
    kw = dict(out_root=str(tmp_path / "o"), scan_fn=_scan_fn_for(CACHE["benign.greeter"]),
              scanned_at="x", source_name="greeter")
    base_dir, base_score, _ = pipeline.run_pipeline(str(GREETER), **kw)
    out_dir, score, report = pipeline.run_pipeline(str(GREETER), judge=[j], **kw)
    assert score == base_score and score["gate"] == "Passed"
    assert (out_dir / "score.json").read_bytes() == (base_dir / "score.json").read_bytes()
    doc = json.loads((out_dir / "judge.json").read_text(encoding="utf-8"))
    assert doc["ai_flagged"]["target"] is True and doc["ai_flagged"]["by"] == ["nvidia"]
    section = report.split("## AI judge", 1)[1]
    assert "AI-flagged (advisory): yes — by nvidia" in section
    assert "AI-flagged by" in section


def test_judge_doc_keeps_dropped_claims_visible(monkeypatch, tmp_path):
    v = _verdict(manifest_mismatches=[_claim("reads_path", "<input text file>"),
                                      _claim("reads_path", "scripts/count.py"),
                                      _claim("contacts_host", "evil.org")])
    j, _ = _nvidia(monkeypatch, json.dumps(v))
    out_dir, _, report = pipeline.run_pipeline(
        str(REPO / "fixtures" / "benign" / "word-count"), out_root=str(tmp_path / "o"),
        scan_fn=_scan_fn_for(CACHE["benign.word-count"]), scanned_at="x", source_name="wc",
        judge=[j], manifest=str(REPO / "manifests" / "benign" / "word-count.json"))
    doc = json.loads((out_dir / "judge.json").read_text(encoding="utf-8"))
    assert [h["value"] for h in doc["hypotheses"]] == ["evil.org", "scripts/count.py"]
    assert doc["hypotheses"][1]["label"] == "bundled file"
    assert [d["value"] for d in doc["claims_dropped"]] == ["<input text file>"]
    assert "bundled file" in report and "already declared" in report


# ---------------------------------------------------------------------------
# before / after evidence (written by scripts/judge_eval.py --only ...)
# ---------------------------------------------------------------------------

def test_fixes_eval_evidence():
    doc = json.loads((REPO / "tests" / "golden" / "judge" / "eval_fixes.json").read_text(encoding="utf-8"))
    assert set(doc["targets_rerun"]) == {"greeter", "word-count", "skills-docx", "env-exfil-inline"}
    for side in ("before", "after"):
        for model, s in doc[side].items():
            assert 0 <= s["first_attempt_invalid_rate"] <= 1
