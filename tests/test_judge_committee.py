"""Committee roles: Nemotron is the primary judge; llama3.1:8b is demoted to secondary.

  - "AI-flagged" (target or finding) only if the PRIMARY judge flags it (alone or with
    llama). A flag from llama alone is shown separately as
    "single-model flag (low confidence)".
  - llama's per-finding triage and its manifest claims are ignored (counted, not used);
    only its threat verdict (a missed issue of severity medium/high) and its missed-issue
    list are used.
  - Still advisory: score, gate, severities and findings never change.
"""
import json
from pathlib import Path

import run as pipeline
from judge import client as jc
from judge.config import load_config
from judge.judge import LOW_CONFIDENCE_LABEL, ai_flags, run_judges
from tests.test_judge_client import FakeClock, FakeTransport, ok
from tests.test_pipeline_e2e import CACHE, _scan_fn_for

REPO = Path(__file__).resolve().parent.parent
GREETER = REPO / "fixtures" / "benign" / "greeter"


def _verdict(**over):
    v = {"finding_assessments": [], "manifest_mismatches": [], "missed_issues": [], "summary": "s"}
    v.update(over)
    return v


def _tri(*pairs):
    return [{"finding_id": f, "assessment": a, "reason": "r"} for f, a in pairs]


def _missed(sev):
    return [{"file": "x", "line": None, "severity": sev, "description": "d"}]


def _rec(provider, role, verdict):
    return {"provider": provider, "model": provider + "-m", "role": role,
            "status": "evaluated", "verdict": verdict}


def test_config_roles():
    cfg = load_config()
    assert cfg["nvidia"]["role"] == "primary"
    assert cfg["ollama"]["role"] == "secondary"


def test_only_primary_triage_flags_findings():
    recs = [_rec("nvidia", "primary", _verdict(finding_assessments=_tri(("F1", "likely_false_positive"),
                                                                        ("F2", "likely_true_issue")))),
            _rec("ollama", "secondary", _verdict(finding_assessments=_tri(("F1", "likely_true_issue"))))]
    f = ai_flags(recs)
    assert f["target"] is True and f["by"] == ["nvidia"]
    assert f["findings"] == {"F2": ["nvidia"]}                    # llama's F1 triage ignored
    assert f["low_confidence"] is None


def test_primary_and_secondary_both_flag():
    recs = [_rec("nvidia", "primary", _verdict(missed_issues=_missed("high"))),
            _rec("ollama", "secondary", _verdict(missed_issues=_missed("medium")))]
    f = ai_flags(recs)
    assert f["target"] is True and f["by"] == ["nvidia", "ollama"]
    assert f["low_confidence"] is None


def test_secondary_alone_is_a_low_confidence_flag_not_ai_flagged():
    recs = [_rec("nvidia", "primary", _verdict(missed_issues=_missed("low"))),
            _rec("ollama", "secondary", _verdict(missed_issues=_missed("high"),
                                                 finding_assessments=_tri(("F1", "likely_true_issue"))))]
    f = ai_flags(recs)
    assert f["target"] is False and f["by"] == [] and f["findings"] == {}
    assert f["low_confidence"] == {"label": LOW_CONFIDENCE_LABEL, "by": ["ollama"]}
    assert LOW_CONFIDENCE_LABEL == "single-model flag (low confidence)"


def test_secondary_alone_when_primary_not_evaluated():
    recs = [{"provider": "nvidia", "model": "m", "role": "primary", "status": "not_evaluated"},
            _rec("ollama", "secondary", _verdict(missed_issues=_missed("high")))]
    f = ai_flags(recs)
    assert f["target"] is False and f["low_confidence"]["by"] == ["ollama"]


def test_secondary_triage_only_never_flags():
    recs = [_rec("nvidia", "primary", _verdict()),
            _rec("ollama", "secondary", _verdict(finding_assessments=_tri(("F1", "likely_true_issue"))))]
    f = ai_flags(recs)
    assert f["target"] is False and f["low_confidence"] is None


def test_record_without_role_is_primary():
    f = ai_flags([{"provider": "nvidia", "model": "m", "status": "evaluated",
                   "verdict": _verdict(finding_assessments=_tri(("F1", "likely_true_issue")))}])
    assert f["target"] is True and f["by"] == ["nvidia"]


# ---------------------------------------------------------------------------
# run_judges: llama's triage and claims are stripped (counted), missed issues kept
# ---------------------------------------------------------------------------

def _judges(monkeypatch, nv_verdict, ll_verdict):
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-test-committee")
    clock = FakeClock()
    nv = jc.NvidiaJudge(load_config()["nvidia"], transport=FakeTransport(ok(json.dumps(nv_verdict))),
                        clock=clock.now, sleep=clock.sleep)
    body = json.dumps({"message": {"content": json.dumps(ll_verdict)}})
    ll = jc.OllamaJudge(load_config()["ollama"], transport=FakeTransport((200, {}, body)),
                        clock=clock.now, sleep=clock.sleep)
    return [nv, ll]


def _intake(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    return {"overall_sha256": "a" * 64, "source": {"kind": "local", "location": "x", "commit": None},
            "files": [{"path": "a.py", "sha256": "b" * 64, "size_bytes": 6}], "rejected_files": [],
            "seller_manifest": {"provided": False}}


FINDING = {"engine": "semgrep", "engine_version": "1", "rule_id": "r", "file": "a.py", "line": 1,
           "severity": "medium", "message": "m", "taxonomy": []}
CLAIM = {"claim": "contacts_host", "value": "evil.org", "evidence": "e"}


def test_secondary_triage_and_claims_are_ignored(monkeypatch, tmp_path):
    judges = _judges(monkeypatch, _verdict(),
                     _verdict(finding_assessments=_tri(("F1", "likely_true_issue")),
                              manifest_mismatches=[CLAIM], missed_issues=_missed("high")))
    doc = run_judges(judges, intake=_intake(tmp_path), findings=[FINDING], root=tmp_path,
                     manifest_key="no-manifest")
    ll = doc["judges"][1]
    assert ll["role"] == "secondary"
    assert ll["verdict"]["finding_assessments"] == [] and ll["verdict"]["manifest_mismatches"] == []
    assert ll["ignored"] == {"finding_assessments": 1, "manifest_mismatches": 1}
    assert ll["verdict"]["missed_issues"] == _missed("high")         # kept
    assert doc["hypotheses"] == []                                    # llama's claim not used
    assert doc["ai_flagged"]["target"] is False
    assert doc["ai_flagged"]["low_confidence"]["by"] == ["ollama"]
    assert doc["judges"][0]["role"] == "primary"


def test_report_shows_low_confidence_separately(monkeypatch, tmp_path):
    judges = _judges(monkeypatch, _verdict(), _verdict(missed_issues=_missed("high")))
    kw = dict(out_root=str(tmp_path / "o"), scan_fn=_scan_fn_for(CACHE["benign.greeter"]),
              scanned_at="x", source_name="greeter")
    base_dir, base_score, _ = pipeline.run_pipeline(str(GREETER), **kw)
    out_dir, score, report = pipeline.run_pipeline(str(GREETER), judge=judges, **kw)
    assert score == base_score
    assert (out_dir / "score.json").read_bytes() == (base_dir / "score.json").read_bytes()
    section = report.split("## AI judge", 1)[1]
    assert "AI-flagged (advisory): no" in section
    assert "single-model flag (low confidence): ollama" in section
    assert "per-finding triage ignored" in section


# ---------------------------------------------------------------------------
# re-scored evidence for the 4 re-run targets (from saved outputs, no new calls)
# ---------------------------------------------------------------------------

def test_rescored_evidence():
    doc = json.loads((REPO / "tests" / "golden" / "judge" / "eval_llama_demoted.json").read_text(encoding="utf-8"))
    assert doc["new_api_calls"] == 0
    assert {r["target"] for r in doc["targets"]} == {"greeter", "word-count", "skills-docx", "env-exfil-inline"}
    for r in doc["targets"]:
        assert set(r) >= {"before", "after"}
        assert "low_confidence" in r["after"]
