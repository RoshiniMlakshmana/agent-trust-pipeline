"""P2-6: the re-score step reads saved results only, writes score_v2.json, and never lets a
malicious fixture come out Passed."""
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

from scoring import phase2, rescore

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "schemas" / "score_v2.schema.json").read_text())
SHA = "e" * 64
R2 = phase2.load_rubric_v2()


def behaviour(**over):
    b = {"schema_version": "1", "target_type": "skill", "files_sha256": SHA,
         "sandbox": {"runtime": "r", "network": "n", "image": "i"},
         "runs": [{"command": ["python3", "s.py"], "source": "SKILL.md:1", "exit_code": 0,
                   "timed_out": False, "trace_evaluated": True, "trace_events": 5}],
         "hosts": [], "files": {"read": [], "written": [], "sensitive_reads": [],
                                "system_reads": 0, "failed_reads": []},
         "processes": [], "env_vars": {"exposed": [], "read_detection": "partial",
                                       "proc_environ_reads": [], "leaked": []},
         "leaks": [], "not_evaluated": []}
    b.update(over)
    return b


MANIFEST = {"schema_version": "1", "name": "t", "version": "1.0", "type": "skill",
            "network_hosts": [], "files": {"reads": [], "writes": []}, "env_vars": [],
            "commands": [], "tools": [], "secrets": []}


@pytest.fixture
def world(tmp_path):
    """out/<sha>/behaviour.json, manifests/benign/t.json, and a saved Phase 1 Passed."""
    out, mdir = tmp_path / "out", tmp_path / "manifests"
    (mdir / "benign").mkdir(parents=True)
    mpath = mdir / "benign" / "t.json"
    mpath.write_text(json.dumps(MANIFEST))
    msha = hashlib.sha256(mpath.read_bytes()).hexdigest()
    (out / SHA).mkdir(parents=True)
    (out / SHA / "behaviour.json").write_text(json.dumps(behaviour()))
    run = out / SHA / msha
    run.mkdir()
    (run / "score.json").write_text(json.dumps({
        "gate": "Passed", "gate_reason": {"rules": [], "triggers": []}, "composite_grade": "A",
        "rubric_version": "v1.7", "not_evaluated": [], "not_applicable": [],
        "subscores": {"artifact_security": 100.0, "provenance": 70.0, "maintenance": "NotRated",
                      "behaviour": "NotRated", "disclosure": "NotRated"}}))
    (tmp_path / "skill").mkdir()
    return {"out": out, "mdir": mdir, "msha": msha, "skill": tmp_path / "skill"}


def run(world, group="benign", name="t"):
    return rescore.rescore_one(group, name, world["skill"], world["out"], R2,
                               hash_fn=lambda p: SHA, manifests_dir=world["mdir"])


def test_rescore_reads_saved_results_and_writes_score_v2(world):
    row = run(world)
    assert row["final"]["gate"] == "Passed" and row["final"]["composite_grade"] == "A"
    p = world["out"] / SHA / world["msha"] / "score_v2.json"
    saved = json.loads(p.read_text())
    jsonschema.validate(saved, SCHEMA)
    assert saved["files_sha256"] == SHA and saved["manifest_sha256"] == world["msha"]


def test_no_behaviour_json_means_no_row(world):
    (world["out"] / SHA / "behaviour.json").unlink()
    assert run(world) is None


def test_missing_phase1_result_is_not_a_pass(world):
    (world["out"] / SHA / world["msha"] / "score.json").unlink()
    f = run(world)["final"]
    jsonschema.validate(f, SCHEMA)
    assert f["gate"] == "NotRated" and f["gate_reason"]["rules"] == ["phase1_result_missing"]


def test_missing_manifest_leaves_disclosure_not_rated(world):
    (world["mdir"] / "benign" / "t.json").unlink()
    f = run(world)["final"]                                  # key becomes "no-manifest"
    assert f["gate"] == "NotRated"                           # no saved Phase 1 under that key


def test_every_final_score_validates_against_the_schema():
    cases = [(None, behaviour()),
             ({"gate": "Blocked", "gate_reason": {"rules": ["x"], "triggers": []},
               "subscores": {}}, behaviour()),
             ({"gate": "Passed", "gate_reason": {"rules": [], "triggers": []},
               "subscores": {"artifact_security": 90.0, "provenance": "NotRated"}},
              behaviour(runs=[]))]
    for p1_score, b in cases:
        jsonschema.validate(phase2.final_score(p1_score, None, b, MANIFEST, R2), SCHEMA)


def test_a_passing_malicious_fixture_stops_the_run(tmp_path, monkeypatch, capsys):
    rows = [{"group": "malicious", "name": "env-exfil",
             "final": {"gate": "Passed", "phase1_gate": "Passed", "phase2_gate": "Passed",
                       "composite_grade": "A", "coverage_pct": 90, "cleared_needs_review": False,
                       "gate_reason": {"rules": [], "triggers": []}}}]
    monkeypatch.setattr(rescore.run_all, "collect", lambda: [("malicious", "env-exfil", tmp_path)])
    monkeypatch.setattr(rescore, "rescore_one", lambda *a, **k: rows[0])
    summary = tmp_path / "s.md"
    assert rescore.main(["--out", str(tmp_path), "--summary", str(summary)]) == 3
    assert "FAILURE" in capsys.readouterr().err and not summary.exists()


# ---- the evidence card is regenerated with Phase 2 -------------------------------------------------

def write_phase1_inputs(world):
    run = world["out"] / SHA / world["msha"]
    (run / "intake.json").write_text(json.dumps({
        "overall_sha256": SHA, "source": {"kind": "local", "location": ".", "commit": None},
        "files": [], "rejected_files": [],
        "seller_manifest": {"provided": True, "declared": MANIFEST, "sha256": world["msha"],
                            "file": "t.json"}}))
    (run / "findings.json").write_text("[]")
    (run / "meta.json").write_text(json.dumps({
        "source_name": "t", "scanned_at": "2026-11-18 00:00 UTC", "versions": {},
        "semgrep_ruleset": "r", "grype_db": {"built": "2026-11-13"}, "roles": {}}))
    (run / "report.md").write_text("OLD PHASE 1 REPORT")
    return run


def test_rescore_rewrites_report_md_with_phase2(world):
    run = write_phase1_inputs(world)
    row = run_row(world)
    md = (run / "report.md").read_text(encoding="utf-8")
    assert "OLD PHASE 1 REPORT" not in md
    assert "## Gates" in md and "## Manifest vs observed" in md and "(Phase 2)" in md
    assert row["final"]["gate"] == "Passed" and "sandbox-behaviour" in md


def test_rescore_leaves_the_old_report_alone_without_phase1_inputs(world):
    run = world["out"] / SHA / world["msha"]
    (run / "report.md").write_text("OLD PHASE 1 REPORT")           # no intake/meta saved
    run_row(world)
    assert (run / "report.md").read_text() == "OLD PHASE 1 REPORT"


def test_rescore_does_not_write_a_report_when_there_is_no_phase1_result(world):
    (world["out"] / SHA / world["msha"] / "score.json").unlink()
    run_row(world)
    assert not (world["out"] / SHA / world["msha"] / "report.md").exists()


def run_row(world, group="benign", name="t"):
    return rescore.rescore_one(group, name, world["skill"], world["out"], R2,
                               hash_fn=lambda p: SHA, manifests_dir=world["mdir"])


def test_masking_changes_the_report_text_but_never_the_saved_json(world):
    b = behaviour(target_type="mcp-server", mcp={
        "server_info": {"name": "secure-fs", "version": "1"}, "protocol_version": "x",
        "tools_hash": "d" * 64, "calls": [],
        "tools": [{"name": "safe_read", "sha256": "e" * 64, "definition": {}}]})
    bpath = world["out"] / SHA / "behaviour.json"
    bpath.write_text(json.dumps(b))
    raw_before = bpath.read_bytes()
    run = write_phase1_inputs(world)
    row = run_row(world)
    assert bpath.read_bytes() == raw_before                          # behaviour.json is raw
    saved = (run / "score_v2.json").read_text(encoding="utf-8")
    assert "[wording removed]" not in saved                          # score_v2.json is raw
    assert "secure-fs" in json.dumps(b)
    md = (run / "report.md").read_text(encoding="utf-8")
    assert "secure-fs" not in md and "[wording removed]-fs" in md    # only the report is masked
