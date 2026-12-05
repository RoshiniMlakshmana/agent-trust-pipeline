"""The counts in docs/history/p2-6-rescore.md come from a script that reads every score_v2.json, each
target exactly once -- never from hand-typed numbers."""
import hashlib
import json

import pytest

from scoring import summary


def write_score(out, sha, mkey, gate, grade=None, cov=0, p1="Passed", p2="Passed"):
    d = out / sha / mkey
    d.mkdir(parents=True, exist_ok=True)
    (d / "score_v2.json").write_text(json.dumps({
        "gate": gate, "phase1_gate": p1, "phase2_gate": p2, "composite_grade": grade,
        "coverage_pct": cov, "cleared_needs_review": False,
        "gate_reason": {"rules": ["r"], "triggers": []}}))


@pytest.fixture
def world(tmp_path):
    mdir = tmp_path / "manifests"
    for g in ("benign", "malicious", "targets"):
        (mdir / g).mkdir(parents=True)
    targets = []
    for group, name, gate in [("benign", "a", "Passed"), ("benign", "b", "NotRated"),
                              ("malicious", "m", "Blocked"), ("target", "t", "Passed")]:
        mf = mdir / {"target": "targets"}.get(group, group) / f"{name}.json"
        mf.write_text(json.dumps({
            "schema_version": "1", "name": name, "version": "1.0", "type": "skill",
            "network_hosts": [], "files": {"reads": [], "writes": []}, "env_vars": [],
            "commands": [], "tools": [], "secrets": []}))
        sha = hashlib.sha256(name.encode()).hexdigest()
        mkey = hashlib.sha256(mf.read_bytes()).hexdigest()
        write_score(tmp_path / "out", sha, mkey, gate, "A" if gate == "Passed" else None, 75)
        targets.append((group, name, tmp_path / name))
    return {"out": tmp_path / "out", "mdir": mdir, "targets": targets}


def collect(world, **kw):
    return summary.collect_final(world["out"], world["targets"],
                                 hash_fn=lambda p: hashlib.sha256(p.name.encode()).hexdigest(),
                                 manifests_dir=world["mdir"], **kw)


def test_each_target_is_read_exactly_once(world):
    rows = collect(world)
    assert [r["name"] for r in rows] == ["a", "b", "m", "t"]


def test_counts_overall_and_by_group(world):
    c = summary.count(collect(world))
    assert c["total"] == 4
    assert c["overall"] == {"Passed": 2, "NotRated": 1, "Blocked": 1}
    assert c["by_group"]["benign"] == {"Passed": 1, "NotRated": 1, "Blocked": 0}
    assert c["by_group"]["malicious"] == {"Passed": 0, "NotRated": 0, "Blocked": 1}
    assert sum(c["overall"].values()) == c["total"]


def test_a_missing_score_is_an_error_not_a_silent_skip(world):
    sha = hashlib.sha256(b"b").hexdigest()
    for f in (world["out"] / sha).rglob("score_v2.json"):
        f.unlink()
    with pytest.raises(summary.SummaryError) as e:
        collect(world)
    assert "b" in str(e.value) and "missing" in str(e.value)


def test_the_same_files_listed_twice_is_an_error(world):
    world["targets"].append(("benign", "a", world["targets"][0][2]))
    with pytest.raises(summary.SummaryError) as e:
        collect(world)
    assert "more than once" in str(e.value)


def test_a_stray_score_for_old_files_is_not_counted(world):
    write_score(world["out"], "f" * 64, "e" * 64, "Passed", "A", 75)     # stale hash
    assert len(collect(world)) == 4


def test_render_lists_every_target_once_with_final_and_grade(world):
    text = summary.render(collect(world))
    for name in ("| a |", "| b |", "| m |", "| t |"):
        assert text.count(name) == 1
    assert "Passed: 2" in text and "Blocked: 1" in text and "NotRated: 1" in text
    assert "A (75%)" in text and "no grade" in text


def test_update_doc_replaces_its_block_and_is_idempotent(tmp_path):
    doc = tmp_path / "d.md"
    doc.write_text("# T\n\nintro\n")
    summary.update_doc(doc, "FIRST")
    summary.update_doc(doc, "SECOND")
    text = doc.read_text()
    assert "SECOND" in text and "FIRST" not in text and text.count(summary.BEGIN) == 1
    assert text.startswith("# T\n\nintro\n")
