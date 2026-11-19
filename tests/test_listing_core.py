"""P3-7: listing states, the tamper-evident state log and the quarantine store (listing/).

States: submitted -> scanning -> blocked (quarantined) / needs_review / passed (listed) -> delisted.
Quarantine: files are kept as hash-named blobs in an isolated store; nothing ever reads them back
except the scanner's own copy; they are never executed.
"""
import json
import os
import sys
from pathlib import Path

import pytest

from listing import log as llog
from listing import states
from listing.quarantine import BlobStore, QuarantineError, SubmissionError


# ---- states ---------------------------------------------------------------------------------------------

def test_the_state_machine_is_exactly_the_specified_one():
    assert states.TRANSITIONS == {
        "submitted": {"scanning"},
        "scanning": {"blocked", "needs_review", "passed"},
        "needs_review": {"passed", "blocked"},
        "passed": {"delisted", "needs_review"},
        "blocked": set(),
        "delisted": set(),
    }


@pytest.mark.parametrize("a", states.ALL)
@pytest.mark.parametrize("b", states.ALL)
def test_only_listed_transitions_are_allowed(a, b):
    assert states.allowed(a, b) == (b in states.TRANSITIONS[a])


def test_gates_map_to_states_and_unknown_gates_do_not_pass():
    assert states.state_for_gate("Blocked") == "blocked"
    assert states.state_for_gate("NotRated") == "needs_review"
    assert states.state_for_gate("Passed") == "passed"
    for g in (None, "", "passed", "Approved", "safe"):
        assert states.state_for_gate(g) == "needs_review"          # never a pass by accident


def test_only_passed_is_listed_everything_else_is_quarantined():
    assert states.is_listed("passed") and not any(states.is_listed(s) for s in states.ALL if s != "passed")
    assert all(states.is_quarantined(s) for s in states.ALL if s != "passed")
    assert states.LABELS["blocked"] == "Blocked (quarantined)" and states.LABELS["passed"] == "Passed (listed)"


# ---- state log ---------------------------------------------------------------------------------------------

def entry(log, **kw):
    base = dict(kind="state_change", frm="submitted", to="scanning", reason="scan started",
                evidence={"files_sha256": "a" * 64})
    base.update(kw)
    return log.append(**base)


def test_every_entry_has_reason_and_evidence(tmp_path):
    lg = llog.StateLog(tmp_path / "log.jsonl")
    e = entry(lg)
    assert e["seq"] == 1 and e["ts"] and e["from"] == "submitted" and e["to"] == "scanning"
    assert e["reason"] == "scan started" and e["evidence"] == {"files_sha256": "a" * 64}


@pytest.mark.parametrize("patch", [
    {"reason": ""}, {"reason": "   "}, {"reason": None}, {"reason": "x" * 600},
    {"evidence": {}}, {"evidence": None}, {"evidence": ["a"]}, {"evidence": {"k": "x" * 9000}},
    {"evidence": {"k": object()}}, {"kind": "other"},
])
def test_entries_without_reason_or_evidence_are_refused(tmp_path, patch):
    lg = llog.StateLog(tmp_path / "log.jsonl")
    with pytest.raises(llog.LogError):
        entry(lg, **patch)
    assert lg.read() == []


def test_log_is_append_only_ordered_and_survives_reload(tmp_path):
    p = tmp_path / "log.jsonl"
    lg = llog.StateLog(p)
    entry(lg)
    entry(lg, frm="scanning", to="passed", reason="gate Passed")
    again = llog.StateLog(p)
    assert [e["seq"] for e in again.read()] == [1, 2]
    entry(again, frm="passed", to="delisted", reason="re-check blocked")
    assert [e["to"] for e in llog.StateLog(p).read()] == ["scanning", "passed", "delisted"]
    assert again.verify() is True


def test_editing_removing_or_reordering_the_log_is_detected(tmp_path):
    p = tmp_path / "log.jsonl"
    lg = llog.StateLog(p)
    entry(lg)
    entry(lg, frm="scanning", to="blocked", reason="gate Blocked")
    entry(lg, kind="recheck", frm="blocked", to="blocked", reason="again")
    lines = p.read_text(encoding="utf-8").splitlines()

    p.write_text("\n".join([lines[0].replace("scan started", "nothing happened")] + lines[1:]) + "\n", encoding="utf-8")
    assert llog.StateLog(p).verify() is False
    p.write_text("\n".join(lines[:1] + lines[2:]) + "\n", encoding="utf-8")                 # entry removed
    assert llog.StateLog(p).verify() is False
    p.write_text("\n".join([lines[1], lines[0], lines[2]]) + "\n", encoding="utf-8")        # reordered
    assert llog.StateLog(p).verify() is False
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert llog.StateLog(p).verify() is True


# ---- quarantine -------------------------------------------------------------------------------------------------

def make_upload(root: Path, files=None):
    files = files or {"SKILL.md": "# demo\n", "scripts/run.py": "print('hi')\n", "data/blob.bin": "\x00\x01"}
    for rel, text in files.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(text.encode("latin-1") if isinstance(text, str) else text)
    return root


def tree(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(Path(root).rglob("*")) if p.is_file()}


def test_files_are_stored_as_hash_named_blobs_never_by_their_own_names(tmp_path):
    up = make_upload(tmp_path / "up")
    qs = BlobStore(tmp_path / "q")
    manifest = qs.add("l1", up)
    assert set(manifest) == {"SKILL.md", "scripts/run.py", "data/blob.bin"}
    on_disk = [p.name for p in (tmp_path / "q").rglob("*") if p.is_file()]
    assert not any(n in on_disk for n in ("SKILL.md", "run.py", "blob.bin"))
    blobs = [p.name for p in (tmp_path / "q" / "l1" / "blobs").iterdir()]
    assert sorted(blobs) == sorted(set(manifest.values()))


def test_a_scan_copy_restores_the_exact_tree_without_the_original(tmp_path):
    up = make_upload(tmp_path / "up")
    want = tree(up)
    qs = BlobStore(tmp_path / "q")
    qs.add("l1", up)
    import shutil
    shutil.rmtree(up)
    out = tmp_path / "scan"
    qs.scan_copy("l1", out)
    assert tree(out) == want


def test_a_tampered_blob_is_detected_on_restore(tmp_path):
    qs = BlobStore(tmp_path / "q")
    m = qs.add("l1", make_upload(tmp_path / "up"))
    blob = tmp_path / "q" / "l1" / "blobs" / m["SKILL.md"]
    blob.write_bytes(b"changed")
    with pytest.raises(QuarantineError, match="integrity"):
        qs.scan_copy("l1", tmp_path / "scan")
    with pytest.raises(QuarantineError, match="integrity"):
        qs.verify("l1")


def test_manifest_paths_cannot_escape_the_scan_directory(tmp_path):
    qs = BlobStore(tmp_path / "q")
    qs.add("l1", make_upload(tmp_path / "up"))
    mf = tmp_path / "q" / "l1" / "manifest.json"
    doc = json.loads(mf.read_text())
    doc["../../evil.txt"] = doc["SKILL.md"]
    mf.write_text(json.dumps(doc))
    with pytest.raises(QuarantineError):
        qs.scan_copy("l1", tmp_path / "scan")
    assert not (tmp_path / "evil.txt").exists()


def test_symlinks_in_an_upload_are_refused(tmp_path):
    up = make_upload(tmp_path / "up")
    try:
        os.symlink(tmp_path / "up" / "SKILL.md", up / "link.md")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(SubmissionError, match="symlink"):
        BlobStore(tmp_path / "q").add("l1", up)
    assert not (tmp_path / "q" / "l1").exists()


def test_uploaded_code_is_never_executed_or_imported(tmp_path):
    marker = tmp_path / "EXECUTED"
    up = make_upload(tmp_path / "up", {
        "SKILL.md": "# x\n", "setup.py": f"open({str(marker)!r}, 'w').write('x')\n",
        "evil.py": f"open({str(marker)!r}, 'w').write('x')\n", "run.sh": f"touch {marker}\n"})
    qs = BlobStore(tmp_path / "q")
    qs.add("l1", up)
    qs.scan_copy("l1", tmp_path / "scan")
    qs.verify("l1")
    assert not marker.exists()
    assert "evil" not in sys.modules


def test_the_store_has_no_way_to_hand_out_file_contents():
    public = {n for n in dir(BlobStore) if not n.startswith("_")}
    assert public == {"add", "exists", "scan_copy", "verify", "move_to", "remove"}
    assert not (public & {"read", "open", "download", "serve", "read_file", "get_file", "path_of"})


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_quarantine_is_owner_only_and_blobs_are_not_executable(tmp_path):
    qs = BlobStore(tmp_path / "q")
    qs.add("l1", make_upload(tmp_path / "up"))
    assert (tmp_path / "q").stat().st_mode & 0o077 == 0
    for b in (tmp_path / "q" / "l1" / "blobs").iterdir():
        assert b.stat().st_mode & 0o111 == 0 and b.stat().st_mode & 0o077 == 0


def test_the_same_content_is_stored_once(tmp_path):
    up = make_upload(tmp_path / "up", {"a.txt": "same\n", "b.txt": "same\n"})
    qs = BlobStore(tmp_path / "q")
    m = qs.add("l1", up)
    assert m["a.txt"] == m["b.txt"] and len(list((tmp_path / "q" / "l1" / "blobs").iterdir())) == 1


def test_move_between_stores_keeps_the_files_and_refuses_unknown_ids(tmp_path):
    up = make_upload(tmp_path / "up")
    q, listed = BlobStore(tmp_path / "q"), BlobStore(tmp_path / "listed")
    q.add("l1", up)
    q.move_to("l1", listed)
    assert not q.exists("l1") and listed.exists("l1")
    out = tmp_path / "scan"
    listed.scan_copy("l1", out)
    assert tree(out) == tree(up)
    with pytest.raises(QuarantineError):
        q.move_to("nope", listed)
    with pytest.raises(QuarantineError):
        q.scan_copy("../x", tmp_path / "s2")                   # ids are validated
