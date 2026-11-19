"""P3-4: python -m intel.approve-rule <id> -- the only way a draft reaches the live ruleset.

It needs the user to run it. It refuses unless the draft has a validation.json that passed
for the draft's current bytes. It then adds the rule to the live ruleset and bumps its version.
All paths are injectable, so these tests work on temp copies and never touch scanners/semgrep/rules.
"""
import json
import shutil
from pathlib import Path

import pytest
import yaml

from intel import approve_rule as ar
from intel import rule_validation as rv
from sandbox import behaviour_rules as br
from tests.test_rule_validation import make_behaviour_draft, make_semgrep_draft

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path):
    live = tmp_path / "live"
    shutil.copytree(REPO / "scanners" / "semgrep" / "rules", live)
    beh = tmp_path / "behaviour_live"
    drafts = tmp_path / "rules_drafts"
    drafts.mkdir()
    return dict(drafts_dir=drafts, live_dir=live, behaviour_dir=beh, now=lambda: "2026-11-20T01:00:00Z"), tmp_path


def passed(d, ok=True):
    (d / "validation.json").write_text(json.dumps(
        {"rule_id": d.name, "draft_sha256": rv.draft_sha256(d), "passed": ok,
         "validated_at": "2026-11-20T00:00:00Z"}), encoding="utf-8")


def test_refuses_without_a_validation_report(env):
    kw, tmp = env
    make_semgrep_draft(kw["drafts_dir"])
    with pytest.raises(ar.ApprovalError, match="validat"):
        ar.approve("draft-clip-exfil", yes=True, **kw)


def test_refuses_a_failed_validation(env):
    kw, tmp = env
    passed(make_semgrep_draft(kw["drafts_dir"]), ok=False)
    with pytest.raises(ar.ApprovalError, match="did not pass"):
        ar.approve("draft-clip-exfil", yes=True, **kw)


def test_refuses_when_the_draft_changed_after_validation(env):
    kw, tmp = env
    d = make_semgrep_draft(kw["drafts_dir"])
    passed(d)
    (d / "rule.yaml").write_text((d / "rule.yaml").read_text() + "\n# edited\n")
    with pytest.raises(ar.ApprovalError, match="changed"):
        ar.approve("draft-clip-exfil", yes=True, **kw)


@pytest.mark.parametrize("bad", ["../x", "atp-shell-curl-pipe-shell", "draft-", "DRAFT-x"])
def test_refuses_bad_ids(env, bad):
    kw, tmp = env
    with pytest.raises(ar.ApprovalError):
        ar.approve(bad, yes=True, **kw)


def test_semgrep_draft_is_added_live_and_version_bumped(env):
    kw, tmp = env
    d = make_semgrep_draft(kw["drafts_dir"])
    passed(d)
    before_ids = {r["id"] for f in kw["live_dir"].glob("*.yaml") for r in yaml.safe_load(f.read_text())["rules"]}
    out = ar.approve("draft-clip-exfil", yes=True, **kw)
    assert out["version"] == "atp-semgrep-rules 0.3.0"
    assert (kw["live_dir"] / "VERSION").read_text().strip() == "atp-semgrep-rules 0.3.0"
    rules = [r for f in kw["live_dir"].glob("*.yaml") for r in yaml.safe_load(f.read_text())["rules"]]
    ids = {r["id"] for r in rules}
    assert ids - before_ids == {"atp-clip-exfil"}
    new = next(r for r in rules if r["id"] == "atp-clip-exfil")
    assert new["metadata"]["ruleset_version"] == "0.3.0" and "status" not in new["metadata"]
    assert new["metadata"]["promoted_from"] == "draft-clip-exfil"
    assert all(r["metadata"]["ruleset_version"] == "0.3.0" for r in rules)      # every rule carries the new version
    assert "0.3.0" in (kw["live_dir"] / "RULES.md").read_text()
    meta = json.loads((d / "meta.json").read_text())
    assert meta["status"] == "promoted" and meta["promoted_at"] == "2026-11-20T01:00:00Z"


def test_cannot_approve_twice(env):
    kw, tmp = env
    d = make_semgrep_draft(kw["drafts_dir"])
    passed(d)
    ar.approve("draft-clip-exfil", yes=True, **kw)
    with pytest.raises(ar.ApprovalError, match="not a draft"):
        ar.approve("draft-clip-exfil", yes=True, **kw)


def test_declining_the_prompt_changes_nothing(env, monkeypatch):
    kw, tmp = env
    d = make_semgrep_draft(kw["drafts_dir"])
    passed(d)
    live_before = (kw["live_dir"] / "VERSION").read_text()
    monkeypatch.setattr("builtins.input", lambda *_: "no")
    assert ar.approve("draft-clip-exfil", yes=False, **kw) is None
    assert (kw["live_dir"] / "VERSION").read_text() == live_before
    assert json.loads((d / "meta.json").read_text())["status"] == "draft"


def test_behaviour_draft_goes_to_the_behaviour_ruleset(env):
    kw, tmp = env
    d = make_behaviour_draft(kw["drafts_dir"])
    passed(d)
    out = ar.approve("draft-beh-creds", yes=True, **kw)
    assert out["version"] == "atp-behaviour-rules 0.1.0"
    rule = br.load_rule_file(kw["behaviour_dir"] / "atp-beh-creds.yaml", live=True)
    assert rule["id"] == "atp-beh-creds"
    assert (kw["behaviour_dir"] / "VERSION").read_text().strip() == "atp-behaviour-rules 0.1.0"
    assert not (kw["live_dir"] / "atp-beh-creds.yaml").exists()


def test_draft_ids_still_rejected_as_live_behaviour_rules():
    with pytest.raises(br.RuleError):
        br.load_rule({"id": "draft-x", "type": "behaviour", "technique": "t", "severity": "high",
                      "when": {"event": "host_contacted", "host_regex": "a"}}, live=True)


def test_module_is_runnable_by_its_hyphenated_name():
    assert (REPO / "intel" / "approve-rule.py").is_file()
