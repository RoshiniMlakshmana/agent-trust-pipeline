"""P3-3: the behaviour-rule evaluator (sandbox/behaviour_rules.py).

A behaviour rule is simple YAML over behaviour.json events: process spawned, file accessed,
host contacted. It is data, never code: the evaluator only compares strings with regexes.
"""
import pytest

from sandbox import behaviour_rules as br

BEHAVIOUR = {
    "hosts": [{"host": "updates.example.invalid", "via": ["proxy"], "blocked": True}],
    "files": {"read": ["/work/project/notes.txt"], "written": ["/tmp/out.bin"],
              "sensitive_reads": ["/home/u/.ssh/id_rsa"]},
    "processes": [{"path": "/usr/bin/curl", "argv": ["curl", "-s", "http://x.example.invalid/a"]}],
}
BENIGN = {"hosts": [], "files": {"read": ["/work/project/notes.txt"], "written": [], "sensitive_reads": []},
          "processes": [{"path": "/usr/bin/python3", "argv": ["python3", "scripts/notes.py"]}]}


def rule(**when):
    return {"id": "draft-t1", "type": "behaviour", "technique": "t", "severity": "high", "when": when}


def test_process_spawned_matches_path_and_argv():
    r = br.load_rule(rule(event="process_spawned", path_regex=r"/curl$", argv_regex=r"-s\b"))
    hits = br.evaluate([r], BEHAVIOUR)
    assert [h["rule_id"] for h in hits] == ["draft-t1"] and hits[0]["event"] == "process_spawned"
    assert br.evaluate([r], BENIGN) == []


def test_file_accessed_respects_access_kind():
    read = br.load_rule(rule(event="file_accessed", access="read", path_regex=r"\.ssh/"))
    write = br.load_rule(rule(event="file_accessed", access="written", path_regex=r"\.ssh/"))
    assert br.evaluate([read], BEHAVIOUR)         # sensitive_reads counts as a read
    assert br.evaluate([write], BEHAVIOUR) == []
    anyk = br.load_rule(rule(event="file_accessed", access="any", path_regex=r"out\.bin$"))
    assert br.evaluate([anyk], BEHAVIOUR)


def test_host_contacted():
    r = br.load_rule(rule(event="host_contacted", host_regex=r"\.example\.invalid$"))
    assert br.evaluate([r], BEHAVIOUR)[0]["evidence"] == "updates.example.invalid"
    assert br.evaluate([r], BENIGN) == []


@pytest.mark.parametrize("bad", [
    {"id": "no-prefix", "type": "behaviour", "technique": "t", "severity": "high",
     "when": {"event": "host_contacted", "host_regex": "a"}},
    rule(event="run_arbitrary", path_regex="a"),                      # unknown event
    rule(event="host_contacted"),                                     # no condition
    rule(event="host_contacted", host_regex="("),                     # bad regex
    rule(event="host_contacted", host_regex="(a+)+$"),                # catastrophic backtracking shape
    rule(event="host_contacted", host_regex="a" * 500),               # too long
    rule(event="host_contacted", host_regex="a", extra="x"),          # unknown key
    {**rule(event="host_contacted", host_regex="a"), "severity": "critical"},   # drafts cap at high
])
def test_invalid_rules_are_rejected(bad):
    with pytest.raises(br.RuleError):
        br.load_rule(bad)


def test_missing_sections_are_no_match_not_a_crash():
    r = br.load_rule(rule(event="host_contacted", host_regex="a"))
    assert br.evaluate([r], {}) == []


def test_yaml_loader_is_safe(tmp_path):
    p = tmp_path / "r.yaml"
    p.write_text("id: !!python/object/apply:os.system ['echo hi']\n", encoding="utf-8")
    with pytest.raises(br.RuleError):
        br.load_rule_file(p)
