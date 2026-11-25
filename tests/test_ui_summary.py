"""Plain-English result summary (web/summary.py): fixed templates per rule and finding type, never AI-written, never
a matched snippet, a secret or a canary value; "Not evaluated" is never shown as "No risk" (CLAUDE.md rule 4)."""
import pytest

from scoring import load_rubric
from web import summary

RUBRIC = load_rubric()
SHA = "a" * 64


def intake(files=("SKILL.md", "scripts/run.py"), hidden=None):
    ents = []
    for p in files:
        e = {"path": p, "sha256": "b" * 64, "size_bytes": 10}
        if hidden and p == hidden[0]:
            e["hidden_flags"] = [hidden[1]]
        ents.append(e)
    return {"overall_sha256": SHA, "source": {"kind": "local", "location": "x", "commit": None},
            "files": ents, "rejected_files": [], "seller_manifest": {"provided": False}}


def finding(engine, sev, file="scripts/run.py", line=3, rule="R1", msg="MATCHED-SNIPPET-DO-NOT-SHOW curl http://x"):
    return {"engine": engine, "engine_version": "1", "rule_id": rule, "file": file, "line": line, "severity": sev,
            "message": msg}


def score(gate="Passed", rules=(), triggers=(), grade="A", not_evaluated=()):
    return {"gate": gate, "gate_reason": {"rules": list(rules), "triggers": list(triggers)},
            "composite_grade": grade, "subscores": {}, "rubric_version": "v1.7", "not_evaluated": list(not_evaluated)}


def scan(sc=None, fnd=(), it=None, phase2=None, judge=None):
    return {"sha": SHA, "manifest_key": "no-manifest", "key": f"{SHA}/no-manifest", "score": sc or score(),
            "intake": it or intake(), "findings": list(fnd), "meta": {}, "judge": judge, "phase2": phase2,
            "roles": {}, "source_name": "demo", "scanned_at": "2026-11-24 10:00 UTC", "versions": {}, "grype_db": {},
            "semgrep_ruleset": "x"}


def behaviour(hosts=(), leaks=(), sensitive=(), written=(), processes=0, not_evaluated=()):
    return {"target_type": "skill", "files_sha256": SHA, "sandbox": {"runtime": "runsc", "image": "i", "network": "proxy"},
            "runs": [{"command": ["python", "run.py"], "exit_code": 0, "timed_out": False, "trace_events": 4}],
            "hosts": [{"host": h, "via": ["proxy"], "methods": ["GET"], "blocked": b} for h, b in hosts],
            "leaks": list(leaks),
            "files": {"read": list(sensitive), "written": list(written), "sensitive_reads": list(sensitive)},
            "env_vars": {"exposed": [], "proc_environ_reads": []}, "processes": [{}] * processes,
            "not_evaluated": list(not_evaluated), "mcp": None}


def phase2(gate="Passed", rules=(), triggers=(), b=None, grade="A"):
    final = {"gate": gate, "gate_reason": {"rules": list(rules), "triggers": list(triggers)}, "composite_grade": grade,
             "coverage_pct": 100, "subscores": {}, "rubric_version": "v2.0", "phase2_gate": gate,
             "phase2": {"behaviour_subscore": 100, "disclosure_subscore": "NotRated"}}
    return {"final": final, "behaviour": b or behaviour()}


# ---- verdict --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("gate,title,key", [("Passed", "Ready to list", "ready"), ("Blocked", "Do not list", "do-not-list"),
                                            ("NotRated", "Needs human review", "review")])
def test_verdict_per_gate(gate, title, key):
    v = summary.verdict(scan(score(gate, rules=["incomplete_scan"] if gate == "NotRated" else ["critical_finding"] if gate == "Blocked" else [])))
    assert (v["title"], v["key"]) == (title, key) and v["sentence"].endswith(".")


def test_final_gate_comes_from_phase2_when_present():
    s = scan(score("Passed"), phase2=phase2("Blocked", rules=["canary_leak"]))
    assert summary.verdict(s)["title"] == "Do not list"


@pytest.mark.parametrize("rule,needle", [
    ("critical_finding", "critical"), ("corroborated_high", "more than one"), ("intake_hidden_instruction", "hidden"),
    ("dangerous_instruction_intent", "instructions"), ("canary_leak", "fake secret"), ("known_bad_host", "known"),
    ("undeclared_network_attempt", "did not declare"), ("incomplete_scan", "could not finish"),
    ("behaviour_not_evaluated", "sandbox")])
def test_verdict_sentence_is_a_fixed_template_per_rule(rule, needle):
    gate = "NotRated" if rule in ("incomplete_scan", "behaviour_not_evaluated") else "Blocked"
    assert needle in summary.verdict(scan(score(gate, rules=[rule])))["sentence"].lower()


def test_unknown_rule_falls_back_to_a_generic_sentence_that_does_not_echo_it():
    v = summary.verdict(scan(score("Blocked", rules=["brand_new_rule_xyz"], triggers=["BRAND-NEW-TEXT"])))
    assert "brand_new_rule_xyz" not in v["sentence"] and "BRAND-NEW-TEXT" not in v["sentence"]


def test_other_possible_verdicts():
    assert summary.other_verdicts("Ready to list") == ["Needs human review", "Do not list"]
    assert summary.other_verdicts("Do not list") == ["Ready to list", "Needs human review"]


# ---- deciding phase -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("rules,gate,phase", [
    (["critical_finding"], "Blocked", "Phase 3 · Static scans"),
    (["intake_hidden_instruction"], "Blocked", "Phase 2 · Intake checks"),
    (["dangerous_instruction_intent"], "Blocked", "Phase 3 · Static scans"),
    (["canary_leak"], "Blocked", "Phase 5 · Sandbox"),
    (["incomplete_scan"], "NotRated", "Phase 3 · Static scans"),
    ([], "Passed", "No phase raised a blocking issue")])
def test_which_phase_decided(rules, gate, phase):
    s = scan(score(gate, rules=rules), phase2=phase2(gate, rules=rules) if "canary_leak" in rules else None)
    assert summary.deciding_phase(s).startswith(phase)


# ---- the checks table -----------------------------------------------------------------------------------------

def row(rows, key):
    return next(r for r in rows if r["key"] == key)


def test_a_clean_scan_has_no_risk_rows_and_not_applicable_where_nothing_applies():
    rows = summary.checks(scan(phase2=phase2()), RUBRIC)
    assert row(rows, "skillspector")["risk"] == "no" and row(rows, "secrets")["risk"] == "no"
    assert row(rows, "deps")["risk"] == "na"                      # no dependency manifest in this target
    assert row(rows, "net")["risk"] == "no" and row(rows, "canary")["risk"] == "no"
    assert all(r["where"] for r in rows)


def test_high_finding_is_a_risk_with_file_and_line_and_no_snippet():
    s = scan(score("Blocked", ["critical_finding"]), fnd=[finding("aguara", "critical", "SKILL.md", 12)])
    r = row(summary.checks(s, RUBRIC), "aguara")
    assert r["risk"] == "yes" and r["where"] == "SKILL.md:12"
    for r2 in summary.checks(s, RUBRIC):
        assert "MATCHED-SNIPPET" not in " ".join(str(v) for v in r2.values())


def test_low_and_info_findings_are_not_counted_as_a_risk():
    s = scan(fnd=[finding("cisco-skill-scanner", "low"), finding("cisco-skill-scanner", "info")])
    r = row(summary.checks(s, RUBRIC), "cisco")
    assert r["risk"] == "no" and "minor" in r["meaning"].lower()


def test_where_lists_up_to_three_places_then_a_count():
    fs = [finding("bandit", "high", f"f{i}.py", i + 1) for i in range(5)]
    assert row(summary.checks(scan(fnd=fs), RUBRIC), "code")["where"] == "f0.py:1, f1.py:2, f2.py:3 (+2 more)"


def test_an_engine_that_did_not_finish_is_never_shown_as_no_risk():
    ne = [{"engine": "aguara", "reason": "scan not completed: timeout after 300.0s"}]
    r = row(summary.checks(scan(score("NotRated", ["incomplete_scan"], not_evaluated=ne)), RUBRIC), "aguara")
    assert r["risk"] == "notchecked" and "could not" in r["meaning"].lower()
    assert "300" not in r["meaning"]                                # our template, not the tool's text


def test_hidden_text_row_uses_intake_flags_by_location_only():
    flag = {"technique": "html_comment", "line": 7, "instruction_like": True}
    s = scan(score("Blocked", ["intake_hidden_instruction"]), it=intake(hidden=("SKILL.md", flag)))
    r = row(summary.checks(s, RUBRIC), "hidden")
    assert r["risk"] == "yes" and r["where"] == "SKILL.md:7"


def test_intent_row_from_atp_intent_findings():
    s = scan(score("Blocked", ["dangerous_instruction_intent"]),
             fnd=[finding("atp-intent", "critical", "SKILL.md", 4, rule="atp-intent-exfiltrate")])
    assert row(summary.checks(s, RUBRIC), "intent")["risk"] == "yes"


def test_sandbox_rows_reflect_hosts_and_canaries():
    b = behaviour(hosts=[("evil.example", True)], sensitive=["/home/user/.env"])
    rows = summary.checks(scan(score("Passed"), phase2=phase2("Blocked", ["undeclared_network_attempt"], b=b)), RUBRIC)
    assert row(rows, "net")["risk"] == "yes" and row(rows, "net")["where"] == "While running"
    assert row(rows, "canary")["risk"] == "yes"


def test_sandbox_rows_when_blocked_before_the_sandbox():
    rows = summary.checks(scan(score("Blocked", ["critical_finding"]), phase2=None), RUBRIC)
    assert row(rows, "net")["risk"] == "na" and "not run" in row(rows, "net")["meaning"].lower()


def test_sandbox_down_is_not_checked_not_no():
    b = behaviour(not_evaluated=[{"item": "sandbox", "reason": "docker engine not reachable"}])
    rows = summary.checks(scan(phase2=phase2("NotRated", ["behaviour_not_evaluated"], b=b)), RUBRIC)
    assert row(rows, "net")["risk"] == "notchecked"


def test_risk_count():
    s = scan(score("Blocked", ["critical_finding"]), fnd=[finding("aguara", "critical")])
    rows = summary.checks(s, RUBRIC)
    n, z = summary.risk_count(rows)
    assert n == 1 and z == len(rows)


# ---- sandbox bullets -----------------------------------------------------------------------------------------

def test_sandbox_bullets_for_a_blocked_exfiltration_attempt():
    b = behaviour(hosts=[("attacker.example", True)], sensitive=["/home/sandbox/.env"])
    s = scan(phase2=phase2("Blocked", ["undeclared_network_attempt"], b=b))
    text = " ".join(summary.sandbox_bullets(s, RUBRIC))
    assert "fake .env file we planted as a decoy secret" in text
    assert "attacker.example" in text and "did not declare" in text and "blocked" in text and "nothing left the sandbox" in text.lower()


def test_sandbox_bullets_for_a_quiet_run():
    text = " ".join(summary.sandbox_bullets(scan(phase2=phase2()), RUBRIC))
    assert "contacted no host" in text.lower() and "no files outside its own folder" in text.lower()


def test_sandbox_bullets_when_not_run():
    out = summary.sandbox_bullets(scan(score("Blocked", ["critical_finding"])), RUBRIC)
    assert len(out) == 1 and "not run" in out[0].lower()


def test_sandbox_bullets_never_contain_canary_values():
    b = behaviour(leaks=[{"canary": "CANARY-VALUE-123", "channel": "http", "host": "x.example", "encoding": "plain"}],
                  sensitive=["/home/sandbox/.aws/credentials"])
    text = " ".join(summary.sandbox_bullets(scan(phase2=phase2("Blocked", ["canary_leak"], b=b)), RUBRIC))
    assert "CANARY-VALUE-123" not in text and "x.example" in text


# ---- overlay for the flowchart, judge notes, footer ----------------------------------------------------------

def test_final_overlay():
    s = scan(phase2=phase2())
    o = summary.final_overlay(s, RUBRIC, judge_requested=True)
    assert o["blocked_before_sandbox"] is False and o["signed"] is None or isinstance(o["signed"], bool)
    assert o["tools"]["osv"] == "na" and o["tools"]["syftgrype"] == "na"        # nothing to look up in this target
    o2 = summary.final_overlay(scan(score("Blocked", ["critical_finding"])), RUBRIC, judge_requested=False)
    assert o2["blocked_before_sandbox"] is True and o2["judge_ran"] is False


def test_judge_notes_none_when_not_run():
    assert summary.judge_notes(scan()) is None


def test_judge_notes_are_advisory_and_text_comes_from_the_masked_view():
    doc = {"judges": [{"provider": "nemotron", "model": "m", "status": "ok", "role": "primary", "timestamp": "t",
                       "prompt_sha256": "p", "verdict": {"summary": "Looks like a greeting skill.", "finding_assessments": [],
                                                         "missed_issues": [{"file": "SKILL.md", "line": 2, "severity": "low",
                                                                            "description": "Mentions a URL."}]}}],
           "findings_shown": [], "hypotheses": [], "claims_dropped": []}
    n = summary.judge_notes(scan(judge=doc))
    assert n["pill"] == "Advisory only · did not change the verdict"
    assert "Looks like a greeting skill." in " ".join(n["lines"])


def test_footer_has_hash_date_versions_and_the_verify_line():
    f = summary.footer(scan())
    assert SHA in f["hash"] and f["scanned_at"] == "2026-11-24 10:00 UTC"
    assert "public key" in f["verify"] and "safe" not in f["verify"].lower()


# ---- "Result signed" only for an attestation that matches THIS result --------------------------------------------

def _out_with_bundle(tmp_path, bundle_gate, score_gate="Passed"):
    import base64
    import json
    from web import results
    d = tmp_path / SHA / "no-manifest"
    d.mkdir(parents=True)
    (d / "score.json").write_text(json.dumps(score(score_gate)), encoding="utf-8")
    (d / "intake.json").write_text(json.dumps(intake()), encoding="utf-8")
    st = {"subject": [{"name": f"files:{SHA}", "digest": {"sha256": SHA}}],
          "predicate": {"files_sha256": SHA, "final_gate": bundle_gate}}
    payload = base64.b64encode(json.dumps(st).encode()).decode()
    (d / "attestation.sigstore.json").write_text(json.dumps({"dsseEnvelope": {"payload": payload}}), encoding="utf-8")
    return results.load_scan(tmp_path, SHA, "no-manifest")


def test_signed_when_the_attestation_matches_the_result(tmp_path):
    assert _out_with_bundle(tmp_path, "Passed")["signed"] is True


def test_a_stale_attestation_for_a_different_gate_is_not_shown_as_signed(tmp_path):
    assert _out_with_bundle(tmp_path, "Passed", score_gate="NotRated")["signed"] is False


def test_an_unreadable_attestation_is_not_signed(tmp_path):
    scan_doc = _out_with_bundle(tmp_path, "Passed")
    (tmp_path / SHA / "no-manifest" / "attestation.sigstore.json").write_text("not json", encoding="utf-8")
    from web import results
    assert results.load_scan(tmp_path, SHA, "no-manifest")["signed"] is False
