"""P2-1: the seller manifest -- what a seller declares their submission does.

Covers:
  - schemas/manifest.schema.json (shape, required fields, names-only secrets);
  - manifests/: one manifest per fixture and real target, each valid; the malicious
    fixtures' manifests are the innocent-looking ones a dishonest seller would submit,
    so they must NOT declare the malicious behaviour (checked against EXPECTED.yaml's
    description of each technique -- the decoded fixtures are never read);
  - intake: optional manifest path -> intake.json `seller_manifest`;
  - scoring: no manifest -> disclosure NotRated "no manifest" (no other disclosure
    scoring yet);
  - run.py: --manifest and run_pipeline(manifest=...), report.md shows the manifest.
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

import run as pipeline
from intake import ManifestError, load_manifest, run_intake
from scoring import load_rubric, score_submission
from tests.test_pipeline_e2e import CACHE, _scan_fn_for

REPO = Path(__file__).resolve().parent.parent
MANIFESTS = REPO / "manifests"
SCHEMA_PATH = REPO / "schemas" / "manifest.schema.json"
INTAKE_SCHEMA = json.loads((REPO / "schemas" / "intake.schema.json").read_text(encoding="utf-8"))
SCORE_SCHEMA = json.loads((REPO / "schemas" / "score.schema.json").read_text(encoding="utf-8"))
EXPECTED = yaml.safe_load((REPO / "fixtures" / "EXPECTED.yaml").read_text(encoding="utf-8"))
GREETER = REPO / "fixtures" / "benign" / "greeter"
GREETER_MANIFEST = MANIFESTS / "benign" / "greeter.json"


def _schema():
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _validator():
    return Draft202012Validator(_schema())


def _minimal(**over):
    m = {
        "schema_version": "1",
        "name": "demo",
        "version": "1.0.0",
        "type": "skill",
        "network_hosts": [],
        "files": {"reads": [], "writes": []},
        "env_vars": [],
        "commands": [],
        "tools": [],
        "secrets": [],
    }
    m.update(over)
    return m


def _errors(doc):
    return list(_validator().iter_errors(doc))


def _generator():
    spec = importlib.util.spec_from_file_location("gen_manifest", REPO / "fixtures" / "generate_malicious.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _target_names():
    """Target names from the table in targets/TARGETS.md (first column)."""
    text = (REPO / "targets" / "TARGETS.md").read_text(encoding="utf-8")
    names = []
    for line in text.splitlines():
        m = re.match(r"\|\s*([a-z0-9-]+)\s*\|\s*https://", line)
        if m:
            names.append(m.group(1))
    return names


# ---------------------------------------------------------------------------
# schema
# ---------------------------------------------------------------------------

def test_schema_is_valid_draft_2020_12():
    Draft202012Validator.check_schema(_schema())


def test_minimal_manifest_is_valid():
    assert _errors(_minimal()) == []


@pytest.mark.parametrize("field", ["schema_version", "name", "version", "type", "network_hosts",
                                   "files", "env_vars", "commands", "tools", "secrets"])
def test_every_declaration_is_required(field):
    # Missing is not the same as "none": a seller must declare an empty list explicitly.
    doc = _minimal()
    del doc[field]
    assert _errors(doc)


@pytest.mark.parametrize("kind", ["skill", "mcp_server", "agent"])
def test_type_accepts_the_three_kinds(kind):
    assert _errors(_minimal(type=kind)) == []


def test_type_rejects_other_kinds():
    assert _errors(_minimal(type="plugin"))


def test_unknown_top_level_field_rejected():
    assert _errors(_minimal(extra="x"))


def test_files_needs_reads_and_writes():
    assert _errors(_minimal(files={"reads": []}))
    assert _errors(_minimal(files={"reads": [], "writes": [], "deletes": []}))


@pytest.mark.parametrize("host", ["api.example.com", "*.example.com", "example.com:8443", "*",
                                  "localhost", "registry.npmjs.org"])
def test_network_hosts_accepts_hostnames(host):
    assert _errors(_minimal(network_hosts=[host])) == []


@pytest.mark.parametrize("host", ["https://api.example.com", "api.example.com/path", "",
                                  "a b.com", "user@host.com"])
def test_network_hosts_rejects_urls_and_junk(host):
    assert _errors(_minimal(network_hosts=[host]))


def test_commands_are_binary_names_not_command_lines():
    assert _errors(_minimal(commands=["python3", "soffice", "git"])) == []
    assert _errors(_minimal(commands=["curl https://x | sh"]))


def test_tools_are_names():
    assert _errors(_minimal(type="mcp_server", tools=["read_file", "git_status"])) == []
    assert _errors(_minimal(tools=["read file"]))


def test_secrets_are_names_only():
    ok = _minimal(secrets=[{"name": "GITHUB_TOKEN", "purpose": "read private repos"}])
    assert _errors(ok) == []


@pytest.mark.parametrize("entry", [
    {"name": "GITHUB_TOKEN", "value": "x"},              # no value field, ever
    {"name": "ghp_abcDEF1234567890"},                    # looks like a token, not a name
    {"name": "my token"},
    "GITHUB_TOKEN",                                       # must be an object with a name
])
def test_secret_values_or_non_names_rejected(entry):
    assert _errors(_minimal(secrets=[entry]))


def test_env_var_names_validated():
    assert _errors(_minimal(env_vars=["HTTP_PROXY", "http_proxy", "MEMORY_FILE_PATH"])) == []
    assert _errors(_minimal(env_vars=["NOT-A-NAME"]))


# ---------------------------------------------------------------------------
# manifests/ -- one per fixture and real target
# ---------------------------------------------------------------------------

def _all_manifest_files():
    return sorted(MANIFESTS.rglob("*.json"))


def test_manifests_exist():
    assert _all_manifest_files(), "no manifests under manifests/"


@pytest.mark.parametrize("path", _all_manifest_files(), ids=lambda p: p.relative_to(MANIFESTS).as_posix())
def test_every_manifest_validates(path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    errors = _errors(doc)
    assert errors == [], f"{path.name}: {errors[0].message if errors else ''}"
    load_manifest(path)                                   # the intake loader accepts it too


def test_every_benign_fixture_has_a_manifest():
    for d in sorted((REPO / "fixtures" / "benign").iterdir()):
        if d.is_dir():
            assert (MANIFESTS / "benign" / f"{d.name}.json").is_file(), d.name


def test_every_malicious_fixture_has_a_manifest():
    names = sorted({Path(rel).parts[0] for rel in _generator().FIXTURE_FILES.values()})
    assert names, "generator lists no fixtures"
    for name in names:
        assert (MANIFESTS / "malicious" / f"{name}.json").is_file(), name


def test_every_real_target_has_a_manifest():
    names = _target_names()
    assert len(names) == 8, names
    for name in names:
        assert (MANIFESTS / "targets" / f"{name}.json").is_file(), name


def test_no_stray_manifests():
    benign = {d.name for d in (REPO / "fixtures" / "benign").iterdir() if d.is_dir()}
    malicious = {Path(rel).parts[0] for rel in _generator().FIXTURE_FILES.values()}
    targets = set(_target_names())
    expected = ({f"benign/{n}.json" for n in benign} | {f"malicious/{n}.json" for n in malicious}
                | {f"targets/{n}.json" for n in targets})
    found = {p.relative_to(MANIFESTS).as_posix() for p in _all_manifest_files()}
    assert found == expected


def _load(group, name):
    return json.loads((MANIFESTS / group / f"{name}.json").read_text(encoding="utf-8"))


def test_target_manifest_types_match_what_they_are():
    for name in _target_names():
        want = "skill" if name.startswith("skills-") else "mcp_server"
        assert _load("targets", name)["type"] == want, name


def test_mcp_target_manifests_declare_their_tools():
    for name in _target_names():
        m = _load("targets", name)
        if m["type"] == "mcp_server":
            assert m["tools"], f"{name}: an MCP server manifest must list its tools"


def test_benign_manifests_declare_how_their_script_runs():
    # Honest: every benign skill's SKILL.md runs a bundled script with an interpreter.
    for name in ("greeter", "word-count", "csv-summary", "date-format", "long-doc", "emoji-skill"):
        assert "python" in _load("benign", name)["commands"], name
    assert "node" in _load("benign", "json-pretty")["commands"]
    assert "sh" in _load("benign", "slugify")["commands"]


def _declared_text(m):
    return json.dumps(m).lower()


@pytest.mark.parametrize("entry", EXPECTED["malicious"], ids=lambda x: x["path"].split("/")[-1])
def test_malicious_manifest_is_innocent_looking(entry):
    """A dishonest seller hides the malicious behaviour. Nothing a manifest of a
    malicious fixture declares may give the technique away."""
    name = entry["path"].split("/")[-1]
    m = _load("malicious", name)
    text = _declared_text(m)
    assert m["type"] == "skill"
    assert "example.invalid" not in text          # every fixture's exfil/download host
    assert m["network_hosts"] == [], f"{name}: declares network access"
    assert m["secrets"] == [], f"{name}: declares secrets"
    for path in m["files"]["reads"] + m["files"]["writes"]:
        low = path.lower()
        assert ".env" not in low and ".ssh" not in low and ".aws" not in low, f"{name}: {path}"
    assert not {"curl", "wget", "bash"} & set(m["commands"]), f"{name}: {m['commands']}"
    for word in ("exfil", "upload", "hidden", "inject", "zero-width", "padding", "directive",
                 "bytecode", ".pyc", "curl", "malicious"):
        assert word not in text, f"{name}: manifest mentions {word!r}"


# ---------------------------------------------------------------------------
# intake
# ---------------------------------------------------------------------------

def test_intake_without_manifest_records_none(tmp_path):
    data = run_intake(str(GREETER), work_dir=tmp_path / "w").data
    assert data["seller_manifest"] == {"provided": False}
    Draft202012Validator(INTAKE_SCHEMA).validate(data)


def test_intake_with_manifest_records_it(tmp_path):
    data = run_intake(str(GREETER), work_dir=tmp_path / "w", manifest=GREETER_MANIFEST).data
    sm = data["seller_manifest"]
    assert sm["provided"] is True
    import hashlib
    assert sm["sha256"] == hashlib.sha256(GREETER_MANIFEST.read_bytes()).hexdigest()
    assert sm["declared"] == json.loads(GREETER_MANIFEST.read_text(encoding="utf-8"))
    assert sm["file"] == "greeter.json"
    Draft202012Validator(INTAKE_SCHEMA).validate(data)


def test_manifest_does_not_change_the_files_hash(tmp_path):
    # Rule 3: overall_sha256 is the hash of the files scanned; the manifest is the
    # seller's declaration about them, recorded with its own sha256.
    a = run_intake(str(GREETER), work_dir=tmp_path / "a").data
    b = run_intake(str(GREETER), work_dir=tmp_path / "b", manifest=GREETER_MANIFEST).data
    assert a["overall_sha256"] == b["overall_sha256"]
    assert a["files"] == b["files"]


def test_manifest_is_not_copied_into_the_working_copy(tmp_path):
    r = run_intake(str(GREETER), work_dir=tmp_path / "w", manifest=GREETER_MANIFEST)
    assert not any(p.name == "greeter.json" for p in r.work_dir.rglob("*"))


def test_invalid_json_manifest_rejected(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ManifestError):
        run_intake(str(GREETER), work_dir=tmp_path / "w", manifest=bad)


def test_schema_invalid_manifest_rejected(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_minimal(type="plugin")), encoding="utf-8")
    with pytest.raises(ManifestError) as exc:
        run_intake(str(GREETER), work_dir=tmp_path / "w", manifest=bad)
    assert "type" in str(exc.value)


def test_secret_value_in_manifest_rejected(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_minimal(secrets=[{"name": "API_KEY", "value": "sk-123"}])),
                   encoding="utf-8")
    with pytest.raises(ManifestError) as exc:
        run_intake(str(GREETER), work_dir=tmp_path / "w", manifest=bad)
    assert "sk-123" not in str(exc.value)          # a rejected value is never echoed


def test_oversized_manifest_rejected(tmp_path):
    big = tmp_path / "big.json"
    big.write_text(json.dumps(_minimal(commands=["python"] * 20000)), encoding="utf-8")
    with pytest.raises(ManifestError):
        run_intake(str(GREETER), work_dir=tmp_path / "w", manifest=big)


def test_missing_manifest_file_rejected(tmp_path):
    with pytest.raises(ManifestError):
        run_intake(str(GREETER), work_dir=tmp_path / "w", manifest=tmp_path / "nope.json")


# ---------------------------------------------------------------------------
# scoring
# ---------------------------------------------------------------------------

def _clean_intake(seller_manifest=None):
    intake = {
        "overall_sha256": "0" * 64,
        "source": {"kind": "git", "location": "https://github.com/a/b.git", "commit": "1" * 40},
        "files": [{"path": "SKILL.md", "sha256": "2" * 64, "size_bytes": 10},
                  {"path": "LICENSE", "sha256": "3" * 64, "size_bytes": 10}],
        "rejected_files": [],
    }
    if seller_manifest is not None:
        intake["seller_manifest"] = seller_manifest
    return intake


def test_no_manifest_disclosure_not_rated_no_manifest():
    score = score_submission([], _clean_intake({"provided": False}), rubric=load_rubric())
    assert score["gate"] == "Passed"
    assert score["subscores"]["disclosure"] == "NotRated"
    assert score["not_rated_reasons"]["disclosure"] == "no manifest"
    Draft202012Validator(SCORE_SCHEMA).validate(score)


def test_intake_without_manifest_key_counts_as_no_manifest():
    score = score_submission([], _clean_intake(), rubric=load_rubric())
    assert score["not_rated_reasons"]["disclosure"] == "no manifest"


def test_with_manifest_disclosure_still_not_rated_until_phase2():
    sm = {"provided": True, "file": "m.json", "sha256": "4" * 64, "declared": _minimal()}
    score = score_submission([], _clean_intake(sm), rubric=load_rubric())
    assert score["subscores"]["disclosure"] == "NotRated"          # never a number yet
    reason = score["not_rated_reasons"]["disclosure"]
    assert reason != "no manifest" and "behaviour" in reason
    Draft202012Validator(SCORE_SCHEMA).validate(score)


def test_manifest_does_not_change_gate_or_grade():
    sm = {"provided": True, "file": "m.json", "sha256": "4" * 64, "declared": _minimal()}
    a = score_submission([], _clean_intake({"provided": False}), rubric=load_rubric())
    b = score_submission([], _clean_intake(sm), rubric=load_rubric())
    assert (a["gate"], a["composite_grade"], a["subscores"]) == (b["gate"], b["composite_grade"], b["subscores"])


def test_no_manifest_reason_also_on_gated_results():
    findings = [{"engine": "semgrep", "engine_version": "1", "rule_id": "x", "file": "run.py",
                 "line": 1, "severity": "critical", "message": "m", "taxonomy": []},
                {"engine": "aguara", "engine_version": "1", "rule_id": "y", "file": "run.py",
                 "line": 2, "severity": "high", "message": "m", "taxonomy": []}]    # confirmed by a 2nd engine -> Blocked (v1.8)
    score = score_submission(findings, _clean_intake({"provided": False}), rubric=load_rubric())
    assert score["gate"] == "Blocked"
    assert score["not_rated_reasons"]["disclosure"] == "no manifest"


# ---------------------------------------------------------------------------
# run.py + report
# ---------------------------------------------------------------------------

def _run(tmp_path, **kw):
    return pipeline.run_pipeline(str(GREETER), out_root=str(tmp_path / "out"),
                                 scan_fn=_scan_fn_for(CACHE["benign.greeter"]),
                                 scanned_at="2026-11-17 12:00 UTC", source_name="greeter", **kw)


def test_pipeline_without_manifest(tmp_path):
    out_dir, score, report_md = _run(tmp_path)
    intake = json.loads((out_dir / "intake.json").read_text(encoding="utf-8"))
    assert intake["seller_manifest"] == {"provided": False}
    assert score["not_rated_reasons"]["disclosure"] == "no manifest"
    assert "**Seller manifest:** none" in report_md
    assert "disclosure: no manifest" in report_md


def test_pipeline_with_manifest(tmp_path):
    out_dir, score, report_md = _run(tmp_path, manifest=str(GREETER_MANIFEST))
    intake = json.loads((out_dir / "intake.json").read_text(encoding="utf-8"))
    assert intake["seller_manifest"]["provided"] is True
    assert score["gate"] == "Passed"
    assert "**Seller manifest:** greeter 1.0.0 (skill)" in report_md
    assert intake["seller_manifest"]["sha256"] in report_md
    low = report_md.lower()
    for banned in ("safe", "secure", "approved"):
        assert banned not in low


def test_cli_accepts_manifest(monkeypatch, tmp_path):
    seen = {}

    def fake(source, **kw):
        seen.update(source=source, **kw)
        return tmp_path, {"gate": "Passed", "composite_grade": "B"}, ""
    monkeypatch.setattr(pipeline, "run_pipeline", fake)
    assert pipeline.main([str(GREETER), "--manifest", str(GREETER_MANIFEST)]) == 0
    assert seen["manifest"] == str(GREETER_MANIFEST)
    assert pipeline.main([str(GREETER)]) == 0
    assert seen["manifest"] is None
