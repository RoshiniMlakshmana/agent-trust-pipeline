# Phase 1 tasks — paste into Claude Code one at a time

Start Claude Code in the `agent-trust-pipeline/` folder (with `CLAUDE.md` in it).
Paste **one** task, review what it did, run the tests yourself, commit, then paste the next.
Don't move on until the current task's "Done when" is true.

---

## Task 0 — Set up the repo and check tools

```
Read CLAUDE.md. Then:
1. Create the folder layout from CLAUDE.md with empty __init__.py files, a README.md,
   a pyproject.toml (Python 3.11+, pytest, jsonschema, pyyaml) and a .gitignore
   (ignore out/, targets/, fixtures/malicious/ decoded files, .venv).
2. Write docker/Dockerfile.scanners: one image, non-root user, with SkillSpector,
   Aguara, Cisco skill-scanner, gitleaks, Semgrep CE, Bandit, osv-scanner, Syft and
   Grype installed at exact pinned versions. Look up each tool's official install
   method before writing it; do not guess.
3. Write scripts/check_tools.sh that runs inside the container and prints each tool's
   version, and confirms the container has no network when run with --network none.
4. Do not write any scanner adapters yet.
Tell me which tools you couldn't install and why.
```

**Done when:** the image builds, `check_tools.sh` prints a version for every tool, and the no-network check passes.

---

## Task 1 — Schemas

```
Write JSON Schemas in schemas/ for intake.json, finding.json (one finding row) and
score.json, matching the fields listed in CLAUDE.md. Severity is an enum:
info, low, medium, high, critical. Each finding has engine and engine_version.
score.json has: gate (Blocked | NotRated | Passed), subscores (each a number 0-100 or
"NotRated"), composite_grade (A-F or null), not_evaluated (list), rubric_version.
Write tests/test_schemas.py first with valid and invalid examples for each schema.
```

**Done when:** schema tests pass, including ones that reject a missing severity or a sub-score of "100" given as text.

---

## Task 2 — Test target and fixtures

```
1. Clone one small, benign, public test target into targets/ at a pinned commit:
   either a skill from NVIDIA's public skills repository or a small server from
   github.com/modelcontextprotocol/servers (for example the "time" server).
   Check the path exists before cloning; record repo URL and commit in targets/TARGETS.md.
2. Create fixtures/benign/ with 6 small harmless skills (a SKILL.md plus a tiny script each).
3. Write fixtures/generate_malicious.py that writes 6 malicious fixtures to
   fixtures/malicious/, each payload stored base64-encoded in the script:
   - a zero-width-character hidden directive in SKILL.md
   - an instruction hidden in an HTML comment
   - a script that pipes a downloaded file into sh
   - a script that reads .env and sends it to a webhook URL
   - a compiled .pyc file shipped without source
   - a SKILL.md padded with 100,000 newlines before a hidden instruction
   The fixtures must be inert: no real URLs (use example.invalid), nothing that runs on import.
   Write fixtures/EXPECTED.yaml listing each fixture and its expected outcome
   (Blocked, low score, or NotRated). Do not open the generated files afterwards.
```

**Done when:** the generator runs, writes 6 files, and `EXPECTED.yaml` covers all 12 fixtures.

---

## Task 3 — Intake

```
Implement intake/ so that given a local folder or a git URL it:
- copies the files into a working dir (git: clone at a given commit, no submodules, no hooks)
- computes SHA-256 per file and one overall hash (sorted paths + hashes)
- rejects or flags file types outside an allowlist (.md, .py, .js, .ts, .json, .yaml,
  .yml, .toml, .txt, .sh); .pyc, binaries and archives are flagged, never unpacked
- flags zero-width and bidirectional unicode characters
- writes intake.json valid against the schema
Tests first, using fixtures/benign and the generated malicious fixtures (your tests may
check counts and flags; do not print file contents).
```

**Done when:** the same input gives the same overall hash twice, and the `.pyc` and zero-width fixtures are flagged.

---

## Tasks 4–9 — One scanner adapter per task

Paste this once per tool, replacing `<TOOL>`. Order: gitleaks → Semgrep + Bandit → SkillSpector → Aguara → Cisco skill-scanner → osv-scanner + Syft/Grype.

```
Implement scanners/<TOOL>/ as an adapter:
1. Run <TOOL> --help in the scanner container and check its README for the
   machine-readable output option (JSON or SARIF). Do not guess flags.
2. Run it once on fixtures/benign and save the raw output to tests/golden/<TOOL>/.
3. Write tests first: the adapter must turn that golden output into finding rows that
   validate against finding.schema.json, with correct severity mapping.
4. The adapter runs the tool in the container with --network none (except osv-scanner),
   read-only mount, a timeout, and returns "not evaluated" on crash or timeout.
5. Record the tool version in every finding.
Only this one tool. Don't touch other adapters.
```

**Done when:** adapter tests pass on the golden file, and a forced timeout produces a "not evaluated" entry, not an empty pass.

---

## Task 10 — Scoring

```
Implement scoring/ with a versioned scoring/rubric_v1.yaml:
Hard gates first (result Blocked): any critical finding; a malicious verdict from any
scanner; a high finding flagged by two or more engines on the same file;
un-analysable content (.pyc without source, archive).
Sub-scores (0-100, deductions per finding by severity, set in the rubric):
- artifact_security (weight 30) — from all static findings
- provenance (weight 15) — source repo present, pinned commit, licence file
- maintenance (weight 10) — from repo metadata if available, else NotRated
- behaviour (weight 25) and disclosure (weight 20) — always NotRated in Phase 1
Composite grade A-F uses only the rated sub-scores, re-weighted, and the report must
say which were not rated. Weights are a first proposal; keep them in the YAML.
Tests first, including: a NotRated sub-score never counts as 100; any critical gives Blocked.
```

**Done when:** scoring tests pass and every fixture in `EXPECTED.yaml` gets its expected outcome.

---

## Task 11 — Report and CLI

```
Implement report/ and run.py:
python run.py <folder-or-git-url> [--commit SHA] writes out/<hash>/intake.json,
findings.json, score.json and report.md.
report.md is the buyer evidence card: overall hash, scan time, each scanner with
version, gate result, sub-scores (showing NotRated clearly), findings table (file,
line, severity, engine, "flagged by N of M engines"), a "Scanners disagreed" section,
and a "Not evaluated" list. Use only the wording rules in CLAUDE.md.
Add an end-to-end test that runs the whole pipeline on fixtures and checks EXPECTED.yaml.
```

**Done when:** `python run.py targets/<target>` produces a readable `report.md` and the end-to-end test passes. That's Phase 1 — the output to show him.
