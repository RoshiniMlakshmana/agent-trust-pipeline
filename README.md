# Agent Trust Pipeline

[![CI](https://github.com/RoshiniMlakshmana/agent-trust-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/RoshiniMlakshmana/agent-trust-pipeline/actions/workflows/ci.yml)

Prototype trust-scoring pipeline for an AI agent marketplace. A seller submits an AI
agent, agent skill or MCP server; the pipeline scans it and produces a gate result, a
grade and an evidence card that a buyer could read before buying.

**Status: Phase 1 (static scanning) and Phase 2 (AI judge, gVisor sandbox, behaviour and
disclosure scoring) are complete as a prototype.** The scanners only read submitted code; the
Phase 2 sandbox runs it only inside gVisor, with no network except a logging, default-deny
proxy, and only planted fake secrets. The AI judge is advisory and never changes a gate.
Results are evidence from specific tools on a specific hash at a specific date — not a
guarantee about the submission. Calibration on real benign projects is still poor (see
[Phase 1 results](#phase-1-results) and [Phase 2 results](#phase-2-results)), so the output is
not ready to show to buyers as-is. Phase 3 is next.

> **This repository contains synthetic malicious test samples for detection testing - nothing here is real malware.**
> They are stored base64-encoded in generator scripts (`fixtures/generate_*.py`, `rules_drafts/*/*.b64`) and decoded
> only at test time; the EICAR test string is built at test time and never stored. Licence: Apache-2.0 ([LICENSE](LICENSE));
> third-party attributions: [NOTICE](NOTICE); reporting a vulnerability: [SECURITY.md](SECURITY.md).

**New here? Start with [`QUICKSTART.md`](QUICKSTART.md)** (install, start the UI, scan, read the verdicts, troubleshooting).

See [`CLAUDE.md`](CLAUDE.md) for the project rules and [`docs/history/PHASE1_TASKS.md`](docs/history/PHASE1_TASKS.md)
for the Phase 1 task list.

## What it does

`python run.py <folder-or-git-url>` writes `<out>/<sha256>/<manifest-sha256 or no-manifest>/` (`<out>` is `--out`, else `$ATP_OUT`, else `/var/lib/atp-ui/out` on the WSL disk; a folder under `/mnt/` is refused) (a different seller manifest for the same files is a separate result; the scanner cache is keyed by the files only):

1. **Intake** — copies a local folder or clones a git URL at a commit (no hooks, no
   submodules), records the SHA-256 of every file and one overall hash, rejects file types
   outside a text allowlist (binaries, archives, `.pyc`), and flags hidden Unicode and
   whitespace padding in instruction files. Every result is tied to that hash (`intake.json`).
2. **Static scanners** — nine pinned open-source tools in one hardened container
   (`--network none`, read-only root, read-only target, non-root user). Their outputs are
   normalised to one finding schema (`findings.json`).
3. **Scoring** (`scoring/rubric_v1.yaml`, currently **v1.7**) — hard gates come before
   arithmetic:
   - **Blocked** — a critical finding (except a lone critical in a human doc), a
     high-severity finding from 2+ engines on the same runtime file, an un-analysable
     file, or hidden Unicode / evasion padding in an instruction file;
   - **NotRated** — needs review (SkillSpector `DO_NOT_INSTALL` with a runtime high, a lone
     critical in a README, secret-read + outbound send in one file) **or an incomplete
     scan**: any applicable engine failed, staging did not match intake, or every engine
     scanned 0 files. "Not evaluated" is never a pass;
   - **Passed** — sub-scores and a letter grade, always shown with its coverage (which
     sub-scores were actually rated).

   Engines with nothing to scan in the target are recorded as **not applicable**
   (e.g. Cisco without a `SKILL.md`, Bandit without `.py` files, dependency scanners
   without a manifest).
4. **Evidence card** (`report.md`, `score.json`) — outcome and the rules that fired, grade
   with coverage, sub-scores, findings (runtime files first, low/info noise in tests and
   config collapsed), where scanners disagreed, what was not evaluated or not applicable,
   tool versions and the Grype DB date. A Passed card ends with exactly:
   *"No blocking issues found by tools X, Y, Z on hash H at date D."*, naming only the
   engines that ran and applied.

| Tool | Version | Looks for |
|---|---|---|
| SkillSpector (NVIDIA, `--no-llm`) | 2.13.4 | hidden instructions, malicious patterns in agent skills |
| Aguara | 0.28.0 | prompt injection, encoded payloads, exfiltration, credential leaks |
| Cisco skill-scanner (keyless analyzers) | 2.3.2 | dangerous shell commands and code flows in skills |
| gitleaks | 8.30.1 | hardcoded secrets |
| Semgrep CE (vendored rules only) | 1.185.0 | risky code patterns (Python, JS/TS, shell) |
| Bandit | 1.9.4 | risky Python patterns |
| osv-scanner | 2.7.1 | known-vulnerable dependencies (the one networked step: names + versions only) |
| Syft + Grype | 1.57.1 / 0.121.3 | SBOM and package vulnerabilities (Grype DB baked into the image) |
| ClamAV + YARA (signature-base) | Debian packages; DB / rules dated on every card | known malware and hacking tools in every file, incl. binaries intake refuses ([docs](docs/malware-signatures.md)) |

All tools are free and open source. Nothing uploads scanned code to a vendor, and Semgrep
uses only the rules committed under `scanners/semgrep/rules/`.

**Third-party detection rules.** YARA rules are from [signature-base](https://github.com/Neo23x0/signature-base) by Florian Roth (Nextron Systems), Detection Rule License 1.1 (attribution required); ClamAV (Cisco Talos) is GPL-2. They are fetched at image build time and pinned, never committed here.

## Build the scanner image

```sh
scripts/build_scanner_image.sh
docker run --rm --network none --read-only --tmpfs /tmp agent-trust-scanners:phase1 check_tools.sh
```

Every download is checked against a SHA-256, Python tools come from hash-locked
requirements (`docker/locks/`), and base images are pinned by digest. The script records
every tool's version and the Grype DB build date in an image label, which the pipeline reads
with `docker image inspect`. Build with the script, not a bare `docker build`: without the
label each engine is "not evaluated" and the result is NotRated.

**Rebuild at least weekly.** Scans have no network, so Grype's vulnerability DB is only as
fresh as the image; every card shows the DB build date.

## Run a scan

```sh
python run.py targets/mcp-servers/src/time          # a local folder
python run.py https://github.com/owner/repo --commit <sha>
python run.py targets/mcp-servers/src/time --manifest manifests/targets/mcp-time.json
```

`--manifest` (optional) is the seller's declaration of what the submission does — see
`manifests/README.md` and `schemas/manifest.schema.json`. Without one, the disclosure
sub-score is "Not rated: no manifest". The web UI offers the same choice.

`--judge` (optional, Phase 2) also runs the **AI judge** — Nemotron via build.nvidia.com
(key from the `NVIDIA_API_KEY` environment variable only), plus local `llama3.1:8b` when
Ollama is running. It is advisory: it runs after scoring, writes `judge.json` and a report
section "AI judge — advisory (does not affect the score)", and never changes the gate,
sub-scores, severities or findings. Its manifest-mismatch claims are saved as unverified
hypotheses for the sandbox. Model choice: `judge/MODEL_CHOICE.md`; evaluation:
`scripts/judge_eval.py`.

Needs Python 3.11+ with `jsonschema` and `pyyaml` (`pip install -e .`) and a Docker CLI that
can reach the daemon. The intake work directory is created under `<out>/.work` (on the WSL disk, see `outroot.py`), which the
Docker daemon must be able to see; if it cannot, the staging integrity check makes the scan
NotRated "incomplete scan: staging integrity" rather than scanning an empty copy.

## Web UI (local only)

**Full flow (quarantine, Phase 1, judge, Phase 2 sandbox, final gate, listing state):** `bash scripts/start_ui_full.sh` (Git Bash or the Ubuntu WSL distro; see docs/listings.md). The container-based `scripts/start_ui.sh` below cannot reach the sandbox engine, so its scans end in Needs review.

```sh
scripts/start_ui.sh          # then open http://127.0.0.1:8000/
```

Scan a public `https://github.com/<owner>/<repo>` URL (optional commit) or a folder under
`targets/`, watch progress (one scan at a time), read the result, browse past scans in
`out/` and view the recorded detection matrix. It runs in a container from
`docker/Dockerfile.ui`, published on `127.0.0.1` only, and calls the same `run.py` pipeline.
Only github.com https URLs are accepted, the Host header must be local, form posts must come
from the page itself, and all scanner output is HTML-escaped. The UI container has the
Docker socket (equivalent to root on the host), so keep it to local, single-user use.

## Tests

```sh
scripts/run_tests.sh        # in a pinned test container (no local Python needed)
```

617 tests. Adapter tests run against real scanner outputs saved in `tests/golden/`; the
end-to-end test runs intake, adapters, scoring and the report on every fixture. Malicious
fixtures are generated at test time from base64 by `fixtures/generate_malicious.py` and are
never committed in decoded form.

## Phase 1 results

All results below are rubric **v1.7**, re-scored from cached scanner outputs on
2026-11-17 (scans run 2026-11-16/17, Grype DB built 2026-11-13).

### Fixtures (11 malicious, 8 benign)

| Set | Blocked | NotRated | Passed |
|---|---|---|---|
| Malicious, main (8) | 7 | 1 (`env-exfil`: reads secrets and sends out — needs a behaviour check; the Phase 2 sandbox Blocks it, see [Phase 2 results](#phase-2-results)) | 0 |
| Malicious, held out from tuning (3) | 3 | 0 | 0 |
| Benign (8) | 0 | 0 | 8 (grade A ×7, C ×1) |

No malicious fixture is Passed. The per-scanner detection matrix is in
[`tests/golden/detection_matrix.md`](tests/golden/detection_matrix.md); it was recorded
before rubric v1.4, so its "projected" column is older than the gates above.

### Real projects (benign, public, pinned commits in [`targets/TARGETS.md`](targets/TARGETS.md))

| Target | Held out | Gate | Grade (coverage) | Files scanned (semgrep / bandit / aguara) |
|---|---|---|---|---|
| mcp-time | no | Passed | F (30%) | 3 / 7 / 13 |
| mcp-fetch | no | Passed | F (30%) | 7 / 30 / 37 |
| mcp-git | no | NotRated — SkillSpector needs review (`server.py`) | — | 3 / 13 / 22 |
| mcp-filesystem | no | NotRated — README critical (Aguara) + SkillSpector needs review | — | 50 / n/a / 57 |
| skills-pdf | no | Passed | D (45%) | 8 / 8 / 12 |
| mcp-memory | yes | NotRated — SkillSpector needs review | — | 20 / n/a / 27 |
| mcp-sequentialthinking | yes | NotRated — SkillSpector needs review | — | 14 / n/a / 21 |
| skills-docx | yes | Blocked — Cisco critical `COMMAND_INJECTION_OS_SYSTEM` + high from 2 engines on `SKILL.md` | — | 15 / 15 / 61 |

`n/a` = no Python files, so Bandit is not applicable. Coverage is the share of rubric weight
that was actually rated: in Phase 1 only `artifact_security` (30%) and, for some targets,
`provenance` (15%) can be rated.

**Reading these honestly:** these are well-known benign projects, and only 3 of 8 Passed —
0 of the 3 held-out ones. Manual review of the gating findings found them to be false
positives:

- Cisco `COMMAND_INJECTION_OS_SYSTEM` on skills-docx: a `subprocess.run` with a list
  argument and a constant path, no shell, no user input.
- SkillSpector `PE3` on `COPY … .npmrc` in Dockerfiles and `!.npmrc` in a dockerignore.
- SkillSpector `AR2` / `TM2` on README prose and a documented admin command.
- SkillSpector `YR4` on an MCP tool's own description text.
- Aguara `SUPPLY_018` on a README code example.

The two Passed MCP servers grade F because many low/medium findings each deduct. The rubric
is not yet tuned to separate these from real problems.

<!-- generated by scoring.results_doc: begin -->
## Phase 2 results

Final gates after the Phase 2 sandbox, rubric v2.0 on top of v1.7. Generated by `python -m scoring.results_doc` from the score files; full per-target table, the `env-exfil` story, the AI judge's injection results and the known gaps are in [`docs/phase2-results.md`](docs/phase2-results.md).

| group | Passed | NotRated | Blocked |
|---|---|---|---|
| benign (8) | 8 | 0 | 0 |
| malicious (11) | 0 | 0 | 11 |
| target (8) | 5 | 2 | 1 |
| **all (27)** | 13 | 2 | 12 |

No malicious fixture is Passed. The real projects:

| Target | Group | Phase 1 | Phase 2 | Final | Grade (coverage) | Reason |
|---|---|---|---|---|---|---|
| mcp-time | target | Passed | Passed | Passed | C (75%) | all phases passed |
| mcp-fetch | target | Passed | Passed | Passed | F (75%) | all phases passed |
| mcp-git | target | NotRated | Passed | Passed | D (75%) | Phase 1 needs-review cleared by a clean sandbox run with a matching manifest |
| mcp-filesystem | target | NotRated | Passed | NotRated | no grade | critical finding in a README (human doc) needs review; SkillSpector needs review |
| skills-pdf | target | Passed | NotRated | NotRated | no grade | sandbox could not run it (behaviour not evaluated) |
| mcp-memory | target | NotRated | Passed | Passed | D (75%) | Phase 1 needs-review cleared by a clean sandbox run with a matching manifest |
| mcp-sequentialthinking | target | NotRated | Passed | Passed | D (75%) | Phase 1 needs-review cleared by a clean sandbox run with a matching manifest |
| skills-docx | target | Blocked | Passed | Blocked | no grade | critical finding (Phase 1); high severity from 2+ engines on one file |

<!-- generated by scoring.results_doc: end -->

## Known gaps

- **False-positive gates on benign code** (above). The rubric is a first proposal; the
  held-out results show it does not generalise yet.
- **Coverage is limited.** In Phase 1 alone `behaviour` and `disclosure` are NotRated and a
  grade rests on 30–45% of the rubric. With Phase 2 a grade can rest on up to 90%:
  `maintenance` needs repository metadata that is not collected, and `provenance` is not rated
  for local folders without a licence file. The Phase 2 gaps (HTTPS payloads, environment-variable
  reads, one-pass behaviour checks, tools missing from the sandbox) are in
  [`docs/phase2-results.md`](docs/phase2-results.md#known-gaps).
- **SkillSpector's dependency check never runs** — it needs OSV.dev, and scanners have no
  network. It is always recorded as not evaluated (the separate osv-scanner step covers
  dependencies).
- **Docker Desktop on Windows sometimes leaves a finished container "running"**, so
  `docker run` never returns. Every step has a timeout and the container is force-removed,
  but an affected engine becomes not evaluated and the scan is NotRated (incomplete) until it
  is re-run. Tool versions are read from image metadata so no probe containers are needed.
- **The Grype DB is a snapshot** from the image build date.
- **The detection matrix is a historical record**, not regenerated for v1.7.
- **`run.py` does not use the scan cache** (the UI and test scripts do); each CLI run scans
  from scratch.
- **The UI is for local use only** and has the Docker socket.

## Next: Phase 3 (not started)

Signing, scheduled re-scans and runtime policy. Phase 2 (the AI judge, the sandbox, and
behaviour and disclosure scoring) is done: see [Phase 2 results](#phase-2-results).

## Layout

```text
schemas/            JSON Schemas: finding, intake, score
intake/             fetch, hash, file-type allowlist, unicode and padding checks
scanners/           one adapter per tool -> normalised findings; runner, scan cache
scoring/            gates, sub-scores, rubric_v1.yaml
report/             evidence card (Markdown)
signing/            cosign attestations of final results and the buyer's verify command (Phase 3, P3-8): docs/attestation.md
intent/             malicious-intent rules, the local Prompt Guard 2 classifier and the summarise probe: docs/intent.md
listing/            listing states, quarantine store and state log (Phase 3, P3-7): docs/listings.md
web/                local web UI (FastAPI + plain HTML, 127.0.0.1 only)
intel/              threat-intel collector into SQLite (Phase 3, P3-1): `python -m intel.collect`; sources in intel/sources.yaml; everything fetched is untrusted data
docker/             Dockerfile.scanners (+ collect_versions.py), Dockerfile.ui, Dockerfile.test, locks/
scripts/            build_scanner_image.sh, start_ui.sh, run_tests.sh, check_tools.sh
fixtures/benign/
fixtures/malicious/ generated at test time, never read directly
targets/            cloned test projects (git-ignored; TARGETS.md records the pinned commits)
tests/golden/       real scanner outputs used by adapter tests
run.py              CLI: python run.py <path-or-git-url> -> out/<sha256>/<manifest-key>/
```
