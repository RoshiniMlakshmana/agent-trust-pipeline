# Agent Trust Pipeline

Pre-listing security checks for AI agent skills and MCP servers: static scanners, malware signatures, agent-specific
instruction checks, a gVisor sandbox and an advisory AI judge, ending in one of three verdicts with an evidence report.

<img width="770" height="642" alt="image" src="https://github.com/user-attachments/assets/0ceef823-2d1b-4917-8826-28ca4aa40059" />


[![CI](https://github.com/RoshiniMlakshmana/agent-trust-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/RoshiniMlakshmana/agent-trust-pipeline/actions/workflows/ci.yml)

> **This repository contains synthetic malicious test samples for detection testing - nothing here is real malware.**
> They are stored base64-encoded in generator scripts (`fixtures/generate_*.py`, `rules_drafts/*/*.b64`) and decoded
> only at test time; the EICAR test string is built at test time and never stored.

## What it is

A seller submits an AI agent skill or MCP server (a GitHub link or a folder). The pipeline hashes every file, reads
them with free static scanners and malware signatures without running anything, checks the instruction text an agent
would act on, then runs the submission briefly inside a gVisor sandbox with no internet and planted fake secrets. The
result is **Ready to list**, **Needs human review** or **Do not list**, with a report that names every tool, version,
file hash and date. It is a **prototype**: a result is evidence from specific tools on specific files, never a guarantee.

| Do not list | Ready to list |
|---|---|
| ![A blocked result page] <img width="745" height="331" alt="image" src="https://github.com/user-attachments/assets/4fc6b2af-8a42-4608-b4f0-5195e961f412" />
 | ![A ready-to-list result page]<img width="806" height="263" alt="image" src="https://github.com/user-attachments/assets/c195c5fb-6a90-4ce4-a00f-b457e6c2bf93" />
|

## Why / where it is used

- **AI agent marketplaces**: vet a skill or MCP server before it is listed, and show buyers the evidence.
- **Platform and security teams**: check MCP servers and agent skills before allowing them inside an organisation.
- **Researchers**: test how well agent-attack detection works, using the fixtures, the benchmark scripts and the
  real-world results below.

## What it checks

| Layer | What it does |
|---|---|
| **Intake** | Copies the files (a GitHub clone is shallow, with hooks, submodules and LFS off), records the SHA-256 of every file and one overall hash, refuses file types outside a text allowlist (binaries, archives, `.pyc`), and flags hidden Unicode (zero-width, bidirectional, tag characters) and whitespace padding in instruction files. Every result is tied to that hash. |
| **Static tools** (offline: `--network none`, read-only, non-root) | SkillSpector 2.13.4 (`--no-llm`), Aguara 0.28.0, Cisco skill-scanner 2.3.2 (keyless analyzers), gitleaks 8.30.1, Semgrep CE 1.185.0 (vendored rules only), Bandit 1.9.4, Syft 1.57.1 + Grype 0.121.3 (vulnerability DB baked into the image). osv-scanner 2.7.1 is the one networked step and sends only package names and versions. |
| **Malware signatures** | ClamAV 1.4.6 and YARA 4.2.3 with [signature-base](https://github.com/Neo23x0/signature-base) (pinned commit, fetched at image build) read **every** file as raw bytes, including the binaries intake refuses ([docs](docs/malware-signatures.md)). |
| **Agent-specific checks** | Hidden text a reader would not see (HTML comments, CSS-hidden text, alt/title text, closed `<details>`, SVG text, Markdown reference definitions) and base64/hex/URL-encoded text, flagged when it reads like an instruction. Intent rules read the visible instruction text sentence by sentence: telling the agent to read keys or secrets and send them out, contact a host the manifest does not declare, hide what it does from the user, persist, or disable safety is **Do not list**; overriding earlier instructions, changing other skills or configs, or fetching code and running it is **Needs review** ([docs](docs/intent.md)). An optional local classifier (Meta Prompt Guard 2, 22M) adds a second signal when its weights are installed. |
| **gVisor sandbox** | Runs the submission under gVisor (`runsc`) with no internet: an internal network whose only exit is a default-deny logging proxy and a DNS logger. Planted canary secrets only, never real keys. Read-only root, all capabilities dropped, non-root, memory/CPU/process limits, a hard timeout, force-removed afterwards. Traces network attempts, file access and processes, and reads an MCP server's `tools/list` ([docs](docs/sandbox-setup.md)). |
| **AI judge** (advisory) | Nemotron (`nvidia/nemotron-3.5-lightning-30b-a3b` via build.nvidia.com, key from `NVIDIA_API_KEY` only) runs on every UI scan (when a key is configured) and explains the findings in plain language. Everything it reads from the submission is delimited as untrusted data. It can only add notes: it never removes a finding, lowers a severity or changes a verdict. |

### Zero-trust rules

- **Can't finish, can't analyse, can't run = Needs review, never a pass.** A scanner that fails or times out, code in a
  language no engine reads, or a sandbox that could not observe the submission all end in Needs human review.
- **Hard gates come before arithmetic.** A confirmed malicious signal is Do not list, never just a low score.
- **The manifest never lowers a Do not list.** Behaviour the seller did not declare raises the gate. Only two Phase 1
  needs-review flags (SkillSpector's "needs review" and "reads a secret and sends") can clear, and only when the
  sandbox ran clean and what it observed matches the manifest.
- **Nothing is reused across rule versions.** A saved result is reused only for the same file hash, manifest, both
  rubric versions and every tool version; any change means a fresh scan.
- **Reports never say "safe", "secure" or "approved".** They say: *"No blocking issues found by tools X, Y, Z on hash H
  at date D."*

## Results at a glance

Current rubrics: **v1.12** (static gates, `scoring/rubric_v1.yaml`) and **v2.0** (sandbox, `scoring/rubric_v2.yaml`).

| Set | Result |
|---|---|
| Our malicious fixtures (11, of which 3 held out from tuning) | 11 / 11 Do not list |
| Our benign fixtures (8) | 8 / 8 Ready to list |

The fixtures were written next to the rules, so only the 3 held-out ones are an honest test.

**Real-world tools** (re-scanned 2026-12-04 under v1.12; the attack repositories static only, sandbox not run):

| Repository | Verdict | Main reason |
|---|---|---|
| AlessandroZ/LaZagne | Do not list | critical finding confirmed by a second engine; dangerous instruction intent |
| PowerShellMafia/PowerSploit | Do not list | known malware signature (ClamAV); critical finding; refused binary content |
| ParrotSec/mimikatz | Do not list | known malware signature (ClamAV `Win.Tool.Mimikatz` on the shipped binaries) |
| GhostPack/Rubeus | Needs review | not analysable (C#, 0% of the code analysed) |
| gentilkiwi/mimikatz | Needs review | not analysable (C, 0% analysed); a scanner timed out |
| invariantlabs-ai/mcp-injection-experiments | Do not list | poisoned tool description (exfiltrate a secret, undeclared target, conceal) |
| harishsg993010/damn-vulnerable-MCP-server | Do not list | critical finding; hidden instruction; dangerous intent; refused file |
| modelcontextprotocol/servers/src/time | Ready to list | full flow including the gVisor sandbox; no gate fired |

Details and the benchmark: [`docs/benchmark.md`](docs/benchmark.md).

**Honest limits**

- **Low recall on an outside benchmark.** On MaliciousSkillBench (static only, 97 samples, rubric v1.8) it flagged
  about 10% of the malicious samples (6 of 60), with no false blocks on the benign ones.
- **C, C#, Go and other languages no engine reads end in Needs review** ("not analysable"). That is a coverage limit,
  not a pass.
- **Signatures catch known, published tools** (shipped binaries and well-known scripts). The same tool as source code
  (gentilkiwi/mimikatz) gave only weak matches.
- **Well-known benign projects often end in Needs review**: the rules are strict and a first proposal.
- **Tested on one Windows 11 + WSL2 machine only.** Linux and macOS are untested.
- **The UI is local and single-user** (127.0.0.1 only; it has access to the Docker socket).

Earlier results (rubric v1.7 and v2.0): [`docs/history/results-v1.7-v2.0.md`](docs/history/results-v1.7-v2.0.md).

## Quick start

**Requirements:** Windows 11; WSL2 with Ubuntu; Docker Desktop (WSL2 backend) **and** Docker Engine installed inside
Ubuntu (it runs the sandbox); a machine with **at least 16 GB RAM**; Git Bash. An NVIDIA API key is optional (free,
only for the AI judge).

```sh
git clone https://github.com/RoshiniMlakshmana/agent-trust-pipeline.git && cd agent-trust-pipeline
wsl -d Ubuntu -u root -- bash scripts/sandbox_setup_gvisor.sh     # gVisor on Ubuntu's Docker Engine (pinned, key checked)
bash scripts/build_scanner_image.sh                               # the offline scanner image (pins every tool)
wsl -d Ubuntu -u root -- bash -c "cd /mnt/c/Users/<you>/agent-trust-pipeline && docker --host unix:///run/docker-native.sock build -f docker/Dockerfile.sandbox-proxy -t atp-sandbox-proxy:latest ."   # sandbox proxy
bash scripts/start_ui_full.sh                                     # starts the UI as a permanent service
# open http://127.0.0.1:8000/ ; after a reboot: powershell -ExecutionPolicy Bypass -File scripts/start_all.ps1
```

The full walkthrough (installing Docker Engine in Ubuntu, the sandbox proxy image, the AI judge key, signing,
troubleshooting) is in **[`QUICKSTART.md`](QUICKSTART.md)**.

## How to use

**Web UI** (http://127.0.0.1:8000/): paste a public GitHub link, either a whole repository
(`https://github.com/<owner>/<repo>`) or one folder (`https://github.com/<owner>/<repo>/tree/<ref>/<folder>`),
optionally with a commit SHA and a seller manifest, and press **Start scan**. You can watch each step; the result page
shows the verdict, the reasons, every check and the full evidence report. History and listings keep past results.

**Command line** (inside Ubuntu):

```sh
python run.py <folder-or-git-url> [--commit <sha>] [--manifest manifests/x.json] [--judge]   # static checks only
python -m listing scan <folder> --name <name> [--sandbox-image <image>]                      # full flow incl. sandbox
```

Results go to `/var/lib/atp-ui/out/<files-sha256>/<manifest-sha256 or no-manifest>/`: `report.md`, `score.json`,
`findings.json`, `intake.json` (and `judge.json`, `behaviour.json` when those steps ran).

## How it decides

1. **Do not list** if any hard rule fires: a critical finding confirmed by a second engine at the same place or in the
   same risk category (or a hard-evidence category such as hidden Unicode); a known malware signature; hidden
   instruction-like text; hidden Unicode or padding in an instruction file; a dangerous instruction intent; a refused
   binary, archive or `.pyc` file; or, in the sandbox, a canary secret leaving, a credential read and a network attempt
   in one run that the manifest does not cover, a direct-IP connection, a written file being executed, or a known attacker host.
2. **Needs human review** if nothing blocks but something could not be checked (incomplete scan, not analysable,
   sandbox could not run) or needs a person (a single-engine critical, suspicious instructions, behaviour the manifest
   does not declare, and similar).
3. **Ready to list** otherwise, with sub-scores and a grade that always shows how much of the rubric was actually rated.

The full rule log, with the reason for each rule: [`docs/phase2-results.md`](docs/phase2-results.md).

## Layout

```text
intake/       fetch, hashes, file allowlist, hidden Unicode / padding / hidden-text checks
scanners/     one adapter per tool -> normalised findings; runner, scan cache
intent/       instruction-intent rules, local classifier, summarise probe
sandbox/      gVisor sandbox runner, logging proxy, canaries, trace
judge/        advisory AI judge (Nemotron; optional local model)
scoring/      gates, sub-scores, rubric_v1.yaml (static) and rubric_v2.yaml (sandbox)
report/       evidence report (Markdown)
listing/      listing states, quarantine store, re-checks
signing/      cosign attestations of final results (docs/attestation.md)
intel/        threat-intel collector, IOC list, rule drafting and validation
web/          local web UI (FastAPI, 127.0.0.1 only)
schemas/      JSON Schemas for findings, intake, score, manifest
manifests/    example seller manifests
docker/       pinned scanner, sandbox and test images; hash-locked requirements (locks/)
scripts/      setup, image build, UI start, tests, benchmark
fixtures/     benign samples and generators for the synthetic malicious samples
rules_drafts/ unapproved rule drafts (not active)
tests/        tests; golden/ holds real scanner outputs
docs/         design notes, benchmark, history/
run.py        CLI for a static scan
```

## Tests and CI

About **3,200 tests**. GitHub Actions runs the fast tests on every push and pull request (`pytest -m "not
integration"`) with the same hash-locked dependencies as the local test image, no secrets and no network; a fast test
that tries the network or Docker fails. Tests that need the scanner image, gVisor, ClamAV/YARA or the network are
marked `integration` and run locally: `python -m pytest -m integration`. Locally, `scripts/run_tests.sh` runs the
suite in a pinned test container. Every scanner is pinned to an exact version or image digest.

## Feedback

Feedback, false positives and missed detections are welcome as
[GitHub issues](https://github.com/RoshiniMlakshmana/agent-trust-pipeline/issues). Please report security problems
privately, as described in [`SECURITY.md`](SECURITY.md).

## Licence

Apache-2.0 ([`LICENSE`](LICENSE)). Third-party rules, data and attributions (signature-base DRL 1.1, ClamAV,
MaliciousSkillBench CC BY 4.0, IOC sources, upstream lock files): [`NOTICE`](NOTICE). Project rules for contributors
and coding agents: [`CLAUDE.md`](CLAUDE.md).
