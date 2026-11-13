# Agent Trust Pipeline

Prototype trust-scoring pipeline for an AI agent marketplace. A seller submits an AI
agent, agent skill or MCP server; the pipeline scans it and produces a trust score plus
an evidence report that buyers see before buying.

**Phase 1 — static scanning only.** Submitted code is read, never run. No LLM is used.
See [`CLAUDE.md`](CLAUDE.md) for the rules and [`PHASE1_TASKS.md`](PHASE1_TASKS.md) for the task list.

## Layout

```text
schemas/            JSON Schemas: finding, intake, score
intake/             fetch, hash, file-type allowlist, unicode check
scanners/           one adapter per tool -> normalised findings
scoring/            gates, sub-scores, rubric_v1.yaml
report/             evidence card (Markdown)
docker/             pinned scanner image (Dockerfile.scanners, locks/)
scripts/            check_tools.sh (runs inside the scanner image)
fixtures/benign/
fixtures/malicious/ generated at test time, never read directly
targets/            cloned test agents (pinned commit)
tests/golden/       real scanner outputs used by adapter tests
```

## Scanner image

One image holds every Phase 1 scanner, each at an exact pinned version. Downloads are
verified against SHA-256 checksums and Python tools are installed from hash-locked
requirements (`docker/locks/`, see its README). Base images are pinned by digest.

| Tool | Version | Installed from |
|---|---|---|
| SkillSpector (NVIDIA) | 2.13.4 | GitHub release wheel + upstream `uv.lock` |
| Aguara | 0.28.0 | GitHub release tarball |
| Cisco skill-scanner | 2.3.2 | PyPI `cisco-ai-skill-scanner` |
| gitleaks | 8.30.1 | GitHub release tarball |
| Semgrep CE | 1.185.0 | PyPI `semgrep` |
| Bandit | 1.9.4 | PyPI `bandit` |
| osv-scanner | 2.7.1 | GitHub release binary |
| Syft | 1.57.1 | GitHub release tarball |
| Grype | 0.121.3 | GitHub release tarball (vuln DB baked in at build time) |

Build and check (from the repo root):

```sh
docker build -f docker/Dockerfile.scanners -t agent-trust-scanners:phase1 .
docker run --rm --network none --read-only --tmpfs /tmp agent-trust-scanners:phase1 check_tools.sh
```

**Rebuild the image regularly (at least weekly).** Grype's vulnerability database is
baked in at build time because scans have no network, so it gets older until the next
build. Every report shows the DB build date from `grype db status`.

`check_tools.sh` prints each tool's version, fails if it differs from the pin, confirms
the container runs as a non-root user, and confirms there is no network (only `lo`,
no DNS, no outbound TCP). Run it **without** `--network none` and the network checks
fail — that is expected.

Scanners always run with `--network none`, a read-only root filesystem, a `/tmp` tmpfs,
the target mounted read-only, and the non-root `scanner` user (uid 10001). The only
networked step is the separate OSV dependency lookup, which sends package names and
versions only.

## Development

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"   # installs this pipeline only — never anything under targets/ or fixtures/
pytest
```
