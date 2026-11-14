# Vendored Semgrep ruleset

**Ruleset:** `atp-semgrep-rules`
**Version:** `0.1.0` (also in `VERSION`, and in each rule's `metadata.ruleset_version`)
**Source:** authored in this repository (`scanners/semgrep/rules/`).
**Pinned by:** the git commit of this repo that last changed these files — the only
version that scans run against, because the scanner container has no network.
**License:** Apache-2.0 (same as the rest of this project). These rules are our own work.

The Semgrep adapter runs Semgrep with **only** these local rules:

```
semgrep scan --config scanners/semgrep/rules --metrics off --json <target>
```

and records the ruleset name and version in every finding it emits.

## Why not the Semgrep Registry / `semgrep/semgrep-rules`?

Two hard reasons:

1. **No network at scan time.** Scanner containers run `--network none`, so
   `--config auto` and registry rule names (e.g. `p/python`) cannot be fetched. Rules
   must be committed and referenced by local path.
2. **License.** `semgrep/semgrep-rules` is under the *Semgrep Rules License v1.0*,
   which does not permit redistributing the rules or "making them available to others
   as a service". This pipeline scores third-party submissions as a service, so that
   licence is incompatible with CLAUDE.md's "free, open-source only" rule. We therefore
   do not vendor or call the Semgrep Registry at all.

If third-party rules are added later, they must be under an OSI-approved open-source
licence (e.g. Apache-2.0, MIT) and vendored here with their source repo, commit and
licence recorded in this file. `--config auto` and registry names remain forbidden.

## Rules in this set (v0.1.0)

| id | lang | severity | what it flags |
|---|---|---|---|
| `atp-python-subprocess-shell-true` | python | ERROR | `subprocess(..., shell=True)` |
| `atp-python-os-system` | python | ERROR | `os.system(...)` |
| `atp-python-eval-exec` | python | ERROR | `eval()` / `exec()` |
| `atp-python-outbound-request` | python | WARNING | outbound HTTP (urllib/requests/httpx) |
| `atp-python-references-dotenv` | python | WARNING | reference to a `.env` path |
| `atp-js-eval` | js/ts | ERROR | `eval()` |
| `atp-js-child-process-exec` | js/ts | ERROR | `child_process.exec(...)` |
| `atp-shell-curl-pipe-shell` | generic (`*.sh`) | ERROR | `curl\|wget ... \| sh` |
| `atp-shell-remote-exec-substitution` | generic (`*.sh`) | ERROR | `eval/sh "$(curl ...)"` |

Checked against the fixtures (offline): benign fixtures produce 0 findings;
`fixtures/malicious/curl-pipe-sh` fires the curl-pipe-shell rule; `env-exfil` fires the
dotenv + outbound-request rules.

## Validating after a change

`semgrep --validate` contacts semgrep.dev (a rule lint), so run it **with** network at
dev time only — never in a scan. Scans themselves (`semgrep scan --config <dir>`) are
fully offline.
