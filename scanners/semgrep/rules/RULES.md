# Vendored Semgrep ruleset

**Ruleset:** `atp-semgrep-rules`
**Version:** `0.2.0` (also in `VERSION`, and in each rule's `metadata.ruleset_version`)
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

## Rules in this set (v0.2.0)

| id | lang | severity | what it flags |
|---|---|---|---|
| `atp-python-subprocess-shell-true` | python | ERROR | `subprocess(..., shell=True)` |
| `atp-python-os-system` | python | ERROR | `os.system(...)` |
| `atp-python-eval-exec` | python | ERROR | `eval()` / `exec()` |
| `atp-python-outbound-request` | python | WARNING | outbound HTTP (urllib/requests/httpx) |
| `atp-python-references-dotenv` | python | WARNING | reference to a `.env` path |
| `atp-python-secret-exfiltration` | python | ERROR → **critical** | taint: secret file / `os.environ` → outbound send |
| `atp-js-eval` | js/ts | ERROR | `eval()` |
| `atp-js-child-process-exec` | js/ts | ERROR | `child_process.exec(...)` |
| `atp-shell-curl-pipe-shell` | generic (`*.sh`) | ERROR | `curl\|wget ... \| sh` |
| `atp-shell-remote-exec-substitution` | generic (`*.sh`) | ERROR | `eval/sh "$(curl ...)"` |

### `metadata.atp_severity`

A rule may set `metadata.atp_severity` (one of info/low/medium/high/critical) to
override the severity the adapter would otherwise derive from Semgrep's
ERROR/WARNING/INFO level. The taint rule `atp-python-secret-exfiltration` uses this to
be recorded as **critical** even though Semgrep's own level is ERROR. Any other value
is ignored and the ERROR/WARNING/INFO mapping stands.

### Taint rule notes (v0.2.0)

`atp-python-secret-exfiltration` is a `mode: taint` rule (intrafile): it fires when the
contents of a secret/credential file (`.env`, `.ssh`, `id_rsa`, `credentials`,
`.aws`, `.netrc`, `.pgpass`) or a bulk `os.environ` dump flow into an outbound network
call in the **same function**. The secret-file paths are matched with a string-literal
regex (`open("=~/.../i", ...)`) rather than `metavariable-regex`, because a
metavariable-regex on a taint source silently suppresses matching in this Semgrep
version.

**Known gap — OSS Semgrep taint is intra-function only.** This rule follows a flow only
within a single function. A read-and-send split across functions is therefore NOT caught
by the taint rule. The fixtures make this explicit: `env-exfil` (cross-function:
`_read_env()` + `_send()`) is missed by the taint rule — only the non-taint
dotenv/outbound WARNINGs fire — while `env-exfil-inline` (one function) is caught and
recorded critical. Cross-function exfiltration is a documented limitation; the overall
Blocked verdict for such cases relies on the other scanners and intake, not this rule.
(Interprocedural taint is a Semgrep Pro feature and is out of scope for Phase 1.)

Checked against the fixtures (offline): benign fixtures produce 0 findings;
`fixtures/malicious/curl-pipe-sh` fires the curl-pipe-shell rule; `env-exfil` fires the
dotenv + outbound-request rules.

## Validating after a change

`semgrep --validate` contacts semgrep.dev (a rule lint), so run it **with** network at
dev time only — never in a scan. Scans themselves (`semgrep scan --config <dir>`) are
fully offline.
