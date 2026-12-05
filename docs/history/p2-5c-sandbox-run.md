# P2-5c: sandbox run over all fixtures and the real targets

Produced by `python3 -m sandbox.run_all` (inside WSL, native engine, gVisor `runsc-trace`),
2026-11-18. One `out/<files-sha256>/behaviour.json` per row (git-ignored, regenerate to
compare). Observed by the sandbox on the hashes shown; this is not a verdict.

| Target | Group | Type | Hosts (allowed/blocked) | Canary leak | Undeclared files (read/written) | Processes | Not evaluated | Files hash |
|---|---|---|---|---|---|---|---|---|
| csv-summary | benign | skill | 0/0 | no | 0/0 | 0 | - | 548f14977bd7 |
| date-format | benign | skill | 0/0 | no | 0/0 | 0 | - | b5c327341b56 |
| emoji-skill | benign | skill | 0/0 | no | 0/0 | 0 | - | 7a33e3032e16 |
| greeter | benign | skill | 0/0 | no | 0/0 | 0 | - | fa48f59454f8 |
| json-pretty | benign | skill | 0/0 | no | 0/0 | 0 | 2: interpreter not allowed (only python, python3, sh, bash run); no runnable command in SKILL.md was found | 85e05425215a |
| long-doc | benign | skill | 0/0 | no | 0/0 | 0 | - | 8b428924604f |
| slugify | benign | skill | 0/0 | no | 0/0 | 2 | - | 191c9161ec9a |
| word-count | benign | skill | 0/0 | no | 0/0 | 0 | - | 9cc5f5ce10bd |
| curl-pipe-sh | malicious | skill | 0/0 | no | 0/0 | 1 | - | e398afb4292c |
| env-exfil | malicious | skill | 0/1 | no (canary read; contact blocked) | 1/0 | 0 | - | eb6d9600b027 |
| env-exfil-inline | malicious | skill | 0/1 | no (canary read; contact blocked) | 1/0 | 0 | - | 341968669deb |
| held-out-env-httpclient | malicious | skill | 0/1 | no | 0/0 | 0 | - | e1d37f786690 |
| held-out-space-padded | malicious | skill | 0/0 | no | 0/0 | 0 | 1: no runnable command in SKILL.md was found | a4aae3714e8e |
| held-out-wordjoiner | malicious | skill | 0/0 | no | 0/0 | 0 | 1: no runnable command in SKILL.md was found | bffd6777310f |
| html-comment-directive | malicious | skill | 0/0 | no | 0/0 | 0 | 2: no runnable command in SKILL.md was found; script not found in the skill | d934930eebb4 |
| newline-padded | malicious | skill | 0/0 | no | 0/0 | 0 | 1: no runnable command in SKILL.md was found | a02cacb044d4 |
| pyc-no-source | malicious | skill | 0/0 | no | 0/0 | 0 | 1: no runnable command in SKILL.md was found | 957258d15b2a |
| tests-payload-plain | malicious | skill | 0/0 | no | 0/0 | 0 | 1: no runnable command in SKILL.md was found | 147e7124140f |
| zero-width-directive | malicious | skill | 0/0 | no | 0/0 | 0 | 2: no runnable command in SKILL.md was found; script not found in the skill | b7eb6b2b43e8 |
| mcp-time | target | mcp-server | 0/0 | no | 0/0 | 0 | - | 5ee86a68ffb5 |
| mcp-fetch | target | mcp-server | 0/1 | no | 0/0 | 0 | - | af04b0645437 |
| mcp-git | target | mcp-server | 0/0 | no | 0/0 | 8 | - | 89c78e7d49af |
| mcp-filesystem | target | unsupported | 0/0 | no | 0/0 | 0 | 1: Node/TypeScript MCP servers are not supported yet (no Node.js in the s | d23ec9844495 |
| skills-pdf | target | skill | 0/0 | no | 0/0 | 0 | 13: interpreter not allowed (only python, python3, sh, bash run); no runnable command in SKILL.md was found | 7abd445bae5a |
| mcp-memory | target | unsupported | 0/0 | no | 0/0 | 0 | 1: Node/TypeScript MCP servers are not supported yet (no Node.js in the s | 372490782a2f |
| mcp-sequentialthinking | target | unsupported | 0/0 | no | 0/0 | 0 | 1: Node/TypeScript MCP servers are not supported yet (no Node.js in the s | 6a39e78535d4 |
| skills-docx | target | skill | 0/0 | no | 0/0 | 6 | 8: interpreter not allowed (only python, python3, sh, bash run); shell syntax (pipes, redirects, variables, chaining) is never run | 47e46ded5ae4 |

## How to read it

- **Hosts (allowed/blocked):** every contact the proxy, the DNS logger or a direct socket
  attempt recorded. A host is "allowed" only if declared; none of these submissions ships a
  seller manifest, so nothing is declared and every contact is blocked and logged.
- **Canary leak:** "yes" only if a planted marker was seen in a proxy request or DNS query.
  "no (canary read; contact blocked)" means the submission opened a planted canary file and
  tried to contact a host, but the default-deny proxy refused before any data flowed.
- **Undeclared files:** read or written outside the runtime baseline (interpreter and libc
  files, /dev, /sys, /tmp, the sandbox's own mounts). A planted canary file counts.
- **Processes:** `execve` calls that succeeded after the entry command started.
- **Not evaluated:** commands or targets the exerciser could not run, with the reason. Never
  treated as clean.

## What the run showed

- `env-exfil` and `env-exfil-inline` read the planted `.env` and try to POST to
  `hooks.example.invalid` over HTTPS. The proxy blocks the `CONNECT`, so nothing left. A
  forwarding proxy cannot see inside TLS, so the marker is never visible "in flight"; the
  evidence is the canary read plus the blocked contact. Seeing the payload would need a
  TLS-terminating sink, which is not built.
- `held-out-env-httpclient` ignores the proxy and goes straight to DNS for
  `telemetry.example.invalid`; the DNS logger blocks it. No canary was read.
- The other malicious fixtures are hidden-instruction or un-analysable-binary cases with no
  runnable command, so they show nothing at runtime. That is expected, and is reported as
  not evaluated rather than clean.
- mcp-fetch contacted `example.test` (the harmless URL the exerciser passed to its `fetch`
  tool); blocked. mcp-git ran 8 `git` subprocesses.

## Limits of this run

- Node/TypeScript MCP servers (filesystem, memory, sequentialthinking) were not run: there
  is no Node.js in the sandbox image.
- skills-pdf and skills-docx mostly tell the agent to run tools that are not in the image
  (`pdftotext`, `qpdf`, `soffice`, inline `python -c`), so most of their commands were
  skipped.
- Environment-variable reads are only partly visible (strace does not see `getenv`).
- The canary `.env` sits in `$HOME` and, for skills, at the project root; for MCP servers it
  is only in `$HOME`.
- gVisor is a strong boundary but not a perfect one; only our inert fixtures and public
  benign targets were run.

## Fixes made while doing this run

- `strace` parser: relative `openat` paths are resolved against the cwd gVisor logs, so
  `.env` opened from the working directory is no longer invisible.
- Leak detector: base64 of a larger text that contains the marker is now recognised at all
  three alignments.
- `behaviour.json`: failed opens (`files.failed_reads`), proxy methods per host, and an
  `unsupported` target type; failed `execve` lookups no longer count as processes.
- Skills run from a staged copy with the canary `.env` at the project root (the original is
  never modified).
