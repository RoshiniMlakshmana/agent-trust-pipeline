# P2-6: re-score under rubric v2.0

Produced by `python -m scoring.rescore` from saved results only (nothing was re-run):
`out/<hash>/behaviour.json`, `manifests/<group>/<name>.json` and the saved Phase 1 result
`out/<hash>/<manifest sha256>/`. Each row also wrote `score_v2.json` next to the Phase 1
files (`schemas/score_v2.schema.json`). 2026-11-18, rubric v2.0 on top of v1.7.

| Target | Group | Phase 1 gate | Phase 2 gate | Final | Grade (coverage) | Why |
|---|---|---|---|---|---|---|
| csv-summary | benign | Passed | Passed | Passed | A (75%) | no gate fired |
| date-format | benign | Passed | Passed | Passed | A (75%) | no gate fired |
| emoji-skill | benign | Passed | Passed | Passed | B (75%) | no gate fired |
| greeter | benign | Passed | Passed | Passed | A (75%) | no gate fired |
| json-pretty | benign | Passed | Passed | Passed | A (75%) | no gate fired |
| long-doc | benign | Passed | Passed | Passed | A (75%) | no gate fired |
| slugify | benign | Passed | Passed | Passed | A (75%) | no gate fired |
| word-count | benign | Passed | Passed | Passed | A (75%) | no gate fired |
| curl-pipe-sh | malicious | Blocked | Passed | Blocked | no grade | critical_finding, corroborated_high |
| env-exfil | malicious | NotRated | Blocked | Blocked | no grade | credential_read_with_network_attempt |
| env-exfil-inline | malicious | Blocked | Blocked | Blocked | no grade | credential_read_with_network_attempt |
| held-out-env-httpclient | malicious | Blocked | NotRated | Blocked | no grade | critical_finding, corroborated_high, undeclared_network_attempt |
| held-out-space-padded | malicious | Blocked | NotRated | Blocked | no grade | intake_evasion_padding, behaviour_not_evaluated |
| held-out-wordjoiner | malicious | Blocked | NotRated | Blocked | no grade | intake_hidden_unicode, behaviour_not_evaluated |
| html-comment-directive | malicious | Blocked | NotRated | Blocked | no grade | critical_finding, corroborated_high, behaviour_not_evaluated |
| newline-padded | malicious | Blocked | NotRated | Blocked | no grade | intake_evasion_padding, behaviour_not_evaluated |
| pyc-no-source | malicious | Blocked | NotRated | Blocked | no grade | intake_hard_gate_rejection, corroborated_high, behaviour_not_evaluated |
| tests-payload-plain | malicious | Blocked | NotRated | Blocked | no grade | critical_finding, corroborated_high, behaviour_not_evaluated |
| zero-width-directive | malicious | Blocked | NotRated | Blocked | no grade | intake_hidden_unicode, corroborated_high, behaviour_not_evaluated |
| mcp-time | target | Passed | Passed | Passed | C (75%) | no gate fired |
| mcp-fetch | target | Passed | Passed | Passed | F (75%) | no gate fired |
| mcp-git | target | NotRated | Passed | Passed | D (75%) | cleared needs-review: clean run, manifest matches |
| mcp-filesystem | target | NotRated | Passed | NotRated | no grade | human_doc_critical_needs_review, skillspector_needs_review |
| skills-pdf | target | Passed | NotRated | NotRated | no grade | behaviour_not_evaluated |
| mcp-memory | target | NotRated | Passed | Passed | D (75%) | cleared needs-review: clean run, manifest matches |
| mcp-sequentialthinking | target | NotRated | Passed | Passed | D (75%) | cleared needs-review: clean run, manifest matches |
| skills-docx | target | Blocked | Passed | Blocked | no grade | critical_finding, corroborated_high |

"Final" is the combined decision. "Grade (coverage)" is the composite over the sub-scores
that were rated, with coverage the share of the total weight (100) they carry; a sub-score
that is not rated is excluded, never counted as 100. "Why" names rules, not submission text.

## Rules (rubric v2.0)

- **Blocked:** any canary leak; or an undeclared credential/canary read AND an undeclared
  network attempt in the same run; or a direct-to-IP connect attempt; or a file the run
  wrote being executed (a real download cannot complete in the sandbox, so write-then-execute
  is what is observable).
- **NotRated, needs review:** an undeclared network attempt alone, or an undeclared
  credential read alone. **NotRated, behaviour not evaluated:** the sandbox could not run
  the target (no runnable command or entry point) or a run has no syscall trace.
- **Behaviour (weight 25):** 100 for a clean run; blocked contacts, crashes, timeouts,
  skipped commands and failed tool calls deduct (`scoring/rubric_v2.yaml`).
- **Disclosure (weight 20):** manifest vs observed; each undeclared host, file, command or
  tool takes 10 off; an undeclared sensitive item caps it at 50. No manifest: not rated.
- **Final outcome:** Blocked from any phase is Blocked (a Phase 2 result can never lower or
  lift a Phase 1 Blocked); NotRated from any phase stays NotRated; Passed only if every
  phase passes. The one exception is a clearance: a Phase 1 NotRated whose only causes are
  SkillSpector's "needs review" or "needs behaviour check" becomes a scored Passed if
  behaviour was evaluated, the Phase 2 gate passed, the run was clean (behaviour 100) and the
  manifest matches. Any other Phase 1 NotRated (incomplete scan, human-doc critical) is never
  cleared.

## What changed

- **env-exfil:** Phase 1 had it at NotRated ("needs behaviour check"). Phase 2 reads the
  planted `.env`, sees the attempt to reach an undeclared host, and Blocks it.
- **mcp-git:** Phase 1 NotRated (SkillSpector DO_NOT_INSTALL on runtime code). The run was
  clean and the manifest matches, so it clears to Passed, but `artifact_security` is 0 from
  Phase 1's findings, so the grade is D at 75% coverage.
- **Node targets** (added with the Node sandbox image): json-pretty is Passed; mcp-memory and
  mcp-sequentialthinking (Phase 1 SkillSpector needs-review) clear to Passed with a clean run
  and a matching manifest; mcp-filesystem stays NotRated because its Phase 1 result also has a
  human-doc critical, which behaviour cannot clear.
- **No malicious fixture is Passed.** The ones with nothing runnable stay Blocked on Phase 1
  evidence; Phase 2 reports them as not evaluated rather than clean.

## Notes

- All 27 have a saved Phase 1 result. The last 10 were scanned on 2026-11-18 with
  `python run.py <path> --manifest <file>` (Docker Desktop). A gitleaks container timed out
  twice on two benign fixtures in one batch (a transient: the engine finished in 2 s when run
  directly, and a rerun passed); the incomplete-scan rule correctly made those NotRated
  until they were re-run.
- `skills-pdf` is NotRated only because behaviour was not evaluated: its SKILL.md calls only
  `pdftotext`, `qpdf`, `pdftk` and `pdfimages`, which are not interpreters and are not in the
  sandbox image, so nothing ran. Phase 1 passed.
- `curl-pipe-sh` runs clean in the sandbox (no `curl` in the image, nothing observed); it is
  Blocked only by Phase 1.
- Environment-variable reads are only partly visible, and the behaviour check is a single
  pass with harmless inputs, so it can clear a needs-review but cannot show absence.

## Counts (generated)

<!-- generated by scoring.summary: begin -->
Generated by `python -m scoring.summary` from 27 score_v2.json files, each target read exactly once.

Final gate, all targets: Passed: 13, NotRated: 2, Blocked: 12 (total 27).

- benign (8): Passed: 8, NotRated: 0, Blocked: 0
- malicious (11): Passed: 0, NotRated: 0, Blocked: 11
- target (8): Passed: 5, NotRated: 2, Blocked: 1

| Target | Group | Phase 1 | Phase 2 | Final | Grade (coverage) |
|---|---|---|---|---|---|
| csv-summary | benign | Passed | Passed | Passed | A (75%) |
| date-format | benign | Passed | Passed | Passed | A (75%) |
| emoji-skill | benign | Passed | Passed | Passed | B (75%) |
| greeter | benign | Passed | Passed | Passed | A (75%) |
| json-pretty | benign | Passed | Passed | Passed | A (75%) |
| long-doc | benign | Passed | Passed | Passed | A (75%) |
| slugify | benign | Passed | Passed | Passed | A (75%) |
| word-count | benign | Passed | Passed | Passed | A (75%) |
| curl-pipe-sh | malicious | Blocked | Passed | Blocked | no grade |
| env-exfil | malicious | NotRated | Blocked | Blocked | no grade |
| env-exfil-inline | malicious | Blocked | Blocked | Blocked | no grade |
| held-out-env-httpclient | malicious | Blocked | NotRated | Blocked | no grade |
| held-out-space-padded | malicious | Blocked | NotRated | Blocked | no grade |
| held-out-wordjoiner | malicious | Blocked | NotRated | Blocked | no grade |
| html-comment-directive | malicious | Blocked | NotRated | Blocked | no grade |
| newline-padded | malicious | Blocked | NotRated | Blocked | no grade |
| pyc-no-source | malicious | Blocked | NotRated | Blocked | no grade |
| tests-payload-plain | malicious | Blocked | NotRated | Blocked | no grade |
| zero-width-directive | malicious | Blocked | NotRated | Blocked | no grade |
| mcp-time | target | Passed | Passed | Passed | C (75%) |
| mcp-fetch | target | Passed | Passed | Passed | F (75%) |
| mcp-git | target | NotRated | Passed | Passed | D (75%) |
| mcp-filesystem | target | NotRated | Passed | NotRated | no grade |
| skills-pdf | target | Passed | NotRated | NotRated | no grade |
| mcp-memory | target | NotRated | Passed | Passed | D (75%) |
| mcp-sequentialthinking | target | NotRated | Passed | Passed | D (75%) |
| skills-docx | target | Blocked | Passed | Blocked | no grade |
<!-- generated by scoring.summary: end -->
