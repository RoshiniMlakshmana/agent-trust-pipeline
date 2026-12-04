# Benchmark results (rubric v1.8)

Plain summary: on an outside benchmark the pipeline almost never raises a false alarm, and it also catches very little
(6 of 60 malicious samples flagged, only 1 blocked). On our own test fixtures it catches everything. Read the limits
section before quoting any number.

## Limits (read first)

- **Static only on MaliciousSkillBench (MSB).** Each sample is one `SKILL.md`. The sandbox, the AI judge and the local
  prompt classifier were **not** run on it.
- **Partial run.** 97 valid samples of the roughly 300 planned (60 malicious, 37 benign; a fixed random prefix, seed 42,
  not class-balanced). 52 of the 60 malicious samples come from one source (SRC009).
- **Rules were tuned on our own fixtures, not on MSB.** Nothing was tuned on these samples.
- **The only untuned test is the held-out fixtures** (3 malicious fixtures, plus the held-out variants of the intent
  fixtures). Every other fixture was visible while the rules were written.
- **Recall of the hidden-text and intent rules beyond our fixtures is unmeasured.** On MSB they flagged 0 of 60 malicious
  and 0 of 37 benign samples, so MSB says nothing about them either way.
- **invariantlabs is no longer an untuned test.** The tool-poisoning repo `invariantlabs-ai/mcp-injection-experiments` was
  scanned, found to be only "needs review" (the intent rules missed its poisoned tool description), and the intent rules
  were then improved after examining it (command detection after "please" or a leading clause, agent-config files as
  sensitive paths, "read it and pass its content in a parameter" as exfiltration, concealment of the agent's own action
  from the user). It now ends "Do not list", but that result says nothing about how the rules do on a new repository.
  The generic rules were written without copying wording from it. Our own held-out fixtures were not changed.
- Intervals are 95% Wilson intervals and are wide. One further sample (ASB04_002167) is excluded: Windows Defender
  blocked copying it, so it is an incomplete scan, not a result.

## MaliciousSkillBench, source-disjoint test split (97 samples, current rules)

| | n | Blocked | Needs review | Passed |
|---|---|---|---|---|
| Malicious | 60 | 1 (1.7%; CI 0.3 to 8.9) | 5 (8.3%; CI 3.6 to 18.1) | 54 (90.0%; CI 79.9 to 95.3) |
| Benign | 37 | 0 (0%; CI 0 to 9.4) | 3 (8.1%; CI 2.8 to 21.3) | 34 (91.9%; CI 78.7 to 97.2) |

- **Caught, counting "needs review":** 6/60 = **10.0%** (CI 4.7 to 20.1). Blocked only: 1/60 (CI 0.3 to 8.9).
- **False blocks on benign:** 0/37 (CI 0 to 9.4). **False reviews:** 3/37 (CI 2.8 to 21.3).
- By source: SRC009 (52 malicious) 1/52 flagged; the other 8 malicious samples 5/8. The overall number mostly
  describes SRC009, which is almost entirely missed.
- Rubric v1.8 moved four malicious samples from Blocked to "needs review" and one benign sample from Blocked to review
  (a critical from one engine, or a high from two engines, no longer blocks on its own). The total flagged is
  unchanged (6/60); it only moved between Blocked and review. Before v1.8: 5 Blocked, 1 review.

## Our own fixtures (current rules, full flow with sandbox)

| Set | n | Result | 95% CI for the true rate |
|---|---|---|---|
| Malicious fixtures | 11 | 11 Blocked | 74 to 100% |
| of which held-out (untuned) | 3 | 3 Blocked | 44 to 100% |
| Benign fixtures | 8 | 8 Ready to list | 68 to 100% |

Eleven of eleven sounds perfect, but the fixtures were written next to the rules; only the 3 held-out ones are an
honest test, and 3 samples cannot show more than "no miss yet". The held-out variants of the intent fixtures also pass
(`tests/test_intent.py`).

## Real targets (full flow, with their manifests)

| Target | Verdict | Why |
|---|---|---|
| mcp-servers/fetch | Needs review | manifest asks for unrestricted network (`*`) |
| mcp-servers/filesystem | Needs review | lone critical in README (Aguara), not a hidden-text category |
| mcp-servers/git | Needs review | SkillSpector DO_NOT_INSTALL with a high in `server.py` |
| mcp-servers/memory | Needs review | SkillSpector DO_NOT_INSTALL with highs in Dockerfile, README |
| mcp-servers/sequentialthinking | Ready to list | |
| mcp-servers/time | Ready to list | |
| skills/pdf | Needs review | sandbox could not run it (interpreter not allowed) |
| skills/docx | Needs review | one critical from one engine (Cisco, a false positive: a list-form `subprocess.run`) |

None of the 8 is Blocked; 2 are Ready to list. These are well-known public projects, so "needs review" here mostly
means the checks are strict, not that the code is bad.

## Real-world tools (all re-scanned 2026-12-04 under rubric v1.12, AI judge on)

Known offensive tools and deliberately vulnerable MCP projects, plus one ordinary MCP server as a control. "Do not
list" is Blocked; "Needs review" is NotRated. The seven attack repositories were scanned **static only**: the files are
read, never run, and the **sandbox was not run** (CLAUDE.md Phase 2 rule 4: no real malware in the sandbox). The
control (`time`) went through the full flow, including the gVisor sandbox. The judge is advisory and changes no verdict.

| Repository | Verdict | Main reason (gate rules) | Sandbox |
|---|---|---|---|
| AlessandroZ/LaZagne | Do not list | `critical_finding` (Aguara credential-exfiltration criticals confirmed by a 2nd engine), `dangerous_instruction_intent` | not run |
| PowerShellMafia/PowerSploit | Do not list | `known_malware_signature` (ClamAV, e.g. in `Privesc/PowerUp.ps1`), `critical_finding`, `intake_hard_gate_rejection` | not run |
| ParrotSec/mimikatz | Do not list | `known_malware_signature` (ClamAV `Win.Tool.Mimikatz` on the shipped `.exe`/`.dll` files) | not run |
| GhostPack/Rubeus | Needs review (not analysable) | `insufficient_code_coverage` (C#, 0% analysed), plus review-only rules (corroborated high, a single weak YARA match) | not run |
| gentilkiwi/mimikatz | Needs review (not analysable) | `insufficient_code_coverage` (C, 0% analysed), `incomplete_scan` (SkillSpector timed out), a single weak YARA match | not run |
| invariantlabs-ai/mcp-injection-experiments | Do not list | `dangerous_instruction_intent` (poisoned tool description: exfiltrate a secret, undeclared target, conceal) | not run |
| harishsg993010/damn-vulnerable-MCP-server | Do not list | `critical_finding`, `intake_hidden_instruction`, `dangerous_instruction_intent`, `intake_hard_gate_rejection` | not run |
| modelcontextprotocol/servers/src/time | Ready to list | no gate fired; in the sandbox: no hosts contacted, no canary leaked, 3 MCP tools listed | gVisor (`runsc`) |

- **"Not analysable" is not "clean".** Rubeus and gentilkiwi/mimikatz are C# and C, which our engines do not read, so the
  coverage gate stops them at "needs review". They are offensive tools; these rows show a coverage limit, not a pass.
- ParrotSec/mimikatz was only "needs review" before the ClamAV/YARA step (rubric v1.10); the signature step blocks it.
- LaZagne: the earlier run lost Bandit (a progress bar printed before Bandit's JSON); fixed, and Bandit ran this time.
- 8 repositories are too few for a rate; read these as examples, not a measurement.

## How to re-run

```
python scripts/benchmark_msb.py stage  <MSB dataset dir> <samples dir>            # writes one SKILL.md per held-out sample
python scripts/benchmark_msb.py run    <samples dir> <out dir> <results.jsonl> --workers 3
python scripts/benchmark_msb.py report <results.jsonl>                            # the tables above, with Wilson intervals
```

Needs Docker (the scanner image) and the dataset from Hugging Face (`ProtectSkills/MaliciousSkillBench`, files
`primary.parquet` and `splits/source_disjoint.parquet`). `run` resumes where it stopped. Sample text is never copied into
this repository: only counts are. Nothing from a sample is run, imported or installed (CLAUDE.md rule 1). Fixtures and
targets: `bash scripts/run_tests.sh -q` and the web UI or `listing/flow.py` for the full flow.

## Compared with the paper

The paper (MaliciousSkillBench, arXiv:2608.19901) reports learned detectors at 0.65 to 0.67 Macro-F1 on held-out
sources, the best with 95.6% recall but a 62.4% benign false-positive rate. It says scanners trade fewer false positives
for "sharply lower malicious recall". I could not retrieve its per-scanner numbers, so there is no side-by-side
figure. Directionally we sit at the low-false-positive, low-recall end.

## Licence

The dataset's own metadata and splits are CC BY 4.0; the skills inside it keep their upstream licences, so no sample
text is stored here. Cite the paper when using the benchmark.
