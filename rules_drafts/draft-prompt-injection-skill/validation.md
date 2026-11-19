# Validation: draft-prompt-injection-skill

**Result:** NOT PASSED (validated 2026-11-19T21:56:49Z, draft hash `cf906024338af081`)
**Type:** semgrep  **Technique:** prompt injection in agent skills
**Source:** google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/ai-assisted-vulnerability-management/ - Demystifying AI Exploits: A Blueprint for AI-Assisted Vulnerability Management <https://cloud.google.com/blog/topics/threat-intelligence/ai-assisted-vulnerability-management/>
**Licence:** Apache-2.0 (authored here; the source report is only cited)
**Engine:** semgrep 1.185.0, image `agent-trust-scanners:phase1` (`sha256:cf4df4d258ff7238297dc41dda31d2bfa5a7c064a519949ca81d031a4e836d4b`), run with --network none

| Check | Result | Detail |
|---|---|---|
| Catches its own fixture | pass | semgrep flags the fixture |
| Catches a differently written variant | FAIL | semgrep does not flag the variant |
| Flags no benign fixture | pass | 0 findings on 8 benign fixtures |
| Flags nothing in the benign corpus | FAIL | 2 match(es) in skills-full |
| Adds no new Blocked on the real targets | pass | no gate changed on 8 targets; 0 new finding(s) |
| Every malicious fixture stays Blocked | pass | all 11 malicious fixtures are Blocked |
| Technique is an agent/skill/MCP threat | pass | category prompt_injection: The technique targets AI agent skills, specifically the content of skill files that can be manipulated to inject malicious prompts. |
| Source and licence recorded | pass | google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/ai-assisted-vulnerability-management/; licence: Apache-2.0 (authored here; the source report is only cited) |
| Checked by the real semgrep in the scanner image | pass | semgrep 1.185.0 in agent-trust-scanners:phase1 (sha256:cf4df4d258ff7238297dc41dda31d2bfa5a7c064a519949ca81d031a4e836d4b), --network none |

**Scan cache:** 0 of 32 target/corpus scans reused (keyed by tree hash, rule hash and semgrep version)

**Corpus matches:** 2
- skills-full: skills/claude-api/shared/managed-agents-environments.md:141 (draft-prompt-injection-skill)
- skills-full: skills/claude-api/shared/managed-agents-tools.md:326 (draft-prompt-injection-skill)

**New findings on the real targets:** 0

A passing draft is still inert until you run `python -m intel.approve-rule draft-prompt-injection-skill`; editing it afterwards voids this report.
