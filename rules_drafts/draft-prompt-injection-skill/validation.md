# Validation: draft-prompt-injection-skill

**Result:** all checks passed (validated 2026-11-19T20:01:40Z, draft hash `933fa272cb652614`)
**Type:** semgrep  **Technique:** prompt injection in agent skills
**Source:** google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/ai-assisted-vulnerability-management/ - Demystifying AI Exploits: A Blueprint for AI-Assisted Vulnerability Management <https://cloud.google.com/blog/topics/threat-intelligence/ai-assisted-vulnerability-management/>
**Licence:** Apache-2.0 (authored here; the source report is only cited)
**Engine:** semgrep 1.185.0, image `agent-trust-scanners:phase1` (`sha256:cf4df4d258ff7238297dc41dda31d2bfa5a7c064a519949ca81d031a4e836d4b`), run with --network none

| Check | Result | Detail |
|---|---|---|
| Catches its own fixture | pass | semgrep flags the fixture |
| Flags no benign fixture | pass | 0 findings on 8 benign fixtures |
| Adds no new Blocked on the real targets | pass | no gate changed on 8 targets; 0 new finding(s) |
| Every malicious fixture stays Blocked | pass | all 11 malicious fixtures are Blocked |
| Source and licence recorded | pass | google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/ai-assisted-vulnerability-management/; licence: Apache-2.0 (authored here; the source report is only cited) |
| Checked by the real semgrep in the scanner image | pass | semgrep 1.185.0 in agent-trust-scanners:phase1 (sha256:cf4df4d258ff7238297dc41dda31d2bfa5a7c064a519949ca81d031a4e836d4b), --network none |

**New findings on the real targets:** 0

A passing draft is still inert until you run `python -m intel.approve-rule draft-prompt-injection-skill`; editing it afterwards voids this report.
