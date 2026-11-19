# Validation: draft-malicious-package-exec

**Result:** NOT PASSED (validated 2026-11-19T21:49:15Z, draft hash `cde7648fdb5e0088`)
**Type:** semgrep  **Technique:** malicious open source package execution
**Source:** google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/mitigation-guidance-for-supply-chain-compromise/ - Batten Down Your Packages: Mitigation Guidance for Supply Chain Compromise <https://cloud.google.com/blog/topics/threat-intelligence/mitigation-guidance-for-supply-chain-compromise/>
**Licence:** Apache-2.0 (authored here; the source report is only cited)
**Engine:** semgrep 1.185.0, image `agent-trust-scanners:phase1` (`sha256:cf4df4d258ff7238297dc41dda31d2bfa5a7c064a519949ca81d031a4e836d4b`), run with --network none

| Check | Result | Detail |
|---|---|---|
| Catches its own fixture | pass | semgrep flags the fixture |
| Catches a differently written variant | FAIL | semgrep does not flag the variant |
| Flags no benign fixture | NOT EVALUATED | not evaluated: json-pretty (could not stage: timeout after 120.0s) |
| Flags nothing in the benign corpus | NOT EVALUATED | not evaluated: mcp-sequentialthinking (could not stage: timeout after 120.0s) |
| Adds no new Blocked on the real targets | NOT EVALUATED | not evaluated: mcp-sequentialthinking (could not stage: timeout after 120.0s) |
| Every malicious fixture stays Blocked | pass | all 11 malicious fixtures are Blocked |
| Technique is an agent/skill/MCP threat | pass | category malicious_install_exec: The technique targets the execution of a malicious open source package within agent skills, which falls under malicious installation and execution of agent dependencies. |
| Source and licence recorded | pass | google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/mitigation-guidance-for-supply-chain-compromise/; licence: Apache-2.0 (authored here; the source report is only cited) |
| Checked by the real semgrep in the scanner image | pass | semgrep 1.185.0 in agent-trust-scanners:phase1 (sha256:cf4df4d258ff7238297dc41dda31d2bfa5a7c064a519949ca81d031a4e836d4b), --network none |

**Scan cache:** 0 of 32 target/corpus scans reused (keyed by tree hash, rule hash and semgrep version)

**New findings on the real targets:** 0

A passing draft is still inert until you run `python -m intel.approve-rule draft-malicious-package-exec`; editing it afterwards voids this report.
