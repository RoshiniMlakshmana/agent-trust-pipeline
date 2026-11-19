# Validation: draft-sig-file-handler-netscaler

**Result:** NOT PASSED (validated 2026-11-19T21:56:57Z, draft hash `5695e5803b2e5cb4`)
**Type:** behaviour  **Technique:** web shell persistence via .sig file handler
**Source:** google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances/ - Defending Against Active Exploitation of Citrix NetScaler ADC and Gateway Appliances <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances/>
**Licence:** Apache-2.0 (authored here; the source report is only cited)
**Engine:** semgrep n/a, image `agent-trust-scanners:phase1` (`sha256:cf4df4d258ff7238297dc41dda31d2bfa5a7c064a519949ca81d031a4e836d4b`), run with --network none

| Check | Result | Detail |
|---|---|---|
| Catches its own fixture | pass | the evaluator flags the fixture |
| Catches a differently written variant | FAIL | the evaluator does not flag the variant |
| Flags no benign fixture | pass | 0 findings on 8 benign fixtures |
| Flags nothing in the benign corpus | pass | 0 matches in the saved sandbox runs of 8 targets (behaviour rules run on behaviour.json; the extra repos have no sandbox runs) |
| Adds no new Blocked on the real targets | pass | no gate changed on 8 targets; 0 new finding(s) |
| Every malicious fixture stays Blocked | pass | all 11 malicious fixtures are Blocked |
| Technique is an agent/skill/MCP threat | FAIL | not relevant to agents: appliance- or OS-specific technique (matched 'netscaler') |
| Source and licence recorded | pass | google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances/; licence: Apache-2.0 (authored here; the source report is only cited) |
| Checked by the real semgrep in the scanner image | pass | not applicable: behaviour rules run on behaviour.json, not semgrep |

**Scan cache:** 0 of 0 target/corpus scans reused (keyed by tree hash, rule hash and semgrep version)

**New findings on the real targets:** 0

A passing draft is still inert until you run `python -m intel.approve-rule draft-sig-file-handler-netscaler`; editing it afterwards voids this report.
