# Validation: draft-sig-file-handler-netscaler

**Result:** all checks passed (validated 2026-11-19T19:43:09Z, draft hash `ab0c072cb0b2fab4`)
**Type:** behaviour  **Technique:** web shell persistence via .sig file handler
**Source:** google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances/ - Defending Against Active Exploitation of Citrix NetScaler ADC and Gateway Appliances <https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances/>
**Licence:** Apache-2.0 (authored here; the source report is only cited)
**Engine:** semgrep n/a, image `agent-trust-scanners:phase1` (`sha256:cf4df4d258ff7238297dc41dda31d2bfa5a7c064a519949ca81d031a4e836d4b`), run with --network none

| Check | Result | Detail |
|---|---|---|
| Catches its own fixture | pass | the evaluator flags the fixture |
| Flags no benign fixture | pass | 0 findings on 8 benign fixtures |
| Adds no new Blocked on the real targets | pass | no gate changed on 8 targets; 0 new finding(s) |
| Every malicious fixture stays Blocked | pass | all 11 malicious fixtures are Blocked |
| Source and licence recorded | pass | google-threat-intelligence / https://cloud.google.com/blog/topics/threat-intelligence/defending-against-active-exploitation-of-citrix-netscaler-adc-and-gateway-appliances/; licence: Apache-2.0 (authored here; the source report is only cited) |
| Checked by the real semgrep in the scanner image | pass | not applicable: behaviour rules run on behaviour.json, not semgrep |

**New findings on the real targets:** 0

A passing draft is still inert until you run `python -m intel.approve-rule draft-sig-file-handler-netscaler`; editing it afterwards voids this report.
