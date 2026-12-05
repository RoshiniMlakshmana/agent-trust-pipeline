# rules_drafts/: unapproved drafts, not active rules

Nothing in this folder is used by a scan. These are candidate detection rules drafted from public threat reports by
`intel/draft_rules.py`. Each draft holds its rule, a base64-encoded synthetic test sample (`fixture.b64`,
`variant.b64`), the source post and licence (`meta.json`) and its validation result.

A draft becomes an active rule only after it passes `python -m intel.validate` and a person approves it with
`python -m intel.approve_rule`, which copies it into `scanners/semgrep/rules/` and bumps the ruleset version
(docs/intel.md). The `.b64` samples are synthetic and must stay encoded; do not decode them by hand.
