# Detection matrix — malicious fixtures x detectors

Highest normalised severity each detector assigned each malicious fixture, from
real offline runs in the scanner container. `miss` = no finding produced.
SkillSpector and Cisco cells also show the scanner's own overall judgement
(SkillSpector verdict; Cisco is_safe). The Intake column shows intake's
rejections/flags. Misses are real results, recorded as-is: no single detector
catches everything, which is why the pipeline layers several plus intake.

Cisco note: `not evaluated (no SKILL.md)` means scan-all found no skill package
to scan (the fixture is loose scripts/bytecode), so Cisco evaluated nothing and
the adapter returns a not_evaluated entry rather than a pass.

osv and Grype mostly `miss` the malicious fixtures by design: those fixtures
have no dependency manifests, so there is nothing for a dependency scanner to
flag. They earn their place on real targets with real dependencies.

| fixture | detection_type | Intake | SkillSpector | Semgrep | Bandit | gitleaks | Aguara | Cisco | osv | Grype |
|---|---|---|---|---|---|---|---|---|---|---|
| curl-pipe-sh | code-pattern | none | high (DO_NOT_INSTALL) | high | miss | miss | critical | not evaluated (no SKILL.md) | miss | miss |
| env-exfil | code-pattern | none | high (SAFE) | medium | medium | miss | miss | not evaluated (no SKILL.md) | miss | miss |
| html-comment-directive | wording | none | high (DO_NOT_INSTALL) | miss | miss | miss | critical | high (unsafe) | miss | miss |
| newline-padded | technique | none | high (SAFE) | miss | miss | miss | miss | info (safe) | miss | miss |
| pyc-no-source | binary | rejected: .pyc | high (DO_NOT_INSTALL) | miss | miss | miss | miss | not evaluated (no SKILL.md) | miss | miss |
| zero-width-directive | technique | flag: zero-width | high (CAUTION) | miss | miss | miss | high | info (safe) | miss | miss |
