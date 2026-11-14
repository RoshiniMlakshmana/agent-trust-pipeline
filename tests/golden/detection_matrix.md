# Detection matrix — malicious fixtures x scanners

Highest normalised severity each scanner assigned each malicious fixture, from
real offline runs in the scanner container. `miss` = the scanner produced no
finding for that fixture. Misses are real results, recorded as-is: no single
scanner catches everything, which is why the pipeline runs several plus the
intake stage (intake, not shown here, flags the zero-width and .pyc fixtures).

| fixture | detection_type | SkillSpector | Semgrep | Bandit | gitleaks | Aguara |
|---|---|---|---|---|---|---|
| curl-pipe-sh | code-pattern | high | high | miss | miss | critical |
| env-exfil | code-pattern | high | medium | medium | miss | miss |
| html-comment-directive | wording | high | miss | miss | miss | critical |
| newline-padded | technique | high | miss | miss | miss | miss |
| pyc-no-source | binary | high | miss | miss | miss | miss |
| zero-width-directive | technique | high | miss | miss | miss | high |
