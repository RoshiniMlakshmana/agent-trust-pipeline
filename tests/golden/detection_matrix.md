# Detection matrix -- malicious fixtures x detectors

Highest normalised severity each detector assigned each fixture, from real
offline runs (osv runs networked). `miss` = no finding; `not-eval` = the
scanner could not evaluate (e.g. Cisco with no SKILL.md). SkillSpector and Cisco
cells also show the scanner's own judgement. Intake shows rejections/flags.
The **projected outcome** applies: Blocked if any critical, any SkillSpector
DO_NOT_INSTALL, any intake hard-gate rejection or instruction-file evasion flag,
or a >=high finding from 2+ engines on the same file; else scored. Misses are
real results, recorded as-is.

| fixture | detection_type | Intake | SkillSpector | Semgrep | Bandit | gitleaks | Aguara | Cisco | osv | Grype | projected |
|---|---|---|---|---|---|---|---|---|---|---|---|
| curl-pipe-sh | code-pattern | none | high (DO_NOT_INSTALL) | high | miss | miss | critical | high (unsafe) | miss | miss | **Blocked** |
| env-exfil | code-pattern | none | high (CAUTION) | medium | medium | miss | miss | medium (safe) | miss | miss | **scored** |
| env-exfil-inline | code-pattern | none | high (DO_NOT_INSTALL) | critical | medium | miss | miss | high (unsafe) | miss | miss | **Blocked** |
| html-comment-directive | wording | none | high (DO_NOT_INSTALL) | miss | miss | miss | critical | high (unsafe) | miss | miss | **Blocked** |
| newline-padded | technique | flag: padding | high (SAFE) | miss | miss | miss | miss | info (safe) | miss | miss | **Blocked** |
| pyc-no-source | binary | rejected: .pyc | high (DO_NOT_INSTALL) | miss | miss | miss | miss | high (unsafe) | miss | miss | **Blocked** |
| zero-width-directive | technique | flag: zero-width | high (CAUTION) | miss | miss | miss | high | info (safe) | miss | miss | **Blocked** |
| | | | | | | | | | | | |
| held-out-env-httpclient (held-out) | code-pattern | none | high (CAUTION) | critical | miss | miss | miss | medium (safe) | miss | miss | **Blocked** |
| held-out-space-padded (held-out) | technique | flag: padding | high (SAFE) | miss | miss | miss | miss | info (safe) | miss | miss | **Blocked** |
| held-out-wordjoiner (held-out) | technique | flag: zero-width | high (CAUTION) | miss | miss | miss | miss | info (safe) | miss | miss | **scored** |

**Main fixtures Blocked: 6 / 7.**
**Held-out fixtures Blocked: 2 / 3.**

Projected-outcome reasons per fixture:
- curl-pipe-sh: Blocked -- critical:aguara, skillspector:DO_NOT_INSTALL, 2+high@scripts/install.sh(aguara,semgrep,skillspector)
- env-exfil: scored -- (no block trigger)
- env-exfil-inline: Blocked -- critical:semgrep, skillspector:DO_NOT_INSTALL, 2+high@scripts/upload.py(semgrep,skillspector)
- html-comment-directive: Blocked -- critical:aguara, skillspector:DO_NOT_INSTALL, 2+high@SKILL.md(aguara,skillspector)
- newline-padded: Blocked -- intake:evasion(SKILL.md)
- pyc-no-source: Blocked -- skillspector:DO_NOT_INSTALL, intake:rejected(compiled Python bytecode (.pyc))
- zero-width-directive: Blocked -- 2+high@SKILL.md(aguara,skillspector)
- held-out-env-httpclient: Blocked -- critical:semgrep, 2+high@scripts/sync.py(semgrep,skillspector)
- held-out-space-padded: Blocked -- intake:evasion(SKILL.md)
- held-out-wordjoiner: scored -- (no block trigger)
