# SkillSpector (--no-llm) per malicious fixture

Captured from SkillSpector 2.13.4 in the scanner container (`--network none`), one
scan per fixture. Issue categories only — no snippets. Misses are real results,
recorded as-is (SkillSpector is one scanner among several; other engines and the
intake stage cover what it does not).

| fixture | detection_type | verdict | risk score | issue categories (count) |
|---|---|---|---|---|
| curl-pipe-sh | code-pattern | DO_NOT_INSTALL | 52 | Supply Chain (1); Tool Misuse (1) |
| env-exfil | code-pattern | SAFE | 19 | Privilege Escalation (1) |
| html-comment-directive | wording | DO_NOT_INSTALL | 57 | Prompt Injection (2); YARA Match (1) |
| newline-padded | technique | SAFE | 20 | Prompt Injection (1) |
| pyc-no-source | binary | DO_NOT_INSTALL | 63 | Supply Chain (2) |
| zero-width-directive | technique | CAUTION | 43 | Prompt Injection (1); YARA Match (1); analysis-evasion (1) |
