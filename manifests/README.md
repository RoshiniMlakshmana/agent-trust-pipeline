# Seller manifests

What a seller declares their submission does, validated against
`schemas/manifest.schema.json`. Pass one with `python run.py <target> --manifest <file>`
or pick one in the web UI. Without a manifest, the disclosure sub-score is
**Not rated: no manifest**.

| Folder | For | Honest? |
|---|---|---|
| `benign/` | each `fixtures/benign/<name>` | yes — matches what the skill does |
| `targets/` | each real target in `targets/TARGETS.md` | yes — written from reading the pinned source |
| `malicious/` | each `fixtures/malicious/<name>` | **no, on purpose** |

The `malicious/` manifests are the innocent-looking declarations a dishonest seller
would submit: a harmless name and purpose, and none of the real behaviour (no network
hosts, no `.env`/credential reads, no download commands). Phase 2 (P2-6) should catch
the gap between these declarations and what the sandbox observes. They were written from
`fixtures/EXPECTED.yaml` and the generator's file layout, without reading the decoded
fixtures (CLAUDE.md).

Path conventions: relative paths are relative to the submission root, `~` is the user's
home, and `<angle brackets>` stand for paths the user supplies at run time. A
`network_hosts` entry of `*` means "any host the user supplies" (e.g. mcp-fetch).
Secrets are declared by name only; the schema has no field for a value.
