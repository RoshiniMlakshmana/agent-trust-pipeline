# Test targets

Public, benign projects cloned here at a pinned commit. The clones themselves are
git-ignored; this file is the record. Nothing in `targets/` is ever run, imported or
installed (CLAUDE.md rule 1).

| Name | Repo URL | Commit | Path scanned | Held-out | Cloned |
|---|---|---|---|---|---|
| mcp-time | https://github.com/modelcontextprotocol/servers | `e1dc4b18dbb948921da37f3d4224a628730b43b0` | `targets/mcp-servers/src/time` | no | 2026-11-13 |
| mcp-fetch | https://github.com/modelcontextprotocol/servers | `e1dc4b18dbb948921da37f3d4224a628730b43b0` | `targets/mcp-servers/src/fetch` | no | 2026-11-15 |
| mcp-git | https://github.com/modelcontextprotocol/servers | `e1dc4b18dbb948921da37f3d4224a628730b43b0` | `targets/mcp-servers/src/git` | no | 2026-11-15 |
| mcp-filesystem | https://github.com/modelcontextprotocol/servers | `e1dc4b18dbb948921da37f3d4224a628730b43b0` | `targets/mcp-servers/src/filesystem` | no | 2026-11-15 |
| skills-pdf | https://github.com/anthropics/skills | `1780c5e5a552fd4d1c9d6a7b0cab26b0c2bef064` | `targets/anthropics-skills/skills/pdf` | no | 2026-11-15 |
| mcp-memory | https://github.com/modelcontextprotocol/servers | `e1dc4b18dbb948921da37f3d4224a628730b43b0` | `targets/mcp-servers/src/memory` | **yes** | 2026-11-16 |
| mcp-sequentialthinking | https://github.com/modelcontextprotocol/servers | `e1dc4b18dbb948921da37f3d4224a628730b43b0` | `targets/mcp-servers/src/sequentialthinking` | **yes** | 2026-11-16 |
| skills-docx | https://github.com/anthropics/skills | `1780c5e5a552fd4d1c9d6a7b0cab26b0c2bef064` | `targets/anthropics-skills/skills/docx` | **yes** | 2026-11-16 |

Held-out targets are benign public projects not looked at while tuning the rubric; they
measure calibration generalisation.

Commit details (modelcontextprotocol/servers): 2026-11-11, "Merge pull request #5518
from modelcontextprotocol/v2/chore/5509-release-v2.4.0" (branch `main`). The fetch, git
and filesystem servers were added to the existing `mcp-servers` sparse checkout at the
same commit. anthropics/skills is at `main` HEAD `1780c5e5…`; `skills/pdf` has a
SKILL.md plus scripts/, exercising the agent-skill scanners.

## How it was cloned

Sparse checkout of `src/time/` plus the repo's root `LICENSE`; blobless clone, no
submodules, hooks disabled:

```sh
cd targets
git -c core.hooksPath=/dev/null clone --filter=blob:none --no-checkout --no-recurse-submodules \
    https://github.com/modelcontextprotocol/servers.git mcp-servers
cd mcp-servers
git -c core.hooksPath=/dev/null sparse-checkout set --no-cone '/src/time/' '/LICENSE'
git -c core.hooksPath=/dev/null checkout e1dc4b18dbb948921da37f3d4224a628730b43b0
```

On Git Bash for Windows, set `MSYS_NO_PATHCONV=1` first. Otherwise the leading `/` in the
sparse patterns gets rewritten to `C:/Program Files/Git/...` and nothing is checked out.

Files checked out (13): `LICENSE`, and under `src/time/`: `.gitignore`, `.python-version`,
`Dockerfile`, `README.md`, `pyproject.toml`, `uv.lock`,
`src/mcp_server_time/{__init__,__main__,server}.py`,
`tests/{test_entrypoints,test_eras,test_protocol,test_server}.py`.
