# Hash-locked Python requirements for the scanner image

Each Python scanner gets its own venv in the image, installed with
`uv pip install --require-hashes -r <tool>.txt`, so every transitive dependency is
pinned to an exact version and SHA-256.

| File | Produced from |
|---|---|
| `semgrep.txt` | `semgrep.in` (`semgrep==1.185.0`) |
| `bandit.txt` | `bandit.in` (`bandit==1.9.4`) |
| `cisco-skill-scanner.txt` | `cisco-skill-scanner.in` (`cisco-ai-skill-scanner==2.3.2`), constrained by `cisco-skill-scanner.upstream-constraints.txt` = Cisco's release asset `requirements.txt` for tag 2.3.2 (sha256 `fe190c405c9d33e41294e4d153215fc4722813e3dd52408c665bca20b1a8abcd`) |
| `skillspector.txt` | `uv export --frozen --no-dev --no-emit-project` of `skillspector-upstream/uv.lock` — NVIDIA/SkillSpector at tag v2.13.4 (pyproject sha256 `bd09e6b0…ba6e`, uv.lock sha256 `375a2e31…1219`) |

Target: CPython 3.12, `x86_64-manylinux_2_28` (matches the pinned `python:3.12-slim-bookworm` base).

## Regenerating

From this folder (`docker/locks/`), with Docker running:

```sh
docker build -t atp-lockgen -f Dockerfile.lockgen .
docker run --rm -v "$PWD:/locks" atp-lockgen sh -c '
  C="uv pip compile --quiet --generate-hashes --python-version 3.12 --python-platform x86_64-manylinux_2_28 --no-header"
  $C semgrep.in -o semgrep.txt
  $C bandit.in -o bandit.txt
  $C -c cisco-skill-scanner.upstream-constraints.txt cisco-skill-scanner.in -o cisco-skill-scanner.txt
  cd skillspector-upstream && uv export --frozen --no-dev --no-emit-project --no-header --format requirements-txt -o /locks/skillspector.txt
'
```

When bumping a version, also update the matching `ATP_PIN_*` value in
`docker/Dockerfile.scanners`.

## MCP sandbox image (P2-5b)

| File | Produced from |
|---|---|
| `mcp-time.txt` | `uv export --frozen --no-dev --no-emit-project` of the mcp-time target's own `uv.lock` (targets/mcp-servers/src/time), run in the lockgen image with `--network none`. Installed by `docker/Dockerfile.sandbox-mcp` into `/opt/mcp-deps` (CPython 3.11, Debian 12). Holds only third-party dependencies; the submitted server is never installed. |

`mcp-fetch.txt` and `mcp-git.txt` are produced the same way from those targets' own `uv.lock`
(`docker build --build-arg LOCK=mcp-fetch|mcp-git`, tag `atp-sandbox-<LOCK>:latest`).

## Node sandbox image

`node/package.json` + `node/package-lock.json` are generated, not edited: `python -m
sandbox.node_lock --upstream docker/locks/node/upstream/package-lock.json --workspaces
src/filesystem src/memory src/sequentialthinking --extra typescript --out docker/locks/node`.
`node/upstream/` holds the monorepo's root package.json and package-lock.json at commit
e1dc4b18dbb948921da37f3d4224a628730b43b0 (package-lock.json sha256
`1f281a71c3c18ded30626448bfe9c3760409602a2a7d104b541dfec0ce335c7d`, package.json sha256
`a549796e16cdbc769598828c205e2dee982a3bdae37a430507ccf1ec931f6c44`).
