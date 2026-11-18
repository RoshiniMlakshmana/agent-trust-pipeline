# Sandbox setup: gVisor on Ubuntu's own Docker Engine (P2-4, Step A)

Set up on 2026-11-17 on the dev machine (Windows 11, Docker Desktop 4.66.1 with the WSL2
backend, Ubuntu 24.04.1 WSL distro with its own Docker Engine 29.9.1). Reproduce with:

```sh
wsl -d Ubuntu -u root -- bash scripts/sandbox_setup_gvisor.sh
```

## Layout

| Engine | Socket | Used for |
|---|---|---|
| Docker Desktop | `npipe:////./pipe/dockerDesktopLinuxEngine` (Windows), `/var/run/docker.sock` (inside Ubuntu, via Desktop's WSL integration) | Phase 1 scanners, tests, web UI. **Untouched.** |
| Ubuntu's native engine | `/run/docker-native.sock` (systemd drop-in `/etc/systemd/system/docker.socket.d/10-native-socket.conf`) | Phase 2 sandbox only, with `--runtime=runsc` |

`/etc/docker/daemon.json` (read by the native engine only):

```json
{
  "runtimes": {
    "runsc": { "path": "/usr/bin/runsc" }
  }
}
```

## gVisor (runsc)

- **Version:** `runsc` `20261102.0` (`runsc --version`: `release-20261102.0`), held with `apt-mark hold`.
- **Source:** gVisor's official apt repository, **dated suite** `20261102`
  (`deb [arch=amd64 signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases 20261102 main`),
  so only that version is offered. The latest release on the setup date was
  `20261116.0` (one day old). An older release (about 15 days) was chosen on purpose.
- **Ubuntu's own `runsc` is forbidden.** Ubuntu's archive offers an old `runsc`
  (`0.0~20230807.0-4ubuntu0.24.04.3`); `/etc/apt/preferences.d/gvisor-runsc` gives it
  priority -1 and gVisor's origin priority 1001.
- **Platform:** gVisor's default (systrap); `/dev/kvm` exists but is not used.

## Signing key (reference values)

gVisor publishes **no** key fingerprint: not on https://gvisor.dev/docs/user_guide/install/,
and not in its source (`g3doc/user_guide/install.md`). The reference was accepted on
**2026-11-17** on these grounds:

| Check | Result |
|---|---|
| `https://gvisor.dev/archive.key` vs `https://raw.githubusercontent.com/google/gvisor/master/website/archive.key` | byte-identical |
| Key SHA-256 (armored file as downloaded) | `757d2ebdf00cdc5661f88443e2bea848d3e2ded0780cbcd2d811be05e0c1d5dd` |
| **Fingerprint** | **`6F1DF85E3A71C24918E727D56FC6D554E32BD943`** (rsa4096, created 2019-07-10, uid "The gVisor Authors <gvisor-bot@google.com>") |
| Signature on `dists/20261102/InRelease` | Good signature from that key |

The website is built from that GitHub repository, so the match is a consistency check,
not independent proof. `scripts/sandbox_setup_gvisor.sh` **fails (exit 2) if the
downloaded key's fingerprint, or the installed keyring's, ever differs** from
`6F1DF85E3A71C24918E727D56FC6D554E32BD943`.

## Verification (2026-11-17)

```
$ docker --host unix:///run/docker-native.sock info --format '{{range $k, $v := .Runtimes}}{{$k}} {{end}}'
io.containerd.runc.v2 runc runsc
$ docker --host unix:///run/docker-native.sock run --rm --runtime=runsc hello-world
Hello from Docker!
$ docker --host unix:///run/docker-native.sock run --rm busybox:1.36.1 uname -r                 # runc
6.18.58.1-microsoft-standard-WSL2
$ docker --host unix:///run/docker-native.sock run --rm --runtime=runsc busybox:1.36.1 uname -r # gVisor
4.19.0-gvisor
$ docker version --format '{{.Server.Platform.Name}}'      # inside Ubuntu, default socket
Docker Desktop 4.66.1 (222799)
```

Windows-side `docker run --rm hello-world` (Docker Desktop) still works, and the scanner
image `agent-trust-scanners:phase1` is present.

## Other containers on the native engine

Three containers from a separate project (`deeptempo-bifrost`, `deeptempo-postgres`,
`deeptempo-redis`; compose project in `/home/linux/hackathon/vigil-workshop/infra/docker`,
restart `unless-stopped`) were running on the native engine. They were stopped by the two
engine restarts and came back healthy both times (checked with `docker --host
unix:///run/docker-native.sock ps`, `pg_isready`, `redis-cli ping`, HTTP 200 on :8080).
To manage them now: `docker --host unix:///run/docker-native.sock ...`.

## Rollback

```sh
rm /etc/systemd/system/docker.socket.d/10-native-socket.conf /etc/docker/daemon.json
apt-mark unhold runsc; apt-get remove -y runsc
rm /etc/apt/sources.list.d/gvisor.list /etc/apt/preferences.d/gvisor-runsc /usr/share/keyrings/gvisor-archive-keyring.gpg
systemctl daemon-reload; systemctl restart docker.socket docker.service
```

## B3: syscall trace (`runsc-trace`)

`scripts/sandbox_setup_gvisor.sh` registers a second runtime, `runsc-trace`, next to plain
`runsc`. It is the same gVisor binary plus `--strace` for a fixed syscall list (open*, creat,
exec*, clone*, fork, vfork, socket, connect, sendto, sendmsg). runsc writes one log directory
per container: `/var/log/runsc-trace/<full container id>/` (the strace lines are in the
`*boot.txt` file). `sandbox/trace.py` parses it into file, process and network events.
Environment values are never stored. Calls with no real sample are kept raw (`parsed=false`).
An empty trace is "not evaluated", never clean. Live check, run inside WSL:
`DOCKER_HOST=unix:///run/docker-native.sock python3 -m sandbox.trace_check`.

## P2-5a: exercising a skill (`sandbox/exercise.py`)

`DOCKER_HOST=unix:///run/docker-native.sock python3 -m sandbox.exercise fixtures/benign/<skill> --out out`
(inside WSL) runs each script SKILL.md tells the agent to run, in one `runsc-trace` sandbox
with the canaries planted and the proxy/DNS logs scanned, and writes
`out/<files-sha256>/behaviour.json` (`schemas/behaviour.schema.json`). Only fenced shell blocks
count; commands are never given to a shell, and only python/python3/sh/bash scripts inside the
skill run. Env-var reads are only partly visible (strace does not see `getenv`): the file lists
the exposed names, `/proc/*/environ` opens and any variable whose canary left. Benign fixtures only.

## P2-5b: exercising an MCP server

`python3 -m sandbox.exercise targets/mcp-servers/src/time --out out` (inside WSL; `--type mcp`
is auto-detected from pyproject.toml). The server runs in the `runsc-trace` sandbox, started
from its first `[project.scripts]` entry; our client talks to it over `docker run --interactive`:
initialize, tools/list (all pages), then each tool once with harmless arguments from its
inputSchema. behaviour.json gets an `mcp` section: server info, protocol version, the tool
definitions verbatim, their SHA-256 (`tools_hash`), and per call: arguments, isError, output
size and whether a canary marker appeared in the output. Tool outputs are never stored.
Build the deps image first: `docker --host unix:///run/docker-native.sock build -f
docker/Dockerfile.sandbox-mcp -t atp-sandbox-mcp-time:latest .` (needs network at build only).
Only Python servers with an entry point are supported; others are listed as not evaluated.

## P2-5c: running everything (`sandbox/run_all.py`)

`DOCKER_HOST=unix:///run/docker-native.sock python3 -m sandbox.run_all --out out` runs
fixtures/benign, fixtures/malicious (regenerate first with `python fixtures/generate_malicious.py`;
never read them) and the targets in targets/TARGETS.md, and writes one behaviour.json each.
The Python MCP targets need their images: `docker build -f docker/Dockerfile.sandbox-mcp
--build-arg LOCK=mcp-time|mcp-fetch|mcp-git -t atp-sandbox-<LOCK>:latest .`. Results and
limits: docs/p2-5c-sandbox-run.md.

## P2-6: scoring (`scoring/phase2.py`, rubric v2.0)

`python -m scoring.rescore` re-scores saved results (behaviour.json + manifest + saved Phase 1
files) and writes `score_v2.json`; it stops with exit code 3 if any malicious fixture comes
out Passed. Rules and the latest table: docs/p2-6-rescore.md.

## Node in the sandbox (`docker/Dockerfile.sandbox-node`)

Built like the Python image: `docker build -f docker/Dockerfile.sandbox-node -t atp-sandbox-node:latest .`
(network needed at build only). Dependencies come from `docker/locks/node/package-lock.json`, a
subset of the upstream monorepo's own lockfile at the pinned commit (copy in
`docker/locks/node/upstream/`, cut by `python -m sandbox.node_lock`), installed with
`npm ci --ignore-scripts`, so every package keeps its locked version and integrity hash and no
install script runs. Base image `node:24-bookworm-slim` is pinned by digest.

- **Node skills:** `node scripts/x.js` commands run like the Python ones (`node -e`, `npm`, `npx`
  stay refused); a skill with a node command runs in the Node image (it also has python3).
- **Node/TypeScript MCP servers:** the `bin` entry in package.json is mapped back to its source
  file; `sandbox/node/run_ts_server.mjs` transpiles the read-only submission into a tmpfs beside
  `node_modules` (typescript's `transpileModule`: no `tsc`, none of the submission's own build or
  prepare scripts) and imports the entry in the same process. The harness's own files are excluded
  from behaviour by exact path; files the server writes itself are still reported.
- **Roots:** the client advertises the MCP `roots` capability and answers `roots/list` with
  `/inputs` (the harmless sample directory), because servers such as filesystem need an allowed
  directory. Every other server request is still refused.

## P2-7: Phase 2 in report.md and the web UI

`python -m scoring.rescore` now also rewrites each target's `report.md` from its saved Phase 1
files plus `behaviour.json` and `score_v2.json`; the web result page reads the same files
(`report/phase2_view.py` builds the shared view). A report with Phase 2 shows, in order: Gates
(Phase 1 / Phase 2 / Final, with why), Outcome and Grade (the final result, with coverage),
Sub-scores, Behaviour in the sandbox (runs, hosts contacted allowed/blocked, canary result, MCP
tool-definition hash), Manifest vs observed (declared / observed / status), then the Phase 1
findings, tools, the AI judge section (labelled advisory; it never changes any gate) and the
footer. The Passed footer keeps its exact wording and names `sandbox-behaviour` among the tools.
Text that came from a submission (server and tool names, hosts, paths, commands) is masked for
the words reports must never use, stripped of control characters and capped; the web page
escapes every value.
