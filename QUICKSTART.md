# Quickstart

For someone who has never seen this project. About an hour the first time, most of it downloads and image builds.

## 1. What it does

A seller submits an AI agent, skill or MCP server. The pipeline reads the files with free static scanners (offline), runs
the agent for a short time inside a locked-down gVisor sandbox with planted fake secrets, and gives one of three verdicts
with an evidence report. It is a **prototype**: a result is evidence from specific tools on specific files, never a
guarantee. Everything it uses is free and open source.

## 2. Requirements

Developed and tested on **one Windows 11 machine**. Linux and macOS are untested.

| You need | Notes |
|---|---|
| Windows 11 with **WSL2** and an **Ubuntu** distro | `wsl --install -d Ubuntu`. The UI and the sandbox run inside Ubuntu (24.04 was used). |
| **Docker Desktop** (WSL2 backend, Ubuntu integration on) | runs the offline scanner containers |
| **Docker Engine installed inside Ubuntu** | a second, separate engine just for the sandbox; install it with step 0 below |
| **gVisor (`runsc`)** on that Ubuntu engine | installed by `scripts/sandbox_setup_gvisor.sh` below |
| Git Bash (comes with Git for Windows) | to run the `.sh` scripts from Windows |
| **Python 3.11 or newer** | only needed inside Ubuntu (`python3`, `python3-venv`; Ubuntu 24.04's 3.12 works). Windows Python is optional |
| RAM and disk | **a machine with at least 16 GB RAM**. Scanning is memory-hungry (Docker Desktop, WSL and the scanners together); close large apps while scanning. The scanner and sandbox images are large downloads |
| NVIDIA API key | **optional**, free, only for the AI judge |

## 3. Install, step by step

**Step 0: Docker Engine inside Ubuntu** (once). The sandbox runs on Ubuntu's own Docker Engine, separate from Docker
Desktop. WSL must run systemd: in Ubuntu, `/etc/wsl.conf` needs

```ini
[boot]
systemd=true
```

(then run `wsl --shutdown` in Windows and open Ubuntu again). Then install Docker Engine from Docker's official apt
repository, as in [Docker's instructions for Ubuntu](https://docs.docker.com/engine/install/ubuntu/) (these are the
commands used on the development machine, Ubuntu 24.04):

```sh
# inside Ubuntu
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
sudo tee /etc/apt/sources.list.d/docker.sources > /dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Signed-By: /etc/apt/keyrings/docker.asc
EOF
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl status docker --no-pager        # should say active (running)
```

Step 1 below then moves this engine to its own socket (`/run/docker-native.sock`) so it never clashes with Docker
Desktop, and adds gVisor to it.

Run the remaining steps from **Git Bash** in the repository folder unless it says otherwise.

```sh
git clone https://github.com/RoshiniMlakshmana/agent-trust-pipeline.git
cd agent-trust-pipeline

# 1. gVisor on Ubuntu's own Docker Engine (as root inside Ubuntu; pins the version and checks the signing-key fingerprint)
wsl -d Ubuntu -u root -- bash scripts/sandbox_setup_gvisor.sh

# 2. the offline scanner image (pins every tool version; takes a while)
bash scripts/build_scanner_image.sh                 # builds agent-trust-scanners:phase1

# 3. the sandbox's proxy image, on Ubuntu's engine
wsl -d Ubuntu -u root -- bash -c "cd /mnt/c/Users/<you>/agent-trust-pipeline && docker --host unix:///run/docker-native.sock build -f docker/Dockerfile.sandbox-proxy -t atp-sandbox-proxy:latest ."
```

(Replace `<you>` with your Windows user name.) Python MCP servers also need a dependency image each
(`docker/Dockerfile.sandbox-mcp`, see `docs/sandbox-setup.md`); plain skills do not.

The vulnerability database is baked into the scanner image, and every report shows its build date. **Rebuild the image
at least weekly.** Details and verification commands for gVisor: `docs/sandbox-setup.md`.

**Signing key (optional but recommended).** Results are signed with a key you create; none ships in the repository
(`docs/attestation.md`). Inside Ubuntu, in the repository folder:

```sh
python -m signing install-cosign                              # pinned release, checksum verified
export COSIGN_PASSWORD='choose-a-password'                    # this one command only
export ATP_SIGNING_KEY=/var/lib/atp-ui/signing/cosign.key
python -m signing keygen
```

The UI reads the key path and password from `/etc/atp-ui/signing.env` (root-owned, mode 600). `scripts/start_ui_full.sh`
creates it with an empty password; add yours without typing it on a command line:
`wsl -d Ubuntu -u root -- bash scripts/set_signing_password.sh`. Without a key, scans still work and the page says
"Not signed: <reason>".

## 4. Optional: the AI judge

The judge is advisory: it can add notes, never remove a finding or change a verdict to Passed. Get a free key from
build.nvidia.com. The start script creates `/etc/atp-ui/judge.env` (owned by root, readable by root only) with an empty
`NVIDIA_API_KEY=` line. Open it **inside WSL**, paste the key after the `=` (no quotes, no spaces), save, and start the UI
again:

```sh
wsl -d Ubuntu -u root -- nano /etc/atp-ui/judge.env
```

systemd reads that file when it starts the UI; the key never appears in the repository, the Windows environment or
`systemctl cat`. Without a key the judge step shows **AI judge unavailable** and the verdict does not change.

## 5. Start the UI

```sh
# After a reboot, one step (Docker + UI + browser): powershell -ExecutionPolicy Bypass -File scripts/start_all.ps1
bash scripts/start_ui_full.sh         # from Git Bash; it re-runs itself inside Ubuntu and sets up a dedicated UI user
```

Open **http://127.0.0.1:8000/** in **Chrome or Edge** (a normal browser tab, not a preview pane inside another app).
The UI is a permanent, enabled systemd unit (`atp-ui-web`): it keeps running after the terminal closes and starts with WSL. After a reboot run `scripts\start_all.ps1`. Optional: make a Desktop shortcut named **Start Agent Trust Pipeline** that runs
`powershell -ExecutionPolicy Bypass -File <repo>\scripts\start_all.ps1` (the repository does not create one). It listens on 127.0.0.1 only. Stop it with
`wsl -d Ubuntu -u root -- systemctl stop atp-ui-web`. Another port: `PORT=8080 bash scripts/start_ui_full.sh`.

## 6. Scan something

1. On the Scan page choose **Paste a GitHub link** and paste `https://github.com/<owner>/<repo>` (or a link to one folder, `.../tree/main/<folder>`) (a commit SHA is
   optional; use one if you can, results are tied to the exact files). Press **Start scan**.
2. **A test you can rely on:** open **Advanced** and choose **Developer: scan a saved test sample**, then select `fixtures/benign/greeter` (with manifest
   `benign/greeter.json`). Expect **Ready to list**. For the malicious examples, first generate the synthetic test
   samples (they are stored base64-encoded and are not in the repository as files), inside Ubuntu:
   `wsl -d Ubuntu -- bash -c "cd /mnt/c/Users/<you>/agent-trust-pipeline && python3 fixtures/generate_malicious.py"`.
   Then `fixtures/malicious/env-exfil` should end **Do not list**. (Do not open the files under `fixtures/malicious/`;
   they are test payloads aimed at AI agents. Windows Defender may quarantine some of them, see Troubleshooting.)
3. A scan runs in steps you can watch: intake checks, static scanners, optional judge, sandbox, final gate.

A GitHub scan clones the repository into a work folder on Ubuntu's own disk (never on the Windows drive), shallow, with
hooks, submodules and LFS off and symlinks written as plain files, then deletes the clone. Only `https://` links are
accepted, and a clone that times out (5 minutes) or is larger than 200 MiB stops the scan: nothing is rated.

Command line alternative (static scan only, no sandbox): `python run.py <folder-or-git-url> --manifest manifests/x.json`.

## 7. What the three verdicts mean

| Verdict (page headline) | Gate | Meaning |
|---|---|---|
| **Ready to list** | Passed | No blocking issues found by the listed tools on this exact set of files, on this date. Not a statement that it is safe. |
| **Needs human review** | Not rated | Something could not be checked, or looks suspicious and a person must decide. It is never a pass. The page says exactly why. |
| **Do not list** | Blocked | A hard rule fired: a malicious verdict confirmed by more than one source, hidden or dangerous instructions, a planted secret leaving the sandbox, a known-bad host, and similar. |

Results land in `/var/lib/atp-ui/out/<files-sha256>/<manifest>/` (`report.md`, `score.json`, `findings.json`,
`intake.json`), together with the History, listings, `scan-failures.log` and all work files. This is the WSL disk, never
a Windows drive: a drive under `/mnt/` refuses file copies at random (`Operation not permitted`) and the UI and the CLI
refuse to start with an output folder under `/mnt/`. To use another WSL folder set `ATP_OUT` (for example
`ATP_OUT=/var/lib/atp-ui/other bash scripts/start_ui_full.sh`).

**Moving older results (once):** if you used an earlier version, your results are in `out/` inside the repository. Copy
them with `wsl -d Ubuntu -u root -- python3 /mnt/c/Users/<you>/agent-trust-pipeline/scripts/migrate_out.py`. It copies,
checks every file by SHA-256 and leaves the old folder untouched; delete it yourself when you are happy.

## 8. Limits

Read `docs/benchmark.md`. In short: on an outside benchmark (static only, 97 samples) the pipeline flagged about 10% of
malicious samples and raised few false alarms; on our own fixtures it catches everything, but those were written next to
the rules. A lone critical from one scanner, or two scanners agreeing on a high, now means "needs review", not "do not
list". Only public GitHub repositories, folders and zips are supported. Never expose the UI to a network.

## 9. Troubleshooting

- **Out of memory, scans killed, WSL unresponsive.** Use a machine with at least 16 GB RAM and close large apps
  (browsers with many tabs) while scanning. Run `wsl --shutdown` from Windows, wait a few seconds, then start again
  (`scripts/start_all.ps1` brings Docker, WSL and the UI back). Run one scan at a time. WSL's memory limit is set in
  `%UserProfile%\.wslconfig` (`[wsl2]` then `memory=...`).
- **"Cross-site requests are not accepted."** The form must be posted from the page itself. Open
  `http://127.0.0.1:8000/` or `http://localhost:8000/` in a normal browser tab, not through another host name or a
  preview pane, and reload the page before submitting.
- **Connection refused.** The UI is not running. Start it with `bash scripts/start_ui_full.sh` and look for
  "Application startup complete". Check it with `wsl -d Ubuntu -u root -- systemctl status atp-ui-web`. If you used
  another port, use that port in the address.
- **Windows Defender blocks a sample.** Defender may quarantine malicious test files. That file cannot be copied, so
  the scan ends **Needs human review** ("file blocked by the OS or antivirus"), never a pass. Add an exclusion for the
  repository's `fixtures` folder only if you understand the risk, or skip those fixtures.
- **"scanner image not found" or "runtime runsc-trace is not reachable".** Run steps 1 and 2 of the install again.
  Without gVisor the sandbox does not run and results end in Needs human review, never Passed.

## Tests

GitHub Actions runs the fast tests on every push and pull request (`pytest -m "not integration"`, no secrets, no network). Tests that need the Docker image, gVisor, ClamAV/YARA or the network are marked `integration`; run them locally, with the scanner image built, using `python -m pytest -m integration`.
