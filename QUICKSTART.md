# Quickstart

Run the Agent Trust Pipeline on your own machine and scan a GitHub repository. This was developed on Windows 11
with Docker Desktop and an Ubuntu WSL2 distro; other setups are untested. Everything here is free and open source.
Nothing below needs a secret in a file: keys go in environment variables or in a key file outside the repository.

## 1. Prerequisites

| You need | Why |
|---|---|
| Windows 11 with WSL2 and an **Ubuntu** distro (`wsl --install -d Ubuntu`) | the sandbox runs on Ubuntu's own Docker Engine |
| **Docker Desktop** (WSL2 backend, Ubuntu integration on) | runs the offline scanner containers |
| **gVisor (`runsc`)** on Ubuntu's own Docker Engine | isolates the submitted agent while it runs |
| Git Bash (comes with Git for Windows) | to run the scripts |
| Python 3.11+ on Windows | tests and the CLI |
| An NVIDIA API key (free, from build.nvidia.com) | optional: only for the AI judge |

Install gVisor once (as root in the Ubuntu distro; it pins the version and checks the signing-key fingerprint):

```sh
wsl -d Ubuntu -u root -- bash scripts/sandbox_setup_gvisor.sh
```

Details and the verification commands are in `docs/sandbox-setup.md`. Without gVisor the sandbox stage does not run
and results end in "needs review", never "passed".

## 2. Get the code and build the scanner image

```sh
git clone https://github.com/RoshiniMlakshmana/agent-trust-pipeline.git
cd agent-trust-pipeline
pip install -e .                       # Python 3.11+; installs the pipeline dependencies
bash scripts/build_scanner_image.sh    # builds agent-trust-scanners:phase1, pins every tool version
```

The vulnerability database is baked into the image at build time and every report shows its build date.
**Rebuild the image at least weekly.**

## 3. Keys (optional judge, your own signing key)

```sh
export NVIDIA_API_KEY='nvapi-...'      # judge only; read from the environment, never written to disk
```

Results are signed with a key that **you** create; no key is shipped in the repository (see `docs/attestation.md`):

```sh
python -m signing install-cosign                       # pinned release, checksum verified
export COSIGN_PASSWORD='choose-a-password'             # only for this one command
export ATP_SIGNING_KEY=/var/lib/atp-ui/signing/cosign.key    # a path inside Ubuntu, outside the repo
python -m signing keygen
```

The UI service reads these two settings from `/etc/atp-ui/signing.env` (root-owned, mode 600), which
`scripts/start_ui_full.sh` creates with an empty password. Put your password in it without typing it on a command line:

```sh
wsl -d Ubuntu -u root -- bash /mnt/c/Users/<you>/agent-trust-pipeline/scripts/set_signing_password.sh
```

Keep the private key and password to yourself. Without a working key, scans still work and the page shows
"Not signed: <reason>". "Result signed ✓" appears only when the attestation matches the scan's files hash, manifest,
final gate and detection versions and verifies against the current public key.

## 4. Start the UI

```sh
bash scripts/start_ui_full.sh          # from Git Bash; re-runs itself inside Ubuntu
```

Open <http://127.0.0.1:8000/> (or <http://localhost:8000/>). The UI is local and single-user: it listens on
127.0.0.1 only. Stop it with Ctrl+C.

## 5. Scan a GitHub repository

1. On the **Scan** page choose *Public git repository*, paste `https://github.com/owner/repo`, optionally a commit SHA.
2. Leave the judge on if you set `NVIDIA_API_KEY`. Optionally pick a seller manifest.
3. Press scan and wait. A scan runs in stages: static scanners (offline), the behaviour check in the gVisor sandbox,
   then the advisory judge. Use a pinned commit SHA when you can: results are tied to the SHA-256 of the exact files.

Command-line alternative (static scan only): `python run.py <folder-or-git-url> --manifest manifests/x.json`.

## 6. Read the result

- **Gate** comes first: **Blocked** (a malicious verdict or critical finding), **Not rated** (something could not be
  checked, or needs a human look) or **Passed** ("No blocking issues found by tools X, Y, Z on hash H at date D").
  Passed is never a statement that the code is safe.
- **Not rated** is never a pass. The report lists exactly what was not evaluated and why.
- The report shows the files hash, every tool's version, the vulnerability database date, findings with file and line,
  the sandbox's observed network and file behaviour, and the judge's advisory notes (the judge can add findings, never
  remove one or lower a severity).
- Files are in `out/<files-sha256>/<manifest>/`: `report.md`, `score.json`, `findings.json`, `intake.json`.
- A listing page shows the signed attestation and the public-key fingerprint (`/signing/cosign.pub`).

## 7. Known limits

- It is a **prototype**. A pass means the listed tools found nothing blocking; it does not mean the code is safe.
- Static rules and the judge are heuristic: they miss things and flag benign things. On the MaliciousSkillBench
  held-out split the static pipeline alone missed a large share of malicious skills (numbers in `docs/benchmark.md`).
- The sandbox runs the agent inside gVisor, but a container is not a proof of isolation. Treat real malware with the
  care you would anywhere else, and prefer a dedicated machine. Only fake planted secrets ever enter it.
- The dependency lookup is the one networked step and sends only package names and versions.
- Windows Defender may quarantine malicious test samples. Such a file cannot be scanned and the scan ends Not rated
  or, if nothing remains, "no files received".
- Only public GitHub repositories and local folders are supported. Local, single-user: do not expose the UI to a
  network.
- The local prompt classifier (Meta Prompt Guard 2) needs gated weights you download yourself; without them it is
  reported as "not evaluated".
- Tested on one Windows 11 machine. Linux and macOS are untested.
