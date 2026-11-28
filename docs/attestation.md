# Signed results: cosign attestations (Phase 3, P3-8)

Each **final** result (Passed, Blocked or NotRated from an actual evaluation) is signed with [cosign](https://github.com/sigstore/cosign)
(free, Apache-2.0), using a **local key pair**. A result that could not be completed (the sandbox was down) is not a final
result and is not signed.

An attestation is an in-toto statement in a Sigstore bundle, `<out>/<files-sha256>/<manifest-key>/attestation.sigstore.json`.
It is signed offline: an empty signing config means no transparency log and no timestamp service, so nothing is
published and nothing leaves the machine. The trade-off is that the signing time (`signed_at`) is the signer's own claim,
not independently witnessed. What it binds:

| Field | Meaning |
|---|---|
| subject digest, `files_sha256` | the pipeline's SHA-256 of the exact files scanned (rule 3) |
| `manifest_sha256` | the seller manifest's hash, or `no-manifest` |
| `rubric_version`, `versions` | rubric, Semgrep ruleset, behaviour rules, IOC list (version and hash prefix), scanner image id |
| `final_gate`, `phase1_gate`, `phase2_gate`, `grade`, `gate_rules` | the outcome |
| `mcp_tools_hash` | for an MCP server, the hash of its tool definitions from the sandbox run |
| `statement` | for Passed: "No blocking issues found by <tools> on hash H at <time>."; otherwise the gate, as not a pass |

**A new version is a new submission.** The attestation is for one files hash. Change any file and the hash changes,
so the old attestation does not verify; the new version is submitted, scanned and attested on its own (a listing's
files can never be replaced: `listing/` has no update path).

## Set up (the marketplace operator)

```sh
python -m signing install-cosign                     # pinned release, SHA-256 checked (tools/bin, git-ignored)
export COSIGN_PASSWORD='choose-a-password'            # an empty value is allowed but not recommended
export ATP_SIGNING_KEY=/var/lib/atp-ui/signing/cosign.key   # a path inside the Ubuntu distro, outside the repository
python -m signing keygen                              # writes that key (mode 600, directory 700) and cosign.pub beside it
```

The private key never lives in the repository (`keys/` stays git-ignored only as a safety net, and nothing reads it).
`ATP_SIGNING_KEY` is required: without it, or if it points to a missing file, signing fails with an error that says so,
and the result is recorded as "not signed" (a signing problem never changes a gate). `scripts/start_ui_full.sh` uses
`/var/lib/atp-ui/signing/cosign.key` by default and makes it owned by the UI user. The service gets `ATP_SIGNING_KEY` and
`COSIGN_PASSWORD` from `/etc/atp-ui/signing.env` (owner root, mode 600, created once with an empty password and never
overwritten), which systemd loads with `EnvironmentFile=`; nothing is read from the repository and nothing is printed or
logged. Add your password with `scripts/set_signing_password.sh`. The scan page shows "Result signed ✓" only if the
attestation names this scan's files hash, manifest hash and final gate, was made with the detection versions the scan
was checked with, and verifies against the current public key; otherwise "Not signed: <reason>" (web/attestation.py). The key is readable by the UI process: a separate signing service would
be stronger.

Buyers get the public key from the UI at `/signing/cosign.pub` (served from the `.pub` beside the private key; never
committed, and a file that is not a public key is never served). Each listing page shows the key's SHA-256 fingerprint
(the same value `sha256sum cosign.pub` prints) next to the attestation, and says so if the attestation was made with a
different key than the current one.

## Verify downloaded files (a buyer)

Install cosign (or `python -m signing install-cosign`), then:

```sh
python -m signing verify <downloaded dir> --attestation attestation.sigstore.json --pubkey cosign.pub [--manifest manifest.json]
```

It recomputes the files hash of the directory (reading the files, never running them), checks the signature with
the public key and that the statement's subject is exactly that hash, checks the manifest hash if you give the
manifest, and prints the gate and versions. Exit 0: signature valid for exactly these files and the final gate is
Passed. Exit 3: valid, but the gate is not Passed. Exit 1: not verified: different files (a new version needs a new
submission), wrong key, or a tampered attestation.
