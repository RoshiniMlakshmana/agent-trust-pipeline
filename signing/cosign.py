"""A thin wrapper around the cosign binary (P3-8): local-key attestations of blobs, signed and verified offline.

Commands used (from `cosign <cmd> --help` of the pinned release, not guessed):

    cosign generate-key-pair --output-key-prefix PREFIX              (COSIGN_PASSWORD in the environment)
    cosign signing-config create --out FILE                          (no flags: an empty config, so no log and no
                                                                      timestamp service: nothing leaves this machine)
    cosign attest-blob --key K --predicate P --type URI --hash SHA256 --signing-config FILE --bundle OUT --yes NAME
    cosign verify-blob-attestation --key PUB --bundle B --type URI --digest SHA256 --digestAlg sha256
                                   --insecure-ignore-tlog

No transparency log is used (it would publish the result and needs the network), so the signing time in an
attestation is the signer's own claim, not independently witnessed. The password is only ever passed in the
environment of the cosign process, never in its arguments, files or error messages.
"""
from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.request import urlopen

REPO = Path(__file__).resolve().parent.parent
PINS_PATH = Path(__file__).with_name("cosign_pins.txt")
RELEASE_URL = "https://github.com/sigstore/cosign/releases/download/{version}/{name}"
TIMEOUT = 120


class SigningError(RuntimeError):
    pass


def load_pins(path=PINS_PATH) -> dict:
    out = {"version": None, "sha256": {}}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        t = line.split()
        if len(t) == 2 and t[0] == "version":
            out["version"] = t[1]
        elif len(t) == 3 and t[0] == "sha256":
            out["sha256"][t[2]] = t[1]
    return out


def platform_binary_name() -> str:
    if platform.machine().lower() not in ("amd64", "x86_64"):
        raise SigningError(f"no pinned cosign binary for {platform.machine()}")
    return "cosign-windows-amd64.exe" if os.name == "nt" else "cosign-linux-amd64"


def find_cosign(*, repo=REPO, which=shutil.which):
    """ATP_COSIGN, else tools/bin/<this platform's pinned binary>, else `cosign` on PATH, else None."""
    env = os.environ.get("ATP_COSIGN")
    if env and Path(env).exists():
        return env
    try:
        local = Path(repo) / "tools" / "bin" / platform_binary_name()
        if local.is_file():
            return str(local)
    except SigningError:
        pass
    return which("cosign")


def _fetch(url: str) -> bytes:
    if not url.startswith("https://github.com/sigstore/cosign/releases/download/"):
        raise SigningError("refusing to download from an unexpected address")
    with urlopen(url, timeout=TIMEOUT) as r:                       # noqa: S310 (fixed https GitHub release URL)
        return r.read()


def install(dest_dir, name=None, *, fetch=None, pins=None) -> Path:
    """Download the pinned cosign release asset and keep it only if its SHA-256 matches the pin."""
    pins = pins or load_pins()
    name = name or platform_binary_name()
    want = pins["sha256"].get(name)
    if not want:
        raise SigningError(f"{name} is not a pinned cosign asset")
    data = (fetch or _fetch)(RELEASE_URL.format(version=pins["version"], name=name))
    if hashlib.sha256(data).hexdigest() != want:
        raise SigningError(f"checksum mismatch for {name}; not installed")
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    out = dest / name
    out.write_bytes(data)
    try:
        out.chmod(0o755)
    except OSError:
        pass
    return out


def _default_run(argv, env=None):
    return subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT, env={**os.environ, **(env or {})})


def _message(proc) -> str:
    """The useful line from a cosign run (stderr and stdout, warnings dropped)."""
    lines = [ln.strip() for ln in ((getattr(proc, "stderr", "") or "") + "\n" + (getattr(proc, "stdout", "") or "")).splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith("WARNING") and not ln.startswith("error during command")]
    errs = [ln for ln in lines if ln.startswith("Error:")]
    text = (errs[0][len("Error:"):].strip() if errs else (lines[-1] if lines else ""))
    return text[:300]


class Cosign:
    def __init__(self, binary=None, run=None):
        self.binary = binary or find_cosign()
        if not self.binary:
            raise SigningError("cosign was not found (python -m signing install-cosign)")
        self._run = run or _default_run

    def _call(self, args, *, password=None, what="cosign", secrets=()):
        env = {"COSIGN_PASSWORD": password} if password is not None else None
        proc = self._run([self.binary, *args], env=env)
        if proc.returncode != 0:
            msg = _message(proc)
            for s in secrets:
                if s:
                    msg = msg.replace(s, "[REDACTED]")
            raise SigningError(f"{what} failed: {msg}")
        return proc

    def generate_key(self, directory, *, password, prefix="cosign") -> tuple:
        """Create <dir>/<prefix>.key and .pub. Refuses to overwrite; needs a password (an empty one is allowed)."""
        if password is None:
            raise SigningError("a password is required (set COSIGN_PASSWORD; an empty value is allowed but not recommended)")
        d = Path(directory)
        key, pub = d / f"{prefix}.key", d / f"{prefix}.pub"
        if key.exists() or pub.exists():
            raise SigningError(f"{key} already exists; refusing to overwrite a signing key")
        d.mkdir(parents=True, exist_ok=True)
        self._call(["generate-key-pair", "--output-key-prefix", str(d / prefix)], password=password,
                   what="key generation", secrets=(password,))
        try:
            key.chmod(0o600)
        except OSError:
            pass
        return key, pub

    def attest(self, *, key, predicate, files_sha256, name, bundle, type_uri, password, work) -> None:
        """Sign an in-toto statement about the blob whose SHA-256 is files_sha256 (a hash, not a file)."""
        work = Path(work)
        work.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="atp-sign-", dir=str(work)))
        try:
            config = tmp / "signing-config.json"
            self._call(["signing-config", "create", "--out", str(config)], what="signing config", secrets=(password,))
            self._call(["attest-blob", "--key", str(key), "--predicate", str(predicate), "--type", type_uri,
                        "--hash", files_sha256, "--signing-config", str(config), "--bundle", str(bundle), "--yes", name],
                       password=password, what="signing", secrets=(password,))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def verify(self, *, pub, bundle, files_sha256, type_uri) -> tuple:
        """-> (True, "Verified OK") or (False, reason). Checks the signature, the statement's subject digest and type."""
        proc = self._run([self.binary, "verify-blob-attestation", "--key", str(pub), "--bundle", str(bundle),
                          "--type", type_uri, "--digest", files_sha256, "--digestAlg", "sha256",
                          "--insecure-ignore-tlog"], env=None)
        if proc.returncode == 0:
            return True, "Verified OK"
        return False, _message(proc) or "verification failed"
