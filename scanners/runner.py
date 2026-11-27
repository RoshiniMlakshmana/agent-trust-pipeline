"""Shared infrastructure for running a scanner in the hardened container.

Every scanner runs the same way (CLAUDE.md "Known constraints" 3):
  --network none  (osv-scanner is the one exception; it passes network="bridge")
  --read-only root filesystem + a /tmp tmpfs
  the target mounted read-only at /target
  the non-root `scanner` user (baked into the image)
with a timeout. A crash or timeout never becomes an empty pass: the adapter turns it
into a "not evaluated" entry (CLAUDE.md rule 4).

This module is adapter-agnostic infrastructure, not a scanner adapter itself.
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

DEFAULT_IMAGE = os.environ.get("ATP_SCANNER_IMAGE", "agent-trust-scanners:phase1")
TARGET_MOUNT = "/target"
STAGE_TIMEOUT = 120.0     # copying a target into the staging volume (seconds)
CLEANUP_TIMEOUT = 30.0    # docker rm -f / volume rm -f after a timeout


@dataclass
class ToolRun:
    returncode: int
    stdout: str
    stderr: str


class ToolTimeout(Exception):
    """The scanner exceeded its timeout."""


class ToolError(Exception):
    """The scanner could not be launched (e.g. docker failed)."""


@dataclass
class ScanResult:
    """Normalised output of one adapter.

    summary holds optional engine-level, non-per-finding data that scoring needs, such
    as a scanner's overall verdict or risk score (e.g. SkillSpector's
    recommendation/score). Most adapters leave it empty.
    """
    findings: list = field(default_factory=list)
    not_evaluated: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)


def not_evaluated(engine: str, reason: str, *, check: str | None = None,
                  file: str | None = None) -> dict:
    entry = {"engine": engine, "reason": reason}
    if check is not None:
        entry["check"] = check
    if file is not None:
        entry["file"] = file
    return entry


# ---- one automatic retry for a TRANSIENT scan failure -------------------------------------------------------------------
# A scanner that timed out, could not be launched, or printed nothing at all is retried ONCE. A parse error, a non-zero
# exit, a version problem or any real finding is never retried: that would hide a real result or repeat a real failure.
_TRANSIENT_MARKERS = ("scan not completed", "timed out", "timeout", "no output from", "could not run scanner")
_NEVER_RETRY_MARKERS = ("unparsable", "unexpected json", "exit code", "version metadata", "staging integrity")
RETRY_PAUSE = 1.0


def is_transient(result) -> bool:
    """True if `result` is a whole-engine failure (no findings, only not-evaluated entries) that looks transient."""
    if result.findings or not result.not_evaluated:
        return False
    reasons = [str(n.get("reason", "")).lower() for n in result.not_evaluated]
    if any(m in r for r in reasons for m in _NEVER_RETRY_MARKERS):
        return False
    return all(any(m in r for m in _TRANSIENT_MARKERS) for r in reasons)


def run_with_retry(call, engine: str, log: list, pause: float | None = None):
    """call() -> ScanResult. If the result is a transient failure, call it once more. Each retry is appended to `log`
    as {"step", "engine", "reason", "outcome": "recovered" | "failed"}; the second result is the one returned."""
    import time
    first = call()
    if not is_transient(first):
        return first
    reason = str(first.not_evaluated[0].get("reason", ""))[:200]
    time.sleep(RETRY_PAUSE if pause is None else pause)
    second = call()
    log.append({"step": "scan", "engine": engine, "reason": reason,
                "outcome": "failed" if (not second.findings and second.not_evaluated) else "recovered"})
    return second


class VersionMetadataMissing(ToolError):
    """The scanner image carries no usable version metadata for a tool."""


def version_probe_failed(engine: str, exc: Exception) -> ScanResult:
    """A tool's version (or the Grype DB status) is unknown: the engine is not evaluated
    (its findings can't be tied to a tool version), and the pipeline carries on."""
    if isinstance(exc, VersionMetadataMissing):
        reason = f"version metadata missing: {exc}"
    else:
        kind = "timeout" if isinstance(exc, ToolTimeout) else "error"
        reason = f"version probe {kind}: {exc}"
    return ScanResult([], [not_evaluated(engine, reason)])


# ---------------------------------------------------------------------------
# Tool versions from image metadata (no container)
# ---------------------------------------------------------------------------
# docker/collect_versions.py records every tool's version and the Grype DB status at
# image build time; scripts/build_scanner_image.sh stamps that JSON onto the image as
# this label. Reading it needs only `docker image inspect`, so no version/db-status
# probe container is ever started (they could hang on Docker Desktop).

VERSIONS_LABEL = "org.agent-trust.versions"
INSPECT_TIMEOUT = 30.0
_IMAGE_META: dict = {}        # image -> metadata; only successful reads are memoised


def _inspect_labels(image: str) -> dict:
    """The image's labels via `docker image inspect` ({} if unavailable)."""
    try:
        proc = subprocess.run(["docker", "image", "inspect", "--format",
                               "{{json .Config.Labels}}", image],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=INSPECT_TIMEOUT)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return {}
    if proc.returncode != 0:
        return {}
    try:
        labels = json.loads(proc.stdout or "null")
    except json.JSONDecodeError:
        return {}
    return labels if isinstance(labels, dict) else {}


def image_id(image: str) -> str:
    """The image's content id (sha256:...) via `docker image inspect`, or "unknown"."""
    try:
        proc = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=INSPECT_TIMEOUT)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return "unknown"
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unknown"


def image_metadata(image: str) -> dict | None:
    """The version metadata recorded in the image at build time, or None."""
    if image in _IMAGE_META:
        return _IMAGE_META[image]
    raw = _inspect_labels(image).get(VERSIONS_LABEL)
    try:
        meta = json.loads(raw) if isinstance(raw, str) else None
    except json.JSONDecodeError:
        meta = None
    if not isinstance(meta, dict) or not isinstance(meta.get("tools"), dict):
        return None
    _IMAGE_META[image] = meta
    return meta


def tool_version(image: str, engine: str) -> str:
    """`engine`'s version from the image metadata. Raises VersionMetadataMissing."""
    v = ((image_metadata(image) or {}).get("tools") or {}).get(engine)
    if not v:
        raise VersionMetadataMissing(f"no {engine} version in image {image} "
                                     f"(label {VERSIONS_LABEL})")
    return str(v)


def grype_db_metadata(image: str) -> dict:
    """Grype DB status recorded at build time. Raises VersionMetadataMissing."""
    db = (image_metadata(image) or {}).get("grype_db")
    if not isinstance(db, dict) or not db.get("built"):
        raise VersionMetadataMissing(f"no grype DB status in image {image} "
                                     f"(label {VERSIONS_LABEL})")
    return {"built": db.get("built"), "schema_version": db.get("schema_version"),
            "valid": db.get("valid")}


def _scan_command(argv, target_dir, image, network, mount, extra_mounts, volume, name=None):
    """Build the `docker run` command. If `volume` is set, the target is read from that
    docker volume (a fast container-local staged copy) instead of a host bind mount.
    `name` names the container so a timed-out run can be force-removed."""
    cmd = [
        "docker", "run", "--rm",
        "--network", network,
        "--read-only", "--tmpfs", "/tmp",
    ]
    if name:
        cmd += ["--name", name]
    if volume:
        cmd += ["-v", f"{volume}:{mount}:ro"]
    else:
        cmd += ["-v", f"{Path(target_dir).resolve()}:{mount}:ro"]
    for host_path, container_path in (extra_mounts or []):
        cmd += ["-v", f"{Path(host_path).resolve()}:{container_path}:ro"]
    cmd += [image, *argv]
    return cmd


def _cleanup(cmd: list[str]) -> None:
    """Best-effort cleanup command; never raises, never hangs past CLEANUP_TIMEOUT."""
    try:
        subprocess.run(cmd, timeout=CLEANUP_TIMEOUT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    except (subprocess.TimeoutExpired, OSError, ValueError):
        pass


def force_remove_container(name: str) -> None:
    """Remove a container left behind by a timed-out `docker run`. Docker Desktop can
    keep a container "running" after its process exited; `docker rm -f` clears it."""
    _cleanup(["docker", "rm", "-f", name])


def docker_scan(argv: list[str], target_dir: str | Path, timeout: float,
                *, image: str = DEFAULT_IMAGE, network: str = "none",
                mount: str = TARGET_MOUNT,
                extra_mounts: list[tuple[str, str]] | None = None,
                volume: str | None = None) -> ToolRun:
    """Run `argv` in the scanner image against target_dir. Raises ToolTimeout/ToolError.

    extra_mounts: additional (host_path, container_path) pairs, each mounted read-only
    (e.g. a vendored rules directory). The target itself is always read-only.
    volume: a docker volume holding a staged copy of the target; when set, the scanner
    reads /target from it instead of the (possibly slow) host bind mount.
    On timeout the container is force-removed so it can't linger and load docker.
    """
    name = f"atp-scan-{uuid4().hex[:12]}"
    cmd = _scan_command(argv, target_dir, image, network, mount, extra_mounts, volume, name)
    try:
        proc = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        force_remove_container(name)
        raise ToolTimeout(f"timeout after {timeout}s") from exc
    except (OSError, ValueError) as exc:
        raise ToolError(str(exc)) from exc
    return ToolRun(proc.returncode, proc.stdout, proc.stderr)



class StagingIntegrityError(ToolError):
    """The staged volume does not hold exactly the files intake recorded."""


# Lists a tree as {relative_posix_path: sha256} with intake's own rules (intake/core.py):
# skip `.git` directories, never follow symlinks, hash a symlink by its target string.
# Runs with `python -I` in a --network none, read-only container against the staged
# volume; it only reads files.
MANIFEST_SCRIPT = r"""
import hashlib, json, os, sys
root = sys.argv[1]
out = {}
for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
    dirnames[:] = sorted(d for d in dirnames if d != ".git")
    for name in sorted(filenames):
        p = os.path.join(dirpath, name)
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        if os.path.islink(p):
            data = os.readlink(p).encode("utf-8")
        else:
            with open(p, "rb") as fh:
                data = fh.read()
        out[rel] = hashlib.sha256(data).hexdigest()
json.dump(out, sys.stdout, sort_keys=True)
""".strip()


def verify_manifest(expected: dict, actual: dict) -> None:
    """Raise StagingIntegrityError unless `actual` == `expected` ({path: sha256})."""
    if expected and not actual:
        raise StagingIntegrityError(f"staged volume is empty (expected {len(expected)} files)")
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    changed = sorted(p for p in set(expected) & set(actual) if expected[p] != actual[p])
    problems = []
    for label, paths in (("missing", missing), ("unexpected", extra), ("hash mismatch", changed)):
        if paths:
            shown = ", ".join(paths[:3]) + (", ..." if len(paths) > 3 else "")
            problems.append(f"{len(paths)} {label} ({shown})")
    if problems:
        raise StagingIntegrityError("staged files differ from intake: " + "; ".join(problems))


def staged_manifest(volume: str, *, image: str = DEFAULT_IMAGE,
                    timeout: float = STAGE_TIMEOUT) -> dict:
    """{path: sha256} of everything in the staged volume, read in a hardened container."""
    container = f"{volume}-manifest"
    cmd = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp",
           "--name", container, "-v", f"{volume}:{TARGET_MOUNT}:ro", image,
           "python", "-I", "-c", MANIFEST_SCRIPT, TARGET_MOUNT]
    try:
        proc = subprocess.run(cmd, check=True, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        force_remove_container(container)
        raise ToolTimeout(f"timeout after {timeout}s (staged manifest)") from exc
    except (subprocess.CalledProcessError, OSError, ValueError) as exc:
        raise ToolError(f"could not list staged volume: {exc}") from exc
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise StagingIntegrityError(f"unreadable staged manifest: {exc}") from exc
    if not isinstance(data, dict):
        raise StagingIntegrityError("unreadable staged manifest")
    return data


def stage_target_volume(target_dir: str | Path, *, image: str = DEFAULT_IMAGE,
                        name: str | None = None, timeout: float = STAGE_TIMEOUT,
                        expected: dict | None = None) -> str:
    """Copy the target into a fresh docker volume (a fast, container-local working copy)
    and return the volume name. The slow host filesystem is read exactly once here, so
    the scanners that follow read from the volume instead of the bind mount.

    expected: {path: sha256} from intake.json (files + rejected_files). When given, the
    staged volume must match it exactly, else StagingIntegrityError -- an empty or wrong
    copy must never be scanned and reported as clean.

    Each step has `timeout`. On timeout (ToolTimeout) or failure (ToolError, including
    StagingIntegrityError) the copy container and the volume are force-removed.
    """
    target_dir = Path(target_dir).resolve()
    name = name or f"atp-stage-{uuid4().hex[:12]}"
    container = f"{name}-cp"
    try:
        subprocess.run(["docker", "volume", "create", name],
                       check=True, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        # Populate as root (the fresh volume is root-owned); cp -a preserves tree + perms.
        subprocess.run(
            ["docker", "run", "--rm", "--user", "0", "--name", container,
             "-v", f"{target_dir}:/src:ro", "-v", f"{name}:/dst", image,
             "sh", "-c", "cp -a /src/. /dst/"],
            check=True, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        force_remove_container(container)
        remove_volume(name)
        raise ToolTimeout(f"timeout after {timeout}s") from exc
    except (subprocess.CalledProcessError, OSError, ValueError) as exc:
        force_remove_container(container)
        remove_volume(name)
        raise ToolError(f"could not stage target: {exc}") from exc
    if expected is not None:
        try:
            verify_manifest(expected, staged_manifest(name, image=image, timeout=timeout))
        except ToolError:
            remove_volume(name)
            raise
    return name


def remove_volume(name: str) -> None:
    _cleanup(["docker", "volume", "rm", "-f", name])
