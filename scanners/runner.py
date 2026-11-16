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


def version_probe_failed(engine: str, exc: Exception) -> ScanResult:
    """A version / db-status probe timed out or errored: the engine is not evaluated
    (its findings can't be tied to a tool version), and the pipeline carries on."""
    kind = "timeout" if isinstance(exc, ToolTimeout) else "error"
    return ScanResult([], [not_evaluated(engine, f"version probe {kind}: {exc}")])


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
        subprocess.run(cmd, timeout=CLEANUP_TIMEOUT, capture_output=True, text=True)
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
        proc = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True)
    except subprocess.TimeoutExpired as exc:
        force_remove_container(name)
        raise ToolTimeout(f"timeout after {timeout}s") from exc
    except (OSError, ValueError) as exc:
        raise ToolError(str(exc)) from exc
    return ToolRun(proc.returncode, proc.stdout, proc.stderr)


def stage_target_volume(target_dir: str | Path, *, image: str = DEFAULT_IMAGE,
                        name: str | None = None, timeout: float = STAGE_TIMEOUT) -> str:
    """Copy the target into a fresh docker volume (a fast, container-local working copy)
    and return the volume name. The slow host filesystem is read exactly once here, so
    the scanners that follow read from the volume instead of the bind mount.

    Each step has `timeout`. On timeout (ToolTimeout) or failure (ToolError) the copy
    container and the volume are force-removed.
    """
    target_dir = Path(target_dir).resolve()
    name = name or f"atp-stage-{uuid4().hex[:12]}"
    container = f"{name}-cp"
    try:
        subprocess.run(["docker", "volume", "create", name],
                       check=True, capture_output=True, text=True, timeout=timeout)
        # Populate as root (the fresh volume is root-owned); cp -a preserves tree + perms.
        subprocess.run(
            ["docker", "run", "--rm", "--user", "0", "--name", container,
             "-v", f"{target_dir}:/src:ro", "-v", f"{name}:/dst", image,
             "sh", "-c", "cp -a /src/. /dst/"],
            check=True, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        force_remove_container(container)
        remove_volume(name)
        raise ToolTimeout(f"timeout after {timeout}s") from exc
    except (subprocess.CalledProcessError, OSError, ValueError) as exc:
        force_remove_container(container)
        remove_volume(name)
        raise ToolError(f"could not stage target: {exc}") from exc
    return name


def remove_volume(name: str) -> None:
    _cleanup(["docker", "volume", "rm", "-f", name])
