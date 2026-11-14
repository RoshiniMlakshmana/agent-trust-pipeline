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

DEFAULT_IMAGE = os.environ.get("ATP_SCANNER_IMAGE", "agent-trust-scanners:phase1")
TARGET_MOUNT = "/target"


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


def docker_scan(argv: list[str], target_dir: str | Path, timeout: float,
                *, image: str = DEFAULT_IMAGE, network: str = "none",
                mount: str = TARGET_MOUNT,
                extra_mounts: list[tuple[str, str]] | None = None) -> ToolRun:
    """Run `argv` in the scanner image against target_dir. Raises ToolTimeout/ToolError.

    extra_mounts: additional (host_path, container_path) pairs, each mounted read-only
    (e.g. a vendored rules directory). The target itself is always read-only.
    """
    target_dir = Path(target_dir).resolve()
    cmd = [
        "docker", "run", "--rm",
        "--network", network,
        "--read-only", "--tmpfs", "/tmp",
        "-v", f"{target_dir}:{mount}:ro",
    ]
    for host_path, container_path in (extra_mounts or []):
        cmd += ["-v", f"{Path(host_path).resolve()}:{container_path}:ro"]
    cmd += [image, *argv]
    try:
        proc = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True)
    except subprocess.TimeoutExpired as exc:
        raise ToolTimeout(f"timeout after {timeout}s") from exc
    except (OSError, ValueError) as exc:
        raise ToolError(str(exc)) from exc
    return ToolRun(proc.returncode, proc.stdout, proc.stderr)
