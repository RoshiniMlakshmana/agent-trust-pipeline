"""Dependency scanners: osv-scanner (networked) + Syft (SBOM) + Grype (offline DB).

One package with three sub-adapters because they cover the same concern (vulnerable /
catalogued dependencies) and run together, but differ sharply: osv-scanner is the one
networked step, Grype runs offline against a baked-in DB, and Syft produces an SBOM
rather than findings.

run() merges osv + grype findings, collects every not_evaluated entry, and builds a
summary carrying the Grype DB build date, the Syft SBOM (as an artifact) and the
package count.
"""
import os
from pathlib import Path

from intake.allowlist import LOCK_NAMES

from ..runner import TARGET_MOUNT, ScanResult, not_evaluated
from . import grype_adapter, osv_adapter, syft_adapter

__all__ = ["run", "osv_adapter", "grype_adapter", "syft_adapter"]


def run(target_dir, *, image=None, mount=None, scan_fn=None) -> ScanResult:
    common = {}
    if image is not None:
        common["image"] = image
    if mount is not None:
        common["mount"] = mount
    if scan_fn is not None:
        common["scan_fn"] = scan_fn

    osv = osv_adapter.run(target_dir, **common)
    grype = grype_adapter.run(target_dir, **common)
    syft = syft_adapter.run(target_dir, **common)

    lock_gaps = _lock_coverage_gaps(target_dir, mount or TARGET_MOUNT, osv, grype, syft)

    summary = {
        "grype_db": grype.summary.get("grype_db"),
        "sbom": syft.summary.get("sbom"),
        "sbom_format": syft.summary.get("sbom_format"),
        "package_count": syft.summary.get("package_count"),
        "osv": osv.summary,
    }
    return ScanResult(
        findings=osv.findings + grype.findings,
        not_evaluated=osv.not_evaluated + grype.not_evaluated + syft.not_evaluated + lock_gaps,
        summary=summary,
    )


def _rel(path, mount: str) -> str:
    prefix = mount.rstrip("/") + "/"
    path = path if isinstance(path, str) else ""
    return (path[len(prefix):] if path.startswith(prefix) else path).lstrip("/")


def _lock_files(target_dir) -> list:
    found = []
    base = Path(target_dir)
    if not base.is_dir():
        return found
    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            if name.lower() in LOCK_NAMES:
                found.append((Path(root) / name).relative_to(base).as_posix())
    return sorted(found)


def _lock_coverage_gaps(target_dir, mount, osv, grype, syft) -> list:
    """A lock file a tool gave no sign of reading is 'not evaluated' for that tool, never 'no findings'.

    Evidence that a lock file was read: Syft catalogued packages from it (Grype matches against Syft's
    catalogue of the same directory), osv-scanner listed it as a source, or a finding names it. A tool
    that already failed outright has its own not-evaluated entry, so it is not repeated per file."""
    syft_seen = set()
    for art in (syft.summary.get("sbom") or {}).get("artifacts", []) or []:
        for loc in art.get("locations", []) or []:
            syft_seen.add(_rel(loc.get("path"), mount))
    seen = {
        "osv-scanner": syft_seen | set(osv.summary.get("sources") or []) | {f["file"] for f in osv.findings},
        "grype": syft_seen | {f["file"] for f in grype.findings},
    }
    failed = {"osv-scanner": bool(osv.not_evaluated), "grype": bool(grype.not_evaluated)}
    gaps = []
    for lock in _lock_files(target_dir):
        for engine in ("osv-scanner", "grype"):
            if failed[engine] or lock in seen[engine]:
                continue
            gaps.append(not_evaluated(
                engine, f"lock file {lock} was not read: no packages from it appear in the tool's or Syft's "
                        f"results (unsupported format, empty or unreadable lock file)",
                check="lockfile_coverage", file=lock))
    return gaps
