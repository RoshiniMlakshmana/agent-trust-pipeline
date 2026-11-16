"""Semgrep + Bandit adapter for insecure code patterns.

Design: ONE package with TWO sub-adapters (semgrep_adapter, bandit_adapter). The two
tools fill the same role in the pipeline ("insecure code patterns", CLAUDE.md) and
always run together, so they share a package and a combined run(). But their CLIs,
output schemas and severity models are entirely different (Semgrep: one JSON doc with
ERROR/WARNING/INFO and vendored rules; Bandit: Python-only, severity x confidence, no
version in its JSON), so each has its own normaliser and golden files. Keeping them in
separate modules keeps each normaliser small and independently testable.
"""
from ..runner import ScanResult
from . import bandit_adapter, semgrep_adapter


def run(target_dir, *, image=None, mount=None, scan_fn=None) -> ScanResult:
    """Run both Semgrep and Bandit and merge their results.

    Only parameters common to both sub-adapters are forwarded; each keeps its own
    timeout default. For tool-specific options call the sub-adapters directly.
    """
    common = {}
    if image is not None:
        common["image"] = image
    if mount is not None:
        common["mount"] = mount
    if scan_fn is not None:
        common["scan_fn"] = scan_fn
    s = semgrep_adapter.run(target_dir, **common)
    b = bandit_adapter.run(target_dir, **common)
    return ScanResult(
        findings=s.findings + b.findings,
        not_evaluated=s.not_evaluated + b.not_evaluated,
        summary={"files_scanned": {**(s.summary.get("files_scanned") or {}),
                                   **(b.summary.get("files_scanned") or {})}},
    )


__all__ = ["run", "semgrep_adapter", "bandit_adapter"]
