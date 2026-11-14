"""Dependency scanners: osv-scanner (networked) + Syft (SBOM) + Grype (offline DB).

One package with three sub-adapters because they cover the same concern (vulnerable /
catalogued dependencies) and run together, but differ sharply: osv-scanner is the one
networked step, Grype runs offline against a baked-in DB, and Syft produces an SBOM
rather than findings.

run() merges osv + grype findings, collects every not_evaluated entry, and builds a
summary carrying the Grype DB build date, the Syft SBOM (as an artifact) and the
package count.
"""
from ..runner import ScanResult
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

    summary = {
        "grype_db": grype.summary.get("grype_db"),
        "sbom": syft.summary.get("sbom"),
        "sbom_format": syft.summary.get("sbom_format"),
        "package_count": syft.summary.get("package_count"),
        "osv": osv.summary,
    }
    return ScanResult(
        findings=osv.findings + grype.findings,
        not_evaluated=osv.not_evaluated + grype.not_evaluated + syft.not_evaluated,
        summary=summary,
    )
