"""Reuse a completed scan when nothing that could change its result has changed.

A completed scan leaves `reuse.json` in its result folder out/<files-sha256>/<manifest-key>/. It holds the FINGERPRINT the
scan ran under:

    files SHA-256 + manifest key (the manifest's SHA-256, or "no-manifest") + both rubric versions + the version of every
    scanner (and the scanner image, semgrep ruleset, behaviour rules) + the known-bad (IOC) list version

and what is needed to show it again (run id, final gate, grade, listing, date). When a download has exactly the same
fingerprint, the saved result is shown ("Already scanned on <date>, same files, same rules") with a Re-scan button.
Any difference at all, or a value that could not be determined ("unknown"), means a normal scan.

Never reused: a failed scan (nothing is written), an incomplete one (the sandbox could not run, the AI judge could
not evaluate), one whose verdict depended on code outside the scanned folder, and any result whose files no longer
agree with the run that produced them (listing/runmark.py). The file is deleted when a new scan of the same
files starts, so a half-overwritten folder can never be matched.

Display and caching only: nothing here changes a gate, a score or a rule (CLAUDE.md rules 3 and 4 still hold: the
files hash is part of the fingerprint, and "not evaluated" is never turned into a result).
"""
from __future__ import annotations

import json
from pathlib import Path

from listing import runmark

NAME = "reuse.json"
_UNKNOWN = ("", "unknown", "none", None)


def current_fingerprint(files_sha256: str, manifest, *, versions_fn=None, scanner_versions_fn=None,
                        rubric_v1_fn=None) -> dict | None:
    """The fingerprint of a scan started now, or None if any part of it cannot be determined (then: no reuse)."""
    try:
        from intake.seller_manifest import load_manifest
        mkey = load_manifest(manifest)["sha256"] if manifest else "no-manifest"
        from listing import detection
        det = (versions_fn or detection.current_versions)()
        if scanner_versions_fn is None:
            import run as pipeline
            from scanners.runner import DEFAULT_IMAGE
            scanner_versions_fn = lambda: pipeline._image_versions(DEFAULT_IMAGE)          # noqa: E731
        if rubric_v1_fn is None:
            from scoring import load_rubric
            rubric_v1_fn = lambda: load_rubric()["rubric_version"]                          # noqa: E731
        fp = {"files_sha256": str(files_sha256), "manifest_key": str(mkey), "rubric_v1": str(rubric_v1_fn()),
              "rubric_v2": str(det.get("rubric")), "scanners": dict(sorted(scanner_versions_fn().items())),
              "scanner_image": str(det.get("scanner_image")), "semgrep_ruleset": str(det.get("semgrep_ruleset")),
              "behaviour_rules": str(det.get("behaviour_rules")), "ioc_list": str(det.get("ioc_list"))}
    except Exception:
        return None
    flat = [fp["rubric_v1"], fp["rubric_v2"], fp["scanner_image"], fp["semgrep_ruleset"], fp["ioc_list"],
            *fp["scanners"].values()]
    if not fp["scanners"] or any(str(v) in ("", "unknown", "None") for v in flat):
        return None                                      # an undetermined version never counts as "the same"
    return fp


def path_for(out_root, fp: dict) -> Path:
    return Path(out_root) / fp["files_sha256"] / fp["manifest_key"] / NAME


def clear(out_root, fp: dict | None) -> None:
    """A new scan of these files is starting: the old record no longer describes what is in the folder."""
    if fp:
        try:
            path_for(out_root, fp).unlink()
        except OSError:
            pass


def _read(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def judge_date(out_dir: Path) -> str | None:
    """The date of the AI judge notes saved with a result (earliest evaluated judge), or None."""
    doc = _read(Path(out_dir) / "judge.json")
    stamps = sorted(str(j.get("timestamp"))[:10] for j in (doc or {}).get("judges", [])
                    if isinstance(j, dict) and j.get("status") == "evaluated" and j.get("timestamp"))
    return stamps[0] if stamps else None


def record(out_root, fp: dict | None, *, run_id, gate, grade, listing_id, scanned_at, source_name,
           result: dict | None, judge_ok: bool, review_reason=None) -> bool:
    """Save the record of a COMPLETED scan. False (nothing written) for anything failed or incomplete."""
    if not fp or not run_id or not isinstance(result, dict) or result.get("incomplete") or review_reason:
        return False
    if result.get("gate") != gate or gate not in ("Passed", "Blocked", "NotRated") or not judge_ok:
        return False
    out_dir = Path(out_root) / fp["files_sha256"] / fp["manifest_key"]
    if not runmark.verify(out_dir, run_id, gate).ok:     # the files on disk must be tied to this run
        return False
    doc = {"fingerprint": fp, "run_id": run_id, "gate": gate, "grade": grade, "listing_id": listing_id,
           "scanned_at": str(scanned_at), "source_name": str(source_name)[:200]}
    (out_dir / NAME).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    return True


def find(out_root, fp: dict | None) -> dict | None:
    """The saved record if it was made under exactly this fingerprint and its files still agree with its run."""
    if not fp:
        return None
    doc = _read(path_for(out_root, fp))
    if not isinstance(doc, dict) or doc.get("fingerprint") != fp or not doc.get("run_id"):
        return None
    if doc.get("gate") not in ("Passed", "Blocked", "NotRated"):
        return None
    out_dir = Path(out_root) / fp["files_sha256"] / fp["manifest_key"]
    if not runmark.verify(out_dir, doc["run_id"], doc["gate"]).ok:
        return None
    return doc
