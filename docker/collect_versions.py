#!/usr/bin/env python3
"""collect_versions.py -- runs at IMAGE BUILD TIME inside the scanner image.

Records every scanner's version and the Grype vulnerability-DB status once, as JSON:

    python /opt/atp/collect_versions.py > /versions.json

scripts/build_scanner_image.sh then copies /versions.json out of the image (docker
create + docker cp; nothing is started) and stamps it onto the final image as the label
`org.agent-trust.versions`. At scan time the pipeline reads that label with
`docker image inspect` -- no container, so no version/db-status probe can hang.

Output parsing was written against real outputs (tests/golden/versions/). Exits 1 if
any version (or the DB build date) cannot be determined, so a bad image fails the build.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime, timezone

# engine -> (golden/output key, argv, regex whose group 1 is the version)
COMMANDS = {
    "gitleaks": ("gitleaks_version", ["gitleaks", "version"], r"^\s*v?(\d+\.\d+\.\d+)\s*$"),
    "semgrep": ("semgrep___version", ["semgrep", "--version"], r"^\s*(\d+\.\d+\.\d+)\s*$"),
    "bandit": ("bandit___version", ["bandit", "--version"], r"^bandit\s+(\d+\.\d+\.\d+)"),
    "skillspector": ("skillspector___version", ["skillspector", "--version"],
                     r"SkillSpector\s+v?(\d+\.\d+\.\d+)"),
    "aguara": ("aguara_version", ["aguara", "version"], r"^aguara\s+(\d+\.\d+\.\d+)"),
    "cisco-skill-scanner": ("skill_scanner___version", ["skill-scanner", "--version"],
                            r"^skill-scanner\s+(\d+\.\d+\.\d+)"),
    "osv-scanner": ("osv_scanner___version", ["osv-scanner", "--version"],
                    r"^osv-scanner version:\s*(\d+\.\d+\.\d+)"),
    "syft": ("syft_version", ["syft", "version"], r"^Version:\s+v?(\d+\.\d+\.\d+)"),
    "grype": ("grype_version", ["grype", "version"], r"^Version:\s+v?(\d+\.\d+\.\d+)"),
    "clamav": ("clamscan___version", ["clamscan", "--version"], r"^ClamAV\s+(\d+\.\d+\.\d+)"),
    "yara": ("yara___version", ["yara", "--version"], r"^(\d+\.\d+\.\d+)\s*$"),
}
GRYPE_DB = ("grype_db_status__o_json", ["grype", "db", "status", "-o", "json"])
# Malware-signature data baked into the image: the ClamAV database (its version and date come from `clamscan --version`)
# and the pinned signature-base rules (commit, written by docker/build_yara.py).
CLAM_DB = ("clamscan___version", ["clamscan", "--version"])
YARA_STATUS = ("yara_status", ["cat", "/opt/yara/STATUS.json"])


def parse_version(engine: str, text: str):
    m = re.search(COMMANDS[engine][2], text or "", re.MULTILINE)
    return m.group(1) if m else None


def parse_grype_db(text: str) -> dict:
    try:
        data = json.loads(text or "")
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    return {"built": data.get("built"), "schema_version": data.get("schemaVersion"),
            "valid": data.get("valid")}


def parse_malware_sigs(clam_text: str, yara_status_text: str) -> dict:
    m = re.search(r"^ClamAV\s+\S+/(\d+)/(.+)$", clam_text or "", re.MULTILINE)
    try:
        y = json.loads(yara_status_text or "")
    except json.JSONDecodeError:
        y = {}
    y = y if isinstance(y, dict) else {}
    return {"clamav_db_version": int(m.group(1)) if m else None, "clamav_db_date": m.group(2).strip() if m else None,
            "signature_base_commit": y.get("commit"), "signature_base_date": y.get("commit_date"),
            "yara_files_compiled": y.get("files_compiled"), "yara_files_total": y.get("files_total")}


def build_metadata(read) -> dict:
    """read(key) -> the command's combined stdout+stderr (key from COMMANDS/GRYPE_DB)."""
    return {
        "schema": 1,
        "tools": {engine: parse_version(engine, read(key))
                  for engine, (key, _argv, _rx) in COMMANDS.items()},
        "grype_db": parse_grype_db(read(GRYPE_DB[0])),
        "malware_sigs": parse_malware_sigs(read(CLAM_DB[0]), read(YARA_STATUS[0])),
    }


def missing(meta: dict) -> list:
    """Engines (and 'grype_db') whose value could not be determined."""
    out = [e for e, v in meta["tools"].items() if not v]
    if not (meta.get("grype_db") or {}).get("built"):
        out.append("grype_db")
    ms = meta.get("malware_sigs") or {}
    if not (ms.get("clamav_db_version") and ms.get("signature_base_commit")):
        out.append("malware_sigs")
    return out


def _run(argv) -> str:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        return (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"error: {exc}"


def main() -> int:
    by_key = {key: argv for key, argv, _rx in COMMANDS.values()}
    by_key[GRYPE_DB[0]] = GRYPE_DB[1]
    by_key[YARA_STATUS[0]] = YARA_STATUS[1]
    meta = build_metadata(lambda key: _run(by_key[key]))
    meta["collected_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    bad = missing(meta)
    if bad:
        print(f"collect_versions: could not determine: {', '.join(bad)}", file=sys.stderr)
        return 1
    json.dump(meta, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
