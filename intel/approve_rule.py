"""python -m intel.approve-rule <draft-id>  --  move a validated draft into the live ruleset.

Run this yourself; nothing else calls it. It refuses unless the draft has a validation.json
(python -m intel.validate) that PASSED for the draft's current bytes. Then:

  semgrep drafts    -> added to scanners/semgrep/rules/intel.yaml as atp-<name>; the ruleset
                       minor version is bumped (VERSION, RULES.md, every rule's metadata)
  behaviour drafts  -> written to sandbox/rules/atp-<name>.yaml; its VERSION is bumped

The draft keeps its files; its meta.json status becomes "promoted".
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from sandbox import behaviour_rules as br
from . import rule_validation as rv
from .draft_rules import DEFAULT_OUT, DEFAULT_LIVE

DEFAULT_BEHAVIOUR = Path(__file__).resolve().parent.parent / "sandbox" / "rules"
SEMGREP_NAME, BEHAVIOUR_NAME = "atp-semgrep-rules", "atp-behaviour-rules"
_VER = re.compile(r"(\d+)\.(\d+)\.(\d+)")


class ApprovalError(ValueError):
    pass


def _bump(version_file: Path, name: str, first: str = "0.1.0") -> str:
    """Bump the minor version in `<name> X.Y.Z`; a missing file starts at `first`. -> "X.Y.Z"."""
    if version_file.is_file():
        m = _VER.search(version_file.read_text(encoding="utf-8"))
        new = f"{m.group(1)}.{int(m.group(2)) + 1}.0" if m else first
    else:
        new = first
    version_file.parent.mkdir(parents=True, exist_ok=True)
    version_file.write_text(f"{name} {new}\n", encoding="utf-8", newline="\n")
    return new


def _retag_rules(live_dir: Path, new: str) -> None:
    """Every vendored rule records the ruleset version; keep them in step with VERSION."""
    for f in live_dir.glob("*.yaml"):
        text = f.read_text(encoding="utf-8")
        f.write_text(re.sub(r'(ruleset_version:\s*)"?\d+\.\d+\.\d+"?', rf'\g<1>"{new}"', text),
                     encoding="utf-8", newline="\n")


def approve(rule_id: str, *, yes: bool = False, drafts_dir=DEFAULT_OUT, live_dir=DEFAULT_LIVE,
            behaviour_dir=DEFAULT_BEHAVIOUR, now=None):
    if not isinstance(rule_id, str) or not br.ID_RE.fullmatch(rule_id):
        raise ApprovalError("give a draft id such as draft-clip-exfil")
    d = Path(drafts_dir) / rule_id
    try:
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ApprovalError(f"no draft {rule_id} in {drafts_dir}") from None
    if meta.get("status") != "draft":
        raise ApprovalError(f"{rule_id} is not a draft (status {meta.get('status')})")
    try:
        report = json.loads((d / "validation.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ApprovalError("no validation report; run python -m intel.validate first") from None
    if report.get("draft_sha256") != rv.draft_sha256(d):
        raise ApprovalError("the draft changed after it was validated; validate it again")
    if report.get("passed") is not True:
        raise ApprovalError("the validation did not pass; see validation.md")
    if not yes and input(f"Move {rule_id} into the live ruleset? Type 'yes': ").strip() != "yes":
        print("not approved")
        return None

    stamp = (now or (lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))()
    live_id = "atp-" + rule_id[len("draft-"):]
    if meta["type"] == "semgrep":
        out = _promote_semgrep(d, rule_id, live_id, Path(live_dir), report)
    else:
        out = _promote_behaviour(d, live_id, Path(behaviour_dir))
    meta.update(status="promoted", promoted_at=stamp, live_id=live_id, live_version=out["version"])
    (d / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")
    return {"id": live_id, **out}


def _promote_semgrep(d: Path, rule_id, live_id, live_dir: Path, report) -> dict:
    live_dir.mkdir(parents=True, exist_ok=True)
    existing = {r["id"] for f in live_dir.glob("*.yaml")
                for r in (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("rules", [])}
    if live_id in existing:
        raise ApprovalError(f"{live_id} already exists in the live ruleset")
    rule = yaml.safe_load((d / "rule.yaml").read_text(encoding="utf-8"))["rules"][0]
    version = _bump(live_dir / "VERSION", SEMGREP_NAME, "0.1.0")
    md = {k: v for k, v in rule.get("metadata", {}).items() if k != "status"}
    md.update(ruleset=SEMGREP_NAME, ruleset_version=version, promoted_from=rule_id,
              draft_sha256=report["draft_sha256"])
    rule = {**rule, "id": live_id, "metadata": md}
    target = live_dir / "intel.yaml"
    doc = (yaml.safe_load(target.read_text(encoding="utf-8")) if target.is_file() else None) or {"rules": []}
    doc["rules"].append(rule)
    target.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8", newline="\n")
    _retag_rules(live_dir, version)
    notes = live_dir / "RULES.md"
    if notes.is_file():
        text = re.sub(r"(\*\*Version:\*\*\s*)`[^`]*`", rf"\g<1>`{version}`", notes.read_text(encoding="utf-8"), count=1)
        src = (report.get("source") or {})
        text = text.rstrip("\n") + (
            f"\n\n- `{live_id}` (ruleset {version}): drafted by Nemotron from {src.get('source')} / "
            f"{src.get('id')} <{src.get('url')}>; validated {report['validated_at']}; licence: "
            f"{report.get('licence')}.\n")
        notes.write_text(text, encoding="utf-8", newline="\n")
    return {"version": f"{SEMGREP_NAME} {version}"}


def _promote_behaviour(d: Path, live_id, behaviour_dir: Path) -> dict:
    doc = yaml.safe_load((d / "rule.yaml").read_text(encoding="utf-8"))
    doc["id"] = live_id
    br.load_rule(doc, live=True)                         # must be a valid live rule
    target = behaviour_dir / f"{live_id}.yaml"
    if target.exists():
        raise ApprovalError(f"{live_id} already exists in the live behaviour rules")
    behaviour_dir.mkdir(parents=True, exist_ok=True)
    version = _bump(behaviour_dir / "VERSION", BEHAVIOUR_NAME, "0.1.0")
    target.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8", newline="\n")
    return {"version": f"{BEHAVIOUR_NAME} {version}"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m intel.approve-rule",
                                 description="Move a validated draft rule into the live ruleset.")
    ap.add_argument("rule_id", help="the draft id, e.g. draft-clip-exfil")
    ap.add_argument("--drafts", default=str(DEFAULT_OUT))
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    a = ap.parse_args(argv)
    try:
        out = approve(a.rule_id, yes=a.yes, drafts_dir=a.drafts)
    except ApprovalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if out is None:
        return 1
    print(f"{a.rule_id} is now live as {out['id']}; ruleset is {out['version']}. Rescan listed agents (P3-6).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
