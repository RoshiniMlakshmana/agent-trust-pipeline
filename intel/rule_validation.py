"""P3-4: the validation gate for draft rules (and IOC lists).

A draft passes only if ALL of these hold:

  1 catches_own_fixture           its inert fixture is flagged (semgrep drafts: by the real semgrep)
  2 no_benign_flags               zero findings on every benign fixture
  3 no_new_blocked_on_targets     no real target's final gate becomes Blocked; new findings listed
  4 malicious_stay_blocked        every malicious fixture is still Blocked with the draft's findings
  5 source_and_licence            the post it came from and its licence are recorded
  6 real_semgrep                  semgrep drafts were run by the semgrep binary in the scanner
                                  image (no network, read-only), not a Python approximation

"Not evaluated" is never a pass (CLAUDE.md rule 4): a scanner timeout, a missing saved result,
or no malicious fixture present makes that check not_evaluated and the draft does not pass.

Semgrep runs exactly like the Phase 1 adapter (offline container, read-only mount) but with a
rules directory that holds ONLY the draft. Submitted files are read by the scanner container and
never run (rule 1). Nothing here writes to the live ruleset.
"""
from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import json
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import yaml

from sandbox import behaviour_rules as br
from scanners.runner import DEFAULT_IMAGE, TARGET_MOUNT, ToolError, ToolTimeout, docker_scan, image_id, remove_volume, stage_target_volume
from scanners.semgrep_bandit import semgrep_adapter

REPO = Path(__file__).resolve().parent.parent
DEFAULT_LIVE = REPO / "scanners" / "semgrep" / "rules"
SCAN_TIMEOUT = 120.0     # a semgrep run takes ~3 s; a stalled container is retried once
SCAN_ATTEMPTS = 2
DRAFT_FILES = ("rule.yaml", "fixture.b64", "meta.json")      # what a draft IS (reports are not part of it)

CHECK_TITLES = {
    "catches_own_fixture": "Catches its own fixture",
    "no_benign_flags": "Flags no benign fixture",
    "no_new_blocked_on_targets": "Adds no new Blocked on the real targets",
    "malicious_stay_blocked": "Every malicious fixture stays Blocked",
    "source_and_licence": "Source and licence recorded",
    "real_semgrep": "Checked by the real semgrep in the scanner image",
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def draft_sha256(draft_dir) -> str:
    """Hash of the draft's rule, fixture and metadata. A validation report is tied to this."""
    h = hashlib.sha256()
    for name in DRAFT_FILES:
        f = Path(draft_dir) / name
        h.update(name.encode() + b"\0" + (f.read_bytes() if f.is_file() else b"") + b"\0")
    return h.hexdigest()


# ---- semgrep ---------------------------------------------------------------------------------------

def _semgrep(target_dir, rule_file: Path, image: str, scan_fn) -> dict:
    """Run real semgrep with ONLY this rule file on target_dir. -> {"status", "semgrep", "findings"}
    or {"status": "not_evaluated", "reason"}."""
    rules_tmp = Path(tempfile.mkdtemp(prefix="atp-draft-rule-"))
    try:
        shutil.copyfile(rule_file, rules_tmp / "rule.yaml")
        argv = ["semgrep", "scan", "--config", semgrep_adapter.RULES_MOUNT, "--metrics", "off",
                "--json", TARGET_MOUNT]
        run = None
        for attempt in range(SCAN_ATTEMPTS):
            try:
                run = scan_fn(argv, target_dir, SCAN_TIMEOUT, image=image, network="none",
                              mount=TARGET_MOUNT, extra_mounts=[(str(rules_tmp), semgrep_adapter.RULES_MOUNT)])
                break
            except ToolTimeout as exc:
                if attempt == SCAN_ATTEMPTS - 1:
                    return {"status": "not_evaluated", "reason": f"scan not completed: {exc}"}
            except ToolError as exc:
                return {"status": "not_evaluated", "reason": f"scan not completed: {exc}"}
        if run.returncode != 0:
            tail = (run.stderr or "").strip().splitlines()[-1:] or [""]
            return {"status": "not_evaluated", "reason": f"semgrep exit code {run.returncode}: {tail[0][:200]}"}
        try:
            raw = json.loads(run.stdout or "{}")
        except json.JSONDecodeError:
            return {"status": "not_evaluated", "reason": "unparsable semgrep output"}
        if not isinstance(raw, dict) or "results" not in raw:
            return {"status": "not_evaluated", "reason": "unexpected semgrep output (no results)"}
        version = str(raw.get("version") or "")
        findings = semgrep_adapter.normalize_findings(raw, version or "unknown", "draft", mount=TARGET_MOUNT)
        return {"status": "evaluated", "semgrep": version, "findings": findings}
    finally:
        shutil.rmtree(rules_tmp, ignore_errors=True)


def run_semgrep_on_fixture(draft_dir, *, image=DEFAULT_IMAGE, scan_fn=docker_scan) -> dict:
    """Decode the fixture into a temp dir (never executed; read by the scanner container only)
    and run real semgrep with the draft rule on it."""
    d = Path(draft_dir)
    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    tmp = Path(tempfile.mkdtemp(prefix="atp-draft-fixture-"))
    try:
        (tmp / meta["fixture_filename"]).write_bytes(
            base64.b64decode((d / "fixture.b64").read_text(encoding="ascii")))
        return _semgrep(tmp, d / "rule.yaml", image, scan_fn)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@contextlib.contextmanager
def stage_volume(path, image=DEFAULT_IMAGE):
    """Copy a target into a docker volume (the host bind mount is too slow for big trees) and
    check it holds exactly the files intake hashed, so an empty copy is never scanned as clean."""
    from intake import run_intake
    data = run_intake(str(path), validate=False).data
    expected = {e["path"]: e["sha256"] for e in data["files"] + data["rejected_files"]}
    vol = stage_target_volume(path, image=image, expected=expected)
    try:
        yield vol
    finally:
        remove_volume(vol)


# ---- saved pipeline results (read-only) -------------------------------------------------------------

def _read(p: Path):
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None


def _files_sha(path) -> str:
    from sandbox import exercise
    return exercise._files_sha256(Path(path))


def saved_behaviour(group, name, path, out_dir=REPO / "out"):
    return _read(Path(out_dir) / _files_sha(path) / "behaviour.json")


def saved_gate_check(group, name, path, new_findings, *, out_dir=REPO / "out", iocs=None):
    """The target's FINAL gate (Phase 1 + Phase 2, rubric v2) from its saved results, and again
    with the draft's findings added. -> {"status", "before", "after"} or not_evaluated."""
    from intake.seller_manifest import load_manifest
    from scoring import phase2, rescore, score as p1mod
    sha = _files_sha(path)
    out_dir = Path(out_dir)
    behaviour = _read(out_dir / sha / "behaviour.json")
    if behaviour is None:
        return {"status": "not_evaluated", "reason": "no saved sandbox result for these exact files"}
    mfile = rescore.ROOT / "manifests" / rescore.MANIFEST_DIR[group] / f"{name}.json"
    record = load_manifest(mfile) if mfile.is_file() else None
    declared = record["declared"] if record else None
    run_dir = out_dir / sha / (record["sha256"] if record else "no-manifest")
    p1 = _read(run_dir / "score.json")
    if p1 is None:
        return {"status": "not_evaluated", "reason": "no saved Phase 1 result for these exact files"}
    intake, findings = _read(run_dir / "intake.json") or {}, _read(run_dir / "findings.json") or []
    roles = (_read(run_dir / "meta.json") or {}).get("roles") or {}
    rubric = phase2.load_rubric_v2()
    before = phase2.final_score(p1, {"findings": findings, "intake": intake, "roles": roles},
                                behaviour, declared, rubric, iocs)["gate"]
    if not new_findings:
        return {"status": "evaluated", "before": before, "after": before}
    merged = findings + new_findings
    p1n = p1mod.score_submission(merged, intake,
                                 summaries={"files_scanned": p1.get("files_scanned") or {}},
                                 not_evaluated=p1.get("not_evaluated"))
    after = phase2.final_score(p1n, {"findings": merged, "intake": intake, "roles": roles},
                               behaviour, declared, rubric, iocs)["gate"]
    return {"status": "evaluated", "before": before, "after": after}


# ---- the checks ----------------------------------------------------------------------------------------

def _check(cid, status, detail, **extra):
    return {"id": cid, "title": CHECK_TITLES[cid], "status": status, "detail": detail, **extra}


def _row(f, group, name):
    return {"group": group, "name": name, "rule_id": f["rule_id"], "file": f.get("file", ""),
            "line": f.get("line"), "severity": f["severity"]}


def _why(row) -> str:
    """"name (reason)" -- reasons are our own fixed strings or tool messages, never submission text."""
    return f"{row['name']} ({str(row.get('reason') or 'not evaluated')[:120]})"


def _source_check(meta) -> dict:
    s, lic = meta.get("source"), meta.get("licence")
    need = ("source", "id", "title", "url")
    if not isinstance(s, dict) or not all(isinstance(s.get(k), str) and s[k].strip() for k in need):
        return _check("source_and_licence", "fail", "the source post (source, id, title, url) is not fully recorded")
    if not isinstance(lic, str) or not lic.strip():
        return _check("source_and_licence", "fail", "no licence recorded")
    return _check("source_and_licence", "pass", f"{s['source']} / {s['id']}; licence: {lic}")


def validate_draft(draft_dir, *, scan_fn=docker_scan, image=DEFAULT_IMAGE, items=None, gate_fn=None,
                   behaviour_fn=None, live_rules_dir=DEFAULT_LIVE, image_id_fn=image_id,
                   now=_now, out_dir=REPO / "out", iocs=None, stage=None) -> dict:
    d = Path(draft_dir)
    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    kind = meta["type"]
    if items is None:
        from sandbox import run_all
        items = [i for i in run_all.collect() if i[2].is_dir()]
    gate_fn = gate_fn or (lambda g, n, p, nf: saved_gate_check(g, n, p, nf, out_dir=out_dir, iocs=iocs))
    behaviour_fn = behaviour_fn or (lambda g, n, p: saved_behaviour(g, n, p, out_dir))
    if stage is None and scan_fn is docker_scan:
        stage = lambda path: stage_volume(path, image)           # noqa: E731
    rule = br.load_rule_file(d / "rule.yaml") if kind == "behaviour" else None
    checks, engine = [], {"image": image, "image_id": image_id_fn(image)}

    # 1. catches its own fixture
    if kind == "semgrep":
        fx = run_semgrep_on_fixture(d, image=image, scan_fn=scan_fn)
        if fx["status"] != "evaluated":
            checks.append(_check("catches_own_fixture", "not_evaluated", fx["reason"]))
        else:
            engine["semgrep"] = fx["semgrep"]
            hit = any(f["rule_id"] == meta["rule_id"] for f in fx["findings"])
            checks.append(_check("catches_own_fixture", "pass" if hit else "fail",
                                 "semgrep flags the fixture" if hit else "semgrep does not flag the fixture"))
    else:
        try:
            hit = bool(br.evaluate([rule], json.loads(base64.b64decode((d / "fixture.b64").read_text()))))
        except ValueError:
            hit = False
        checks.append(_check("catches_own_fixture", "pass" if hit else "fail",
                             "the evaluator flags the fixture" if hit else "the evaluator does not flag the fixture"))

    # per item: the draft's findings on it
    scanned = []
    for group, name, path in items:
        if kind == "semgrep":
            try:
                if stage is None:
                    r = _semgrep(path, d / "rule.yaml", image, scan_fn)
                else:
                    with stage(path) as vol:
                        r = _semgrep(path, d / "rule.yaml", image, functools.partial(scan_fn, volume=vol))
            except (ToolTimeout, ToolError) as exc:
                r = {"status": "not_evaluated", "reason": f"could not stage: {exc}"}
            if r["status"] == "evaluated":
                engine.setdefault("semgrep", r["semgrep"])
                new = [dict(f, rule_id=f["rule_id"]) for f in r["findings"]]
            else:
                new = None
        else:
            b = behaviour_fn(group, name, path)
            r = {"status": "evaluated"} if b is not None else \
                {"status": "not_evaluated", "reason": "no saved behaviour.json for these exact files"}
            new = None if b is None else [
                {"engine": "behaviour-rules", "engine_version": "draft", "rule_id": h["rule_id"],
                 "file": "behaviour.json", "line": None, "severity": h["severity"],
                 "message": rule.get("message", rule["technique"]), "taxonomy": []}
                for h in br.evaluate([rule], b)]
        scanned.append({"group": group, "name": name, "status": r["status"], "reason": r.get("reason"),
                        "findings": new})

    def of(group):
        return [s for s in scanned if s["group"] == group]

    # 2. benign
    benign = of("benign")
    flagged = [s["name"] for s in benign if s["findings"]]
    unk = [_why(s) for s in benign if s["status"] != "evaluated"]
    if flagged:
        checks.append(_check("no_benign_flags", "fail", "flags: " + ", ".join(flagged)))
    elif unk or not benign:
        checks.append(_check("no_benign_flags", "not_evaluated",
                             "not evaluated: " + (", ".join(unk) if unk else "no benign fixtures found")))
    else:
        checks.append(_check("no_benign_flags", "pass", f"0 findings on {len(benign)} benign fixtures"))

    # 3 and 4 need the final gate before/after
    def gates(group):
        out = []
        for s in of(group):
            if s["status"] != "evaluated":
                out.append({"name": s["name"], "status": "not_evaluated", "reason": s["reason"], "findings": []})
                continue
            g = gate_fn(group, s["name"], dict((n, p) for gr, n, p in items if gr == group)[s["name"]],
                        s["findings"])
            out.append({"name": s["name"], "findings": s["findings"], **g})
        return out

    tg = gates("target")
    new_findings = [_row(f, "target", t["name"]) for t in tg for f in t["findings"]]
    worse = [t["name"] for t in tg if t["status"] == "evaluated" and t["after"] == "Blocked" and t["before"] != "Blocked"]
    unk = [_why(t) for t in tg if t["status"] != "evaluated"]
    if worse:
        status, detail = "fail", "newly Blocked: " + ", ".join(worse)
    elif unk or not tg:
        status, detail = "not_evaluated", "not evaluated: " + (", ".join(unk) if unk else "no targets found")
    else:
        status, detail = "pass", f"no gate changed on {len(tg)} targets; {len(new_findings)} new finding(s)"
    checks.append(_check("no_new_blocked_on_targets", status, detail, new_findings=new_findings))

    mg = gates("malicious")
    lost = [m["name"] for m in mg if m["status"] == "evaluated" and (m["before"] != "Blocked" or m["after"] != "Blocked")]
    unk = [_why(m) for m in mg if m["status"] != "evaluated"]
    if lost:
        status, detail = "fail", "not Blocked: " + ", ".join(lost)
    elif unk or not mg:
        status, detail = "not_evaluated", "not evaluated: " + (", ".join(unk) if unk else "no malicious fixtures present")
    else:
        status, detail = "pass", f"all {len(mg)} malicious fixtures are Blocked"
    checks.append(_check("malicious_stay_blocked", status, detail))

    checks.append(_source_check(meta))

    # 6
    if kind == "semgrep":
        v = engine.get("semgrep")
        if v and v != "unknown":
            checks.append(_check("real_semgrep", "pass", f"semgrep {v} in {image} ({engine['image_id']}), --network none"))
        else:
            checks.append(_check("real_semgrep", "not_evaluated", "the semgrep version was not confirmed"))
    else:
        checks.append(_check("real_semgrep", "pass", "not applicable: behaviour rules run on behaviour.json, not semgrep"))

    order = list(CHECK_TITLES)
    checks.sort(key=lambda c: order.index(c["id"]))
    return {"rule_id": meta["rule_id"], "type": kind, "technique": meta.get("technique", ""),
            "draft_sha256": draft_sha256(d), "validated_at": now(),
            "passed": all(c["status"] == "pass" for c in checks), "checks": checks, "engine": engine,
            "source": meta.get("source"), "licence": meta.get("licence"),
            "items": [{"group": s["group"], "name": s["name"], "status": s["status"],
                       "findings": len(s["findings"] or [])} for s in scanned]}


# ---- report ------------------------------------------------------------------------------------------------

def render_markdown(r: dict) -> str:
    mark = {"pass": "pass", "fail": "FAIL", "not_evaluated": "NOT EVALUATED"}
    src = r.get("source") or {}
    lines = [f"# Validation: {r['rule_id']}", "",
             f"**Result:** {'all checks passed' if r['passed'] else 'NOT PASSED'} "
             f"(validated {r['validated_at']}, draft hash `{r['draft_sha256'][:16]}`)",
             f"**Type:** {r['type']}  **Technique:** {r['technique']}",
             f"**Source:** {src.get('source', '?')} / {src.get('id', '?')} - {src.get('title', '?')} <{src.get('url', '?')}>",
             f"**Licence:** {r.get('licence') or 'not recorded'}",
             f"**Engine:** semgrep {r['engine'].get('semgrep', 'n/a')}, image `{r['engine'].get('image')}` "
             f"(`{r['engine'].get('image_id')}`), run with --network none", "",
             "| Check | Result | Detail |", "|---|---|---|"]
    for c in r["checks"]:
        lines.append(f"| {c['title']} | {mark[c['status']]} | {c['detail']} |")
    nf = next((c.get("new_findings") for c in r["checks"] if c["id"] == "no_new_blocked_on_targets"), [])
    lines += ["", f"**New findings on the real targets:** {len(nf)}"]
    lines += [f"- {f['name']}: {f['rule_id']} at {f['file']}:{f['line']} ({f['severity']})" for f in nf[:30]]
    lines += ["", "A passing draft is still inert until you run `python -m intel.approve-rule "
              f"{r['rule_id']}`; editing it afterwards voids this report."]
    return "\n".join(lines) + "\n"


def write_report(draft_dir, report: dict) -> None:
    d = Path(draft_dir)
    (d / "validation.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    (d / "validation.md").write_text(render_markdown(report), encoding="utf-8", newline="\n")


# ---- IOC lists -----------------------------------------------------------------------------------------------

def validate_ioc_entries(entries, *, allowlist, used_hosts) -> dict:
    """Every entry must survive the candidate validation (not allowlisted, not a host our targets,
    manifests or sandbox runs use, not reserved) and carry its source post(s)."""
    from .validate import validate
    cands = [{"value": e["value"], "kind": e["kind"], "sources": e.get("sources", [])} for e in entries]
    kept, dropped = validate(cands, allowlist, used_hosts)
    problems = [{"value": x["value"], "reason": x["reason"], "detail": x["detail"]} for x in dropped]
    problems += [{"value": k["value"], "reason": "no_source", "detail": "no source post recorded"}
                 for k in kept if not k["sources"]]
    return {"passed": not problems, "checked": len(cands), "problems": problems}
