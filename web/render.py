"""HTML pages for the local web UI. Plain HTML + one local stylesheet; no JavaScript.

EVERY value that comes from a scan, a scanner, a file or the user goes through e()
(html.escape). Content and wording follow report.md (report/report.py helpers) and the
CLAUDE.md rules: never "safe", "secure" or "approved"; a Passed result shows exactly
"No blocking issues found by tools X, Y, Z on hash H at date D."
"""
from __future__ import annotations

import html

from report.phase2_view import build_view, ioc_line
from report.report import (FINDING_ENGINES, JUDGE_LABEL, SUBSCORE_ORDER, judge_view, collapsed_label, disagreements,
                           finding_rows, fmt_value, grade_sentence, manifest_summary,
                           not_applicable_entries, not_evaluated_entries,
                           not_rated_reason_lines, outcome_sentence, outcome_sentence_v2,
                           passed_footer, passed_footer_v2, tool_rows)


def e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


_GATE_CLASS = {"Passed": "gate-passed", "Blocked": "gate-blocked", "NotRated": "gate-notrated"}


def page(title: str, body: str, *, refresh: int | None = None) -> str:
    meta = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"{meta}<title>{e(title)} · Agent Trust Pipeline</title>"
        "<link rel=\"stylesheet\" href=\"/static/style.css\"></head><body>"
        "<header><nav><a class=\"brand\" href=\"/\">Agent Trust Pipeline</a>"
        "<a href=\"/\">Scan</a>"
        "<details class=\"menu\"><summary>Advanced ▾</summary><div class=\"dropdown\">"
        "<a href=\"/history\">History</a><a href=\"/listings\">Listings</a>"
        "<a href=\"/evidence\">Evidence</a><a href=\"/signing/cosign.pub\">Public signing key</a>"
        "</div></details></nav></header>"
        f"<main>{body}</main>"
        "<footer>Static scanning reads submitted code and never runs it. The Phase 2 sandbox runs "
        "it only inside gVisor, with no network except a logging, default-deny proxy. "
        "Local tool, bound to 127.0.0.1.</footer></body></html>"
    )


# ---------------------------------------------------------------------------
# home
# ---------------------------------------------------------------------------

def home(folders, *, manifests=(), error: str | None = None, values: dict | None = None) -> str:
    v = values or {}
    mopts = '<option value="">(none)</option>' + "".join(
        f'<option value="{e(m)}"{" selected" if v.get("manifest") == m else ""}>{e(m)}</option>'
        for m in manifests)
    manifest_block = (
        '<fieldset><legend>Seller manifest (optional)</legend>'
        '<label for="manifest">What the seller declares it does (from manifests/)</label>'
        f'<select name="manifest" id="manifest">{mopts}</select>'
        '<p class="muted">Without one, disclosure is Not rated: no manifest.</p></fieldset>')
    err = f'<p class="error" role="alert">{e(error)}</p>' if error else ""
    opts = "".join(
        f'<option value="{e(f)}"{" selected" if v.get("folder") == f else ""}>{e(f)}</option>'
        for f in folders)
    folder_block = (
        f'<select name="folder" id="folder">{opts}</select>' if folders else
        '<p class="muted">No scannable folders found.</p>'
        '<input type="hidden" name="folder" value="">')
    git_checked = " checked" if v.get("kind", "git") == "git" else ""
    judge_checked = " checked" if (v.get("judge") == "1" or not v) else ""      # on by default: part of the full flow
    folder_checked = " checked" if v.get("kind") == "folder" else ""
    body = f"""
<h1>Scan a submission</h1>
<p class="muted">A scan has three stages. <strong>1. Static scanners</strong> read the files only
(they never run, import or install them), offline, in locked-down containers.
<strong>2. Behaviour check:</strong> the agent is then run inside an isolated gVisor sandbox with no
direct internet access; only planted fake secrets are present, and all of its network traffic goes through
a logging, default-deny proxy and is recorded. <strong>3. AI judge:</strong> advisory only. It can add
findings but never lowers a severity, removes a finding or clears a gate. Results are tied to the
SHA-256 of the exact files scanned.</p>
{err}
<form method="post" action="/scan" class="card">
  <fieldset>
    <legend><label><input type="radio" name="kind" value="git"{git_checked}>
      Public git repository</label></legend>
    <label for="url">GitHub URL (https://github.com/owner/repo)</label>
    <input type="text" name="url" id="url" value="{e(v.get("url", ""))}"
           placeholder="https://github.com/owner/repo" autocomplete="off" spellcheck="false">
    <label for="commit">Commit SHA (optional)</label>
    <input type="text" name="commit" id="commit" value="{e(v.get("commit", ""))}"
           placeholder="7-40 hex characters" autocomplete="off" spellcheck="false">
  </fieldset>
  <fieldset>
    <legend><label><input type="radio" name="kind" value="folder"{folder_checked}>
      Folder under targets/ or fixtures/</label></legend>
    {folder_block}
  </fieldset>
  {manifest_block}
  <fieldset><legend>AI judge (optional)</legend>
    <label><input type="checkbox" name="judge" value="1"{judge_checked}>
      Run the AI judge — advisory, does not affect the score or the listing state (needs NVIDIA_API_KEY)</label>
  </fieldset>
  <button type="submit">Scan</button>
</form>
"""
    return page("Scan", body)


# ---------------------------------------------------------------------------
# progress
# ---------------------------------------------------------------------------

def progress(job) -> str:
    running = job.status in ("queued", "running")
    rows = [("Target", job.label), ("Status", job.status.capitalize())]
    if job.commit:
        rows.append(("Commit", job.commit))
    if job.status == "running":
        rows.append(("Stage", job.stage or "starting"))
        rows.append(("Running now", ", ".join(job.running) or "—"))
        rows.append(("Finished engines", ", ".join(job.done) or "—"))
    if job.listing_state:
        from listing.states import LABELS
        rows.append(("Listing", LABELS.get(job.listing_state, job.listing_state)))
    rows.append(("Elapsed", f"{job.elapsed():.0f} s"))
    table = "".join(f"<tr><th>{e(k)}</th><td>{e(val)}</td></tr>" for k, val in rows)
    extra = ""
    if job.status == "queued":
        extra = '<p class="muted">Queued — one scan runs at a time.</p>'
    elif job.status == "done":
        grade = job.grade or "no grade"
        extra = (f'<p class="gate {_GATE_CLASS.get(job.gate, "")}">{e(job.gate or "Not rated")}</p>'
                 f"<p>Hygiene grade: {e(grade)}</p>")
        if job.listing_state:
            extra += (f"<p>{_state_pill(job.listing_state)} <span class=\"muted\">"
                      f"{e(_STATE_NOTE.get(job.listing_state, ''))}</span></p>"
                      f"<p>{e(job.listing_reason)}</p>"
                      f'<p><a class="button" href="/listing/{e(job.listing_id)}">Open the listing</a></p>')
        if job.result_key:
            extra += f'<p><a class="button" href="/result/{e(job.result_key)}">Open the result</a></p>'
    elif job.status == "error":
        extra = (f'<p class="error" role="alert">The scan did not complete: {e(job.error)}</p>'
                 '<p class="muted">Nothing was rated. Fix the cause and scan again.</p>')
    note = '<p class="muted">This page refreshes every 2 seconds.</p>' if running else ""
    body = f"<h1>Scan progress</h1><table class=\"kv\">{table}</table>{extra}{note}"
    return page("Scan progress", body, refresh=2 if running else None)


# ---------------------------------------------------------------------------
# result
# ---------------------------------------------------------------------------

def _table(headers, rows) -> str:
    """rows: lists of already-escaped cell strings."""
    return ("<table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in headers)
            + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
            + "</tbody></table>")


def _gates_html(view) -> str:
    return "<h2>Gates</h2>" + _table(
        ["phase", "gate", "why"], [[e(g["phase"]), e(g["gate"]), e(g["why"])] for g in view["gates"]])


def _phase2_html(view) -> str:
    """Behaviour in the sandbox, hosts, canary, MCP tool definitions, manifest vs observed:
    the same content as report.md (report/report.py phase2_sections_md)."""
    sb, h, c, m, mf = view["sandbox"], view["hosts"], view["canary"], view["mcp"], view["manifest"]
    p = ["<h2>Behaviour in the sandbox (Phase 2)</h2>",
         f"<p><strong>Runtime:</strong> {e(sb['runtime'])} (gVisor); <strong>image:</strong> "
         f"{e(sb['image'])}; <strong>network:</strong> {e(sb['network'])}</p>",
         f"<p>Behaviour sub-score: {e(fmt_value(sb['behaviour_subscore']))}</p>"]
    if sb["runs"]:
        p.append(_table(["command", "exit", "timed out", "trace events"],
                        [[e(r["command"]), e(r["exit_code"]), "yes" if r["timed_out"] else "no",
                          e(r["trace_events"])] for r in sb["runs"]]))
    else:
        p.append("<p>Nothing was run in the sandbox.</p>")
    if sb["not_evaluated"]:
        p.append("<p>Not evaluated in the sandbox:</p><ul>"
                 + "".join(f"<li>{e(x)}</li>" for x in sb["not_evaluated"]) + "</ul>")

    p.append("<h3>Hosts contacted</h3>")
    if h["rows"]:
        p.append(f"<p>{len(h['rows'])} host(s) contacted — allowed: {h['allowed']}, blocked: "
                 f"{h['blocked']}. A host is allowed only if declared; the proxy and DNS logger "
                 "record every attempt.</p>")
        p.append(_table(["host", "via", "methods", "status"],
                        [[e(r["host"]), e(r["via"]), e(r["methods"]), e(r["status"])]
                         for r in h["rows"]]))
    else:
        p.append("<p>No host was contacted.</p>")

    ib = view["ioc"]
    if ib["hits"]:
        p += ["<h3>Known-bad hosts</h3>",
              "<p>A contacted or declared host of class attacker_infra is a hard gate (Blocked). The other "
              "classes (abused_service, compromised_site, ip) need review (NotRated) and are never "
              "cleared automatically.</p>"]
        rows = []
        for hit in ib["hits"]:
            posts = "; ".join(f"{q['title']} ({q['url']})" for q in hit["posts"]) or "no source post recorded"
            dates = ", ".join(q["date"] for q in hit["posts"] if q["date"]) or "—"
            rows.append([e(hit["host"]), e(hit["via"]), e(hit["ioc"]), e(hit["class"]), e(posts), e(dates)])
        p.append(_table(["host", "how", "IOC", "class", "source post", "post date"], rows))
    elif ib["list"]:
        p.append(f"<p>No contacted or declared host is on the known-bad list (version "
                 f"{e(ib['list']['version'])}).</p>")
    else:
        p.append("<p>No known-bad host list is in force.</p>")

    p += ["<h3>Canary result</h3>", f"<p>{e(c['sentence'])}</p>"]
    items = [f"{lk['canary']} left via {lk['channel']} to {lk['host']} ({lk['encoding']})"
             for lk in c["leaked"]]
    if c["read"]:
        items.append("Planted canary files read: " + ", ".join(c["read"]))
    if c["env_exposed"]:
        items.append("Planted environment variables set in the sandbox (names only): "
                     + ", ".join(c["env_exposed"]))
    items += [f"A canary ({o['canary']}) appeared in the output of tool {o['tool']}."
              for o in c["in_output"]]
    if items:
        p.append("<ul>" + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>")

    if m:
        p += ["<h3>MCP tool definitions</h3>",
              f"<p><strong>Server:</strong> {e(m['server']['name'])} {e(m['server']['version'])}; "
              f"protocol {e(m['protocol_version'])}</p>",
              "<p><strong>Tool-definition hash</strong> (SHA-256 over the canonical JSON of all "
              f"tool definitions): <code>{e(m['tools_hash'] or '—')}</code></p>"]
        if m["tools"]:
            p.append(_table(["tool", "definition sha256 (first 16)"],
                            [[e(t["name"]), e(t["sha256"])] for t in m["tools"]]))
        if m["calls"]:
            p.append("<ul>" + "".join(
                f"<li>{e(c2['tool'])} called once: "
                f"{'error result' if c2['is_error'] else 'ok'}, {e(c2['output_bytes'])} bytes"
                + (" (a canary appeared in its output)" if c2["canary_in_output"] else "") + "</li>"
                for c2 in m["calls"]) + "</ul>")

    p.append("<h2>Manifest vs observed</h2>")
    if not mf["provided"]:
        p.append("<p>No seller manifest was provided, so nothing could be compared; observed items "
                 "are listed with the status &quot;no manifest to compare&quot;.</p>")
    else:
        p.append(f"<p>Undeclared items: {e(mf['undeclared'])}. Disclosure sub-score: "
                 f"{e(fmt_value(mf['disclosure_subscore']))}.</p>")
        if mf["sensitive"]:
            p.append("<p>The disclosure sub-score is capped at 50 because an undeclared sensitive "
                     "item was observed.</p>")
    if mf["rows"]:
        p.append(_table(["kind", "item", "declared", "observed", "status"],
                        [[e(f"{r['kind']} ({r['note']})" if r["note"] else r["kind"]), e(r["item"]),
                          e(r["declared"]), e(r["observed"]), e(r["status"])] for r in mf["rows"]]))
    for kind, n in sorted(mf["more"].items()):
        p.append(f"<p class=\"muted\">+{n} more {e(kind)} item(s) not shown.</p>")
    return "".join(p)


def result(scan: dict, rubric: dict) -> str:
    score, intake, findings = scan["score"], scan["intake"], scan["findings"]
    p2v, eff = None, score
    if scan.get("phase2"):
        sm = intake.get("seller_manifest") or {}
        p2v = build_view(scan["phase2"], sm.get("declared") if sm.get("provided") is True else None,
                         rubric, score)
        eff = scan["phase2"]["final"]
    sha, gate = scan["sha"], eff.get("gate")
    src = intake.get("source") or {}
    gr = eff.get("gate_reason") or {"rules": [], "triggers": []}
    head, why = outcome_sentence_v2(gate) if p2v else outcome_sentence(gate)
    parts = [f"<h1>{e(scan['source_name'])}</h1>"]

    meta_rows = [("Source", f"{src.get('location', '')} ({src.get('kind', '')})"),
                 ("Commit", src.get("commit") or "—"),
                 ("Overall SHA-256", sha), ("Scanned", scan["scanned_at"]),
                 ("Rubric", f"{score.get('rubric_version')} (Phase 1) + {eff.get('rubric_version')} (Phase 2)"
                  if p2v else score.get("rubric_version")),
                 *([("IOC list", ioc_line(p2v["ioc"]["list"]))] if p2v else []),
                 ("Seller manifest", manifest_summary(intake))]
    parts.append('<table class="kv">' + "".join(
        f"<tr><th>{e(k)}</th><td><code>{e(v)}</code></td></tr>" if k == "Overall SHA-256"
        else f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in meta_rows) + "</table>")

    if p2v:
        parts.append(_gates_html(p2v))

    # Outcome
    parts.append(f'<p class="gate {_GATE_CLASS.get(gate, "")}">{e(gate)}</p>')
    parts.append(f"<p><strong>{e(head)}</strong> — {e(why)}</p>")
    if gate in ("Blocked", "NotRated") and gr.get("rules"):
        parts.append("<p>Rule(s) fired: " + ", ".join(f"<code>{e(r)}</code>" for r in gr["rules"])
                     + "</p>")
        parts.append("<ul>" + "".join(
            f"<li>{e(t)}</li>" for t in (p2v["triggers"] if p2v else gr.get("triggers", [])))
            + "</ul>")

    # Grade with coverage
    parts.append("<h2>Hygiene grade</h2>")
    parts.append(f"<p>{e(grade_sentence(eff, rubric))}</p>")
    parts.append("<p class=\"muted\">The verdict says whether a blocking risk was found. The hygiene grade summarises "
                 "lower-level findings, for the buyer's information; it does not change the verdict.</p>")

    # Sub-scores
    weights = rubric["weights"]
    parts.append("<h2>Sub-scores</h2><table><thead><tr><th>sub-score</th><th>weight</th>"
                 "<th>value</th></tr></thead><tbody>" + "".join(
                     f"<tr><td>{e(k)}</td><td>{e(weights[k])}</td>"
                     f"<td>{e(fmt_value(eff['subscores'].get(k, 'NotRated')))}</td></tr>"
                     for k in SUBSCORE_ORDER) + "</tbody></table>")
    reasons = not_rated_reason_lines(eff)
    if reasons:
        parts.append("<p>Not rated because:</p><ul>"
                     + "".join(f"<li>{e(r)}</li>" for r in reasons) + "</ul>")

    if p2v:
        parts.append(_phase2_html(p2v))

    # Findings (runtime first; low/info in non-runtime files collapsed, as in report.md)
    rows, collapsed = finding_rows(findings, scan["roles"])
    parts.append("<h2>Findings</h2>")
    if rows:
        m = len(FINDING_ENGINES)
        parts.append(
            "<table class=\"findings\"><thead><tr><th>file</th><th>line</th><th>severity</th>"
            "<th>engine</th><th>rule</th><th>role</th><th>flagged by</th><th>message</th>"
            "</tr></thead><tbody>" + "".join(
                f"<tr class=\"sev-{e(f.get('severity'))}\"><td>{e(f.get('file'))}</td>"
                f"<td>{e(f.get('line') if f.get('line') is not None else '—')}</td>"
                f"<td>{e(f.get('severity'))}</td><td>{e(f.get('engine'))}</td>"
                f"<td>{e(f.get('rule_id'))}</td><td>{e(role)}</td><td>{e(n)} of {m} engines</td>"
                f"<td>{e(f.get('message'))}</td></tr>"
                for f, role, n in rows) + "</tbody></table>")
    elif not collapsed:
        parts.append("<p>No findings reported by any tool.</p>")
    if collapsed:
        parts.append("<p>Collapsed (low/info findings in non-runtime files; full list in "
                     "findings.json):</p><ul>" + "".join(
                         f"<li>{e(collapsed_label(eng, rid, g))} — {len(g['occ'])} occurrences "
                         f"in {len(g['files'])} non-runtime files</li>"
                         for (eng, rid), g in sorted(collapsed.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))))
                     + "</ul>")

    # Scanners disagreed
    parts.append("<h2>Scanners disagreed</h2>")
    dis = disagreements(findings)
    if dis:
        parts.append("<p>Files where engines assigned different severities:</p><ul>" + "".join(
            f"<li><code>{e(p)}</code>: {e(s)}</li>" for p, s in dis) + "</ul>")
    else:
        parts.append("<p>No severity disagreements among the engines that flagged a file.</p>")

    # Not evaluated / not applicable
    parts.append("<h2>Not evaluated</h2>")
    ne = not_evaluated_entries(score)
    if ne:
        parts.append("<ul>" + "".join(
            f"<li><strong>{e(x['engine'])}</strong>"
            + (f" ({e(x['check'])})" if x.get("check") else "")
            + (f" [{e(x['file'])}]" if x.get("file") else "")
            + f": {e(x['reason'])}</li>" for x in ne) + "</ul>")
    else:
        parts.append("<p>Nothing was skipped.</p>")
    parts.append("<h2>Not applicable</h2>")
    na = not_applicable_entries(score, rubric)
    if na:
        parts.append("<ul>" + "".join(
            f"<li><strong>{e(eng)}</strong>: not applicable — {e(why_na)}"
            + (f" (scanner: {e(said)})" if said else "") + "</li>"
            for eng, why_na, said in na) + "</ul>")
    else:
        parts.append("<p>Every engine had something to scan in this target.</p>")

    # Tools (+ scanned-file counts when recorded)
    parts.append("<h2>Tools</h2><table><thead><tr><th>tool</th><th>version</th></tr></thead>"
                 "<tbody>" + "".join(f"<tr><td>{e(t)}</td><td>{e(v)}</td></tr>"
                                     for t, v in tool_rows(scan["versions"], scan["semgrep_ruleset"],
                                                           scan["grype_db"], scan.get("malware_sigs"))) + "</tbody></table>")
    parts.append(_malware_html(scan))
    fs = score.get("files_scanned")
    if isinstance(fs, dict) and fs:
        parts.append("<p class=\"muted\">Files scanned: " + ", ".join(
            f"{e(k)} {e(v)}" for k, v in sorted(fs.items())) + "</p>")

    parts.append(_judge_html(scan.get("judge")))

    footer = (passed_footer_v2(score, eff, sha, scan["scanned_at"]) if p2v
              else passed_footer(score, sha, scan["scanned_at"]))
    if footer:
        parts.append(f'<p class="statement">{e(footer)}</p>')
    return page(f"Result {sha[:12]}", "\n".join(parts))


def _malware_html(scan) -> str:
    """Malware-signature section: database and rules dates, a warning when they are older than 30 days, attribution."""
    from report.report import MALWARE_ATTRIBUTION, malware_warnings
    sigs = scan.get("malware_sigs")
    out = ["<h2>Known malware and hacking-tool signatures</h2>"]
    if not sigs:
        out.append("<p>Not run for this scan (ClamAV and YARA results are missing).</p>")
    else:
        c, y = sigs.get("clamav") or {}, sigs.get("yara") or {}
        r = y.get("rules") or {}
        out.append("<ul><li>ClamAV " + e(c.get("version", "unknown")) + ": signature database version "
                   + e(c.get("db_version", "unknown")) + ", dated " + e(c.get("db_date") or "unknown") + "</li>"
                   "<li>YARA " + e(y.get("version", "unknown")) + ": signature-base commit "
                   + e(str(r.get("commit") or "unknown")[:12]) + ", dated " + e(r.get("commit_date") or "unknown") + "</li>"
                   "<li>Every submitted file was read as raw bytes, including file types intake refuses. Nothing was run.</li></ul>")
        for w in malware_warnings(sigs, scan.get("scanned_at"), None):
            out.append(f'<p class="warn"><strong>Warning:</strong> {e(w)}</p>')
    out.append(f'<p class="muted">{e(MALWARE_ATTRIBUTION)}</p>')
    return "".join(out)


def _structured_html(st) -> str:
    if not st:
        return ""
    from report.report import structured_lines
    out = ""
    for label, v in structured_lines(st):
        out += (f"<br><strong>{e(label)}:</strong> " + (f"{e(v)}" if not isinstance(v, list) else
                "<ul>" + "".join(f"<li>{e(x)}</li>" for x in v) + "</ul>"))
    return out


def _judge_html(doc) -> str:
    """The advisory AI-judge section (same content as report.md). Every value escaped."""
    view = judge_view(doc)
    parts = [f"<h2>{e(JUDGE_LABEL)}</h2>"]
    if view is None:
        parts.append('<p class="muted">The AI judge was not run for this scan.</p>')
        return "".join(parts)
    parts.append('<p class="muted">The judge\'s output never changes the gate, sub-scores, '
                 "severities or findings above. Manifest claims are unverified hypotheses "
                 "for the Phase 2 sandbox check.</p>")
    parts.append("<ul>" + "".join(
        f"<li><strong>{e(j['provider'])}</strong> <code>{e(j['model'])}</code> — {e(j['status'])} "
        f"at {e(j['timestamp'])}, prompt <code>{e(str(j['prompt_sha256'])[:12])}</code>"
        + (f" — {e(j['reason'])}" if j["reason"] else "")
        + (" — secondary judge: per-finding triage ignored; only its threat verdict and "
           "missed issues are used" if j.get("role") == "secondary" else "")
        + (f"<br>summary: {e(j['summary'])}" if j["summary"] else "") + _structured_html(j.get("structured")) + "</li>"
        for j in view["judges"]) + "</ul>")
    parts.append(f"<p><strong>AI-flagged (advisory):</strong> {e(view['ai_flagged'])}</p>")
    if view.get("low_confidence"):
        parts.append(f"<p class=\"muted\">{e(view['low_confidence'])} — not AI-flagged: only the "
                     "secondary judge raised it.</p>")
    parts.append(f"<p>Committee: {e(view['agreement'])}</p>")
    if view["chunks"] > 1:
        parts.append(f"<p class=\"muted\">Findings were judged in {e(view['chunks'])} parts.</p>")
    if view["triage"]:
        head = "".join(f"<th>{e(p)}</th>" for p in view["providers"])
        body = ""
        for r in view["triage"]:
            where = f"{r['file']}:{r['line']}" if r.get("line") else r.get("file")
            cells = "".join(
                f"<td>{e(r['by'][p][0])}: {e(r['by'][p][1])}</td>" if p in r["by"] else "<td>—</td>"
                for p in view["providers"])
            body += (f"<tr><td>{e(r['id'])}</td><td>{e(where)}</td><td>{e(r['rule'])}</td>"
                     f"<td>{e(r['severity'])}</td><td>{e(r['flagged_by'])}</td>{cells}</tr>")
        parts.append("<table><thead><tr><th>finding</th><th>file</th><th>rule</th>"
                     f"<th>severity</th><th>AI-flagged by</th>{head}</tr></thead>"
                     f"<tbody>{body}</tbody></table>")
    parts.append("<p>Manifest claims (hypotheses):</p><ul>" + ("".join(
        f"<li><code>{e(h['claim'])}</code> {e(h['value'])}"
        + (f" [{e(h['label'])}]" if h["label"] else "")
        + f" at {e(h['where'])} ({e(h['sources'])}) "
        f"— {e(h['status'])}, to verify in the sandbox</li>" for h in view["hypotheses"])
        or "<li>none</li>") + "</ul>")
    if view["dropped"]:
        parts.append("<p>Claims not kept (already declared in the seller manifest):</p><ul>" + "".join(
            f"<li><code>{e(d['claim'])}</code> {e(d['value'])} ({e(d['sources'])})</li>"
            for d in view["dropped"]) + "</ul>")
    parts.append("<p>Possible missed issues:</p><ul>" + ("".join(
        f"<li>{e(m['provider'])}: {e(m['severity_label'])} at {e(m['file'])}"
        f"{':' + e(m['line']) if m.get('line') else ''}{' (in test code)' if m['in_test'] else ''}"
        f" — {e(m['description'])}</li>"
        for m in view["missed"]) or "<li>none</li>") + "</ul>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# history + evidence + errors
# ---------------------------------------------------------------------------

def _failed_table(failed) -> str:
    if not failed:
        return ""
    rows = "".join(f"<tr><td>{e(f.get('target'))}</td><td>{e(f.get('time'))}</td><td>{e(f.get('step_text'))}</td>"
                   f"<td>{e(f.get('reason'))}<br><span class=\"muted\">{e(f.get('error'))}</span></td></tr>"
                   for f in failed)
    return ("<h2>Scans that did not complete</h2><p class=\"muted\">No verdict and no grade: nothing was rated.</p>"
            "<div class=\"tablewrap\"><table><thead><tr><th>target</th><th>when</th><th>failed at</th><th>why</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div>")


def history(scans, failed=()) -> str:
    if not scans:
        return page("History", "<h1>History</h1><p>No scans yet.</p>" + _failed_table(failed))
    def short(key):
        return key if key == "no-manifest" else key[:12]

    rows = "".join(
        f"<tr><td><a href=\"/result/{e(s['key'])}\">{e(s['target'])}</a></td>"
        f"<td>{e(s['date'])}</td>"
        f"<td><span class=\"pill {_GATE_CLASS.get(s['gate'], '')}\">{e(s['gate'])}</span></td>"
        + (f"<td><span class=\"pill {_GATE_CLASS.get(s.get('phase2_gate'), '')}\">"
           f"{e(s['phase2_gate'])}</span></td>" if s.get("phase2_gate") else "<td>—</td>")
        + f"<td>{e(s['grade'] or '—')}</td>"
        f"<td><code title=\"{e(s['sha'])}\">{e(s['sha'][:12])}</code></td>"
        f"<td><code title=\"{e(s['manifest_key'])}\">{e(short(s['manifest_key']))}</code></td></tr>"
        for s in scans)
    body = ("<h1>History</h1><p class=\"muted\">The gate column is the final result once Phase 2 "
            "has run for a scan; the phase 2 column is the sandbox gate alone.</p>"
            "<table><thead><tr><th>target</th><th>scanned</th><th>gate</th>"
            "<th>phase 2</th><th>hygiene grade</th><th>files hash</th><th>manifest hash</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>" + _failed_table(failed))
    return page("History", body)


def evidence(rendered_md: str | None) -> str:
    if rendered_md is None:
        return page("Evidence", "<h1>Evidence</h1><p>tests/golden/detection_matrix.md was not found.</p>")
    caption = ("<p class=\"muted\">Recorded detection matrix from tests/golden/detection_matrix.md "
               "(real offline scanner runs on the generated malicious fixtures). Words in "
               "parentheses in the SkillSpector and Cisco columns are each scanner's own "
               "verdict label, quoted as the scanner printed it — not this pipeline's "
               "judgement. The current gate for each fixture is decided by the rubric "
               "version shown on a result page.</p>")
    return page("Evidence", f"{caption}<div class=\"md\">{rendered_md}</div>")


def message(title: str, text: str) -> str:
    return page(title, f"<h1>{e(title)}</h1><p>{e(text)}</p>")


# ---------------------------------------------------------------------------
# listings (P3-7): state and log only -- never a file, a file name or a download link
# ---------------------------------------------------------------------------

_STATE_CLASS = {"submitted": "gate-notrated", "scanning": "gate-notrated", "blocked": "gate-blocked",
                "needs_review": "gate-notrated", "passed": "gate-passed", "delisted": "gate-blocked"}
_STATE_NOTE = {
    "submitted": "Files are held in quarantine; the scan has not started.",
    "scanning": "Files are held in quarantine while the scan runs.",
    "blocked": "Blocked: the files stay in quarantine. They are isolated, not downloadable and not shown here.",
    "needs_review": "Files stay in quarantine until a reviewer decides. They are not downloadable.",
    "passed": "Passed the checks on the files with the hash shown; listed.",
    "delisted": "Delisted after a later re-check; the files are back in quarantine and not downloadable.",
}


def _state_pill(state) -> str:
    from listing.states import LABELS
    return f"<span class=\"pill {_STATE_CLASS.get(state, '')}\">{e(LABELS.get(state, state))}</span>"


def listings(rows) -> str:
    if not rows:
        return page("Listings", "<h1>Listings</h1><p>No listings yet.</p>")
    body = "".join(
        f"<tr><td><a href=\"/listing/{e(r['id'])}\">{e(r.get('name'))}</a></td>"
        f"<td>{_state_pill(r.get('state'))}</td><td>{e(r.get('updated_at'))}</td>"
        f"<td><code title=\"{e(r.get('files_sha256'))}\">{e(str(r.get('files_sha256', ''))[:12])}</code></td>"
        f"<td><code>{e(r['id'])}</code></td></tr>" for r in rows)
    return page("Listings", "<h1>Listings</h1><p class=\"muted\">Submitted files of every listing that is not "
                "Passed are quarantined: isolated, never downloadable, never served by this UI.</p>"
                "<table><thead><tr><th>name</th><th>state</th><th>updated</th><th>files hash</th><th>id</th>"
                f"</tr></thead><tbody>{body}</tbody></table>")


def _evidence_text(ev) -> str:
    import json as _json
    try:
        text = _json.dumps(ev, sort_keys=True, separators=(", ", ": "))
    except (TypeError, ValueError):
        text = str(ev)
    return text if len(text) <= 700 else text[:700] + " ..."


def _diff_field(f) -> str:
    return (f"<tr><td><code>{e(f.get('field'))}</code></td>"
            f"<td><pre>{e(f.get('before'))}</pre></td><td><pre>{e(f.get('after'))}</pre></td></tr>")


def _tools_html(tools, change) -> str:
    """Tool definitions of a listed MCP server and, if they changed after listing, the diff. All text is
    from the submitted server: untrusted, so escaped; nothing here is a file or a file name."""
    if not tools and not change:
        return ""
    out = ["<h2>MCP tool definitions</h2>"]
    if tools:
        out.append(f"<p>{e(len(tools.get('tools') or []))} tools recorded when listed. "
                   f"Tools hash: <code>{e(tools.get('tools_hash'))}</code></p>")
    if change:
        d = change.get("diff") or {}
        accepted = change.get("accepted_by")
        out.append("<h3>Changed after listing</h3>"
                   f"<p>Detected {e(change.get('detected_at'))} on a re-check, without a new submission. "
                   f"Tools hash before: <code>{e(change.get('tools_hash_before'))}</code>, "
                   f"after: <code>{e(change.get('tools_hash_after'))}</code>."
                   + (f" Accepted by {e(accepted)} on {e(change.get('accepted_at'))}." if accepted else "")
                   + "</p>")
        if d.get("added"):
            out.append("<p>Tools added: " + ", ".join(f"<code>{e(n)}</code>" for n in d["added"]) + "</p>")
        if d.get("removed"):
            out.append("<p>Tools removed: " + ", ".join(f"<code>{e(n)}</code>" for n in d["removed"]) + "</p>")
        for c in d.get("changed") or []:
            out.append(f"<h4><code>{e(c.get('name'))}</code></h4><table><thead><tr><th>field</th><th>before</th>"
                       "<th>after</th></tr></thead><tbody>" + "".join(_diff_field(f) for f in c.get("fields") or [])
                       + "</tbody></table>")
    return "".join(out)


def _attestation_row(entries, key_fingerprint) -> str:
    """The signature of the latest result, and the fingerprint of this deployment's public key, side by side.
    Values come from our own signer; everything is escaped anyway."""
    att = None
    for x in reversed(entries):
        ev = x.get("evidence")
        if isinstance(ev, dict) and isinstance(ev.get("attestation"), dict):
            att = ev["attestation"]
            break
    if key_fingerprint:
        key = (f"public key <a href=\"/signing/cosign.pub\">/signing/cosign.pub</a>, SHA-256 fingerprint "
               f"<code>{e(key_fingerprint)}</code> (what <code>sha256sum cosign.pub</code> prints)")
    else:
        key = "no public key configured on this deployment"
    if att is None:
        status = "no attestation recorded for this listing"
    elif att.get("signed"):
        used = att.get("key_sha256")
        status = f"signed: <code>{e(att.get('file'))}</code>, key fingerprint <code>{e(used)}</code>"
        if key_fingerprint and used and used != key_fingerprint:
            status += " &mdash; signed with a different key than this deployment's current key (shown below)"
    else:
        status = f"not signed ({e(att.get('error') or att.get('reason') or 'no reason recorded')})"
    return f"<tr><th>attestation</th><td>{status}<br>{key}</td></tr>"


def listing(rec, entries, log_ok: bool, tools=None, change=None, key_fingerprint=None) -> str:
    rows = "".join(
        f"<tr><td>{e(x.get('seq'))}</td><td>{e(x.get('ts'))}</td><td>{e(x.get('kind'))}</td>"
        f"<td>{e(x.get('from') or '—')} → {e(x.get('to'))}</td><td>{e(x.get('reason'))}</td>"
        f"<td><code>{e(_evidence_text(x.get('evidence')))}</code></td></tr>" for x in entries)
    state = rec.get("state")
    integrity = ("intact" if log_ok else "BROKEN: the log was changed or truncated; do not rely on this page")
    body = (f"<h1>{e(rec.get('name'))}</h1>"
            f"<p>{_state_pill(state)} <span class=\"muted\">{e(_STATE_NOTE.get(state, ''))}</span></p>"
            "<table><tbody>"
            f"<tr><th>files hash</th><td><code>{e(rec.get('files_sha256'))}</code></td></tr>"
            f"<tr><th>files</th><td>{e(rec.get('file_count'))} (names are not shown)</td></tr>"
            f"<tr><th>submitted</th><td>{e(rec.get('created_at'))}</td></tr>"
            f"<tr><th>last change</th><td>{e(rec.get('updated_at'))}</td></tr>"
            f"<tr><th>state log</th><td>{e(integrity)}</td></tr>"
            f"{_attestation_row(entries, key_fingerprint)}</tbody></table>"
            f"{_tools_html(tools, change)}"
            "<h2>State log</h2><table><thead><tr><th>#</th><th>time</th><th>kind</th><th>change</th>"
            f"<th>reason</th><th>evidence</th></tr></thead><tbody>{rows}</tbody></table>")
    return page(f"Listing {rec.get('name')}", body)
