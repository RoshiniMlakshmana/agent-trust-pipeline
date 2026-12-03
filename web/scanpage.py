"""The scan page (screen 1: upload card, progress card, flowchart; screen 2: the result), plus the home page.

Plain HTML and the local stylesheet only: no scripts, no inline styles (CSP). Every value from a scan, a file or the
user goes through e(). Result wording comes from web/summary.py (fixed templates), never from an AI.
"""
from __future__ import annotations

import time

from . import failures, steps, summary
from .render import e, page

_PHASE_NAMES = {p[0]: p[1] for p in steps.PHASES}


def pill(status: str, secs=None) -> str:
    return f'<span class="pill {e(status)}">{e(steps.pill_text(status, secs))}</span>'


def _box(item: dict, *, small: bool = False, extra: str = "") -> str:
    cls = f"box {item['status']}" + (" small" if small else "")
    sub = f'<div class="sub">{e(item["subtitle"])}</div>' if item.get("subtitle") else ""
    if item.get("detail"):
        sub += f'<div class="sub">{e(item["detail"])}</div>'
    return (f'<div class="{cls}"><div class="box-head"><span class="box-title">{e(item["label"])}</span>'
            f'{pill(item["status"], item.get("secs"))}</div>{sub}{extra}</div>')


def flowchart(model: dict, placeholder: bool = True) -> str:
    out = []
    for i, ph in enumerate(model["phases"], 1):
        item = dict(ph, label=f"{i}  {ph['label']}")
        extra = ""
        if ph["children"]:
            cols = "cols-5" if ph["key"] == "sandbox" else "cols-3"
            extra = f'<div class="grid {cols}">' + "".join(_box(c, small=True) for c in ph["children"]) + "</div>"
        out.append(_box(item, extra=extra))
        out.append('<div class="connector" aria-hidden="true"></div>')
    if placeholder:
        out.append('<div class="box dashed"><div class="box-head"><span class="box-title">Result appears here when all '
                   "checks finish</span></div></div>")
    else:
        out.pop()                                   # no dangling connector once the verdict is shown
    return '<div class="flow">' + "".join(out) + "</div>"


# ---- home ----------------------------------------------------------------------------------------------------------

def home(folders, *, manifests=(), error: str | None = None, values: dict | None = None) -> str:
    v = values or {}
    mopts = '<option value="">(none)</option>' + "".join(
        f'<option value="{e(m)}"{" selected" if v.get("manifest") == m else ""}>{e(m)}</option>' for m in manifests)
    opts = "".join(f'<option value="{e(f)}"{" selected" if v.get("folder") == f else ""}>{e(f)}</option>'
                   for f in folders)
    folder_field = (f'<select name="folder" id="folder">{opts}</select>' if folders else
                    '<p class="muted">No scannable folders found.</p><input type="hidden" name="folder" value="">')
    kind = v.get("kind", "git")
    chk = {k: " checked" if kind == k else "" for k in ("git", "folder", "zip")}
    err = f'<p class="error" role="alert">{e(error)}</p>' if error else ""
    body = f"""
{err}
<form method="post" action="/scan" enctype="multipart/form-data" class="card">
  <h1>Scan an agent or app</h1>
  <p class="muted">Static scanners read the files offline. Then the agent is run inside an isolated gVisor sandbox
  (no direct internet, fake secrets planted, all traffic logged). The AI judge is advisory.</p>
  <div class="grid cols-2 options">
    <fieldset class="option">
      <legend><label><input type="radio" name="kind" value="git"{chk["git"]}> Paste a GitHub link</label></legend>
      <label for="url">GitHub URL</label>
      <input type="text" name="url" id="url" value="{e(v.get("url", ""))}"
             placeholder="https://github.com/owner/repo" autocomplete="off" spellcheck="false">
      <p class="muted">A link to a folder (.../tree/main/my-agent) scans just that folder. Otherwise the agent is found
      automatically; if there are several you will be asked which one.</p>
      <label for="commit">Commit SHA (optional)</label>
      <input type="text" name="commit" id="commit" value="{e(v.get("commit", ""))}"
             placeholder="7-40 hex characters" autocomplete="off" spellcheck="false">
    </fieldset>
    <fieldset class="option">
      <legend><label><input type="radio" name="kind" value="zip"{chk["zip"]}> Upload a .zip</label></legend>
      <label for="zipfile">Zip file (up to 20 MB, 500 files)</label>
      <input type="file" name="zipfile" id="zipfile" accept=".zip,application/zip">
      <p class="muted">No links, absolute paths or ".."; archives inside it are not opened.</p>
    </fieldset>
  </div>
  <details class="advanced"{" open" if kind == "folder" else ""}>
    <summary>Advanced</summary>
    <fieldset class="option">
      <legend><label><input type="radio" name="kind" value="folder"{chk["folder"]}> Developer: scan a saved test sample</label></legend>
      <label for="folder">Under targets/ or fixtures/</label>
      {folder_field}
    </fieldset>
  </details>
  <div class="startrow">
    <button type="submit">Start scan</button>
    <span class="muted">Seller manifest:
      <select name="manifest" id="manifest" class="inline">{mopts}</select></span>
    <span class="muted">AI judge: runs on every scan (advisory only)</span>
  </div>
</form>
<div class="card">
  <h2 class="plain">What happens in a scan</h2>
  <p class="muted">Seven phases. Nothing is shown as complete until every check has finished.</p>
  {flowchart(steps.build(steps.idle_job(), time.time()))}
</div>
"""
    return page("Scan", body)


# ---- scan page -----------------------------------------------------------------------------------------------------

_RISK_CLASS = {"yes": "risk-yes", "no": "risk-no", "na": "risk-na", "notchecked": "risk-na"}


JUDGE_NOTES_SHOWN = 3


def judge_card_html(notes, dated) -> str:
    """The AI judge card: the first 3 notes, the rest behind 'Show N more'. All text escaped."""
    lines = list(notes["lines"])
    shown, rest = lines[:JUDGE_NOTES_SHOWN], lines[JUDGE_NOTES_SHOWN:]
    more = ""
    if rest:
        more = (f'<details class="advanced"><summary>Show {len(rest)} more</summary><ul>'
                + "".join(f"<li>{e(x)}</li>" for x in rest) + "</ul></details>")
    blocks = ""
    for st in notes.get("structured") or []:
        blocks += "".join(
            f'<p><strong>{e(label)}:</strong> {e(v)}</p>' if not isinstance(v, list) else
            f'<p><strong>{e(label)}:</strong></p><ul>' + "".join(f"<li>{e(x)}</li>" for x in v) + "</ul>"
            for label, v in st["parts"])
    if blocks:
        blocks += '<p class="muted">Advisory only: this summary never changes the verdict.</p>'
    return (f'<div class="card judge"><h2 class="plain">AI judge notes{dated or ""}</h2>'
            f'<p><span class="pill running">{e(notes["pill"])}</span></p>' + blocks + "<ul>"
            + "".join(f"<li>{e(x)}</li>" for x in shown) + "</ul>" + more + "</div>")


def _table(rows: list) -> str:
    head = "<tr><th>Check</th><th>Tool</th><th>Risk found?</th><th>What it means</th><th>Where</th></tr>"
    body = "".join(
        f'<tr><td data-label="Check">{e(r["what"])}</td><td data-label="Tool">{e(r["tool"])}</td>'
        f'<td data-label="Risk found?"><span class="risk {_RISK_CLASS[r["risk"]]}">{e(r["risk_word"])}</span></td>'
        f'<td data-label="What it means">{e(r["meaning"])}</td><td data-label="Where">{e(r["where"])}</td></tr>'
        for r in rows)
    return f'<div class="tablewrap"><table class="checks"><thead>{head}</thead><tbody>{body}</tbody></table></div>'


def verdict_html(v: dict) -> str:
    """The verdict sentence(s): one paragraph for one reason, a list for several, so no reason is hidden."""
    reasons = list(v.get("reasons") or [v["sentence"]])
    if len(reasons) == 1:
        return f"<p>{e(reasons[0])}</p>"
    return "<p>Reasons:</p><ul>" + "".join(f"<li>{e(r)}</li>" for r in reasons) + "</ul>"


def _untrusted(job, scan: dict, model: dict) -> str:
    """The files in the output folder could not be tied to this scan: only the verdict, why, and the listing line."""
    from listing.states import LABELS
    v = summary.verdict(scan)
    quarantine = LABELS.get(job.listing_state, job.listing_state) if job.listing_state else "Not listed (no listing created)"
    return (f'<div class="card complete"><strong>The scan finished</strong> · {e(steps.fmt_secs(model["elapsed"]))}</div>'
            f'<div class="banner {e(v["key"])}"><div class="banner-title">{e(v["title"])}</div>{verdict_html(v)}'
            f'<p class="banner-row"><span>Hygiene grade: none (not rated)</span><span>Quarantine: {e(quarantine)}</span></p></div>')


def _result(job, scan: dict, rubric: dict, model: dict) -> str:
    if scan.get("untrusted"):
        return _untrusted(job, scan, model)
    v = summary.verdict(scan)
    rows = summary.checks(scan, rubric)
    n_risk, z = summary.risk_count(rows)
    eff = summary.effective(scan)
    from report.report import grade_sentence
    grade = "none (blocked)" if eff.get("gate") == "Blocked" else (
        grade_sentence(eff, rubric) if eff.get("composite_grade") else "none (not rated)")
    from listing.states import LABELS
    quarantine = LABELS.get(job.listing_state, job.listing_state) if job.listing_state else "Not listed (no listing created)"
    signed = "Result signed ✓" if scan.get("signed") else f"Not signed: {scan.get('signed_reason') or 'no attestation was made for this scan'}"
    total_time = steps.fmt_secs(model["elapsed"])
    reused = getattr(job, "reused", None)
    if reused:
        when = str(reused.get("scanned_at") or "an earlier date")[:16]
        again = (f'<form method="post" action="/scans/{e(job.id)}/rescan" class="inline">'
                 '<button type="submit">Re-scan</button></form>' if not job.cleanup
                 else '<span class="muted">Upload the zip again to re-scan.</span>')
        top = ('<div class="card complete"><strong>Already scanned on ' + e(when) + ', same files, same rules</strong>'
               ' · nothing was run again. ' + again + '</div>')
    else:
        top = (f'<div class="card complete"><strong>All 7 phases finished</strong> · {model["done"]} of {model["total"]} '
               f'steps done · {e(total_time)}</div>')
    parts = [
        top,
        f'<div class="banner {e(v["key"])}"><div class="banner-title">{e(v["title"])}</div>'
        f'{verdict_html(v)}'
        f'<p class="banner-row"><span>Hygiene grade: {e(summary.hygiene_text(scan, grade))}</span>'
        f'<span>Quarantine: {e(quarantine)}</span><span>{e(signed)}</span></p>'
        f'<p class="muted">{e(summary.GRADE_EXPLAIN)}</p></div>',
        '<div class="grid cols-3 facts">'
        f'<div class="card"><div class="muted">Other possible verdicts</div><div>{e(" · ".join(summary.other_verdicts(v["title"])))}</div></div>'
        f'<div class="card"><div class="muted">Checks that found a risk</div><div>Risk found in {n_risk} of {z} checks</div></div>'
        f'<div class="card"><div class="muted">Which phase decided it</div><div>{e(summary.deciding_phase(scan))}</div></div>'
        '</div>',
        '<div class="card"><h2 class="plain">What we checked</h2>' + _table(rows) + "</div>",
        '<div class="card"><h2 class="plain">What it did in the sandbox</h2><ul>'
        + "".join(f"<li>{e(b)}</li>" for b in summary.sandbox_bullets(scan, rubric)) + "</ul></div>",
    ]
    notes = summary.judge_notes(scan)
    if notes:
        dated = ""
        if reused:
            dated = f" (from {e(reused.get('judge_date') or str(reused.get('scanned_at') or '')[:10] or 'an earlier scan')})"
        parts.append(judge_card_html(notes, dated))
    f = summary.footer(scan)
    parts.append(f'<p class="muted footline">{e(f["hash"])} · Scanned {e(f["scanned_at"])}<br>{e(f["versions"])}'
                 f'<br>{e(f["verify"])}</p>')
    links = f'<p><a class="button" href="/result/{e(scan["key"])}">Full technical report</a>'
    if job.listing_id:
        links += f' <a class="button" href="/listing/{e(job.listing_id)}">Open the listing</a>'
    parts.append(links + "</p>")
    return "".join(parts)


def _choose_page(job) -> str:
    """Several agent folders were found in the repository: only now is the user asked which one to scan."""
    items = "".join(
        f'<li><code>{e(c)}</code><form method="post" action="/scans/{e(job.id)}/choose">'
        f'<input type="hidden" name="folder" value="{e(c)}"><button type="submit">Scan this folder</button></form></li>'
        for c in job.candidates)
    return page("Scan", f'<div class="card"><h1>Choose what to scan</h1>'
                        f'<p>{e(job.label)} contains {len(job.candidates)} agents or tools. Nothing has been rated yet. '
                        f'Choose the folder to scan:</p><ul class="choices">{items}</ul></div>')


def scan_page(job, model: dict, scan: dict | None, rubric: dict | None) -> str:
    if job.status == "choose":
        return _choose_page(job)
    running = job.status in ("queued", "running")
    if job.status == "error":
        line = f'<p>Stopped · {e(steps.fmt_secs(model["elapsed"]))}</p>'
    else:
        line = (f'<p>Phase {model["phase_no"]} of 7 · {model["done"]} of {model["total"]} steps done · '
                f'{model["left"]} left · {e(steps.fmt_secs(model["elapsed"]))}</p>'
                f'<progress max="{model["total"]}" value="{model["done"]}">{model["done"]} of {model["total"]}</progress>')
    header = f'<div class="card progress"><h1>Scanning {e(job.label)}</h1>{line}'
    if job.commit:
        header += f'<p class="muted">Commit {e(job.commit)}</p>'
    if job.status == "queued":
        header += '<p class="muted">Queued: one scan runs at a time.</p>'
    header += "</div>"
    extra = ""
    if job.status == "error":
        phase = steps.failed_phase(job.events)
        number = [k for k, _, _ in steps.PHASES].index(phase) + 1
        label = next(l for k, l, _ in steps.PHASES if k == phase)
        extra = (f'<div class="banner do-not-list"><div class="banner-title">The scan did not complete</div>'
                 f'<p>{e(failures.step_text(phase, label, number))}</p>'
                 f'<p>{e(failures.plain_reason(job.error))}</p>'
                 f'<p class="muted">Technical message: {e(failures.redact(job.error))}</p>'
                 '<p class="muted">Nothing was rated: there is no verdict and no grade. Fix the cause and scan again.</p></div>')
    elif job.status == "done" and scan is not None:
        extra = _result(job, scan, rubric, model)
    elif job.status == "done":
        extra = ('<div class="banner review"><div class="banner-title">Needs human review</div>'
                 f'<p>The scan finished but no result files were written for it.</p>'
                 f'<p>{e(job.listing_reason or "")}</p></div>')
    listing = ""
    if job.listing_state and scan is None:
        from listing.states import LABELS
        listing = f'<p>{e(LABELS.get(job.listing_state, job.listing_state))}: {e(job.listing_reason)}</p>'
    elif job.listing_state:
        from listing.states import LABELS
        listing = (f'<p class="muted">Listing: {e(LABELS.get(job.listing_state, job.listing_state))}. '
                   f'{e(job.listing_reason)}</p>')
    verdict_shown = job.status == "done" and scan is not None
    flow = f'<div class="card"><h2 class="plain">Scan steps</h2>{flowchart(model, placeholder=not verdict_shown)}</div>'
    return page("Scan", header + flow + extra + listing, refresh=2 if running else None)
