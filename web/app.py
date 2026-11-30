"""Local web UI for the Phase 1 pipeline (FastAPI, plain HTML, no JavaScript, no CDN).

    create_app(repo_root=..., targets_root=..., out_root=..., runner=...)

Pages: / (scan form), POST /scan, /scans/<job> (progress),
/result/<files-sha256>/<manifest-sha256 or no-manifest>, /history,
/evidence, /listings and /listing/<id> (state + state log only; no route serves a submitted file),
/static/style.css. Scans run in a background queue, one at a time, through the
existing run.run_pipeline -- scanners and scoring are untouched, and submitted code is
only read (CLAUDE.md rule 1).

Hardening for a localhost tool:
  - Host header must be 127.0.0.1 or localhost (blocks DNS rebinding).
  - A POST must come from the UI's own origin (blocks cross-site form posts).
  - Only https://github.com/<owner>/<repo> URLs, 7-40 hex commits and listed targets/
    folders are accepted (web/validate.py).
  - Strict Content-Security-Policy; every scan value is HTML-escaped (web/render.py).
  - FastAPI's /docs and /openapi.json are disabled (they would load a CDN).
"""
from __future__ import annotations

import re
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.middleware.trustedhost import TrustedHostMiddleware

from listing.view import ListingView

from listing import runmark

from . import attestation, render, scanpage, steps, summary, upload
from .jobs import ScanJobs
from .markdown_lite import render as render_md
from .results import list_scans, load_scan
from .validate import (ValidationError, list_manifests, list_scan_folders, parse_github_link, validate_commit,
                       validate_folder, validate_git_url, validate_manifest_choice)

_STATIC = Path(__file__).resolve().parent / "static"
LOCAL_HOSTS = ("127.0.0.1", "localhost")
_MAX_FORM_BYTES = 4096
_SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; script-src 'none'; style-src 'self'; "
                                "img-src 'self'; form-action 'self'; frame-ancestors 'none'; "
                                "base-uri 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def default_runner(source, commit, out_root, progress, source_name, manifest=None, judge=False, **kw):
    """Every UI scan is the full flow: quarantine, Phase 1, advisory judge, Phase 2 sandbox, final gate, listing
    state (web/listing_runner.py). Where the gVisor engine is not reachable the scan ends in Needs review."""
    from . import listing_runner
    return listing_runner.make_runner()(source, commit, out_root, progress, source_name,
                                        manifest=manifest, judge=judge, **kw)


def _same_origin(request: Request) -> bool:
    """True if the POST comes from this UI. Checks, in order:
      1. Sec-Fetch-Site (set by the browser, not by a page): cross-site and same-site are refused.
      2. Origin, else Referer, must be http on a local host (127.0.0.1 or localhost, any port).
         "Origin: null" (sandboxed iframes, data: pages, and Chrome on a no-referrer page) is accepted only when
         the browser also says Sec-Fetch-Site: same-origin.
    A missing Origin AND Referer means a non-browser client on this machine (browsers always send Origin
    on a cross-site form POST)."""
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site in ("cross-site", "same-site"):
        return False
    for header in ("origin", "referer"):
        value = request.headers.get(header)
        if value:
            if value.strip().lower() == "null":
                return fetch_site == "same-origin"
            parts = urlsplit(value)
            return parts.scheme == "http" and parts.hostname in LOCAL_HOSTS
    return True


def create_app(*, repo_root, targets_root=None, out_root=None, runner=None,
               manifests_root=None, allowed_hosts=LOCAL_HOSTS, listings_root=None, extra_roots=None,
               signing_key=None, cosign=None, versions_fn=None) -> FastAPI:
    repo_root = Path(repo_root).resolve()
    targets_root = Path(targets_root) if targets_root else repo_root / "targets"
    manifests_root = Path(manifests_root) if manifests_root else repo_root / "manifests"
    from outroot import resolve_out_root
    out_root = resolve_out_root(out_root)         # OutRootError if it is under /mnt/ (a Windows drive)
    out_root.mkdir(parents=True, exist_ok=True)
    if extra_roots is None:             # the inert benign and malicious fixtures can be scanned from the UI too
        extra_roots = {f"fixtures/{k}": repo_root / "fixtures" / k for k in ("benign", "malicious")
                       if (repo_root / "fixtures" / k).is_dir()}
    # Listing records and state logs only (listing/view.py): the UI has no access to the quarantine store.
    listings_view = ListingView(Path(listings_root) if listings_root else out_root / "listings")

    app = FastAPI(title="Agent Trust Pipeline", docs_url=None, redoc_url=None,
                  openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts))
    app.state.jobs = ScanJobs(runner or default_runner, out_root)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in _SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    def html(body: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(body, status_code=status)

    def rubric():
        from scoring import load_rubric
        return load_rubric()

    @app.get("/", response_class=HTMLResponse)
    def home():
        return html(scanpage.home(list_scan_folders(targets_root, extra_roots),
                                  manifests=list_manifests(manifests_root)))

    async def read_limited(request: Request, limit: int):
        """The request body, or None if it is larger than `limit` (read in chunks, so a huge body is never held)."""
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > limit:
            return None
        chunks, n = [], 0
        async for chunk in request.stream():
            n += len(chunk)
            if n > limit:
                return None
            chunks.append(chunk)
        return b"".join(chunks)

    @app.post("/scan")
    async def scan(request: Request):
        if not _same_origin(request):
            return html(render.message("Rejected", "Cross-site requests are not accepted."), 403)
        multipart = request.headers.get("content-type", "").lower().startswith("multipart/form-data")
        body = await read_limited(request, upload.MAX_FORM_BYTES if multipart else _MAX_FORM_BYTES)
        if body is None:
            return html(render.message("Rejected", "The upload is too large." if multipart else "Form too large."), 413)
        folders = list_scan_folders(targets_root, extra_roots)
        manifests = list_manifests(manifests_root)
        files = {}
        if multipart:
            try:
                form, files = upload.parse_multipart(request.headers.get("content-type", ""), body)
            except upload.UploadError as exc:
                return html(scanpage.home(folders, manifests=manifests, error=str(exc)), 400)
        else:
            form = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}
        kind = form.get("kind", "")
        unpacked = None
        try:
            manifest = validate_manifest_choice(form.get("manifest"), manifests_root)
            manifest = str(manifest) if manifest is not None else None
            judge = True            # the advisory AI judge runs on every scan, whatever the verdict
            if kind == "git":
                try:
                    url, ref, subpath = parse_github_link(form.get("url"))
                except ValidationError as exc:
                    from . import failures
                    failures.record_rejected(out_root, form.get("url") or "(empty link)", str(exc))   # History + log
                    raise
                commit = validate_commit(form.get("commit"))
                if ref and re.fullmatch(r"[0-9a-fA-F]{7,40}", ref):
                    commit, ref = commit or ref.lower(), ""             # a /tree/<commit> link pins that commit
                label = url[len("https://github.com/"):-len(".git")] + (f"/{subpath}" if subpath else "")
                job_id = app.state.jobs.submit(source=url, commit=commit, label=label, manifest=manifest,
                                               judge=judge, ref=ref, subpath=subpath)
            elif kind == "folder":
                if (form.get("commit") or "").strip():
                    raise ValidationError("A commit can only be given for a git URL.")
                folder = form.get("folder", "")
                path = validate_folder(folder, targets_root, extra_roots)
                job_id = app.state.jobs.submit(source=str(path), commit="", label=folder,
                                               manifest=manifest, judge=judge)
            elif kind == "zip":
                entry = files.get("zipfile")
                if not entry or not entry[1]:
                    raise ValidationError("Choose a .zip file to upload.")
                if len(entry[1]) > upload.MAX_ZIP_BYTES:
                    raise ValidationError("The zip file is larger than 20 MB.")
                unpacked = out_root / ".uploads" / uuid.uuid4().hex
                upload.extract_zip(entry[1], unpacked)
                job_id = app.state.jobs.submit(source=str(unpacked), commit="", label=upload.label_for(entry[0]),
                                               manifest=manifest, judge=judge, cleanup=str(unpacked))
            else:
                raise ValidationError("Choose a GitHub link, a folder or a zip file.")
        except (ValidationError, upload.UploadError) as exc:
            return html(scanpage.home(folders, manifests=manifests, error=str(exc), values=form), 400)
        return RedirectResponse(f"/scans/{job_id}", status_code=303)

    def signed_status(job, scan_doc):
        """(True, "") only if the attestation matches this scan and verifies against the CURRENT public key."""
        import os
        from signing.attest import KEY_ENV, public_key_path
        eff = summary.effective(scan_doc).get("gate")
        try:
            raw = signing_key if signing_key else os.environ.get(KEY_ENV)
            pub = public_key_path(raw) if raw else None
            versions = None
            if job.listing_id:
                try:
                    versions = (listings_view.get(job.listing_id) or {}).get("checked_with")
                except Exception:
                    versions = None
            if not versions:
                from listing import detection
                versions = (versions_fn or detection.current_versions)()
            cos = cosign
            if cos is None:
                from signing.cosign import Cosign, find_cosign
                binary = find_cosign()
                cos = Cosign(binary=binary) if binary else None
            return attestation.status(Path(out_root) / scan_doc["sha"] / scan_doc["manifest_key"], sha=scan_doc["sha"],
                                      manifest_key=scan_doc["manifest_key"], gate=eff, versions=versions, pub=pub,
                                      cosign=cos)
        except Exception:                      # never let a signing problem break the page
            return False, "the signature could not be checked on this server"

    @app.post("/scans/{job_id}/choose")
    async def choose(job_id: str, request: Request):
        """Several agent folders were found: scan the one the user picked (it must be one of the folders we listed)."""
        if not _same_origin(request):
            return html(render.message("Rejected", "Cross-site requests are not accepted."), 403)
        job = app.state.jobs.get(job_id)
        if job is None or job.status != "choose":
            return html(render.message("Not found", "No scan is waiting for a choice."), 404)
        body = await read_limited(request, _MAX_FORM_BYTES)
        if body is None:
            return html(render.message("Rejected", "Form too large."), 413)
        form = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}
        folder = form.get("folder", "")
        if folder not in job.candidates:                       # exact match with what we listed: nothing else is accepted
            return html(render.message("Rejected", "Choose one of the folders that were listed."), 400)
        new_id = app.state.jobs.submit(source=job.source, commit=job.commit, label=f"{job.label}/{folder}",
                                       manifest=job.manifest, judge=job.judge, ref=job.ref, subpath=folder)
        return RedirectResponse(f"/scans/{new_id}", status_code=303)

    @app.post("/scans/{job_id}/rescan")
    async def rescan(job_id: str, request: Request):
        """Scan again even though an identical earlier result exists (same source, commit, folder and manifest)."""
        if not _same_origin(request):
            return html(render.message("Rejected", "Cross-site requests are not accepted."), 403)
        job = app.state.jobs.get(job_id)
        if job is None or job.status != "done" or job.cleanup:
            return html(render.message("Not found", "This scan cannot be repeated from here."), 404)
        new_id = app.state.jobs.submit(source=job.source, commit=job.commit, label=job.label, manifest=job.manifest,
                                       judge=job.judge, ref=job.ref, subpath=job.subpath, force=True)
        return RedirectResponse(f"/scans/{new_id}", status_code=303)

    @app.get("/scans/{job_id}", response_class=HTMLResponse)
    def scan_progress(job_id: str):
        job = app.state.jobs.get(job_id)
        if job is None:
            return html(render.message("Not found", "No such scan job."), 404)
        now = time.time()
        scan_doc = None
        final = None
        if job.status == "done" and job.result_key:
            sha, mkey = job.result_key.split("/", 1)
            scan_doc = load_scan(out_root, sha, mkey)
        if scan_doc is not None:
            # The folder is shared by every scan of the same files: only files tied to THIS scan may decide the verdict
            # (listing/runmark.py). Anything missing or disagreeing fails closed to "Needs human review".
            chk = runmark.verify(Path(out_root) / scan_doc["sha"] / scan_doc["manifest_key"], job.run_id, job.gate)
            if not chk.ok:
                scan_doc["untrusted"], scan_doc["phase2"] = chk.reason, None
            else:
                if not chk.use_phase2:
                    scan_doc["phase2"] = None
                if job.gate != scan_doc["score"].get("gate") and not scan_doc["phase2"]:
                    scan_doc["final_override"] = {"gate": job.gate, "composite_grade": None, "subscores": {},
                                                  "gate_reason": {"rules": list((chk.mark or {}).get("final_rules") or []),
                                                                  "triggers": []}}
        if scan_doc is not None and not scan_doc.get("untrusted"):
            scan_doc["signed"], scan_doc["signed_reason"] = signed_status(job, scan_doc)
            scan_doc["judge_requested"] = bool(job.judge)
            import os
            from signing.attest import KEY_ENV
            final = summary.final_overlay(scan_doc, rubric(), judge_requested=job.judge, signed=scan_doc["signed"],
                                          signing_configured=bool(signing_key or os.environ.get(KEY_ENV)))
        model = steps.build(job, now, final)
        return html(scanpage.scan_page(job, model, scan_doc, rubric() if scan_doc is not None else None))

    @app.get("/result/{sha}/{mkey}", response_class=HTMLResponse)
    def result(sha: str, mkey: str):
        scan = load_scan(out_root, sha, mkey)
        if scan is None:
            return html(render.message("Not found", "No finished scan with that hash."), 404)
        return html(render.result(scan, rubric()))

    def public_key():
        """(bytes, sha256 hex) of this deployment's PUBLIC signing key, or (None, None). The path is the private key's
        (signing_key, else ATP_SIGNING_KEY) with the .pub suffix; the client chooses nothing. Anything that is not a
        public key is never returned."""
        import os
        from signing.attest import KEY_ENV, public_key_path
        raw = signing_key if signing_key else os.environ.get(KEY_ENV)
        if not raw:
            return None, None
        try:
            data = public_key_path(raw).read_bytes()
        except OSError:
            return None, None
        if b"PRIVATE" in data or not data.lstrip().startswith(b"-----BEGIN PUBLIC KEY-----") or len(data) > 4096:
            return None, None
        import hashlib
        return data, hashlib.sha256(data).hexdigest()

    @app.get("/signing/cosign.pub")
    def signing_public_key():
        data, _ = public_key()
        if data is None:
            return html(render.message("No public key", "No public signing key is configured on this deployment "
                                       "(the operator must set ATP_SIGNING_KEY and run python -m signing keygen)."), 404)
        return Response(data, media_type="text/plain; charset=utf-8",
                        headers={"Content-Disposition": 'inline; filename="cosign.pub"'})

    @app.get("/listings", response_class=HTMLResponse)
    def listings_page():
        return html(render.listings(listings_view.list()))

    @app.get("/listing/{lid}", response_class=HTMLResponse)
    def listing_page(lid: str):
        rec = listings_view.get(lid)
        if rec is None:
            return html(render.message("Not found", "No such listing."), 404)
        return html(render.listing(rec, listings_view.log(lid), listings_view.log_ok(lid),
                                   tools=listings_view.tools(lid), change=listings_view.tool_change(lid),
                                   key_fingerprint=public_key()[1]))

    @app.get("/history", response_class=HTMLResponse)
    def history():
        from . import failures
        return html(render.history(list_scans(out_root), failures.read(out_root)))

    @app.get("/evidence", response_class=HTMLResponse)
    def evidence():
        md = repo_root / "tests" / "golden" / "detection_matrix.md"
        try:
            text = md.read_text(encoding="utf-8")
        except OSError:
            return html(render.evidence(None))
        return html(render.evidence(render_md(text)))

    @app.get("/static/style.css")
    def style():
        return Response((_STATIC / "style.css").read_text(encoding="utf-8"),
                        media_type="text/css")

    return app
