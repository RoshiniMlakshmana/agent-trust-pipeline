# Weekly refresh: keep detections current and re-check what is listed (Phase 3, P3-6)

New detections never go live automatically. Run this about once a week. Steps 1-3 can be scripted; **step 4 is
yours alone** (only you run `approve-rule` / `approve`; it is never automated), and everything after it only happens
once you have approved.

1. **Collect intel** (free sources, everything fetched is untrusted data):
   `python -m intel.collect`
2. **Draft** new detections from the filtered reports, then classify them and write their variant fixtures:
   `python -m intel.draft_rules` then `python -m intel.draft_rules --enrich`
   (`--filter-only` first shows how many items pass the AI/agent/MCP/supply-chain/dev-tooling filter).
3. **Validate** every draft (and a new IOC list): `python -m intel.validate --all` (and `python -m intel.validate iocs_vN`).
   A draft passes only if it catches its fixture and a differently written variant, flags nothing in the benign
   corpus, adds no new Blocked, keeps every malicious fixture Blocked, is relevant to agents, and records its source
   and licence. Read each `rules_drafts/<id>/validation.md`.
4. **Your approval** of what passed: `python -m intel.approve-rule <draft-id>` (bumps the ruleset version) and, for a
   new IOC list, `python -m intel.approve iocs_vN`.
5. **Rebuild the scanner image** (fresh Grype vulnerability database, fresh ClamAV signature database, and the
   signature-base YARA rules): `scripts/build_scanner_image.sh`. To take newer YARA rules, first bump
   `SIGNATURE_BASE_COMMIT` in `docker/Dockerfile.scanners` to the commit you reviewed (rules are pinned and never
   committed; see docs/malware-signatures.md). Reports warn when the ClamAV database or the rules are over 30 days old.
6. **Re-check every listed agent**, from the Ubuntu WSL distro (the sandbox engine; see docs/sandbox-setup.md):
   `wsl -d Ubuntu -u root -- bash -lc 'cd /mnt/c/Users/<you>/agent-trust-pipeline && python3 -m listing recheck-all'`
   (`--dry-run` shows what would be re-checked; `--force` re-checks all).

## What `listing recheck-all` does

A listing records the detection versions it passed or was last re-checked with: the Semgrep ruleset, the behaviour
rules, the IOC list (version and hash), the scanner image id and the rubric. `recheck-all` re-checks every passed
listing whose recorded versions differ from the ones in force now (and any with none recorded). The scan cache key
includes those versions, so only the engines that changed run again; the Phase 2 sandbox and the final gate run
again too.

- **Worse final gate** (Blocked, or NotRated from an actual evaluation): the listing is delisted. The log gets a
  `detection_update` event (versions before and after, which changed, gate before and after, the rules that
  fired) and then the state change passed -> delisted; its files go back into quarantine.
- **Same or better:** it stays listed, a `recheck` event is logged, and its recorded versions are updated.
- **Could not be completed** (sandbox engine down, a crash, a result for other files): it stays listed, the event says
  why, and its recorded versions are NOT updated, so the next run tries again. A broken engine never delists a good
  listing and never counts as a pass.
- Listed MCP servers also get the tool-definition comparison (docs/listings.md).

Scheduling: run steps 1-3 from Task Scheduler or cron if you like and read the reports when it suits you; steps 5-6
should follow each approval (and at least weekly, so the Grype and ClamAV databases are fresh).
