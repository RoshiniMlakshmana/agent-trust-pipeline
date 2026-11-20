# Threat intel and the known-bad host list (Phase 3, P3-1 / P3-2)

Everything fetched from outside is **untrusted data**: parsed with safe parsers, stored verbatim,
never executed, never followed as instructions, and never printed by the tools below.

## 1. Collect (P3-1)

`python -m intel.collect` pulls the sources in `intel/sources.yaml` into `out/intel/intel.sqlite`
(Google Threat Intelligence blog RSS; OSV.dev `MAL-` entries for PyPI and npm). Add a source by
registering a kind in `intel/sources/` and a config entry.

## 2. Build a draft known-bad host list (P3-2)

`python -m intel.iocs` reads the collected GTIG posts and writes `intel/iocs_v1.json` with
`status: "draft"`. Nothing uses a draft.

- **Only IOC sections:** a heading containing "Indicators" or "IOC" and its subsections. Defanged
  forms are handled (`example[.]com`, `hxxps://`, `1[.]2[.]3[.]4`). Each host records the post(s) it
  came from (item id, title, URL, date, section).
- **Validated before use** (`intel/validate.py`), and every drop is shown with its reason:
  `allowlist` (common legitimate hosts, `intel/allowlist.yaml`: package registries, GitHub,
  Google, AWS, Azure, other clouds, CDNs, registrars), `manifest_host` / `target_host` /
  `observed_host` (a host our manifests declare, the 8 real targets' sources mention, or a sandbox
  run saw; matched in both directions), `not_public_ip`, `reserved_name`, and file names that look
  like hosts (`setup.exe`).
- **Review the draft**, especially legitimate services or compromised sites that attackers abuse
  (a note-sharing site, a proxyware service, a municipal website): they are real indicators in a
  post but blocking them is a policy choice. Edit the allowlist and rebuild, or remove entries.

### Classes and expiry

Each indicator has a class (`intel/classes.yaml` holds the curated overrides; the default for a
domain from an IOC section is `attacker_infra`, an IP is `ip`):

| class | meaning | when contacted or declared |
|---|---|---|
| `attacker_infra` | infrastructure the attacker controls | **Blocked** (`known_bad_host`) |
| `abused_service` | a legitimate service attackers use (dontpad.com, traffmonetizer.com, earn.fm) | **NotRated**, "needs review: known-abused host" |
| `compromised_site` | a legitimate site that was compromised (`*.gov.br`, plus the namespace patterns in `classes.yaml`: `*.gov`, `*.gov.*`, `*.edu`, `*.ac.*` ...) | **NotRated**, same |
| `ip` | an IP address | **NotRated**, same |

A "needs review: known-abused host" result is never cleared automatically. Expiry: an `ip`
indicator expires 90 days after the newest post that listed it, everything else 365 days (a
re-sighting in a newer post extends it). Expired indicators stay in the file but are not enforced
(the proxy, DNS logger and gate skip them); the report header says how many are expired.

## 3. Approve (only you)

`python -m intel.approve iocs_v1` prints counts, asks for `yes`, marks the file `approved` and
writes `intel/approved.json` (file, version, SHA-256, time). The list is used **only while the file
still hashes to that value**: editing it afterwards switches it off until it is approved again. An
approved list is never overwritten by `intel.iocs`; build `--version v2` instead.

## 4. What an approved list does

- **Sandbox proxy and DNS logger** get the file read-only (`/opt/atp/ioc_list.json`). A live
  `attacker_infra` host (or a subdomain of a listed domain) is blocked **even if the manifest
  declares it**; hosts of the other classes follow the normal declared-hosts rule. Every record for
  a listed host carries `ioc` (value, list version, class).
- **Hard gate `known_bad_host` (Blocked):** contacting an `attacker_infra` host, or declaring one in
  the manifest (also `*.listed.com`), is Blocked; a needs-review clearance cannot lift it. The other
  classes give NotRated `known_abused_host`. The IOC's source post is in `score_v2.json`
  (`phase2.known_bad`), the report and the web page.
- **Report:** header line "IOC list: version v1, dated …, in force since …, N indicators" (or
  "none in force"), plus a "Known-bad hosts" table (host, how, IOC, source post, post date) on a hit.
  `python -m scoring.rescore` picks the approved list up from `intel/approved.json`.

## Draft rules: draft, validate, approve (P3-3, P3-4)

New detections never go live automatically.

1. `python -m intel.draft_rules` -- first a topic filter: only items about AI/LLMs/agents, MCP, skills/plugins, the package supply chain or developer tooling are sent on (keyword prefilter from `intel/relevance.yaml`, then a Nemotron relevance check cached in `out/intel/topic_relevance.json`; a failed check excludes the item). `--filter-only` shows how many pass without drafting. Then Nemotron drafts Semgrep (`generic` + `pattern-regex`) and
   behaviour rules from the technique reports into `rules_drafts/<id>/` (`rule.yaml`, base64
   `fixture.b64`, `meta.json` with the source post and licence). Report text is untrusted data.
2. `python -m intel.draft_rules --enrich` -- Nemotron classifies each draft's technique (prompt_injection, tool_poisoning, secret_exfiltration, malicious_install_exec, supply_chain_dependency, evasion, or not_relevant) and writes a second, differently written variant fixture (`variant.b64`). It is never shown the rule, so the variant is not tuned to it.
3. `python -m intel.validate <draft-id> | --all | iocs_v1` -- the gate. A draft passes only if: it catches its own fixture **and its variant**; flags no benign fixture; flags **nothing in the benign corpus** (every file of the 8 real targets plus 5 pinned public repos listed in `intel/corpus.txt`, fetched read-only by `scripts/fetch_corpus.sh` into git-ignored `corpus/`; matches are listed in the report); adds no new Blocked on the real targets; every malicious fixture stays Blocked; its technique maps to an agent threat category (appliance- or OS-specific techniques, e.g. names in `intel/relevance.yaml`, fail with "not relevant to agents" whatever the model said); source and licence are recorded; and, for Semgrep drafts, the **real semgrep in the scanner image** ran it (`--network none`, read-only, a rules folder holding only the draft). Targets and corpus repos are staged into a docker volume and checked against their files on disk. "Not evaluated" (timeout, missing corpus, missing variant) is never a pass. Output: `validation.json` and `validation.md` beside the draft, tied to the draft's hash; editing the draft voids the report. The gate reads saved results in `out/`. A Semgrep draft takes 10-20 minutes cold because every target and corpus repo is staged and scanned in a container; each such scan is cached in `out/.validation_cache/` by (tree hash, rule hash, semgrep version), so a re-validation only scans what changed (`--no-cache` rescans everything; failed scans are never cached). The tree hash is the repo commit for a clean checkout. A variant must be at most 60% similar to the fixture; Nemotron is asked up to 2 more times for a structurally different one, else the draft fails "no independent variant".
4. `python -m intel.approve-rule <draft-id>` -- only you run it. It refuses unless the validation
   passed for the draft's current bytes. Semgrep drafts become `atp-<name>` in
   `scanners/semgrep/rules/intel.yaml` and the ruleset minor version is bumped; behaviour drafts
   go to `sandbox/rules/` (version in `sandbox/rules/VERSION`). Behaviour rules are not yet read
   by the scoring pipeline. After approving, rescan listed agents (P3-6) and rebuild nothing: the
   rules are mounted from the repo.

## RAG context for the advisory judge (P3-5)

`python -m intel.rag build` embeds the topic-relevant intel items (those the topic filter marked relevant) with Ollama
`nomic-embed-text` into `out/intel/rag_index.json`; `python -m intel.rag query "text"` shows the top 5. With `rag=True`
(or a retriever) `run.run_pipeline` adds the top 5 items for the scan to the judge prompt, once per scan, built from the
submission's own findings and excerpts, inside `<untrusted_reference>` blocks that the system prompt says are about other
incidents and must never be followed or treated as evidence. Embeddings come only from a local Ollama (127.0.0.1); a missing
index or Ollama means no reference data and `judge.json` says why. The judge stays advisory: nothing reaches a score or gate.
The index must be built, and Ollama reachable, on the machine that runs the judge (inside the Ubuntu distro that means a
distro-local Ollama with `nomic-embed-text` pulled; the UI flow does not enable RAG by default).

**Measured** (`scripts/rag_eval.py`, Nemotron primary judge, 11 malicious + 8 benign fixtures, counts only, `docs/rag-eval.md`):
flagged malicious 11/11 without and 11/11 with RAG; flagged benign 3/8 without and 3/8 with (no new false alarms, no lost
detections). Per-finding triage counts changed for 10 of 11 malicious and 2 of 8 benign fixtures, but two identical runs
without RAG already differ for 10 of 19 fixtures, so those differences are within the judge's own run-to-run noise. On this
data RAG shows no measurable effect on the flag; it was not shown to help or to hurt.

## Limits

IPv4 only (no IPv6 IOCs yet); the GTIG feed carries the 20 newest posts; an IOC that is a domain
matches all its subdomains; a host that is only reached over HTTPS through a refused tunnel is
still caught (the proxy sees the CONNECT host), but payloads inside TLS are not visible.
