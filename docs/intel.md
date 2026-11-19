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

## 3. Approve (only you)

`python -m intel.approve iocs_v1` prints counts, asks for `yes`, marks the file `approved` and
writes `intel/approved.json` (file, version, SHA-256, time). The list is used **only while the file
still hashes to that value**: editing it afterwards switches it off until it is approved again. An
approved list is never overwritten by `intel.iocs`; build `--version v2` instead.

## 4. What an approved list does

- **Sandbox proxy and DNS logger** get the file read-only (`/opt/atp/ioc_list.json`). A listed host
  (or a subdomain of a listed domain) is blocked **even if the manifest declares it**, and the log
  record carries `ioc` and the list version.
- **Hard gate `known_bad_host` (Blocked):** contacting a listed host, or declaring one in the
  manifest (also `*.listed.com`), is Blocked; a needs-review clearance cannot lift it. The IOC's
  source post is in `score_v2.json` (`phase2.known_bad`), the report and the web page.
- **Report:** header line "IOC list: version v1, dated …, in force since …, N indicators" (or
  "none in force"), plus a "Known-bad hosts" table (host, how, IOC, source post, post date) on a hit.
  `python -m scoring.rescore` picks the approved list up from `intel/approved.json`.

## Limits

IPv4 only (no IPv6 IOCs yet); the GTIG feed carries the 20 newest posts; an IOC that is a domain
matches all its subdomains; a host that is only reached over HTTPS through a refused tunnel is
still caught (the proxy sees the CONNECT host), but payloads inside TLS are not visible.
