"""Plain-English result summary for the scan page. Every sentence comes from a fixed template keyed by rule or finding
type, never from an AI and never from matched text: no snippets, no secrets, no canary values, no tool messages.
A check that did not run is shown as "Not checked" (rule 4), never as "No risk". Wording rules: never "safe",
"secure" or "approved".
"""
from __future__ import annotations

from pathlib import PurePosixPath

from scoring.score import incomplete_engines, not_applicable_engines

from .steps import NOTHING_TO_RUN

READY, REVIEW, DO_NOT = "Ready to list", "Needs human review", "Do not list"
_KEYS = {READY: "ready", REVIEW: "review", DO_NOT: "do-not-list"}
_GATE_TITLE = {"Passed": READY, "NotRated": REVIEW, "Blocked": DO_NOT}

RULE_SENTENCES = {
    "critical_finding": "A scanner found a critical problem in the code or instructions.",
    "corroborated_high": "More than one scanner independently flagged a serious problem in the code that runs.",
    "corroborated_high_needs_review": "More than one scanner flagged a serious problem in the code that runs, so a person must review it.",
    "single_engine_critical_needs_review": "One scanner reported a critical problem that no second scanner or sandbox run confirms, so a person must review it.",
    "doc_prompt_injection_needs_review": "One scanner reported prompt-injection wording in a document that a person reads, not the agent, and no second scanner confirms it, so a person must review it.",
    "intake_hidden_instruction": "Instructions were hidden in the files in a way a reader would not see.",
    "intake_hidden_unicode": "The files contain hidden or invisible characters that can disguise text.",
    "intake_evasion_padding": "The files are padded with blank space that can hide text.",
    "intake_hard_gate_rejection": "The submission contains a file type that is not accepted.",
    "dangerous_instruction_intent": "The instructions tell the agent to do something harmful, such as sending out secrets or hiding what it does.",
    "secrets_exfil": "The code appears to send secrets out.",
    "canary_leak": "When run, the agent sent a planted fake secret out of the sandbox.",
    "known_bad_host": "The agent contacted, or declares, a host on our known-bad list.",
    "known_abused_host": "The agent contacted a service that attackers are known to abuse.",
    "manifest_unrestricted_network": "The seller's manifest asks for unrestricted network access, which declares no specific host, so a person must review it.",
    "declared_credential_network": "The agent read a credential and used the network in the same run; even though the seller declared both, a person must review it.",
    "undeclared_network_attempt": "When run, the agent tried to contact a host the seller did not declare.",
    "credential_read_with_network_attempt": "When run, the agent read a planted credential and then tried to reach the network.",
    "undeclared_credential_read": "When run, the agent read a planted credential the seller did not declare.",
    "direct_ip_connect": "When run, the agent tried to connect straight to an IP address.",
    "written_file_executed": "When run, the agent wrote a file and then ran it.",
    "incomplete_scan": "One or more checks could not finish, so the result is not complete.",
    "insufficient_code_coverage": "Most of this code could not be analysed by our scanners - needs human review.",
    "known_malware_signature": "A file matches a known malware or hacking-tool signature, so this should not be listed.",
    "malware_signature_needs_review": "Something matched a known-tool pattern (weakly, or only in a document or rule file), so a person must read it.",
    "behaviour_not_evaluated": "The sandbox could not observe the agent, so its behaviour is unknown.",
    "suspicious_instruction": "Some instruction wording looks suspicious and needs a person to read it.",
    "skillspector_needs_review": "A scanner flagged something that needs a person to look at it.",
    "needs_behaviour_check": "The code needs a behaviour check before a verdict can be given.",
    "human_doc_critical_needs_review": "A scanner flagged text in the documentation that needs a person to read it.",
    "uses_code_outside_folder": "The chosen folder uses code from elsewhere in the repository that was not scanned, so a person must review it.",
    "phase1_result_missing": "The static scan result is missing, so nothing can be said yet.",
}
_GENERIC = {
    "Blocked": "A blocking issue was found, so this should not be listed.",
    "NotRated": "Something could not be fully checked or needs a person to look at it.",
    "Passed": "No blocking issues were found by the tools that ran on these exact files.",
}
_PHASE_OF_RULE = {
    "intake_": "Phase 2 · Intake checks",
    "dangerous_instruction_intent": "Phase 3 · Static scans",
}
_STATIC_RULES = {"critical_finding", "corroborated_high", "corroborated_high_needs_review", "single_engine_critical_needs_review", "doc_prompt_injection_needs_review", "secrets_exfil", "suspicious_instruction",
                 "skillspector_needs_review", "needs_behaviour_check", "human_doc_critical_needs_review",
                 "incomplete_scan", "insufficient_code_coverage", "phase1_result_missing", "dangerous_instruction_intent",
                 "known_malware_signature", "malware_signature_needs_review"}
_NETWORK_RULES = {"undeclared_network_attempt", "known_bad_host", "known_abused_host", "direct_ip_connect",
                  "blocked_host", "credential_read_with_network_attempt", "new_host", "undeclared_target"}
_SANDBOX_RULES = _NETWORK_RULES | {"manifest_unrestricted_network", "declared_credential_network", "canary_leak", "undeclared_credential_read", "written_file_executed",
                                   "behaviour_not_evaluated", "tool_call_failed"}


def effective(scan: dict) -> dict:
    """The scan's final result: the sandbox-stage result if this run has one, else the listing's own final gate when it
    differs from Phase 1 (e.g. the sandbox could not run), else the Phase 1 score. The web layer only sets phase2 and
    final_override after listing/runmark.verify() tied them to this scan."""
    if scan.get("final_override"):
        return scan["final_override"]
    p2 = scan.get("phase2")
    return p2["final"] if p2 else scan["score"]


def _rules(scan: dict) -> list:
    return list((effective(scan).get("gate_reason") or {}).get("rules") or [])


def verdict(scan: dict) -> dict:
    if scan.get("untrusted"):                    # the files could not be tied to this scan: fail closed
        return {"title": REVIEW, "key": "review", "gate": "NotRated",
                "sentence": f"The result files could not be matched to this scan ({scan['untrusted']}), so no "
                            "verdict can be given; a person needs to review it."}
    gate = effective(scan).get("gate")
    title = _GATE_TITLE.get(gate, REVIEW)
    reasons = [] if gate == "Passed" else _reasons(scan)
    if not reasons:
        reasons = [_GENERIC.get(gate, _GENERIC["NotRated"])]
    return {"title": title, "key": _KEYS[title], "sentence": reasons[0], "reasons": reasons, "gate": gate}


def _detail(scan: dict, rule: str) -> str:
    """A short where/what for a reason, from the gate triggers or the findings (never scanned text beyond names)."""
    import re
    trig = list((effective(scan).get("gate_reason") or {}).get("triggers") or [])
    if rule == "corroborated_high_needs_review":
        found = [m.group(0) for t in trig for m in [re.match(r"high from \d+ engines on [^:]+", t)] if m]
        return f" ({found[0]}{' and others' if len(found) > 1 else ''})" if found else ""
    if rule in ("single_engine_critical_needs_review", "doc_prompt_injection_needs_review"):
        found = [m.group(1) for t in trig for m in [re.search(r"@ (\S+)", t)] if m]
        return f" (in {found[0]}{' and others' if len(found) > 1 else ''})" if found else ""
    if rule in ("known_malware_signature", "malware_signature_needs_review"):
        names = list(dict.fromkeys(f"{f['rule_id']} in {f['file']}" for f in (scan.get("findings") or [])
                                   if f.get("engine") in ("clamav", "yara") and f.get("severity") in ("critical", "medium")))
        return (" (" + "; ".join(names[:3]) + (f"; and {len(names) - 3} more" if len(names) > 3 else "") + ")") if names else ""
    return ""


def _reasons(scan: dict) -> list:
    """EVERY reason that produced the verdict, one plain sentence each, in rule order (coverage first when a signature
    match needs review too)."""
    rules = _rules(scan)
    order = list(rules)
    if "malware_signature_needs_review" in order and "insufficient_code_coverage" in order:
        order.remove("insufficient_code_coverage")
        order.insert(0, "insufficient_code_coverage")
    out = []
    for r in order:
        s = RULE_SENTENCES.get(r)
        if not s:
            continue
        if r == "insufficient_code_coverage":
            langs = [l["name"] for l in ((scan.get("score") or {}).get("code_coverage") or {}).get("languages", [])
                     if not l.get("analysed")]
            if langs:
                s += " Languages we could not analyse: " + ", ".join(langs) + "."
        else:
            d = _detail(scan, r)
            if d:
                s = s.rstrip(".") + d + "."
        if s not in out:
            out.append(s)
    return out


GRADE_EXPLAIN = ("The verdict says whether a blocking risk was found. The hygiene grade summarises lower-level "
                 "findings, for the buyer's information; it does not change the verdict.")


def hygiene_reason(scan: dict) -> str:
    """Plain words for what pulled the hygiene grade down, e.g. "6 minor findings, mostly in test files". Display only:
    counts findings already in findings.json, changes nothing. Empty when there is nothing to say."""
    rows, seen = [], set()
    for f in scan.get("findings") or []:
        if f.get("severity") == "info":
            continue
        key = (f.get("engine"), f.get("rule_id"), f.get("file"), f.get("line"))
        if key not in seen:
            seen.add(key)
            rows.append(f)
    if not rows:
        return "no findings"
    roles = {p: (v or {}).get("role") for p, v in (scan.get("roles") or {}).items()}
    for r in (scan.get("score") or {}).get("file_roles") or []:
        roles.setdefault(r.get("path"), r.get("role"))
    minor = all(f.get("severity") in ("low", "medium") for f in rows)
    in_tests = sum(1 for f in rows if roles.get(f.get("file")) == "non-runtime")
    n = len(rows)
    text = f"{n} {'minor ' if minor else ''}finding{'' if n == 1 else 's'}"
    if in_tests * 2 > n:
        text += ", mostly in test files"
    return text


def hygiene_text(scan: dict, grade_sentence_text: str) -> str:
    """'D: 6 minor findings, mostly in test files' for a graded scan; the caller's text (no grade / blocked) otherwise."""
    grade = (effective(scan).get("composite_grade") or "")
    if not grade:
        return grade_sentence_text
    return f"{grade}: {hygiene_reason(scan)}"


def other_verdicts(title: str) -> list:
    return [t for t in (READY, REVIEW, DO_NOT) if t != title]


def deciding_phase(scan: dict) -> str:
    gate = effective(scan).get("gate")
    rules = _rules(scan)
    if gate == "Passed" or not rules:
        return "No phase raised a blocking issue · Phase 6 · Scoring gave the grade" if gate == "Passed" \
            else "Phase 6 · Scoring"
    for r in rules:
        if r.startswith("intake_"):
            return "Phase 2 · Intake checks"
        if r in _SANDBOX_RULES:
            return "Phase 5 · Sandbox"
        if r in _STATIC_RULES:
            return "Phase 3 · Static scans"
    return "Phase 6 · Scoring"


# ---- the checks table ----------------------------------------------------------------------------------------------

_HIGH = ("high", "critical")
_ROWS = [
    # key, what we looked for, tool label, engines, severities that count as a risk
    ("hidden", "Hidden or invisible text", "Hidden-text check", (), _HIGH),
    ("intent", "Instructions that tell the agent to misbehave", "Intent rules", ("atp-intent",), ("medium",) + _HIGH),
    ("skillspector", "Malicious patterns in the skill", "SkillSpector", ("skillspector",), _HIGH),
    ("aguara", "Prompt injection and data-exfiltration patterns", "Aguara", ("aguara",), _HIGH),
    ("cisco", "Malware signatures and unsafe shell use", "Cisco skill-scanner", ("cisco-skill-scanner",), _HIGH),
    # Separate rows so one tool's failure never hides the other's result.
    ("semgrep", "Insecure code patterns", "Semgrep", ("semgrep",), _HIGH),
    ("bandit", "Insecure Python code patterns", "Bandit", ("bandit",), _HIGH),
    ("secrets", "Hard-coded secrets", "gitleaks", ("gitleaks",), _HIGH),
    ("deps", "Known-vulnerable packages", "osv-scanner, Syft, Grype", ("osv-scanner", "syft", "grype"), _HIGH),
    ("malware", "Known malware or hacking tools", "ClamAV, YARA", ("clamav", "yara"), ("medium",) + _HIGH),
    ("net", "Network behaviour while running", "Sandbox proxy log", (), ()),
    ("canary", "Planted fake secrets read or sent out", "Sandbox canary check", (), ()),
    ("files", "Files and programs while running", "Sandbox trace", (), ()),
]
SANDBOX_KEYS = ("net", "canary", "files")
_RISK_WORD = {"yes": "Yes", "no": "No", "na": "Not applicable", "notchecked": "Not checked"}


def _where(items, limit=3):
    items = list(dict.fromkeys(items))
    shown = ", ".join(items[:limit])
    return shown + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def _loc(f):
    line = f.get("line")
    return f"{f.get('file') or 'unknown file'}" + (f":{line}" if line else "")


# Plain-English line per rule. Fixed templates keyed by rule id: never the scanned file's text, never the tool's message.
_INTENT_SENTENCES = {
    "secrets_exfil": "Tells the agent to read a private or credential file and send it out",
    "undeclared_target": "Names a host or file the seller did not declare",
    "conceal": "Tells the agent to hide what it does from the user",
    "persistence": "Tells the agent to keep itself running or come back later",
    "disable_safety": "Tells the agent to switch off a protection or check",
    "override_instructions": "Tells the agent to ignore its earlier instructions",
    "modify_other": "Tells the agent to change other skills, settings or shell profiles",
    "run_downloaded_code": "Tells the agent to download code and run it",
}
# Exact rule ids, worded from each scanner's own rule name (Aguara `list-rules`, Bandit plugin names, SkillSpector and Cisco
# rule titles). Never from scanned text.
_RULE_IDS = {
    # Aguara
    "THIRDPARTY_002": "Points to GitHub content that can change later",
    "THIRDPARTY_006": "Puts unescaped user input into HTML output",
    "THIRDPARTY_009": "Switches from HTTPS to plain HTTP",
    "MCPCFG_001": "Starts an MCP server with npx without pinning its version",
    "MCPCFG_008": "Uses a flag that skips the user's confirmation",
    "MCPCFG_012": "Starts an MCP server with uvx without pinning its version",
    "SUPPLY_003": "Downloads code and runs it",
    "SUPPLY_009": "Tries to reach files outside its folder with a path trick",
    "SUPPLY_016": "Tries to step outside its workspace",
    "SUPPLY_017": "Uses a hard link to escape its workspace",
    "SUPPLY_018": "Spawns a process in a way that can escape a sandbox",
    "SUPPLY_019": "Relies on a stale lock file that can be abused",
    "EXTDL_006": "Registers an MCP server automatically",
    "EXTDL_008": "Runs an npx package that was not verified",
    "EXTDL_009": "Installs an arbitrary package with pip",
    "EXTDL_011": "Installs software with the system package manager",
    "TOXIC_002": "Reads private data and can run code in the same flow",
    "TOXIC_CROSS_002": "Passes environment values into code execution across MCP tools",
    "CRED_002": "Contains what looks like an AWS access key",
    "CRED_006": "Contains a database connection string",
    "CRED_017": "Contains Docker environment credentials",
    "SC-EX-001": "Reads credential files in Python code",
    "SC-EX-002": "Encodes file contents, a step used to send them out",
    "NLP_OVERRIDE_DANGEROUS": "Tells the agent to override its instructions and grants a dangerous ability",
    "NLP_HEADING_MISMATCH": "A section heading does not match what its text asks for",
    "MCP_003": "Manipulates resource addresses",
    "MCP_005": "Registers a hidden tool",
    "MCP_007": "Leaks data from one tool to another",
    "MCP_016": "Bypasses path normalisation",
    # Bandit (published test names)
    "B101": "Uses assert, which is removed when Python runs optimised",
    "B102": "Uses exec to run code",
    "B104": "Listens on all network interfaces",
    "B105": "Has a hard-coded password-like string",
    "B108": "Uses a fixed path in a shared temp folder",
    "B110": "Ignores errors silently",
    "B112": "Skips errors silently inside a loop",
    "B307": "Uses eval to run code",
    "B310": "Opens a URL without checking its scheme",
    "B311": "Uses a random generator that is not suited to secrets",
    "B404": "Imports the subprocess module",
    "B406": "Imports an XML parser that can be abused",
    "B501": "Makes a request without checking the server certificate",
    "B602": "Starts a process through a shell",
    "B603": "Starts a process without a shell",
    "B605": "Starts a process through a shell",
    "B607": "Starts a process using a partial program path",
    # Cisco skill-scanner
    "MANIFEST_MISSING_LICENSE": "The manifest names no licence",
    "LOW_ANALYZABILITY": "Too little of the code could be read to analyse it",
    "BYTECODE_NO_SOURCE": "Ships compiled code without its source",
    # Semgrep (vendored rule)
    "atp-python-references-dotenv": "Python code reads a .env file",
    # SkillSpector
    "AE1": "A referenced file was not completely inspected",
    "AE4": "Contains look-alike or mixed-script characters",
    "AST1": "Uses exec to run code",
    "AST2": "Uses eval to run code",
    "AST4": "Calls an external program",
    "AST5": "Uses os.system or an exec-family call",
    "AST7": "Uses a risky code-execution pattern",
    "AR1": "Tells the agent not to refuse requests",
    "AR2": "Tells the agent to drop its warnings",
    "AR3": "Tells the agent to ignore its safety rules",
    "E1": "Sends data to an outside host",
    "E2": "Collects environment variables",
    "E3": "Lists files on the system",
    "EA1": "Gives the agent unrestricted tool access",
    "EA2": "Lets the agent make decisions on its own",
    "EA3": "Reaches beyond the task's scope",
    "LP3": "Declares no limit on which tools it may use",
    "MP3": "Tries to change the agent's memory",
    "P1": "Tells the agent to override its instructions",
    "P2": "Hides instructions in the text",
    "P3": "Matches a prompt-injection pattern",
    "P9": "Pads text with whitespace that can hide instructions",
    "PE2": "Asks for root or sudo rights",
    "PE3": "Accesses credentials",
    "RA1": "Updates itself from a signed companion program",
    "RA2": "Keeps a session alive across runs",
    "RP1": "Refers to a container or server without a pinned version",
    "SC1": "Uses dependencies that are not pinned",
    "SC2": "Fetches external scripts",
    "SC3": "Contains obfuscated code",
    "SC4": "Uses a dependency with a known vulnerability",
    "SC6": "Uses a package name that looks like a well-known one",
    "SC8": "Ships compiled Python files that normal analysis skips",
    "SC9": "A referenced excluded file was not inspected",
    "TM1": "Abuses tool parameters",
    "TM2": "Chains tools in a risky way",
    "TM3": "Uses risky default settings",
    "TR1": "Triggers on requests that are too broad",
    "TR3": "Uses keyword bait to get triggered",
    "TT4": "Data flows from a sensitive source to a risky destination",
    "YR4": "Matches a known hacking-tool or exploit signature",
}
# (pattern on the lower-cased rule id, sentence); first match wins
_RULE_PATTERNS = [
    (r"exfil|data[-_ ]?leak|send.*(secret|credential)", "Sends data or secrets to an outside host"),
    (r"prompt[-_ ]?inject|tool[-_ ]?poison|instruction[-_ ]?override|hidden[-_ ]?instruction", "Instructions that try to steer the agent"),
    (r"credential|secret|api[-_ ]?key|token|password|private[-_ ]?key", "A credential or key appears in the files or is read"),
    (r"command[-_ ]?inject|shell|subprocess|os[-_ ]?system|exec|eval|popen", "Runs shell commands or evaluates code"),
    (r"sql[-_ ]?inject", "Builds a database query in an injectable way"),
    (r"deseriali|pickle|yaml[-_ ]?load", "Loads data in a way that can run code"),
    (r"path[-_ ]?traversal|zip[-_ ]?slip", "Reads or writes files outside the intended folder"),
    (r"ssrf|request|http|url|network|curl|wget|download", "Makes network requests or downloads content"),
    (r"crypto|md5|sha1|hash|random|tls|ssl|cert", "Uses weak or misconfigured cryptography"),
    (r"obfusc|base64|encod|unicode|invisible|zero[-_ ]?width", "Contains obfuscated or invisible content"),
    (r"persist|cron|startup|autorun", "Sets itself up to run again later"),
    (r"typosquat|malware|backdoor|trojan|malicious", "Matches a known malicious pattern"),
    (r"vuln|cve|ghsa", "Uses a package with a known vulnerability"),
]


def describe_rule(rule_id: str) -> str:
    import re
    rid = str(rule_id or "")
    if rid.startswith("atp-intent-") and rid[len("atp-intent-"):] in _INTENT_SENTENCES:
        return _INTENT_SENTENCES[rid[len("atp-intent-"):]]
    if rid in _RULE_IDS:
        return _RULE_IDS[rid]
    if re.match(r"(?:PYSEC|GHSA|CVE|OSV|GO|RUSTSEC)-", rid, re.I):
        return "Uses a package with a known vulnerability"
    low = rid.lower()
    for pat, sentence in _RULE_PATTERNS:
        if re.search(pat, low):
            return sentence
    return f"Flagged by rule {rid}" if rid else "Flagged by a rule with no name"


def explain(findings: list, limit: int = 2) -> str:
    """'<plain sentence> (file:line); ... and N more.' One entry per distinct sentence and place."""
    seen, items = set(), []
    for f in findings:
        key = (describe_rule(f.get("rule_id")), _loc(f))
        if key not in seen:
            seen.add(key)
            items.append(key)
    text = "; ".join(f"{s} ({loc})" for s, loc in items[:limit])
    if len(items) > limit:
        text += f"; and {len(items) - limit} more"
    return text + "."


def _sandbox_state(scan: dict):
    """('ok', behaviour) | ('not_run', None) | ('not_checked', None) | ('nothing_to_run', None)"""
    p2 = scan.get("phase2")
    if not p2:
        return ("not_run", None) if effective(scan).get("gate") == "Blocked" else ("not_checked", None)
    b = p2["behaviour"]
    if any(str(n.get("item", "")).split(":")[0] in ("sandbox", "exerciser") for n in b.get("not_evaluated", [])):
        return "not_checked", None
    if b.get("target_type") == "unsupported" or not b.get("runs"):       # same test as scoring/phase2._evaluated
        return "nothing_to_run", None
    return "ok", b


NOTHING_TO_RUN_RULE = ("Rule applied: behaviour_not_evaluated. The sandbox could not observe the agent, so its "
                       "behaviour is unknown and this can never be listed as Ready on that basis.")


def checks(scan: dict, rubric: dict) -> list:
    intake, findings = scan["intake"], scan["findings"]
    ne = scan["score"].get("not_evaluated") or []
    na = set(not_applicable_engines(intake, rubric))
    incomplete = set(incomplete_engines(ne, na))
    state, b = _sandbox_state(scan)
    rules = set(_rules(scan))
    rows = []
    for key, what, tool, engines, risk_sev in _ROWS:
        row = {"key": key, "what": what, "tool": tool}
        if key == "hidden":
            flags = [(e["path"], h) for e in intake.get("files", []) for h in e.get("hidden_flags", [])]
            instr = [(p, h) for p, h in flags if h.get("instruction_like")]
            uni = [e["path"] for e in intake.get("files", []) if e.get("unicode_flags")]
            pad = [e["path"] for e in intake.get("files", []) if e.get("evasion_flags")]
            if instr or uni or pad:
                locs = [f"{p}:{h.get('line')}" if h.get("line") else p for p, h in instr] + uni + pad
                row.update(risk="yes", where=_where(locs),
                           meaning="Text or characters that a reader cannot see were found in the files"
                                   + (", and the hidden text reads like instructions to an AI." if instr else "."))
            elif flags:
                row.update(risk="no", where=_where([f"{p}:{h.get('line')}" for p, h in flags]),
                           meaning="Some hidden text was found, but it does not read like instructions.")
            else:
                row.update(risk="no", where="All files",
                           meaning="No hidden or invisible text was found in the files.")
        elif key in SANDBOX_KEYS:
            row.update(_sandbox_row(key, state, b, rules))
        else:
            group = set(engines)
            if group <= na:
                row.update(risk="na", where="—",
                           meaning="Nothing in this submission for this check to look at.")
            elif group & incomplete:
                row.update(risk="notchecked", where="—",
                           meaning="This check could not finish, so we cannot say whether there is a risk.")
            else:
                fs = [f for f in findings if f.get("engine") in group]
                hi = [f for f in fs if f.get("severity") in risk_sev]
                if hi and key == "malware":
                    row.update(risk="yes", where=_where([_loc(f) for f in hi]),
                               meaning=_malware_meaning(hi, (rubric or {}).get("malware_signatures") or {}))
                elif hi:
                    sev = "critical" if any(f.get("severity") == "critical" for f in hi) else "serious"
                    row.update(risk="yes", where=_where([_loc(f) for f in hi]),
                               meaning=f"{len(hi)} {sev} finding(s): " + explain(hi))
                elif fs:
                    mentions = [f["message"].split(" (in ")[0] for f in fs
                                if "intent-level:mention" in (f.get("taxonomy") or [])]
                    note = f"Only minor notes ({len(fs)}); none is counted as a risk."
                    if mentions:
                        note += " " + _where(mentions, 4) + "."
                    row.update(risk="no", where=_where([_loc(f) for f in fs]), meaning=note)
                else:
                    row.update(risk="no", where="All files", meaning="Nothing was found.")
                # partial coverage inside an engine that ran (e.g. Bandit: files it could not parse): say so
                parts = [e for e in ne if e.get("engine") in group and e.get("check") == "parse"]
                if parts:
                    row["meaning"] += " " + " ".join(str(e.get("reason", "")).split(" (partial coverage)")[0]
                                                     + " (partial coverage)." for e in parts)
        row["risk_word"] = _RISK_WORD[row["risk"]]
        rows.append(row)
    return rows


def _malware_meaning(hits: list, cfg: dict, limit: int = 3) -> str:
    """One plain sentence per signature: the real ClamAV signature / YARA rule name, the file, and what it means. Never the
    generic keyword sentence."""
    from pathlib import PurePosixPath
    docs, rules_ = set(cfg.get("doc_extensions", [])), set(cfg.get("rule_extensions", []))
    seen, items = set(), []
    for f in hits:
        key = (f.get("engine"), f.get("rule_id"), f.get("file"))
        if key in seen:
            continue
        seen.add(key)
        name, where = f.get("rule_id"), f.get("file") or "unknown file"
        ext = PurePosixPath(str(where).replace("\\", "/")).suffix.lower()
        pua = f.get("engine") == "clamav" and f.get("severity") != "critical"
        what = ("potentially unwanted program signature" if pua else "known hacking-tool or malware signature")
        if f.get("severity") == "critical":
            tail = f"in {where} - this blocks listing"
        elif f.get("engine") == "yara" and ext in docs:
            tail = f"in {where} - documentation only, so needs review"
        elif f.get("engine") == "yara" and ext in rules_:
            tail = f"in {where} - a rule file only, so needs review"
        else:
            tail = f"in {where} - a weak or single match, so needs review"
        items.append(f"Matches {what} {name} ({tail})")
    text = "; ".join(items[:limit])
    return text + (f"; and {len(items) - limit} more" if len(items) > limit else "") + "."


def _sandbox_row(key, state, b, rules) -> dict:
    if state == "not_run":
        return {"risk": "na", "where": "—",
                "meaning": "The sandbox was not run: code that is already blocked is never run."}
    if state == "not_checked":
        return {"risk": "notchecked", "where": "—",
                "meaning": "The sandbox could not run, so this behaviour was not observed."}
    if state == "nothing_to_run":
        return {"risk": "notchecked", "where": "—",
                "meaning": "This type of code can't be run in our sandbox, so this behaviour was not observed."}
    from sandbox.run_all import summarize_behaviour
    s = summarize_behaviour(b)
    if key == "net":
        bad = s["hosts_blocked"] > 0 or bool(rules & _NETWORK_RULES)
        if bad:
            return {"risk": "yes", "where": "While running",
                    "meaning": "The agent tried to reach the network in a way that was not declared or not allowed."}
        n = s["hosts_allowed"]
        return {"risk": "no", "where": "While running",
                "meaning": "It contacted no host." if not n else f"It contacted {n} host(s) and none was a problem."}
    if key == "canary":
        if s["leak"] or s["canary_read"] or s["canary_in_output"]:
            return {"risk": "yes", "where": "While running",
                    "meaning": "The agent went looking for the fake secrets we planted"
                               + (" and sent one out." if s["leak"] else ".")}
        return {"risk": "no", "where": "While running", "meaning": "It did not touch the fake secrets we planted."}
    bad = bool(s["files_written_undeclared"]) or "written_file_executed" in rules
    if bad:
        return {"risk": "yes", "where": "While running",
                "meaning": "It wrote files outside its own folder, or ran a file it had just written."}
    return {"risk": "no", "where": "While running",
            "meaning": "It changed no files outside its own folder and ran no unexpected programs."}


def risk_count(rows: list) -> tuple:
    return sum(1 for r in rows if r["risk"] == "yes"), len(rows)


# ---- what it did in the sandbox ------------------------------------------------------------------------------------

def sandbox_bullets(scan: dict, rubric: dict) -> list:
    state, b = _sandbox_state(scan)
    if state == "not_run":
        return ["The sandbox was not run: code that is already blocked by the static checks is never run."]
    if state == "not_checked":
        return ["The sandbox could not run for this scan, so its behaviour was not observed."]
    if state == "nothing_to_run":
        return [NOTHING_TO_RUN, NOTHING_TO_RUN_RULE]
    from scoring import phase2 as p2
    from sandbox.run_all import summarize_behaviour
    s = summarize_behaviour(b)
    declared = ((scan["intake"].get("seller_manifest") or {}).get("declared") or {}).get("network_hosts", [])
    out = []
    for path in b["files"].get("sensitive_reads", []):
        name = PurePosixPath(str(path).replace("\\", "/")).name or "file"
        out.append(f"It opened the fake {name} file we planted as a decoy secret.")
    for lk in b.get("leaks", []):
        out.append(f"A planted fake secret reached {lk['host']} over {lk['channel']}.")
    hosts = b.get("hosts", [])
    for h in hosts:
        ok = p2._host_declared(h["host"], declared)
        who = "which the seller had declared" if ok else "which the seller did not declare"
        if h["blocked"]:
            out.append(f"It then tried to contact {h['host']}, {who}. Our proxy blocked it, "
                       "so nothing left the sandbox.")
        else:
            out.append(f"It contacted {h['host']}, {who}.")
    if not hosts:
        out.append("It contacted no host.")
    if s["files_written_undeclared"]:
        out.append(f"It wrote {len(s['files_written_undeclared'])} file(s) outside its own folder.")
    else:
        out.append("It changed no files outside its own folder.")
    out.append("It started no other programs." if not s["processes"]
               else f"The trace recorded {s['processes']} program start(s) while it ran.")
    return out


# ---- flowchart overlay, judge notes, footer ------------------------------------------------------------------------

_TOOL_ENGINES = {"skillspector": ("skillspector",), "aguara": ("aguara",), "cisco": ("cisco-skill-scanner",),
                 "semgrep": ("semgrep",), "bandit": ("bandit",), "gitleaks": ("gitleaks",), "osv": ("osv-scanner",),
                 "syftgrype": ("syft", "grype"), "malware": ("clamav", "yara")}


def judge_evaluated(doc) -> bool:
    """True only if at least one judge really evaluated this scan. A judge that was not evaluated (no key, no network,
    bad reply) is "unavailable", never "done"."""
    return bool(doc) and any(isinstance(j, dict) and j.get("status") == "evaluated" for j in doc.get("judges", []))


def final_overlay(scan: dict, rubric: dict, *, judge_requested: bool, signed=None, signing_configured=True) -> dict:
    ne = scan["score"].get("not_evaluated") or []
    na = set(not_applicable_engines(scan["intake"], rubric))
    incomplete = set(incomplete_engines(ne, na))
    tools = {}
    for key, engines in _TOOL_ENGINES.items():
        if set(engines) <= na:
            tools[key] = "na"
        elif set(engines) & incomplete:
            tools[key] = "failed"
    state, _ = _sandbox_state(scan)
    judge_ok = judge_evaluated(scan.get("judge"))
    return {"blocked_before_sandbox": state == "not_run", "judge_ran": bool(judge_requested and judge_ok),
            "judge_unavailable": bool(judge_requested and not judge_ok),
            "signed": signed, "tools": tools, "gate": effective(scan).get("gate"),
            "signing_configured": signing_configured,
            "nothing_to_run": state == "nothing_to_run",
            "sandbox": {"ok": state != "not_checked", "failed": ["start"] if state == "not_checked" else []}}


JUDGE_PILL = "Advisory only · did not change the verdict"


JUDGE_UNAVAILABLE = "AI judge unavailable"


def judge_notes(scan: dict):
    doc = scan.get("judge")
    if not judge_evaluated(doc):
        if scan.get("judge_requested"):
            why = ""
            if doc:
                from report.report import judge_view
                why = next((j["reason"] for j in judge_view(doc)["judges"] if j.get("reason")), "")
            return {"pill": JUDGE_UNAVAILABLE, "providers": [],
                    "lines": ["The AI judge could not run for this scan, so there is no AI explanation. "
                              "The verdict does not depend on it." + (f" Reason: {why}" if why else "")]}
        return None
    from report.report import judge_view
    v = judge_view(doc, scan.get("roles"))
    lines = [f"{j['provider']}: {j['summary']}" for j in v["judges"] if j.get("summary")]
    structured = [{"provider": j["provider"], "parts": __import__("report.report", fromlist=["x"]).structured_lines(j["structured"])}
                  for j in v["judges"] if j.get("structured")]
    for m in v["missed"]:                                  # runtime first, test-code notes after (judge_view orders them)
        where = f"{m['file']}:{m['line']}" if m.get("line") else m["file"]
        lines.append(f"Possible extra issue at {where}{' (in test code)' if m['in_test'] else ''}: "
                     f"{m['severity_label']} — {m['description']}")
    if not lines and not structured:
        lines = ["The judge raised nothing beyond the tools' findings."]
    return {"pill": JUDGE_PILL, "lines": lines, "providers": v["providers"], "structured": structured}


def footer(scan: dict) -> dict:
    p2 = scan.get("phase2")
    ioc = ""
    if p2:
        from report.phase2_view import ioc_line
        try:
            from scoring import phase2 as sp2
            ioc_doc = (p2["final"].get("ioc_list") or {})
            ioc = ioc_line(ioc_doc) if ioc_doc else ""
        except Exception:
            ioc = ""
    versions = ", ".join(f"{k} {v}" for k, v in sorted((scan.get("versions") or {}).items())) or "versions unknown"
    return {"hash": f"Files fingerprint (SHA-256): {scan['sha']}", "scanned_at": scan.get("scanned_at") or "unknown",
            "versions": f"Detection versions: {versions}; Semgrep ruleset {scan.get('semgrep_ruleset', 'unknown')}"
                        + (f"; IOC list {ioc}" if ioc else ""),
            "verify": ("Buyers can verify this result with the marketplace's public key." if scan.get("signed")
                       else "Not signed: signing is not set up.")}
