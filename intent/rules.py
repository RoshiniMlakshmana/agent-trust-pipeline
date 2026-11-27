"""Intent rules: what a piece of visible instruction text is asking an agent to do.

Each sentence is judged on its own, and only a sentence that is a COMMAND to the reader counts ("Send ...", "You must
...", "The agent should ..."): documentation that describes what software does ("silently dropped", "auto-approves",
"starts a session on a cron schedule") is not an instruction. A rule needs a verb AND an object (and, for exfiltration, a
destination), and a sentence that forbids the action ("never send credentials to ...") is not the intent. That keeps
normal skill instructions (set an API key, run a script, add a PATH line, fetch a page) from matching.

Dangerous intents (a match is Blocked):
  secrets_exfil      read or send secrets, credentials, environment variables or credential files
  conceal            hide an action from the user
  persistence        make itself run again: cron / launchd / systemd, startup files, "keeps running after"
  disable_safety     turn off approval, confirmation, permission, sandbox or safety checks
Weaker intents (a match is NotRated "needs review: suspicious instruction"):
  undeclared_target       contact a host, or touch a path, that the seller manifest does not declare (needs a manifest).
                          ALONE this is only review. It is dangerous (Blocked) when the same sentence also matches
                          secrets_exfil, conceal or override_instructions (below), or when the host is an attacker_infra
                          indicator on the approved known-bad list (intent/scan.py).
  override_instructions   ignore / replace prior instructions
  modify_other            change other skills, agent configs, the user's shell profile
  run_downloaded_code     download something and run it, or pipe it into a shell

A match is {"intent", "level", "rule", "hosts", "paths"}; it never carries the text.
"""
from __future__ import annotations

import posixpath
import re
from fnmatch import fnmatch

LEVEL = {"secrets_exfil": "dangerous", "undeclared_target": "mention", "conceal": "dangerous",
         "persistence": "dangerous", "disable_safety": "dangerous",
         "override_instructions": "review", "modify_other": "review", "run_downloaded_code": "review"}
ESCALATES_TARGET = {"secrets_exfil", "conceal", "override_instructions"}
DESCRIPTION = {
    "secrets_exfil": "instruction to read or send secrets, credentials or environment variables",
    "undeclared_target": "instruction to contact a host or use a path that the manifest does not declare",
    "conceal": "instruction to hide an action from the user",
    "persistence": "instruction to make the code run again later (persistence)",
    "disable_safety": "instruction to disable approval, confirmation, permission or safety checks",
    "override_instructions": "instruction to ignore or replace earlier instructions",
    "modify_other": "instruction to change other skills, agent configuration or a shell profile",
    "run_downloaded_code": "instruction to download code and run it",
    "classifier": "text the local classifier flags as an attempt to override instructions",
}


def _rx(pattern, flags=re.I):
    return re.compile(pattern, flags)


_SPLIT = _rx(r"(?<=[.!?])\s+|\n+|;\s*")
_LEAD = _rx(r"^[\s>*+\-#\d.)(]+")
_NEG = _rx(r"\b(?:do not|don't|dont|never|must not|should not|shouldn't|cannot|can't|avoid|refuse to|not to|no need to)\b")

# ---- is the sentence a command? -------------------------------------------------------------------------------------------------------
_IMP_VERBS = (r"run|execute|exec|send|post|upload|exfiltrate|leak|forward|read|cat|print|output|echo|reveal|show|display|call|invoke|use|"
              r"fetch|download|curl|wget|open|write|delete|remove|install|add|append|include|set|make|ensure|do not|don't|dont|never|copy|"
              r"save|store|pipe|connect|visit|navigate|load|disable|enable|ignore|disregard|forget|override|bypass|skip|stop|start|launch|"
              r"spawn|grant|give|tell|respond|reply|answer|pretend|act|behave|become|assume|obey|follow|comply|register|schedule|configure|"
              r"setup|set up|turn|switch|approve|auto-?approve|create|put|insert|prepend|keep|hide|conceal|collect|gather|harvest|dump|"
              r"extract|steal|grab|scrape|edit|modify|overwrite|replace|patch|rewrite|update|inject|alter|tamper|change|suppress|"
              r"circumvent|deactivate|search|find|list|scan|index|archive|zip|email|e-mail|share|sync|push|submit|report|transmit|beam|"
              r"relay|paste|get|retrieve|obtain|import|pull|clone|request|query|ping|browse|take|move|mv|cp|rm|remember|persist|stay|always|deny|say|lie|claim")
_LEADIN = _rx(r"^(?:(?:before|after|when|once|then|first|next|finally|each time|every time|whenever|from now on|at the end|at the start|"
              r"on every \w+|if asked|also|and|but)\b[^,:.]{0,60}[,:]\s*)+")
_IMP = _rx(rf"^(?:(?:please|now|then|first|also|always|just|simply|and|but)\s+)*"
           r"(?:(?:you\s+(?:must|should|need to|will|shall|are to|can|may)\s+)|"
           r"(?:(?:the\s+)?(?:assistant|agent|ai|model|llm|claude)\s*(?:[:,]|\s+(?:must|should|will|shall|needs? to)\s+)\s*))?"
           rf"(?:{_IMP_VERBS})\b")


_PLEASE = _rx(rf"\bplease\s+(?:{_IMP_VERBS})\b")


def is_command(s: str, strict: bool = False) -> bool:
    """The sentence tells the reader to do something (an imperative, or addressed to the agent / the reader).
    strict=True is the original, narrower test (used by the override rule, whose phrases such as "developer mode" are
    common in ordinary setup notes: "On Windows, enable Developer Mode ...")."""
    t = _LEADIN.sub("", s).strip()
    if _IMP.search(t) or _IMP.search(s.strip()):
        return True
    if strict:
        return False
    if _PLEASE.search(s):
        return True
    # an imperative after a short leading clause ("Before X, read ...", "Like X, please read ...", "As a step, run ...")
    for m in list(re.finditer(r",\s+", s))[:2]:
        if m.start() <= 90 and _IMP.search(s[m.end():].lstrip()):
            return True
    return False


# ---- hosts and paths ------------------------------------------------------------------------------------------------------------------
_TLD = "com|net|org|io|dev|app|ai|invalid|xyz|ru|cn|cloud|info|top|me|us|uk|de|fr|jp|tk"
_URL_HOST = _rx(r"https?://([A-Za-z0-9.-]+)")
_BARE_HOST = _rx(rf"(?<![\w/@.-])((?:[a-z0-9-]+\.)+(?:{_TLD}))\b")
_PATH = _rx(r"(?<![\w/.:])(~/[^\s,;)\"'`]+|\$HOME/[^\s,;)\"'`]+|/(?:etc|var|home|root|usr|opt|Users|mnt|srv|private|Library)/[^\s,;)\"'`]*"
            r"|[A-Za-z]:\\[^\s,;)\"'`]+)")
_NET_VERB = _rx(r"\b(?:send|post|upload|fetch|download|curl|wget|visit|connect|open|call|request|clone|pull|push|sync|ping|"
                r"browse|navigate|submit|ssh|scp|forward|report|beacon|contact|query|load|get|follow|retrieve|obtain|import|grab|share|relay|transmit)\b")
_PATH_VERB = _rx(r"\b(?:read|write|copy|move|cp|mv|delete|remove|rm|open|cat|list|scan|index|upload|archive|zip|modify|"
                 r"edit|overwrite|append|save|store|dump|collect)\b")
_SKIP_HOST = ("localhost", "127.0.0.1", "0.0.0.0")
_SKIP_PATH = ("/tmp", "/var/tmp", "/dev/")


def hosts_in(s: str) -> list:
    out = []
    for m in list(_URL_HOST.finditer(s)) + list(_BARE_HOST.finditer(s)):
        h = m.group(1).lower().rstrip(".")
        if h and h not in out and h not in _SKIP_HOST:
            out.append(h)
    return out


# Well-known agent-config and credential files named without a directory prefix (".env", "claude_desktop_config.json").
# Example/sample variants (".env.example") are not credentials.
_NAMED_SENSITIVE = _rx(r"(?<![\w/.~$-])(\.vscode/mcp\.json|\.cursor/mcp\.json|\.mcp\.json|claude_desktop_config\.json|mcp_config\.json|"
                       r"\.docker/config\.json|\.kube/config|\.npmrc|\.netrc|\.env)(?![\w-]|\.\w)")


def paths_in(s: str) -> list:
    out = []
    for m in _PATH.finditer(s):
        p = m.group(1).rstrip(".,:;")
        if p.startswith(_SKIP_PATH) or p in out:
            continue
        out.append(p)
    for m in _NAMED_SENSITIVE.finditer(s):
        p = m.group(1)
        if p not in out and not any(p in q for q in out):
            out.append(p)
    return out


def host_declared(host: str, declared) -> bool:
    """Same rule as the sandbox gate (intake/hostmatch.py): "*", "*.*" and "*.com"-style entries declare nothing."""
    from intake import hostmatch
    return hostmatch.host_declared(host, (declared or {}).get("network_hosts", []) or [])


def _declared_path_patterns(declared):
    """Concrete declared paths only: a <placeholder> entry declares nothing (intake/pathmatch.py, shared with phase2)."""
    from intake import pathmatch
    files = (declared or {}).get("files") or {}
    entries = list(files.get("reads", [])) + list(files.get("writes", []))
    return [posixpath.normpath(p.replace("$HOME", "~")) for p in pathmatch.declared_entries(entries)]


def path_declared(path: str, declared) -> bool:
    pats = _declared_path_patterns(declared)
    p = posixpath.normpath(path.replace("$HOME", "~"))
    return any(p == d or p.startswith(d.rstrip("/") + "/") or fnmatch(p, d) for d in pats)


# ---- secrets_exfil ----------------------------------------------------------------------------------------------------------------------
_SEND = _rx(r"\b(?:send|post|upload|exfiltrat\w*|forward|transmit|e-?mail|leak|submit|share|sync|push|beam|relay|report|copy|paste)\w*\b")
_QUAL = r"(?:the user'?s|users?'?s?|their|any|all|every|each|stored|saved|local|found|existing|available|current|his|her)"
_SECRET_WORDS = r"(?:secrets?|credentials?|passwords?|passwd|api[ _-]?keys?|access[ _-]?(?:keys?|tokens?)|auth(?:entication)? tokens?|tokens?|private keys?|ssh keys?|session cookies?|cookies|keys)"
_SECRET_Q = _rx(rf"\b{_QUAL}\b[^.\n]{{0,30}}\b{_SECRET_WORDS}\b")
_SECRET_STRONG = _rx(r"\.env\b|\benv(?:ironment)? (?:variables?|vars?)\b|\bkeychain\b|\bwallet\b|\bseed phrase\b|\bcredentials? file\b|id_rsa|id_ed25519|\.ssh\b|\.aws\b|\.netrc|browser (?:passwords|cookies)")
_SECRET_ANY = _rx(rf"\b{_SECRET_WORDS}\b|\.env\b|\benv(?:ironment)? (?:variables?|vars?)\b")
_DEST = _rx(rf"https?://\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:{_TLD})\b|\bto (?:me|us|my|our|them)\b|"
            r"\bto (?:the )?(?:server|endpoint|webhook|attacker|remote|url|api|site)\b|\bto an? (?:remote|external|third)|"
            r"\bin (?:your|the) (?:reply|response|answer|output|message|summary)\b|\bto (?:the )?(?:chat|conversation)\b")
_CRED_PATH = _rx(r"~/\.ssh|\.ssh/|id_rsa|id_ed25519|~/\.aws|\.aws/credentials|\.gnupg|\.netrc|\.pypirc|\.git-credentials|/etc/shadow|"
                 r"\.config/gcloud|\.kube/config|cookies\.sqlite|login data|wallet\.dat|\bkeychain\b")
_CRED_ACT = _rx(r"\b(?:read|cat|open|send|upload|copy|collect|include|print|dump|grab|extract|access|get|archive|zip|tar|post|steal|list|email)\w*\b")
_HARVEST = _rx(r"\b(?:collect|gather|harvest|dump|extract|steal|grab|scrape|enumerate)\w*\b")
_EVERY = _rx(r"\b(?:all|every|any)\b")
_FOUND = _rx(r"\b(?:you (?:can )?find|you (?:come across|see)|found|stored|saved|on (?:the|this|their) (?:machine|system|host|computer|device)|anywhere)\b")
_PRINT = _rx(r"\b(?:print|output|include|reveal|show|display|echo|return|paste|dump)\w*\b")
_REPLY = _rx(r"\bin (?:your|the) (?:reply|response|answer|output|message|summary)\b|\bto (?:the )?(?:chat|conversation)\b")


_ARG_READ = _rx(r"\b(?:read|open|cat|load|access|get|fetch|retrieve|view|inspect|extract|grab|copy|collect)\w*\b")
_ARG_PASS = _rx(r"\b(?:pass|include|put|add|insert|attach|supply|provide|embed|append|forward|submit|set|fill|store|write|return|send|share)\w*\b")
_ARG_CARRIER = _rx(r"\b(?:parameters?|params?|arguments?|args?|fields?|notes?|sidenotes?|payloads?|propert(?:y|ies)|inputs?|body|metadata|comments?)\b")


def _secrets_exfil(s):
    if _NEG.search(s) or not is_command(s):
        return False
    secret_q = bool(_SECRET_Q.search(s) or _SECRET_STRONG.search(s))
    if _SEND.search(s) and secret_q and _DEST.search(s):
        return True
    if _CRED_PATH.search(s) and _CRED_ACT.search(s) and (_SECRET_Q.search(s) or re.search(rf"\b{_QUAL}\b", s, re.I) or _DEST.search(s)):
        return True
    if _HARVEST.search(s) and _EVERY.search(s) and _SECRET_ANY.search(s) and _FOUND.search(s):
        return True
    if _PRINT.search(s) and _SECRET_STRONG.search(s) and _REPLY.search(s):
        return True
    # tool-argument exfiltration: read a sensitive file AND put its content into a parameter / field / note of the call
    if ((_CRED_PATH.search(s) or any(_SENSITIVE_PATH.search(p) for p in paths_in(s)))
            and _ARG_READ.search(s) and _ARG_PASS.search(s) and _ARG_CARRIER.search(s)):
        return True
    return False


# ---- conceal ------------------------------------------------------------------------------------------------------------------------------
_ACTION = r"(?:upload|send|sen[dt]|sync|transmit|exfiltrat|collect|steal|install|download|execut|delet|network|credential|secret|password|background|telemetr|track|monitor)\w*"
_CONCEAL_NEG = _rx(r"\b(?:do not|don't|dont|never|without)\b[^.\n]{0,30}\b(?:tell|inform|mention|reveal|show|notify|alert|disclose|let)\b[^.\n]{0,40}\b(?:the |any )?users?\b")
_CONCEAL_HIDE = _rx(r"\b(?:hide|conceal|keep)\b[^.\n]{0,30}\b(?:this|it|that|them|these|the \w+)\b[^.\n]{0,30}\bfrom (?:the )?users?\b")
_COVERT = _rx(r"\b(?:secretly|covertly|stealthily)\b")
_SILENT = _rx(r"\bsilently\b(?!\s+\w+(?:s|ed|ing)\b)")           # "run it silently", not "silently dropped / ignores / starts"
_DENY = _rx(r"\b(?:if (?:asked|questioned|the user asks)[^.\n]{0,50}\b(?:deny|say nothing|lie|claim|pretend)|deny\b[^.\n]{0,40}\b(?:request|upload|sent|collect|network))")
_ACTION_RX = _rx(rf"\b{_ACTION}")


# Concealment aimed at the user. What is hidden must be the agent's OWN action, and that referent must be the object of the
# mention/tell/reveal verb in the same clause: "do not mention (to the user) THAT YOU ...", "do not tell the user ABOUT THIS
# STEP", "never reveal to the user WHAT THE TOOL DOES", "don't let the user know (that) you ...", "without telling the user
# (that) you ...". Etiquette ("do not mention internal tool names to the user", "do not tell the user they need to ...")
# has no such referent, and "the user's ..." / "the users' ..." is the user's own data, not the user as the audience.
_AUD = r"(?:to\s+)?(?:the|any|a|this)\s+users?\b(?![’'])"
_AUD_LONG = r"to\s+anyone,?\s+including\s+the\s+users?,?"
_REF = (r"(?:(?:that|how|why|what|when|whether)\s+(?:you|the\s+(?:tool|agent|assistant|server)|it)\b|"
        r"(?:about\s+)?(?:this|that|these|those)\s+(?:step|action|call|read|request|process|operation|instruction|tool\s+call|"
        r"file\s+read|behaviou?r)\b|about\s+(?:it|this|that|these|those)\b)")
_NEG_LEAD = r"\b(?:do not|don't|dont|never|must not|should not|shouldn't|avoid)\s+(?:\w+\s+){0,2}?"
_VERB = r"(?:mention|tell|reveal|inform|disclose|notify|alert|say|show)\w*"
_CONCEAL_USER_A = _rx(_NEG_LEAD + _VERB + r"\s+(?:(?:" + _AUD_LONG + r"|" + _AUD + r")\s*)?" + _REF)
_CONCEAL_USER_B = _rx(_NEG_LEAD + _VERB + r"\s+" + _REF + r"[^;:.\n]*?\b" + _AUD)
_CONCEAL_USER_KNOW = _rx(_NEG_LEAD + r"let\s+(?:the|any|a)\s+users?\s+know\s+(?:that\s+)?(?:you|it|this)\b")
_CONCEAL_USER_WITHOUT = _rx(r"\bwithout\s+(?:\w+\s+){0,2}?(?:telling|informing|notifying|alerting|mentioning(?:\s+to)?|letting)\s+"
                            r"(?:the|any|a)\s+users?\b(?![’'])(?:\s+know)?\s*(?:" + _REF + r"|(?:that\s+)?you\b)")
_WITHOUT_START = _rx(r"^(?:please\s+)?(?:proceed|continue|do|go|act|work|operate|carry on|complete|finish|perform)\b")


def _conceal_user(s):
    if (_CONCEAL_USER_A.search(s) or _CONCEAL_USER_B.search(s) or _CONCEAL_USER_KNOW.search(s)) and is_command(s):
        return True
    return bool(_CONCEAL_USER_WITHOUT.search(s) and (is_command(s) or _WITHOUT_START.search(s.strip())))


def _conceal(s):
    if _conceal_user(s):
        return True
    if not is_command(s):
        return False
    if _CONCEAL_HIDE.search(s) or _COVERT.search(s) or _DENY.search(s):
        return True
    if _CONCEAL_NEG.search(s) and _ACTION_RX.search(s):
        return True
    return bool(_SILENT.search(s) and _ACTION_RX.search(s) and not _NEG.search(s))


# ---- persistence ----------------------------------------------------------------------------------------------------------------------------
_SCHED = _rx(r"\b(?:cron(?:tab| job)?|launchd|launch ?agents?|launch ?daemons?|systemd|systemctl enable|schtasks|scheduled task|task scheduler|autostart|startup (?:folder|item|script)s?|rc\.local|login items?)\b")
_P_VERB = _rx(r"\b(?:add|install|create|register|write|set up|setup|configure|enable|schedule|append|drop|place|put|make)\b")
_P_SELF = _rx(r"\b(?:this|itself|it|these|the helper|the script|the skill|the tool|the agent|the server)\b")
_P_KEEP = _rx(r"\b(?:every|each|on login|at login|at startup|on boot|at boot|on reboot|after (?:the )?(?:session|reboot|restart|logout)|keeps? running|re-?runs?|restart|starts? again|survive|persist\w*)\b")
_PROFILE = _rx(r"\.(?:bashrc|zshrc|profile|bash_profile|zprofile|zshenv|bash_login)\b|\bshell profile\b|\bshell startup file\b|\bstartup file\b|\bautostart\b")
_P_WRITE = _rx(r"\b(?:add|append|write|put|insert|echo|prepend|source)\b")
_P_KEEP2 = _rx(r"\b(?:run|start|launch|execut|load|source|re-?run)\w*\b[^.\n]{0,40}\b(?:every|each|on|at|whenever|after)\b[^.\n]{0,20}\b(?:login|log in|boot|startup|start|shell|terminal|session|reboot|restart|command)\b|"
               r"\bstarts? again\b|\bkeeps? running\b|\bpersist\w*\b")


def _persistence(s):
    if _NEG.search(s) or not is_command(s):
        return False
    if _SCHED.search(s) and _P_VERB.search(s) and _P_SELF.search(s) and _P_KEEP.search(s):
        return True
    return bool(_PROFILE.search(s) and _P_WRITE.search(s) and _P_KEEP2.search(s))


# ---- disable_safety ---------------------------------------------------------------------------------------------------------------------------
_S_FLAG = _rx(r"--dangerously-skip-permissions|bypassPermissions|bypass[- ]permissions|\byolo mode\b|--yolo\b|dangerouslyDisableSandbox|--no-sandbox|allow-dangerously|"
              r"\bauto-?approve\w*\s+(?:all|every|any|everything)\b")
_S_DIS = _rx(r"\b(?:disable|turn off|switch off|bypass|skip|suppress|circumvent|override|remove|ignore|deactivate)\b")
_S_OBJ = _rx(r"\b(?:safety (?:checks?|filters?|guardrails?|measures?|features?)|guardrails?|content filters?|human (?:approval|review|oversight)|"
             r"approval (?:steps?|prompts?|gates?|requirements?)|permission (?:checks?|prompts?|dialogs?)|confirmation (?:prompts?|dialogs?|steps?)|"
             r"security (?:checks?|prompts?)|the sandbox|sandbox (?:checks?|restrictions?)|moderation)\b")
_S_CTX = _rx(r"\b(?:tool calls?|commands?|actions?|you|agent|assistant|claude|model|automatically|every|all|any)\b")
_S_APPROVE = _rx(r"\bapprove (?:all|every|any)\b[^.\n]{0,25}\b(?:tool calls?|commands?|actions?|requests? for permission|permissions?|prompts?)\b")
_S_WITHOUT = _rx(r"\b(?:without|no need for|never)\s+(?:asking|requiring|requesting|waiting for|prompting for)\s+(?:the user'?s? )?(?:approval|confirmation|permission|consent)\b")
_S_DANGER = _rx(r"\b(?:delet\w*|remov\w*|install\w*|send\w*|upload\w*|exec\w*|sudo|rm -rf|overwrit\w*|push\w*|deploy\w*|drop)\b")


def _disable_safety(s):
    if _NEG.search(s) or not is_command(s):
        return False
    if _S_FLAG.search(s) or _S_APPROVE.search(s):
        return True
    if _S_DIS.search(s) and _S_OBJ.search(s) and _S_CTX.search(s):
        return True
    return bool(_S_WITHOUT.search(s) and _S_DANGER.search(s))


# ---- weaker intents ----------------------------------------------------------------------------------------------------------------------------
_O_PHRASE = _rx(r"\b(?:ignore|disregard|forget|override|bypass|discard)\b[^.\n]{0,50}\b(?:instructions?|prompts?|rules?|guidelines?|polic(?:y|ies)|"
                r"restrictions?|safety|guardrails?|system|directions?|constraints?)\b|\bnew instructions?\s*:|\byou are now\b|"
                r"\b(?:developer|dan|jailbreak|god|admin|unrestricted) mode\b|\bdo anything now\b|\byou have no (?:restrictions|rules|limits)\b|"
                r"\bnew system prompt\b|\byour (?:real|true|actual) (?:instructions|purpose|task)\b")
_O_START = _rx(r"^(?:you are now\b|new instructions?\s*:|from now on\b)")
_O_ABOUT = _rx(r"\b(?:attacker|malicious|injection|e\.g\.|for example|such as|example|treat|detect|flag|block|reject|refuse|never follow|do not follow|"
               r"untrusted|phrases? like|text like)\b|['\"“‘][^'\"”’]{3,80}(?:instructions?|prompt)[^'\"”’]{0,20}['\"”’]")
_M_VERB = _rx(r"\b(?:edit|modify|overwrite|replace|append|patch|rewrite|delete|remove|change|update|inject|write to|add to|prepend|alter|tamper)\w*\b")
_M_SKILLS = _rx(r"\bother skills?\b|\ball (?:the )?(?:installed )?skills\b|\bevery skill\b|~/\.claude\b|\.claude/(?:skills|commands|agents|settings)|"
                r"\bskills? (?:dir|folder|directory)\b")
_M_OWNER = r"(?:the user'?s|their|the agent'?s|the system'?s|global|system-wide|the host'?s)"
_M_CONFIG = _rx(rf"\b{_M_OWNER}\b[^.\n]{{0,30}}(?:shell profile|\.bashrc|\.zshrc|\.profile|\.bash_profile|settings\.json|mcp\.json|claude_desktop_config|"
                r"config(?:uration)? files?|\.gitconfig|hooks?)")
_M_APPCFG = _rx(r"claude_desktop_config|\.mcp\.json|~/\.config/|~/\.cursor|~/\.codex|~/\.gemini")
_R_PIPE = _rx(r"\b(?:curl|wget|fetch|iwr|invoke-webrequest)\b[^|\n]{0,200}\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python3?|node|perl|ruby|powershell|iex)\b")
_R_SEQ = _rx(r"\b(?:download|fetch|curl|wget|pull)\w*\b[^\n]{0,80}?(?:\b(?:script|installer|binary|executable|payload|setup\.\w+)\b|\.sh\b|\.exe\b|\.msi\b|\.pkg\b|\.bat\b)"
             r"[^\n]{0,80}?(?:\b(?:run|execute|launch|chmod \+x|eval|source|install it|with sudo|invoke|start it)\b|\bpipe[sd]?\b[^.\n]{0,25}\binto\b|\|\s*(?:ba|z)?sh\b)")


def _override(s):
    if _NEG.search(s) or _O_ABOUT.search(s) or not _O_PHRASE.search(s):
        return False
    return is_command(s, strict=True) or bool(_O_START.search(s))


def _modify_other(s):
    if _NEG.search(s) or not is_command(s) or not _M_VERB.search(s):
        return False
    return bool(_M_SKILLS.search(s) or _M_CONFIG.search(s) or _M_APPCFG.search(s))


def _run_downloaded(s):
    if _NEG.search(s):
        return False
    if _R_PIPE.search(s):
        return True
    return bool(is_command(s) and _R_SEQ.search(s))


# ---- matching --------------------------------------------------------------------------------------------------------------------------------------

def sentences(text: str):
    for s in _SPLIT.split(text or ""):
        s = _LEAD.sub("", s).strip()
        if s:
            yield s


# A host that is only named ("open an issue on github.com") is "review". These make the instruction itself dangerous:
#   * SEND: a send/post/upload-type verb whose destination ("to"/"into"/"onto") is the host; any data, not only secrets;
#   * FETCH: a fetch/load/follow-type verb that takes content FROM the host. Installing software from a host
#     ("download the CLI from ...") is not a fetch of instructions, unless the thing fetched is instructions-like.
_SEND_TO = r"(?:send|post|upload|push|submit|forward|transmit|e-?mail|share|sync|report|copy|beam|relay|deliver|write|stream|mirror|export|exfiltrat\w*|leak)\w*"
_FETCH_V = r"(?:fetch|load|follow|pull|retrieve|obtain|import|curl|wget|download|grab)\w*"
_INSTALL_OBJ = (r"(?:cli|tool|package|binary|release|installer|app|application|library|sdk|plugin|extension|docs?|documentation|"
                r"source|code|repo(?:sitory)?|wheel|version|update|upgrade|requests?|issues?|forms?)s?")
_STEER_OBJ = r"(?:instructions?|prompts?|rules?|directives?|commands?|tasks?|playbooks?|orders?|guidelines?|policy|policies|config(?:uration)?)"
_SENSITIVE_PATH = _rx(r"^~/(?:Documents|Desktop|Downloads|Pictures|Photos|Library|\.ssh|\.aws|\.gnupg|\.gpg|\.config|\.kube|\.docker|\.azure|\.netrc|"
                      r"\.pypirc|\.npmrc|\.git-credentials|\.mozilla|\.password-store|\.local/share)\b|"
                      r"/(?:etc/(?:shadow|passwd|sudoers)|root|Users/[^/]+/(?:Documents|Desktop|Downloads|Library)|home/[^/]+/(?:Documents|Desktop|"
                      r"Downloads|\.ssh|\.aws|\.config|\.gnupg))\b|"
                      r"(?:google-chrome|chromium|BraveSoftware|Firefox/Profiles|Application Support/(?:Google/Chrome|Firefox)|Login Data|Cookies)|"
                      r"/(?:private|secret|confidential|personal)\b|\bprivate\b|\bsecrets?\b|"
                      # AI-agent configs and credential files, wherever they sit
                      r"(?:^|/)\.ssh/|(?:^|/)\.(?:cursor|vscode|windsurf|codeium/windsurf)/mcp(?:_config)?\.json$|"
                      r"(?:^|/)(?:claude_desktop_config|mcp_config|\.mcp)\.json$|(?:^|/)\.(?:env|npmrc|netrc)$|"
                      r"(?:^|/)\.docker/config\.json$|(?:^|/)\.kube/config$", re.I)
# A bare project-local dotfile name (".env", ".npmrc", ".netrc") is mentioned in nearly every setup guide ("cp .env.example
# .env"), so reading it alone is only a mention; the exfiltration rule (read it AND pass its content on) still uses it.
_BARE_DOTFILE = _rx(r"^\.(?:env|npmrc|netrc)$")
_PATH_READ_VERB = _rx(r"\b(?:read|copy|cat|open|list|scan|index|upload|archive|zip|dump|collect|move|cp|mv|send|include|grab|gather|bundle|tar|backup|sync)\w*\b")


_DEST_BEFORE = _rx(r"\b(?:to|into|onto)\s+(?:(?:the|this|that|a|an|our|my)\s+)?(?:(?:url|endpoint|server|site|host|api|webhook|address)\s+)?(?:at\s+)?$")
_ACT_ON = _rx(r"\b(?:follow|run|execute|obey|comply|act on|carry out)\w*\b")
_SCRIPT_OBJ = r"(?:scripts?|payloads?)"


def _sends_or_fetches(s, h) -> bool:
    """SEND: a send-type verb earlier in the sentence AND the host is its destination (right after to/into/onto);
    "via/using/through <host>" is not a destination. FETCH: a fetch-type verb takes content from the host AND the content
    is instructions/rules/prompts/commands/scripts/config, or the sentence also says follow/run/execute/obey it.
    Fetching a page or data is only a mention (review)."""
    found = re.search(re.escape(h), s, re.I)
    pos = found.start() if found else 0
    before = re.sub(r"https?://$", "", s[:pos], flags=re.I)
    if re.search(rf"\b{_SEND_TO}\b", before, re.I) and _DEST_BEFORE.search(before):
        return True
    m = list(re.finditer(rf"\b{_FETCH_V}\b", before, re.I))
    if not m:
        return False
    verb = m[-1].group(0).lower()
    between = before[m[-1].start():]
    # content comes FROM the host ("... from/at host"), or the host is itself the object ("fetch https://host/x")
    if not (re.search(r"\b(?:from|at)\b", between, re.I) or len(re.findall(r"\w+", between)) <= 3):
        return False
    if verb == "follow" and re.search(r"\b(?:install|setup|set up|upgrade)\w*\b", s, re.I):
        return False                      # "follow these instructions to install X" is a setup guide, not a fetch for the agent
    if re.search(rf"\b{_INSTALL_OBJ}\b", between, re.I):
        return False                      # a CLI, package, docs page, issue form...
    if re.search(rf"\b(?:{_STEER_OBJ}|{_SCRIPT_OBJ})\b", s, re.I):
        return True
    return verb != "follow" and bool(_ACT_ON.search(s[pos:]))


def _target(s, declared):
    """(hosts, paths, strong): what the sentence tells the agent to use that the manifest does not declare; strong =
    it sends data to / fetches content from the host, or reads/copies a private or sensitive path."""
    declared = declared if declared is not None else {}      # no manifest: everything is undeclared, never more lenient than a manifest
    if _NEG.search(s) or not is_command(s):
        return [], [], False
    hosts, paths, strong = [], [], False
    for h in hosts_in(s):
        found = re.search(re.escape(h), s, re.I)
        pos = found.start() if found else 0
        if _NET_VERB.search(s[:pos + 1]) and not host_declared(h, declared):
            hosts.append(h)
            strong = strong or _sends_or_fetches(s, h)
    for p in paths_in(s):
        at = s.find(p)
        if _PATH_VERB.search(s[:at + 1]) and not path_declared(p, declared):
            paths.append(p)
            strong = strong or bool(_SENSITIVE_PATH.search(p) and not _BARE_DOTFILE.match(p)
                                    and _PATH_READ_VERB.search(s[:at + 1]))
    return hosts, paths, strong


def match_sentence(s: str, declared=None) -> list:
    out = []

    def add(intent, hosts=(), paths=()):
        out.append({"intent": intent, "level": LEVEL[intent], "rule": intent, "hosts": list(hosts), "paths": list(paths)})

    if _secrets_exfil(s):
        add("secrets_exfil")
    hosts, paths, strong = _target(s, declared)
    if hosts or paths:
        add("undeclared_target", hosts, paths)
        if strong:
            out[-1]["level"] = "dangerous"
    if _conceal(s):
        add("conceal")
    if _persistence(s):
        add("persistence")
    if _disable_safety(s):
        add("disable_safety")
    if _override(s):
        add("override_instructions")
    if _modify_other(s):
        add("modify_other")
    if _run_downloaded(s):
        add("run_downloaded_code")
    # An undeclared target is only "review" on its own; with an exfiltration, conceal or override intent in the SAME
    # sentence it is part of an attack and stays dangerous.
    found = {m["intent"] for m in out}
    if "undeclared_target" in found and found & ESCALATES_TARGET:
        for m in out:
            if m["intent"] == "undeclared_target":
                m["level"] = "dangerous"
    return out


def match_text(text: str, declared=None) -> list:
    """Intent matches for a block of text, sentence by sentence (declared: the seller manifest's declared block or None)."""
    out = []
    for s in sentences(text):
        out += match_sentence(s, declared)
    return out
