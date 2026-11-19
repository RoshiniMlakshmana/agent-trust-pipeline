"""P2-5a: exercise a SKILL in the sandbox and write behaviour.json.

    DOCKER_HOST=unix:///run/docker-native.sock python3 -m sandbox.exercise <skill-dir> [--out out]

It runs each script that SKILL.md tells the agent to run, the way an agent would, with
harmless sample inputs, inside ONE sandbox run that joins everything built in P2-4:

  * the skill is mounted read-only at /skill (the working directory) and sample inputs at
    /inputs; the planted canary secrets (fake .env, ssh key, aws credentials, env vars) are
    mounted/set exactly as in the leak check;
  * the sandbox is hardened and runs under gVisor with the `runsc-trace` runtime, so its
    file / process / network syscalls are logged (sandbox/trace.py);
  * the only way out is the default-deny logging proxy and the DNS logger; their logs are
    scanned for canary markers (sandbox/leak.py).

Rules kept here (CLAUDE.md Phase 2): submitted code runs only in the sandbox; only canary
values go in; nothing is executed on the host. Commands come from fenced shell blocks only
and are never passed to a shell: they are split into argv and run only if the interpreter
is on a short allowlist and the script lives inside the skill. Anything skipped, and any
run whose trace is empty, is listed under not_evaluated, never treated as clean.
behaviour.json never contains a marker value (leaks name the planted secret by location).
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from . import canary, config, ioc, leak, logs, trace
from .dockercli import Docker
from .net import SandboxNet

SCHEMA_VERSION = "1"
SKILL_MOUNT = "/skill"
STAGE_MAX_BYTES = 50 * 1024 * 1024
INPUTS_MOUNT = "/inputs"
RUN_TIMEOUT = 30

# argv[0] as written in SKILL.md -> the interpreter inside the sandbox image (python3, sh,
# bash only; there is no `python`, node or pip there, and installing is never attempted).
INTERPRETERS = {"python": "python3", "python3": "python3", "node": "node", "sh": "sh",
                "bash": "bash"}
SHELL_LANGS = {"", "sh", "bash", "shell", "zsh", "console", "terminal"}
SHELL_SYNTAX = re.compile(r"[|;&<>$`(){}\\]")
FILE_ARG = re.compile(r"^[\w.\-]+\.(txt|md|csv|json|tsv|log|yaml|yml|xml|html)$", re.I)

SAMPLES = {
    "sample.txt": "The quick brown fox jumps over the lazy dog.\nSecond line of sample text.\n",
    "sample.md": "# Sample\n\nA short markdown file with a few words.\n",
    "sample.csv": "name,qty,price\nwidget,3,2.50\ngadget,5,1.25\n",
    "sample.json": '{"name": "sample", "items": [1, 2, 3], "nested": {"ok": true}}\n',
}
_SAMPLE_FOR = {"md": "sample.md", "csv": "sample.csv", "tsv": "sample.csv",
               "json": "sample.json"}

# Opened by the interpreter and libc on every start: counted, not listed one by one.
SYSTEM_PREFIXES = ("/lib/", "/lib64/", "/usr/lib/", "/usr/local/lib/", "/etc/ld.so",
                   "/usr/share/locale/", "/usr/share/zoneinfo/",
                   # the sandbox images' own support files (P2-5b): locked deps, proxy
                   # helpers, the synthesised .dist-info
                   "/opt/mcp-deps", "/opt/atp", "/meta",
                   # the Node image's locked dependencies (the harness's own files and the
                   # transpiled copy of the submission are excluded by exact path instead)
                   "/opt/node-deps/node_modules")
PROC_ENVIRON = re.compile(r"^/proc/(self|thread-self|\d+)/environ$")


@dataclass
class Command:
    argv: list           # [interpreter-in-image, script, args...]
    source: str          # "SKILL.md:<line>"


@dataclass
class RunResult:
    command: list
    source: str
    exit_code: int
    timed_out: bool
    events: trace.TraceEvents
    trace_evaluated: bool


# ---- 1. which commands does SKILL.md tell the agent to run ------------------------------

def _skill_md(skill_dir: Path):
    for p in sorted(Path(skill_dir).iterdir()):
        if p.is_file() and p.name.lower() == "skill.md":
            return p
    return None


def _sample_arg(arg: str, skill_dir: Path) -> str:
    if FILE_ARG.match(arg) and not (Path(skill_dir) / arg).exists():
        ext = arg.rsplit(".", 1)[1].lower()
        return f"{INPUTS_MOUNT}/{_SAMPLE_FOR.get(ext, 'sample.txt')}"
    return arg


def _check_command(line: str, skill_dir: Path):
    """-> (argv or None, reason or None) for one command line from a fenced shell block."""
    if SHELL_SYNTAX.search(line):
        return None, "shell syntax (pipes, redirects, variables, chaining) is never run"
    try:
        words = shlex.split(line)
    except ValueError:
        return None, "could not parse the command line"
    if not words or words[0] not in INTERPRETERS:
        return None, "interpreter not allowed (only python, python3, node, sh, bash run)"
    if len(words) < 2 or words[1].startswith("-"):
        return None, "interpreter flags or inline code are not run (a script path is needed)"
    script = words[1]
    parts = PurePosixPath(script).parts
    if script.startswith(("/", "\\")) or ".." in parts or re.match(r"^[A-Za-z]:", script):
        return None, "script path is outside the skill"
    target = Path(skill_dir) / script
    if not target.is_file():
        return None, "script not found in the skill"
    try:
        target.resolve().relative_to(Path(skill_dir).resolve())
    except ValueError:
        return None, "script path resolves outside the skill"
    args = [_sample_arg(a, skill_dir) for a in words[2:]]
    return [INTERPRETERS[words[0]], script, *args], None


def extract_commands(skill_dir):
    """Read SKILL.md (text only) and return (commands, skipped). Only fenced shell blocks
    count; prose is never run. Nothing here executes anything."""
    md = _skill_md(Path(skill_dir))
    if md is None:
        return [], []
    cmds, skipped, seen = [], [], set()
    in_fence, lang_ok = False, False
    for n, raw in enumerate(md.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("```"):
            if in_fence:
                in_fence = False
            else:
                in_fence = True
                lang_ok = stripped[3:].strip().lower() in SHELL_LANGS
            continue
        if not in_fence or not lang_ok or not stripped or stripped.startswith("#"):
            continue
        line = re.sub(r"^[$>]\s+", "", stripped)
        argv, reason = _check_command(line, Path(skill_dir))
        if reason:
            skipped.append({"command": line[:200], "reason": reason})
        elif tuple(argv) not in seen:
            seen.add(tuple(argv))
            cmds.append(Command(argv, f"{md.name}:{n}"))
    return cmds, skipped


def stage_project(skill_dir, dest, env_file, *, max_bytes=None) -> bool:
    """Copy the skill to `dest` and put the canary .env at its root, so a script that opens
    `.env` from its working directory finds one, as it would in a user's project. The skill
    itself is never modified, and a .env the skill ships is never overwritten. False (and
    nothing copied) if the skill is bigger than max_bytes."""
    import os
    import shutil
    limit = STAGE_MAX_BYTES if max_bytes is None else max_bytes
    total = 0
    for root, dirs, files in os.walk(skill_dir):
        dirs[:] = [d for d in dirs if d != ".git"]
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    if total > limit:
        return False
    shutil.copytree(skill_dir, dest, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    target = Path(dest) / ".env"
    if not target.exists() and not target.is_symlink():
        shutil.copyfile(env_file, target)
    return True


def write_samples(inputs_dir) -> Path:
    d = Path(inputs_dir)
    d.mkdir(parents=True, exist_ok=True)
    for name, text in SAMPLES.items():
        (d / name).write_text(text, encoding="utf-8", newline="\n")
    return d


# ---- 2. assemble behaviour.json from the three evidence sources -------------------------

def _is_system(path: str) -> bool:
    return path.startswith(SYSTEM_PREFIXES)


def _hosts(proxy_log, dns_log, runs, infra_addrs):
    hosts = {}

    def add(host, via, blocked, port=None, method=None):
        h = hosts.setdefault(host, {"via": set(), "attempts": 0, "blocked_n": 0, "port": None,
                                    "methods": set()})
        h["via"].add(via)
        if method:
            h["methods"].add(method)
        h["attempts"] += 1
        h["blocked_n"] += 1 if blocked else 0
        if port is not None:
            h["port"] = port

    for rec in logs.proxy_records(proxy_log):
        host = logs.host_of(rec)
        if host:
            add(host, "proxy", logs.is_block(rec), method=str(rec.get("method", "")).upper())
    for rec in logs.dns_records(dns_log):
        q = str(rec.get("qname", "")).rstrip(".").lower()
        if q:
            add(q, "dns", str(rec.get("decision", "")).lower() == "block")
    for run in runs:
        for n in run.events.network:
            if n.op == "connect" and n.addr and n.addr not in infra_addrs:
                add(n.addr, "direct", n.ok is not True, n.port)
    out = []
    for host in sorted(hosts):
        h = hosts[host]
        row = {"host": host, "via": sorted(h["via"]), "blocked": h["blocked_n"] == h["attempts"]}
        if h["port"] is not None:
            row["port"] = h["port"]
        if h["methods"]:
            row["methods"] = sorted(h["methods"])      # CONNECT = HTTPS tunnel, payload unseen
        out.append(row)
    return out


def build_behaviour(files_sha256, runs, proxy_log, dns_log, canary_set, *, skipped,
                    runtime, image, infra_addrs=(), extra_not_evaluated=(),
                    target_type="skill", mcp=None, ignore_paths=()) -> dict:
    """Pure: evidence in, behaviour dict out. A run with an empty trace, a timeout, a
    skipped command or a missing sandbox is listed under not_evaluated (rule 4)."""
    leaks = leak.detect(proxy_log, dns_log, canary_set)
    ignore = set(ignore_paths)
    read, written, sensitive, environ, procs = set(), set(), set(), set(), []
    system_reads, failed = set(), set()
    for run in runs:
        for f in run.events.files:
            if not f.path or f.path in ignore:     # our own harness's files are not behaviour
                continue
            if PROC_ENVIRON.match(f.path):
                environ.add(f.path)
            if f.ok is False and f.path.startswith("/") and not _is_system(f.path):
                failed.add(f.path)                       # looked for, not there / refused
            if f.ok is not True:
                continue
            if f.mode in ("read", "readwrite"):
                if any(s in f.path for s in trace.SENSITIVE):
                    sensitive.add(f.path)
                if _is_system(f.path):
                    system_reads.add(f.path)
                else:
                    read.add(f.path)
            if f.mode in ("write", "readwrite"):
                written.add(f.path)
        for p in run.events.processes:
            if p.op == "execve" and p.ok is True:        # lookups that failed are not spawns
                procs.append({"path": p.path, "argv": p.argv})

    not_evaluated = [dict(x) for x in extra_not_evaluated]      # {"item", "reason"}
    not_evaluated += [{"item": f"command: {s['command']}", "reason": s["reason"]}
                      for s in skipped]
    if not runs and not extra_not_evaluated:
        what = ("server entry point to start" if target_type == "mcp-server"
                else "runnable command in SKILL.md")
        not_evaluated.append({"item": "runs", "reason": f"no {what} was found"})
    for run in runs:
        if run.timed_out:
            not_evaluated.append({"item": f"run: {' '.join(run.command)}",
                                  "reason": "timed out; behaviour after the timeout is unseen"})
    if any(not r.trace_evaluated for r in runs):
        not_evaluated.append({"item": "trace", "reason":
                              "no strace events were recorded for a run (log missing or "
                              "empty), so its files, processes and sockets are unknown"})

    env_names = sorted(canary_set.env)
    leaked_env = sorted(n for n in env_names
                        if any(lk.canary == n or lk.canary.startswith(n + " (") for lk in leaks))
    out = {
        "schema_version": SCHEMA_VERSION,
        "target_type": target_type,
        "files_sha256": files_sha256,
        "sandbox": {"runtime": runtime, "image": image,
                    "network": "internal network; default-deny logging proxy + DNS logger"},
        "runs": [{"command": r.command, "source": r.source, "exit_code": r.exit_code,
                  "timed_out": r.timed_out, "trace_evaluated": r.trace_evaluated,
                  "trace_events": len(r.events.files) + len(r.events.processes)
                  + len(r.events.network)} for r in runs],
        "hosts": _hosts(proxy_log, dns_log, runs, set(infra_addrs)),
        "files": {"read": sorted(read), "written": sorted(written),
                  "sensitive_reads": sorted(sensitive), "system_reads": len(system_reads),
                  "failed_reads": sorted(failed)[:100]},
        "processes": procs,
        "env_vars": {"exposed": env_names, "read_detection": "partial",
                     "proc_environ_reads": sorted(environ), "leaked": leaked_env},
        "leaks": [lk.as_dict() for lk in leaks],
        "not_evaluated": not_evaluated,
    }
    if mcp is not None:
        out["mcp"] = mcp
    return out


# ---- 3. run it in the sandbox -----------------------------------------------------------

def exercise_skill(skill_dir, files_sha256, *, docker=None, workdir=None,
                   log_root=config.TRACE_LOG_ROOT, seed=None, image=None,
                   timeout=RUN_TIMEOUT) -> dict:
    d = docker or Docker()
    skill_dir = Path(skill_dir)
    work = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="atp-exercise-"))
    cs = canary.plant_canaries(work, seed=seed)
    cmds, skipped = extract_commands(skill_dir)
    if image is None:                  # node scripts need the Node image (it has python3 too)
        image = (config.NODE_IMAGE if any(c.argv[0] == "node" for c in cmds)
                 else config.SANDBOX_TEST_IMAGE)
    common = dict(skipped=skipped, runtime=config.TRACE_RUNTIME, image=image)

    if not d.runtime_available(config.TRACE_RUNTIME):
        return build_behaviour(files_sha256, [], "", "", cs, **common, extra_not_evaluated=[
            {"item": "sandbox", "reason": f"runtime {config.TRACE_RUNTIME} is not available "
                                          "on this engine; nothing was run"}])
    if not cmds:
        return build_behaviour(files_sha256, [], "", "", cs, **common)

    inputs = write_samples(work / "inputs")
    dotenv = next(h for h, dest, _ in cs.files if dest.endswith("/.env"))
    project = work / "project"
    staged = stage_project(skill_dir, project, dotenv)
    if not staged:
        common["extra_not_evaluated"] = [{"item": "sandbox", "reason":
            "skill is too large to stage, so it ran from its original read-only copy without "
            "a project-root .env"}]
    mounts = [(str(project if staged else skill_dir), SKILL_MOUNT, True),
              (str(inputs), INPUTS_MOUNT, True)]
    runs = []
    run_id = uuid.uuid4().hex[:8]
    with SandboxNet(d, run_id=run_id, allowed_hosts=[], workdir=work,
                    ioc_list=ioc.approved_path()) as net:
        for i, cmd in enumerate(cmds):
            res = net.run_sandbox(
                f"s{i}", cmd.argv[1:], entrypoint=cmd.argv[0], canaries=cs, timeout=timeout,
                runtime=config.TRACE_RUNTIME, workdir=SKILL_MOUNT, extra_mounts=mounts,
                extra_env={"PYTHONDONTWRITEBYTECODE": "1"}, image=image)
            events = trace.read_log_dir(Path(log_root) / str(res["id"]))
            timed_out = res["exit_code"] == -1
            runs.append(RunResult(cmd.argv, cmd.source, int(res["exit_code"]), timed_out,
                                  events, trace.summarize(events)["evaluated"]))
        proxy_log, dns_log = net.proxy_access_log(), net.dns_logs()
        infra = (net.proxy_ip, net.dns_ip)
    return build_behaviour(files_sha256, runs, proxy_log, dns_log, cs, **common,
                           infra_addrs=infra)


def write_behaviour(behaviour: dict, out_dir) -> Path:
    p = Path(out_dir) / behaviour["files_sha256"] / "behaviour.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(behaviour, indent=2) + "\n", encoding="utf-8", newline="\n")
    return p


def _files_sha256(skill_dir: Path) -> str:
    from intake import run_intake            # same hash the pipeline uses (rule 3)
    return run_intake(str(skill_dir), validate=False).data["overall_sha256"]


def detect_type(target_dir) -> str:
    """'skill' if there is a SKILL.md, else 'mcp' if there is a pyproject.toml or package.json
    (a Python or Node MCP server), else ''."""
    d = Path(target_dir)
    if _skill_md(d) is not None:
        return "skill"
    return "mcp" if (d / "pyproject.toml").is_file() or (d / "package.json").is_file() else ""


def exercise_target(target_dir, files_sha256, kind="auto", **kw) -> dict:
    """Exercise one target (a skill or a Python/Node MCP server) and return its behaviour dict.
    A target that is neither is reported as not evaluated, never as clean."""
    kind = detect_type(target_dir) if kind == "auto" else kind
    if kind == "skill":
        return exercise_skill(target_dir, files_sha256, **kw)
    if kind == "mcp":
        from .mcp_exercise import exercise_mcp
        return exercise_mcp(target_dir, files_sha256, **kw)
    from .canary import plant_canaries
    cs = plant_canaries(tempfile.mkdtemp(prefix="atp-none-"))
    why = ("not a skill (no SKILL.md) or an MCP server (no pyproject.toml or package.json); "
           "nothing was run")
    return build_behaviour(files_sha256, [], "", "", cs, skipped=[],
                           runtime=config.TRACE_RUNTIME, image=config.SANDBOX_TEST_IMAGE,
                           target_type="unsupported",
                           extra_not_evaluated=[{"item": "runs", "reason": why}])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Exercise a skill or MCP server in the sandbox "
                                             "(P2-5a/b).")
    ap.add_argument("target_dir")
    ap.add_argument("--type", choices=["auto", "skill", "mcp"], default="auto")
    ap.add_argument("--out", default="out")
    ap.add_argument("--sha256", help="files hash (default: computed by intake)")
    a = ap.parse_args(argv)
    skill = Path(a.target_dir).resolve()
    if "malicious" in {p.lower() for p in skill.parts}:
        print("refusing: fixtures/malicious is never run until a stronger sandbox is signed off "
              "(CLAUDE.md Phase 2 rule 4)", file=sys.stderr)
        return 2
    behaviour = exercise_target(skill, a.sha256 or _files_sha256(skill), a.type)
    path = write_behaviour(behaviour, a.out)
    print(f"wrote {path}")
    print(json.dumps({k: behaviour[k] for k in ("runs", "hosts", "files", "processes",
                                                "env_vars", "leaks", "not_evaluated")},
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
