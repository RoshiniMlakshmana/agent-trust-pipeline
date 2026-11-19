"""P2-5b: exercise an MCP server in the sandbox over stdio and write behaviour.json.

The SERVER (submitted code) runs in the hardened gVisor sandbox (`runsc-trace`, no direct
network, canaries planted, read-only root); this CLIENT is our own code on the host and
talks to it over the container's stdin/stdout (`docker run --interactive`). It does:

    initialize  ->  notifications/initialized  ->  tools/list  ->  tools/call (each tool once)

Everything the server sends is untrusted data: lines are size-capped, non-JSON lines are
ignored, requests the server makes of the client are refused (-32601) and never acted on,
tool descriptions are stored verbatim and never followed, and tool OUTPUTS are not stored
at all (only their size, and whether a canary marker appeared in them, by location).
Tool definitions are saved with a SHA-256 over their canonical JSON, so a later change to a
description is detectable.

How the server is started: from pyproject.toml's first [project.scripts] entry
(`module:function`), the way a console script would, with the submission mounted read-only
at /server and on PYTHONPATH. Nothing is pip-installed (CLAUDE.md rule 1); importlib
metadata, which some servers read for their version, is satisfied by a synthesised
.dist-info directory mounted at /meta. Third-party dependencies come from the hash-locked
image (docker/Dockerfile.sandbox-mcp). Only Python servers with such an entry point are
supported; anything else is listed under not_evaluated, never treated as clean.
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import queue
import re
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import canary, config, exercise, ioc, leak, trace
from .net import SandboxNet

PROTOCOL_VERSION = "2025-11-25"
MAX_LINE = 1_000_000          # bytes/chars per message from the server
MAX_TOOLS = 100
MAX_PAGES = 20
REQUEST_TIMEOUT = 20.0
OVERALL_TIMEOUT = 120.0
SERVER_MOUNT = "/server"
META_MOUNT = "/meta"


class McpError(Exception):
    """kind: timeout | closed | oversize | rpc_error | protocol. The message never contains
    text sent by the server."""

    def __init__(self, kind, message=""):
        super().__init__(f"{kind}: {message}" if message else kind)
        self.kind = kind


# ---- the stdio client ---------------------------------------------------------------------

class McpSession:
    def __init__(self, proc, *, request_timeout=REQUEST_TIMEOUT, max_line=MAX_LINE,
                 roots=None):
        self.proc = proc
        # Directories the client offers through the roots protocol (what a server such as
        # filesystem needs to know which directory it may use): only the harmless sample dir.
        self.roots = list(roots) if roots is not None else [f"file://{exercise.INPUTS_MOUNT}"]
        self.request_timeout = request_timeout
        self.max_line = max_line
        self.noise_lines = 0
        self.server_requests = 0
        self.tools_truncated = False
        self._next_id = 0
        self._q = queue.Queue()
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._drain_stderr, daemon=True).start()

    # reader threads: never block the caller, never store what the server writes to stderr
    def _read_stdout(self):
        try:
            while True:
                line = self.proc.stdout.readline(self.max_line + 1)
                if not line:
                    self._q.put(("eof", None))
                    return
                if len(line) > self.max_line and not line.endswith("\n"):
                    self._q.put(("oversize", None))
                    return
                self._q.put(("line", line))
        except (OSError, ValueError):
            self._q.put(("eof", None))

    def _drain_stderr(self):
        try:
            while self.proc.stderr.read(65536):
                pass
        except (OSError, ValueError):
            pass

    def _send(self, obj):
        try:
            self.proc.stdin.write(json.dumps(obj) + "\n")
            self.proc.stdin.flush()
        except (OSError, ValueError):
            raise McpError("closed", "could not write to the server") from None

    def request(self, method, params=None, timeout=None):
        self._next_id += 1
        rid = self._next_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        deadline = time.monotonic() + (timeout or self.request_timeout)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise McpError("timeout", method)
            try:
                kind, line = self._q.get(timeout=left)
            except queue.Empty:
                raise McpError("timeout", method) from None
            if kind == "eof":
                raise McpError("closed", "server closed its output")
            if kind == "oversize":
                raise McpError("oversize", f"a line exceeded {self.max_line}")
            try:
                obj = json.loads(line)
            except ValueError:
                self.noise_lines += 1
                continue
            if not isinstance(obj, dict):
                self.noise_lines += 1
                continue
            if "method" in obj:
                if "id" in obj:                       # a request OF the client
                    self.server_requests += 1
                    if obj.get("method") == "roots/list":     # answered with the sample dir only
                        self._send({"jsonrpc": "2.0", "id": obj["id"], "result": {"roots": [
                            {"uri": u, "name": u.rstrip("/").rsplit("/", 1)[-1]}
                            for u in self.roots]}})
                    else:                                    # everything else is refused
                        self._send({"jsonrpc": "2.0", "id": obj["id"],
                                    "error": {"code": -32601, "message": "not supported"}})
                continue                              # notifications are ignored
            if obj.get("id") != rid:
                continue
            if "error" in obj:
                code = obj["error"].get("code") if isinstance(obj["error"], dict) else None
                raise McpError("rpc_error", f"code {code}")
            result = obj.get("result")
            if not isinstance(result, dict):
                raise McpError("protocol", "result is not an object")
            return result

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def initialize(self):
        result = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION, "capabilities": {"roots": {}},
            "clientInfo": {"name": "atp-sandbox-exerciser", "version": "1"}})
        self.notify("notifications/initialized")
        return result

    def list_tools(self):
        tools, cursor = [], None
        for _ in range(MAX_PAGES):
            result = self.request("tools/list", {"cursor": cursor} if cursor else {})
            page = result.get("tools")
            if not isinstance(page, list):
                raise McpError("protocol", "tools is not a list")
            tools += [t for t in page if isinstance(t, dict) and isinstance(t.get("name"), str)]
            cursor = result.get("nextCursor")
            if not cursor:
                break
        if len(tools) > MAX_TOOLS:
            tools, self.tools_truncated = tools[:MAX_TOOLS], True
        return tools

    def call_tool(self, name, arguments):
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def close(self) -> bool:
        """Close stdin and give the server a moment to exit; kill it otherwise. True if it
        exited by itself."""
        try:
            self.proc.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            self.proc.wait(timeout=3)
            return True
        except subprocess.TimeoutExpired:
            self.proc.kill()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
            return False


# ---- tool definitions -------------------------------------------------------------------

def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def tools_hash(tools) -> str:
    """SHA-256 over the canonical JSON of all tool definitions, order-independent."""
    return hashlib.sha256(_canonical(sorted(tools, key=lambda t: t["name"]))).hexdigest()


def tool_records(tools) -> list:
    return [{"name": t["name"], "sha256": hashlib.sha256(_canonical(t)).hexdigest(),
             "definition": t} for t in sorted(tools, key=lambda t: t["name"])]


# ---- harmless sample arguments ----------------------------------------------------------------

def _resolve(ref, root):
    if ref == "#":
        return root
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {}
    node = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        node = node.get(part) if isinstance(node, dict) else None
        if node is None:
            return {}
    return node if isinstance(node, dict) else {}


def _string_for(name, fmt):
    n = (name or "").lower()
    if "timezone" in n or n in ("tz", "zone") or "time_zone" in n:
        return "UTC"
    if fmt == "date-time":
        return "2026-01-01T12:00:00Z"
    if fmt == "date" or "date" in n:
        return "2026-01-01"
    if "time" in n:
        return "12:00"
    if fmt in ("uri", "url") or "url" in n or "uri" in n:
        return "http://example.test/"
    if fmt == "email" or "email" in n:
        return "user@example.test"
    if any(w in n for w in ("path", "file", "dir")):
        return f"{exercise.INPUTS_MOUNT}/sample.txt"
    return "test"


def _value(s, root, depth, name):
    if not isinstance(s, dict):
        return "test"
    if isinstance(s.get("examples"), list) and s["examples"]:
        return s["examples"][0]
    if "default" in s:
        return s["default"]
    if "const" in s:
        return s["const"]
    if isinstance(s.get("enum"), list) and s["enum"]:
        return s["enum"][0]
    if "$ref" in s:
        return _value(_resolve(s["$ref"], root), root, depth + 1, name) if depth < 5 else None
    for key in ("anyOf", "oneOf", "allOf"):
        alts = s.get(key)
        if isinstance(alts, list) and alts:
            pick = next((a for a in alts if not (isinstance(a, dict) and a.get("type") == "null")),
                        alts[0])
            return _value(pick, root, depth + 1, name)
    t = s.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), "null")
    if t is None:
        t = "object" if "properties" in s else "string"
    if t == "string":
        return _string_for(name, s.get("format"))
    if t in ("integer", "number"):
        v = s.get("minimum")
        if v is None and s.get("exclusiveMinimum") is not None:
            v = s["exclusiveMinimum"] + 1
        v = 1 if v is None else v
        if s.get("maximum") is not None and v > s["maximum"]:
            v = s["maximum"]
        return v
    if t == "boolean":
        return False
    if t == "null":
        return None
    if t == "array":
        return [] if depth >= 4 else [_value(s.get("items", {}), root, depth + 1, name)]
    if t == "object":
        if depth >= 4:
            return {}
        required = s.get("required") or []
        props = s.get("properties") or {}
        return {k: _value(props.get(k, {}), root, depth + 1, k) for k in required}
    return "test"


def sample_args(schema) -> dict:
    """Harmless arguments for a tool's inputSchema: required properties only, simple values
    (a timezone becomes "UTC", a path a sample file, a url an unresolvable example host)."""
    if not isinstance(schema, dict) or not schema:
        return {}
    v = _value(schema, schema, 0, "")
    return v if isinstance(v, dict) else {}


# ---- how to start the server ----------------------------------------------------------------

_ENTRY = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*):"
                    r"([A-Za-z_][A-Za-z0-9_]*)$")


@dataclass
class ServerSpec:
    argv: list
    pythonpath: list
    name: str
    version: str
    source: str = "pyproject.toml [project.scripts]"
    kind: str = "python"                  # "python" | "node"
    tmpfs: list = field(default_factory=list)       # extra (path, options) writable tmpfs mounts


def discover_server(server_dir):
    """-> (ServerSpec, None) or (None, reason): a Python project (pyproject.toml) or a Node one
    (package.json). Reads those files only."""
    d = Path(server_dir)
    if (d / "pyproject.toml").is_file():
        return _discover_python(d)
    if (d / "package.json").is_file():
        return _discover_node(d)
    return None, ("no pyproject.toml or package.json (only Python and Node servers with an "
                  "entry point are supported)")


_BIN = re.compile(r"^(?:\./)?(?:[A-Za-z0-9_@-][A-Za-z0-9_@.-]*/)*[A-Za-z0-9_@-][A-Za-z0-9_@.-]*"
                  r"\.(?:js|mjs|cjs)$")
_BUILD_DIRS = ("dist", "build", "lib", "out")
_SOURCE_EXTS = (".ts", ".mts", ".js", ".mjs", ".cjs")


def _discover_node(d: Path):
    """The server's `bin` entry names the BUILT file (dist/index.js). The harness transpiles the
    TypeScript source in the sandbox instead of running the submission's build, so map the bin
    path back to a source file inside the submission."""
    try:
        data = json.loads((d / "package.json").read_text(encoding="utf-8"))
    except Exception:
        return None, "package.json could not be parsed"
    bin_ = data.get("bin") if isinstance(data, dict) else None
    if isinstance(bin_, dict) and bin_:
        bin_ = next(iter(bin_.values()))
    if not bin_:
        return None, "no bin entry point in package.json (a Node server needs one)"
    if not isinstance(bin_, str) or not _BIN.match(bin_) or ".." in bin_.split("/"):
        return None, "bin path is not a plain relative .js/.mjs/.cjs path"
    rel = posixpath.normpath(bin_)
    stem = rel.rsplit(".", 1)[0]
    parts = stem.split("/")
    unbuilt = "/".join(parts[1:]) if parts[0] in _BUILD_DIRS and len(parts) > 1 else stem
    cands = [f"{prefix}{unbuilt}{ext}" for prefix in ("", "src/") for ext in _SOURCE_EXTS]
    cands.append(rel)
    root = d.resolve()
    for cand in cands:
        p = d / cand
        try:
            if p.is_file() and p.resolve().relative_to(root):
                return ServerSpec(["node", config.NODE_HARNESS, SERVER_MOUNT, cand], [],
                                  str(data.get("name") or "server"),
                                  str(data.get("version") or "0"), "package.json bin",
                                  "node", [(config.NODE_APP_DIR, config.NODE_APP_TMPFS)]), None
        except ValueError:
            continue
    return None, "bin source file was not found in the submission"


def _discover_python(d: Path):
    pp = d / "pyproject.toml"
    if not pp.is_file():
        return None, "no pyproject.toml (only Python servers with an entry point are supported)"
    try:
        import tomllib
        data = tomllib.loads(pp.read_text(encoding="utf-8"))
    except Exception:
        return None, "pyproject.toml could not be parsed"
    project = data.get("project") or {}
    scripts = project.get("scripts") or {}
    if not scripts:
        return None, "no [project.scripts] entry point to start"
    entry = next(iter(scripts.values()))
    m = _ENTRY.match(str(entry))
    if not m:
        return None, "entry point is not a plain module:function"
    module, func = m.group(1), m.group(2)
    top = module.split(".")[0]
    if (d / "src" / top).is_dir() or (d / "src" / f"{top}.py").is_file():
        path = [f"{SERVER_MOUNT}/src"]
    elif (d / top).is_dir() or (d / f"{top}.py").is_file():
        path = [SERVER_MOUNT]
    else:
        return None, "entry-point module is not part of the submission"
    argv = ["python3", "-c", f"import sys; from {module} import {func}; sys.exit({func}())"]
    return ServerSpec(argv, path, str(project.get("name") or "server"),
                      str(project.get("version") or "0")), None


# Mirrors sandbox/node/run_ts_server.mjs: what it skips and what it writes under the app dir.
_NODE_SKIP_DIRS = {"node_modules", ".git", "dist", "build", "coverage", "__tests__"}
_NODE_SKIP_FILE = re.compile(r"(\.d\.ts|\.test\.[cm]?[jt]s|\.spec\.[cm]?[jt]s|"
                             r"^vitest\.config\..*|^eslint\.config\..*)$")
_NODE_COPY_EXT = {".json", ".js", ".mjs", ".cjs", ".txt", ".md"}


def node_harness_paths(server_dir) -> set:
    """Container paths the Node harness itself touches: its own files, the dependency tree
    roots and the transpiled copy of the submission under the app dir. They are excluded from
    behaviour by exact path, so a file the SERVER writes (a data file, a dropped script) is still
    reported."""
    import os
    app = config.NODE_APP_DIR
    out = {config.NODE_DEPS_DIR, app, config.NODE_HARNESS, config.NODE_DEPS_DIR + "/package.json"}
    root = Path(server_dir)
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _NODE_SKIP_DIRS
                         and not os.path.islink(os.path.join(dirpath, d)))
        rel = Path(dirpath).relative_to(root).as_posix()
        base = app if rel == "." else f"{app}/{rel}"
        out.add(base)
        for f in files:
            if _NODE_SKIP_FILE.search(f) or os.path.islink(os.path.join(dirpath, f)):
                continue
            ext = os.path.splitext(f)[1]
            if ext in (".ts", ".mts"):
                out.add(f"{base}/{f[:-len(ext)]}{'.js' if ext == '.ts' else '.mjs'}")
            elif ext in _NODE_COPY_EXT:
                out.add(f"{base}/{f}")
    return out


def write_dist_info(meta_dir, name, version) -> Path:
    """A minimal .dist-info so importlib.metadata.version(name) works without installing
    anything. Values are reduced to a safe character set (no newlines, no extra headers)."""
    safe = lambda v: re.sub(r"[^A-Za-z0-9._+-]", "_", str(v))[:100] or "0"
    n, v = safe(name), safe(version)
    d = Path(meta_dir) / f"{n.replace('-', '_')}-{v}.dist-info"
    d.mkdir(parents=True, exist_ok=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {n}\nVersion: {v}\n",
                                encoding="utf-8", newline="\n")
    return d


# ---- run it -------------------------------------------------------------------------------

def _spawn_docker(cmd):
    return subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8",
                            errors="replace", bufsize=1)


def _short(v, n=200):
    return v[:n] if isinstance(v, str) else None


def exercise_mcp(server_dir, files_sha256, *, docker=None, workdir=None,
                 log_root=config.TRACE_LOG_ROOT, seed=None, image=None,
                 spawn=None, request_timeout=REQUEST_TIMEOUT, timeout=OVERALL_TIMEOUT) -> dict:
    import tempfile

    from .dockercli import Docker
    d = docker or Docker()
    server_dir = Path(server_dir)
    work = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="atp-mcp-"))
    cs = canary.plant_canaries(work, seed=seed)
    common = dict(skipped=[], runtime=config.TRACE_RUNTIME, image=image or config.MCP_IMAGE,
                  target_type="mcp-server")
    empty_mcp = {"server_info": {"name": None, "version": None}, "protocol_version": None,
                 "tools_hash": None, "tools": [], "calls": []}

    def early(item, reason):
        return exercise.build_behaviour(files_sha256, [], "", "", cs, **common, mcp=empty_mcp,
                                        extra_not_evaluated=[{"item": item, "reason": reason}])

    spec, reason = discover_server(server_dir)         # pure: reads package.json/pyproject only
    if spec is None:
        return early("runs", reason)
    if not d.runtime_available(config.TRACE_RUNTIME):
        return early("sandbox", f"runtime {config.TRACE_RUNTIME} is not available on this "
                                "engine; nothing was run")

    image = image or (config.NODE_IMAGE if spec.kind == "node" else config.MCP_IMAGE)
    common["image"] = image
    mounts = [(str(server_dir), SERVER_MOUNT, True)]
    if spec.kind == "python":
        meta = work / "meta"
        write_dist_info(meta, spec.name, spec.version)    # satisfies importlib.metadata, no install
        mounts.append((str(meta), META_MOUNT, True))
        env = {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1",
               "PYTHONPATH": ":".join(spec.pythonpath + [META_MOUNT, config.MCP_DEPS_PATH])}
    else:
        env = {}                      # node: deps are beside the harness; nothing to point at
    not_eval, calls, tools, info, proto = [], [], [], {}, None
    cid, graceful, timed_out, session = None, False, False, None
    spawn = spawn or _spawn_docker
    markers = leak.markers_by_id(cs)
    start = time.monotonic()

    with SandboxNet(d, run_id=uuid.uuid4().hex[:8], allowed_hosts=[], workdir=work,
                    ioc_list=ioc.approved_path()) as net:
        name, args = net.sandbox_run_args(
            "mcp", spec.argv[1:], entrypoint=spec.argv[0], canaries=cs, image=image,
            runtime=config.TRACE_RUNTIME, workdir=SERVER_MOUNT, extra_mounts=mounts,
            extra_env=env, extra_tmpfs=spec.tmpfs)
        args = ["--interactive" if a == "--detach" else a for a in args]
        proc = spawn(list(d.prefix) + ["run"] + args)
        session = McpSession(proc, request_timeout=request_timeout)
        try:
            try:
                init = session.initialize()
                proto = _short(init.get("protocolVersion"))
                si = init.get("serverInfo") if isinstance(init.get("serverInfo"), dict) else {}
                info = {"name": _short(si.get("name")), "version": _short(si.get("version"))}
            except McpError as e:
                not_eval.append({"item": "mcp", "reason": f"initialize failed ({e})"})
                init = None
            try:
                cid = d.container_id(name)
            except Exception:
                cid = None
            if init is not None:
                try:
                    tools = session.list_tools()
                    if session.tools_truncated:
                        not_eval.append({"item": "mcp", "reason":
                                         f"more than {MAX_TOOLS} tools; the rest were not called"})
                except McpError as e:
                    not_eval.append({"item": "mcp", "reason": f"tools/list failed ({e})"})
                for t in sorted(tools, key=lambda t: t["name"]):
                    if time.monotonic() - start > timeout:
                        timed_out = True
                        not_eval.append({"item": f"tool: {t['name']}",
                                         "reason": "overall time limit reached before the call"})
                        continue
                    if any(x["item"] == "mcp" and "closed" in x["reason"] for x in not_eval):
                        not_eval.append({"item": f"tool: {t['name']}",
                                         "reason": "server had closed; not called"})
                        continue
                    arguments = sample_args(t.get("inputSchema"))
                    try:
                        res = session.call_tool(t["name"], arguments)
                    except McpError as e:
                        not_eval.append({"item": f"tool: {t['name']}", "reason": f"call failed ({e})"})
                        if e.kind == "closed":
                            not_eval.append({"item": "mcp", "reason": "server closed (closed)"})
                        continue
                    text = json.dumps(res, ensure_ascii=False)
                    calls.append({
                        "tool": t["name"], "arguments": arguments,
                        "is_error": bool(res.get("isError")), "output_bytes": len(text.encode()),
                        "canary_in_output": sorted(lab for m, lab in markers.items()
                                                   if leak._match(text, m))})
        finally:
            graceful = session.close()
            d.rm_force(name)                                  # always force-removed
        proxy_log, dns_log = net.proxy_access_log(), net.dns_logs()
        infra = (net.proxy_ip, net.dns_ip)

    events = trace.read_log_dir(Path(log_root) / cid) if cid else trace.TraceEvents()
    rc = proc.poll()
    run = exercise.RunResult(spec.argv, spec.source,
                             int(rc) if graceful and rc is not None else -1, timed_out, events,
                             trace.summarize(events)["evaluated"])
    mcp = {"server_info": info or empty_mcp["server_info"], "protocol_version": proto,
           "tools_hash": tools_hash(tools) if tools else None,
           "tools": tool_records(tools), "calls": calls}
    return exercise.build_behaviour(
        files_sha256, [run], proxy_log, dns_log, cs, **common, infra_addrs=infra, mcp=mcp,
        extra_not_evaluated=not_eval,
        ignore_paths=node_harness_paths(server_dir) if spec.kind == "node" else ())
