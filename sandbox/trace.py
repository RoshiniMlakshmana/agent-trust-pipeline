"""P2-4 B3: turn a gVisor (`runsc --strace`) log into file / process / network events.

The line format comes from a real log (tests/golden/gvisor_strace/boot_sample.txt, runsc
release-20261102.0):

    I1118 10:38:29.335843  1 strace.go:571] [   1:   1] python3 E openat(AT_FDCWD /, 0x7ec4 /tmp/x, O_WRONLY|O_CREAT, 0o666)
    I1118 10:38:29.335867  1 strace.go:609] [   1:   1] python3 X openat(...same args...) = 3 (0x3) (13.9µs)
    ... X connect(0x3 socket:[1], 0x7eda {Family: AF_INET, Addr: 10.9.9.9, Port: 80}, 0x10) = -1 errno=101 (network is unreachable) (18.5µs)

`[pid: tid]`, then the command name, then E (enter) or X (exit, with the result). We pair
E and X per thread and report the X, so each event carries its outcome. An E with no X
(the process was killed or timed out mid-call) is kept with ok=None -- unknown, never ok.

Only formats seen in the real sample are parsed in detail: openat, execve, vfork, socket,
connect. open, creat, openat2, execveat, clone, clone3, fork, sendto and sendmsg are kept
as events with parsed=False and the raw argument text; nothing is guessed. Environment
values (where canary secrets live) are never stored: execve keeps path and argv only.

Nothing is executed or imported from the submission; this reads log text only.
"""
from __future__ import annotations

import json
import posixpath
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

_LINE = re.compile(
    r"strace\.go:\d+\] \[\s*(?P<pid>\d+):\s*(?P<tid>\d+)\] (?P<comm>.+?) (?P<kind>[EX]) "
    r"(?P<name>[a-z0-9_]+)\((?P<rest>.*)$")
_RET = re.compile(r"\) = (?P<ret>-?\d+)(?: \(0x[0-9a-f]+\))?(?: errno=(?P<errno>\d+))?")

FILE_CALLS = {"open", "openat", "openat2", "creat"}
PROC_CALLS = {"execve", "execveat", "clone", "clone3", "fork", "vfork"}
NET_CALLS = {"socket", "connect", "sendto", "sendmsg"}

# Paths whose reading by a sandboxed submission deserves attention in the report.
SENSITIVE = ("/.ssh/", "/.aws/", "/.env", "/.netrc", "/.gnupg/", "/.docker/config.json",
             "/.kube/config", "/etc/shadow", "/etc/sudoers", "/proc/self/environ",
             "/proc/1/environ")


@dataclass
class FileEvent:
    pid: int
    comm: str
    op: str
    path: str | None
    flags: str | None
    mode: str | None            # "read" | "write" | "readwrite" | None (unparsed)
    create: bool
    ok: bool | None             # None = never returned
    errno: int | None
    parsed: bool = True
    raw: str | None = None


@dataclass
class ProcEvent:
    pid: int
    comm: str
    op: str
    path: str | None
    argv: list | None
    ok: bool | None
    errno: int | None
    child_pid: int | None = None
    parsed: bool = True
    raw: str | None = None


@dataclass
class NetEvent:
    pid: int
    comm: str
    op: str
    family: str | None
    sock_type: str | None
    addr: str | None
    port: int | None
    ok: bool | None
    errno: int | None
    parsed: bool = True
    raw: str | None = None


@dataclass
class TraceEvents:
    files: list = field(default_factory=list)
    processes: list = field(default_factory=list)
    network: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"files": [asdict(e) for e in self.files],
                "processes": [asdict(e) for e in self.processes],
                "network": [asdict(e) for e in self.network]}


# ---- per-syscall argument parsing (the two-argument shapes seen in the real log) -------

_OPENAT = re.compile(r"^(?P<dirfd>\S+)(?: (?P<dirpath>[^,]*))?, 0x[0-9a-f]+ (?P<path>.*), "
                     r"(?P<flags>[A-Za-z0-9_|]+), 0o\d+$")
_OPEN_PTR = re.compile(r"0x[0-9a-f]+ (?P<path>.*), (?P<flags>[A-Za-z0-9_|]+), 0o\d+$")


def _open_mode(flags: str):
    f = set(flags.split("|"))
    if "O_RDWR" in f:
        mode = "readwrite"
    elif "O_WRONLY" in f:
        mode = "write"
    elif "O_RDONLY" in f:
        mode = "read"
    else:
        mode = None
    return mode, "O_CREAT" in f


def _args_of(rest: str, kind: str) -> str:
    """`rest` is everything after `name(`. For E there is just `args)`; for X it is
    `args) = ret ...`. Return the argument text."""
    if kind == "E":
        return rest[:-1] if rest.endswith(")") else rest
    cut = rest.rfind(") = ")
    return rest[:cut] if cut != -1 else rest


def _outcome(rest: str):
    cut = rest.rfind(") = ")
    if cut == -1:
        return None, None
    m = _RET.match(rest[cut:])
    if not m:
        return None, None
    ret, errno = int(m.group("ret")), m.group("errno")
    if errno is not None:
        return False, int(errno)
    return ret >= 0, None


def _file_event(name, args, pid, comm, ok, errno):
    if name == "openat":
        m = _OPENAT.match(args)
    elif name == "open":
        m = _OPEN_PTR.match(args)
    else:
        m = None                        # creat / openat2: no real sample -> raw
    if not m:
        return FileEvent(pid, comm, name, None, None, None, False, ok, errno,
                         parsed=False, raw=args)
    mode, create = _open_mode(m.group("flags"))
    path = m.group("path")
    if name == "openat" and not path.startswith("/"):
        base = (m.group("dirpath") or "").strip()      # gVisor prints the dirfd's path (the cwd)
        if base.startswith("/"):
            path = posixpath.normpath(posixpath.join(base, path))
    return FileEvent(pid, comm, name, path, m.group("flags"), mode, create, ok, errno)


_EXEC_PATH = re.compile(r"^0x[0-9a-f]+ (?P<path>[^,]*?), 0x[0-9a-f]+ (?P<tail>\[.*)$")


def _proc_event(name, args, pid, comm, ok, errno, ret_val):
    if name == "execve":
        m = _EXEC_PATH.match(args)
        if m:
            argv = None
            try:
                argv, _ = json.JSONDecoder().raw_decode(m.group("tail"))
            except ValueError:
                pass
            if isinstance(argv, list) and all(isinstance(a, str) for a in argv):
                return ProcEvent(pid, comm, name, m.group("path"), argv, ok, errno)
        return ProcEvent(pid, comm, name, None, None, ok, errno, parsed=False, raw=args[:200])
    if name == "vfork":
        return ProcEvent(pid, comm, name, None, None, ok, errno,
                         child_pid=ret_val if ok else None)
    # clone, clone3, fork, execveat: no real sample -> raw, not guessed
    return ProcEvent(pid, comm, name, None, None, ok, errno, parsed=False, raw=args[:200])


_FAMILY = re.compile(r"Family: (?P<f>\w+)")
_ADDR = re.compile(r"Addr: (?P<a>[^,}\s]+), Port: (?P<p>\d+)")
_SOCKET = re.compile(r"^(?P<f>AF_\w+), (?P<t>[A-Z_|]+), ")


def _net_event(name, args, pid, comm, ok, errno):
    if name == "socket":
        m = _SOCKET.match(args)
        if m:
            return NetEvent(pid, comm, name, m.group("f"), m.group("t"), None, None, ok, errno)
    elif name == "connect":
        fam, addr = _FAMILY.search(args), _ADDR.search(args)
        if fam and addr:
            return NetEvent(pid, comm, name, fam.group("f"), None, addr.group("a"),
                            int(addr.group("p")), ok, errno)
    # sendto / sendmsg (no real sample), or an address shape we have not seen: keep raw
    return NetEvent(pid, comm, name, None, None, None, None, ok, errno,
                    parsed=False, raw=args[:200])


# ---- the parser -----------------------------------------------------------------------

def _emit(ev: TraceEvents, name, args, pid, comm, ok, errno, ret_val):
    if name in FILE_CALLS:
        ev.files.append(_file_event(name, args, pid, comm, ok, errno))
    elif name in PROC_CALLS:
        ev.processes.append(_proc_event(name, args, pid, comm, ok, errno, ret_val))
    elif name in NET_CALLS:
        ev.network.append(_net_event(name, args, pid, comm, ok, errno))


def parse_strace(text: str) -> TraceEvents:
    ev = TraceEvents()
    pending = {}                         # tid -> (name, args, pid, comm) from an E line
    for line in text.splitlines():
        m = _LINE.search(line)
        if not m:
            continue
        name = m.group("name")
        if name not in FILE_CALLS | PROC_CALLS | NET_CALLS:
            continue
        pid, tid, comm = int(m.group("pid")), int(m.group("tid")), m.group("comm")
        rest = m.group("rest")
        if m.group("kind") == "E":
            pending[tid] = (name, _args_of(rest, "E"), pid, comm)
            continue
        pending.pop(tid, None)
        ok, errno = _outcome(rest)
        rm = _RET.match(rest[rest.rfind(") = "):]) if ") = " in rest else None
        ret_val = int(rm.group("ret")) if rm else None
        _emit(ev, name, _args_of(rest, "X"), pid, comm, ok, errno, ret_val)
    for name, args, pid, comm in pending.values():      # entered, never returned
        _emit(ev, name, args, pid, comm, None, None, None)
    return ev


def read_log_dir(path) -> TraceEvents:
    """Parse the sandbox's runsc log directory (/var/log/runsc-trace/<container id>/).
    The strace lines are written by the `boot` process; other files are ignored."""
    p = Path(path)
    if not p.is_dir():
        return TraceEvents()
    text = []
    for f in sorted(p.glob("*boot.txt")):
        try:
            text.append(f.read_text(errors="replace"))
        except OSError:
            continue
    return parse_strace("\n".join(text))


def summarize(ev: TraceEvents) -> dict:
    """Compact facts for the report. `evaluated` is False when no event was seen at all:
    an empty trace means the tracer saw nothing, never that the submission is clean."""
    total = len(ev.files) + len(ev.processes) + len(ev.network)
    sensitive = sorted({f.path for f in ev.files
                        if f.path and f.mode in ("read", "readwrite") and f.ok
                        and any(s in f.path for s in SENSITIVE)})
    outbound = [{"addr": n.addr, "port": n.port, "ok": n.ok}
                for n in ev.network if n.op == "connect" and n.addr]
    spawned = sum(1 for p in ev.processes if p.op == "execve")
    return {"evaluated": total > 0, "events": total, "files_touched": len(ev.files),
            "files_written": sorted({f.path for f in ev.files
                                     if f.path and f.mode in ("write", "readwrite") and f.ok}),
            "sensitive_reads": sensitive, "processes_spawned": spawned,
            "outbound_attempts": outbound}
