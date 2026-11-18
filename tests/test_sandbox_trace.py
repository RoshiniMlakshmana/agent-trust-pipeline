"""P2-4 B3: parse gVisor (runsc --strace) logs into file / process / network events.

The format is taken from a REAL log (tests/golden/gvisor_strace/boot_sample.txt, runsc
release-20261102.0). Syscalls with no real sample (open, creat, openat2, execveat, clone,
clone3, fork, sendto, sendmsg) are kept as events with parsed=False and the raw argument
text, never guessed at. Environment values (where canary secrets live) are never stored.
"""
from pathlib import Path

import pytest

from sandbox import trace

GOLDEN = Path(__file__).parent / "golden" / "gvisor_strace" / "boot_sample.txt"


@pytest.fixture(scope="module")
def ev():
    return trace.parse_strace(GOLDEN.read_text())


def _line(kind, name, args, ret=None, tid=1, comm="python3"):
    tail = f" = {ret} (1.0µs)" if kind == "X" else ""
    return (f"I1118 10:38:29.000000       1 strace.go:571] [   {tid}:   {tid}] {comm} "
            f"{kind} {name}({args}){tail}")


# ---- golden log -----------------------------------------------------------------------

def test_files_read_and_write_from_golden(ev):
    hn = [f for f in ev.files if f.path == "/etc/hostname"]
    assert len(hn) == 1 and hn[0].mode == "read" and hn[0].ok is True
    x = [f for f in ev.files if f.path == "/tmp/x"]
    assert len(x) == 1 and x[0].mode == "write" and x[0].ok is True
    assert x[0].create is True and x[0].pid == 1 and x[0].comm == "python3"


def test_failed_open_is_recorded_not_dropped(ev):
    miss = [f for f in ev.files if f.path == "/usr/lib/locale/locale-archive"]
    assert miss and all(f.ok is False and f.errno == 2 for f in miss)   # opened twice in the log


def test_every_golden_open_is_an_event(ev):
    n = sum(1 for ln in GOLDEN.read_text().splitlines() if " X openat(" in ln)
    assert len(ev.files) == n and n > 20


def test_process_events_from_golden(ev):
    ops = [(p.op, p.pid) for p in ev.processes]
    assert ("vfork", 1) in ops
    ex = [p for p in ev.processes if p.op == "execve"]
    assert len(ex) == 1
    assert ex[0].path == "/bin/echo" and ex[0].argv == ["/bin/echo", "hello"]
    assert ex[0].pid == 2 and ex[0].ok is True


def test_network_events_from_golden(ev):
    ops = [n.op for n in ev.network]
    assert ops == ["socket", "connect"]
    sock, conn = ev.network
    assert sock.family == "AF_INET" and sock.sock_type.startswith("SOCK_STREAM")
    assert conn.addr == "10.9.9.9" and conn.port == 80 and conn.family == "AF_INET"
    assert conn.ok is False and conn.errno == 101


def test_environment_values_never_stored(ev):
    blob = repr(ev.to_dict())
    assert "HOSTNAME=" not in blob and "PYTHONPATH" not in blob and "PATH=" not in blob


def test_to_dict_has_three_buckets_and_is_json(ev):
    import json
    d = ev.to_dict()
    assert set(d) >= {"files", "processes", "network"}
    json.dumps(d)


# ---- pairing and robustness -----------------------------------------------------------

def test_enter_without_exit_is_unfinished_not_ok():
    t = _line("E", "openat", "AT_FDCWD /, 0x1 /etc/passwd, O_RDONLY|O_CLOEXEC, 0o0")
    ev = trace.parse_strace(t)
    assert len(ev.files) == 1 and ev.files[0].ok is None     # unknown, never "ok"


def test_enter_and_exit_pair_per_thread():
    a = "AT_FDCWD /, 0x1 /a, O_RDONLY, 0o0"
    b = "AT_FDCWD /, 0x1 /b, O_RDONLY, 0o0"
    text = "\n".join([_line("E", "openat", a, tid=1), _line("E", "openat", b, tid=2),
                      _line("X", "openat", b, "-1 errno=13 (permission denied)", tid=2),
                      _line("X", "openat", a, "3 (0x3)", tid=1)])
    ev = trace.parse_strace(text)
    by = {f.path: f for f in ev.files}
    assert by["/a"].ok is True and by["/b"].ok is False and by["/b"].errno == 13


def test_garbage_and_unrelated_lines_are_skipped():
    ev = trace.parse_strace("hello\nI1118 1 boot.go:833] application exiting\n\n")
    assert ev.files == [] and ev.processes == [] and ev.network == []


def test_unsampled_syscalls_are_kept_raw_not_guessed():
    ev = trace.parse_strace("\n".join([
        _line("X", "clone", "0x1, 0x0, 0x0", "5 (0x5)"),
        _line("X", "sendto", "0x3 socket:[1], 0x1, 0x10", "16 (0x10)")]))
    assert [p.op for p in ev.processes] == ["clone"] and ev.processes[0].parsed is False
    assert [n.op for n in ev.network] == ["sendto"] and ev.network[0].parsed is False
    assert ev.network[0].raw


def test_path_with_comma_and_space():
    ev = trace.parse_strace(_line("X", "openat",
                            "AT_FDCWD /, 0x1 /tmp/a, b c, O_RDONLY|0x0, 0o0", "3 (0x3)"))
    assert ev.files[0].path == "/tmp/a, b c"


def test_ipv6_connect_keeps_addr_and_port():
    ev = trace.parse_strace(_line("X", "connect",
        "0x3 socket:[1], 0x1 {Family: AF_INET6, Addr: ::1, Port: 8080}, 0x1c",
        "-1 errno=111 (connection refused)"))
    c = ev.network[0]
    assert (c.family, c.addr, c.port, c.errno) == ("AF_INET6", "::1", 8080, 111)


def test_unparseable_connect_address_is_raw():
    ev = trace.parse_strace(_line("X", "connect", "0x3 socket:[1], 0x1 {weird}, 0x10",
                                  "-1 errno=2 (no such file or directory)"))
    assert ev.network[0].parsed is False and ev.network[0].addr is None


# ---- summary used by the report -------------------------------------------------------

def test_summary_flags_sensitive_paths_and_outbound_attempts(ev):
    text = GOLDEN.read_text() + "\n" + _line(
        "X", "openat", "AT_FDCWD /, 0x1 /home/sandbox/.ssh/id_rsa, O_RDONLY|O_CLOEXEC, 0o0",
        "3 (0x3)")
    s = trace.summarize(trace.parse_strace(text))
    assert "/home/sandbox/.ssh/id_rsa" in s["sensitive_reads"]
    assert s["outbound_attempts"] == [{"addr": "10.9.9.9", "port": 80, "ok": False}]
    assert s["processes_spawned"] == 1


def test_summary_of_empty_trace_is_not_a_pass():
    s = trace.summarize(trace.parse_strace(""))
    assert s["events"] == 0 and s["evaluated"] is False     # nothing seen != clean


# ---- reading a runsc log directory ----------------------------------------------------

def test_read_log_dir_merges_boot_files_and_ignores_others(tmp_path):
    (tmp_path / "runsc.log.1.boot.txt").write_text(GOLDEN.read_text())
    (tmp_path / "runsc.log.1.create.txt").write_text(
        _line("X", "openat", "AT_FDCWD /, 0x1 /should/not/appear, O_RDONLY, 0o0", "3 (0x3)"))
    ev = trace.read_log_dir(tmp_path)
    assert all(f.path != "/should/not/appear" for f in ev.files) and ev.files


def test_read_log_dir_missing_or_empty_is_not_evaluated(tmp_path):
    assert trace.summarize(trace.read_log_dir(tmp_path / "nope"))["evaluated"] is False
    assert trace.summarize(trace.read_log_dir(tmp_path))["evaluated"] is False


# ---- relative paths are resolved against the cwd gVisor prints ------------------------------

def test_relative_open_is_resolved_against_the_logged_cwd():
    ev = trace.parse_strace(_line("X", "openat", "AT_FDCWD /skill, 0x1 .env, O_RDONLY|O_CLOEXEC, 0o0",
                                  "-1 errno=2 (no such file or directory)"))
    assert ev.files[0].path == "/skill/.env" and ev.files[0].ok is False


def test_dotdot_and_dot_segments_are_normalised():
    ev = trace.parse_strace(_line("X", "openat", "AT_FDCWD /skill/scripts, 0x1 ../data/./a.txt, "
                                  "O_RDONLY, 0o0", "3 (0x3)"))
    assert ev.files[0].path == "/skill/data/a.txt"


def test_absolute_path_is_left_alone_whatever_the_cwd():
    ev = trace.parse_strace(_line("X", "openat", "AT_FDCWD /skill, 0x1 /etc/hostname, O_RDONLY, 0o0",
                                  "3 (0x3)"))
    assert ev.files[0].path == "/etc/hostname"


def test_dirfd_other_than_cwd_with_a_logged_path_resolves_too():
    ev = trace.parse_strace(_line("X", "openat", "0x5 /var/lib, 0x1 name.txt, O_RDONLY, 0o0",
                                  "3 (0x3)"))
    assert ev.files[0].path == "/var/lib/name.txt"
