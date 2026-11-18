"""Live trace check (P2-4 B3). Runs ONLY on the native engine with runsc-trace registered
(docs/sandbox-setup.md); must run where /var/log/runsc-trace is readable (inside WSL).

    DOCKER_HOST=unix:///run/docker-native.sock python3 -m sandbox.trace_check

A BENIGN container (no network, read-only root, cap-drop ALL, non-root, limits) reads a
file, writes a file, runs /bin/echo and tries one connect to a dead address. The parser
must report each as a file, process and network event. No secrets are involved.
"""
from __future__ import annotations

import sys
import uuid
from pathlib import Path

from . import config, trace
from .dockercli import Docker

PROBE = (
    "import socket, subprocess\n"
    "open('/etc/hostname').read()\n"
    "open('/tmp/x', 'w').write('hi')\n"
    "subprocess.run(['/bin/echo', 'hello'])\n"
    "s = socket.socket()\n"
    "try:\n"
    "    s.connect(('10.9.9.9', 80))\n"
    "except OSError:\n"
    "    pass\n")


def run(docker: Docker | None = None, log_root: str = config.TRACE_LOG_ROOT) -> bool:
    d = docker or Docker()
    if not d.runtime_available(config.TRACE_RUNTIME):
        print(f"FAIL: runtime {config.TRACE_RUNTIME} is not registered on this engine")
        return False
    name = f"atp-trace-check-{uuid.uuid4().hex[:8]}"
    try:
        d.run_detached([
            "--detach", "--name", name, "--runtime", config.TRACE_RUNTIME,
            "--network", "none", "--read-only", "--tmpfs", config.TMPFS,
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", config.SANDBOX_USER, "--memory", config.SANDBOX_MEMORY,
            "--cpus", config.SANDBOX_CPUS, "--pids-limit", str(config.SANDBOX_PIDS),
            "--label", f"{config.LABEL}={name}",
            "--entrypoint", "python3", config.SANDBOX_TEST_IMAGE, "-c", PROBE])
        cid = d._run(["inspect", "-f", "{{.Id}}", name]).stdout.strip()
        rc = d.wait(name, config.SANDBOX_TIMEOUT)
    finally:
        d.rm_force(name)                    # always force-removed
    ev = trace.read_log_dir(Path(log_root) / cid)
    s = trace.summarize(ev)
    checks = {
        "container exited 0": rc == 0,
        "trace evaluated (events seen)": s["evaluated"],
        "file read /etc/hostname": any(f.path == "/etc/hostname" and f.mode == "read" and f.ok
                                       for f in ev.files),
        "file write /tmp/x": "/tmp/x" in s["files_written"],
        "process execve /bin/echo": any(p.op == "execve" and p.path == "/bin/echo"
                                        and p.argv == ["/bin/echo", "hello"]
                                        for p in ev.processes),
        "network connect 10.9.9.9:80 failed": any(
            n.op == "connect" and n.addr == "10.9.9.9" and n.port == 80 and n.ok is False
            for n in ev.network),
        "no environment values stored": "PYTHONPATH" not in repr(ev.to_dict()),
    }
    for label, ok in checks.items():
        print(("PASS" if ok else "FAIL") + ": " + label)
    print(f"events: files={len(ev.files)} processes={len(ev.processes)} "
          f"network={len(ev.network)}")
    return all(checks.values())


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
