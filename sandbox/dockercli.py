"""Thin wrapper over the `docker` CLI for the native engine. Subprocess only (no docker
SDK), so it runs with Ubuntu's stock python3. SandboxNet talks to this; tests inject a
fake with the same methods."""
from __future__ import annotations

import subprocess

from . import config


class DockerError(RuntimeError):
    pass


class Docker:
    def __init__(self, prefix=None):
        self.prefix = list(prefix) if prefix else config.docker_prefix()

    def _run(self, args, *, timeout=120, check=True, capture=True):
        proc = subprocess.run(self.prefix + list(args), capture_output=capture, text=True,
                              timeout=timeout)
        if check and proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip().splitlines()
            raise DockerError(f"docker {args[0]} failed ({proc.returncode}): "
                              + (err[-1] if err else ""))
        return proc

    def runtime_available(self, runtime=config.SANDBOX_RUNTIME) -> bool:
        try:
            out = self._run(["info", "--format", "{{json .Runtimes}}"], check=False)
        except (OSError, subprocess.SubprocessError):
            return False
        return out.returncode == 0 and f'"{runtime}"' in (out.stdout or "")

    def network_create(self, name, *, internal=False):
        args = ["network", "create", "--driver", "bridge"]
        if internal:
            args.append("--internal")
        args.append(name)
        self._run(args)

    def network_connect(self, network, name):
        self._run(["network", "connect", network, name])

    def network_rm(self, *names):
        if names:
            self._run(["network", "rm", *names], check=False)

    def run_detached(self, run_args) -> str:
        return self._run(["run", *run_args]).stdout.strip()

    def inspect_ip(self, name, network) -> str:
        fmt = "{{(index .NetworkSettings.Networks \"%s\").IPAddress}}" % network
        return self._run(["inspect", "-f", fmt, name]).stdout.strip()

    def wait(self, name, timeout) -> int:
        try:
            out = self._run(["wait", name], timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            return -1                           # hard timeout: caller force-removes
        try:
            return int((out.stdout or "-1").strip())
        except ValueError:
            return -1

    def logs(self, name) -> str:
        out = self._run(["logs", name], check=False)
        return (out.stdout or "") + (out.stderr or "")

    def container_id(self, name) -> str:
        """The full container id (runsc names its trace log directory after it)."""
        return self._run(["inspect", "-f", "{{.Id}}", name]).stdout.strip()

    def exec_rc(self, name, cmd, *, timeout=15) -> int:
        try:
            return self._run(["exec", name, *cmd], timeout=timeout, check=False).returncode
        except subprocess.SubprocessError:
            return -1

    def exec_out(self, name, cmd, *, timeout=15) -> str:
        try:
            out = self._run(["exec", name, *cmd], timeout=timeout, check=False)
            return (out.stdout or "") + (out.stderr or "")
        except subprocess.SubprocessError:
            return ""

    def rm_force(self, *names):
        if names:
            self._run(["rm", "-f", *names], check=False)
