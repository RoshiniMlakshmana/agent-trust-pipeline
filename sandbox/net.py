"""SandboxNet: the network boundary for one sandbox run (P2-4 B1).

  internal network (--internal, no route out)        egress network (has a route out)
   sandbox[runsc] ─┬─► proxy[runc] (Squid)  ──────►  declared hosts only
                   └─► dns-logger[runc]  (logs all; resolves only declared, NXDOMAIN else)

Only the sandbox container runs under gVisor. The proxy and DNS logger are trusted
infrastructure under runc, so they resolve declared hosts with the embedded resolver
reliably. The sandbox joins the internal network only, with --dns at the logger and
HTTP(S)_PROXY at the proxy; it has no other way out. The proxy joins the egress network
separately, so the sandbox's own network never carries an external route. Everything is
labelled and force-removed on teardown (CLAUDE.md Phase 2 rule 2).
"""
from __future__ import annotations

from pathlib import Path

from . import allowlist, config, hardening


class SandboxNet:
    def __init__(self, docker, *, run_id, proxy_image=config.PROXY_IMAGE,
                 allowed_hosts=(), workdir):
        self.docker = docker
        self.run_id = run_id
        self.proxy_image = proxy_image
        self.allowed_hosts = list(allowed_hosts)
        self.workdir = Path(workdir)
        self.internal_net = f"atp-sbx-int-{run_id}"
        self.egress_net = f"atp-sbx-ext-{run_id}"
        self.proxy_name = f"atp-sbx-proxy-{run_id}"
        self.dns_name = f"atp-sbx-dns-{run_id}"
        self.proxy_ip = None
        self.dns_ip = None
        self._containers = [self.proxy_name, self.dns_name]
        self._up = False

    # -- lifecycle -----------------------------------------------------------
    def up(self):
        self.workdir.mkdir(parents=True, exist_ok=True)
        conf = self.workdir / "squid.conf"
        allowed = self.workdir / "allowed_hosts"
        conf.write_text(allowlist.render_squid_conf(self.allowed_hosts), encoding="utf-8")
        allowed.write_text(allowlist.render_allowed_file(self.allowed_hosts), encoding="utf-8")

        self.docker.network_create(self.internal_net, internal=True)
        self.docker.network_create(self.egress_net, internal=False)

        # Proxy (runc): Squid, internal network first, then egress attached separately.
        self.docker.run_detached(hardening.infra_run_args(
            name=self.proxy_name, image=self.proxy_image, network=self.internal_net,
            mounts=[(str(conf), "/etc/squid/squid.conf", True),
                    (str(allowed), "/etc/squid/allowed_hosts", True)],
            labels={config.LABEL: self.run_id}))
        self.docker.network_connect(self.egress_net, self.proxy_name)
        self.proxy_ip = self.docker.inspect_ip(self.proxy_name, self.internal_net)

        # DNS logger (runc): the sandbox's only resolver. Resolves only declared hosts.
        self.docker.run_detached(hardening.infra_run_args(
            name=self.dns_name, image=self.proxy_image, network=self.internal_net,
            entrypoint="python3", labels={config.LABEL: self.run_id},
            env={"ATP_DECLARED_HOSTS": ",".join(self.allowed_hosts)}) + ["/opt/atp/dns_logger.py"])
        self.dns_ip = self.docker.inspect_ip(self.dns_name, self.internal_net)
        self._up = True
        return self

    def run_sandbox(self, label, command, *, image=None, timeout=config.SANDBOX_TIMEOUT,
                    extra_env=None, entrypoint=None, canaries=None) -> dict:
        """Run one hardened, gVisor-isolated container on the internal network, egress only
        via the proxy. Waits up to `timeout` (hard), captures logs, then force-removes it.
        canaries: a CanarySet whose fake secrets are bind-mounted read-only and whose env
        vars are set (the only secrets that ever enter a sandbox)."""
        name = f"atp-sbx-run-{self.run_id}-{label}"
        # Point the sandbox straight at the DNS logger (bypass the gVisor-broken 127.0.0.11).
        resolv = self.workdir / f"resolv-{label}.conf"
        resolv.write_text(f"nameserver {self.dns_ip}\noptions ndots:0\n", encoding="utf-8")
        env = dict(extra_env or {})
        mounts = None
        if canaries is not None:
            env = {**canaries.env, "HOME": canaries.home, **env}
            mounts = list(canaries.files)
        args = hardening.sandbox_run_args(
            name=name, image=image or config.SANDBOX_TEST_IMAGE, network=self.internal_net,
            dns_ip=self.dns_ip, proxy_url=f"http://{self.proxy_ip}:{config.PROXY_PORT}",
            command=command, labels={config.LABEL: self.run_id}, extra_env=env,
            entrypoint=entrypoint, resolv_conf=str(resolv), mounts=mounts)
        self._containers.append(name)
        try:
            self.docker.run_detached(args)
            exit_code = self.docker.wait(name, timeout)
            logs = self.docker.logs(name)
        finally:
            self.docker.rm_force(name)                     # always force-removed
        return {"name": name, "exit_code": exit_code, "logs": logs, "removed": True}

    def proxy_access_log(self) -> str:
        """Squid's access log, read straight from the file (deterministic)."""
        return self.docker.exec_out(self.proxy_name, ["cat", "/var/log/atp/proxy.jsonl"])

    def dns_logs(self) -> str:
        return self.docker.logs(self.dns_name)

    def egress_ip(self, name) -> str:
        return self.docker.inspect_ip(name, self.egress_net)

    def down(self):
        self.docker.rm_force(*self._containers)
        self.docker.network_rm(self.internal_net, self.egress_net)
        self._up = False

    def __enter__(self):
        return self.up()

    def __exit__(self, *exc):
        self.down()
        return False
