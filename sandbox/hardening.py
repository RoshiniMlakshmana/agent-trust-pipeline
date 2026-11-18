"""Build `docker run` argument lists.

Only the SANDBOX container (submitted code) runs under gVisor with the full Phase 2
hardening (CLAUDE.md): --runtime=runsc, an internal network only, DNS to the logger,
egress only via the proxy, read-only root, --cap-drop ALL, no-new-privileges, a non-root
user, and memory/CPU/pids limits. The proxy and DNS logger are trusted infrastructure and
run under the default runtime (runc); they are labelled and force-removed, but not put
under gVisor (so they use the embedded resolver reliably).
"""
from __future__ import annotations

from . import config


def _label_args(labels):
    out = []
    for k, v in (labels or {}).items():
        out += ["--label", f"{k}={v}"]
    return out


def _mount_args(mounts):
    out = []
    for host, dest, ro in mounts or []:
        out += ["--volume", f"{host}:{dest}:ro" if ro else f"{host}:{dest}"]
    return out


def sandbox_run_args(*, name, image, network, dns_ip, proxy_url, command,
                     user=config.SANDBOX_USER, memory=config.SANDBOX_MEMORY,
                     cpus=config.SANDBOX_CPUS, pids=config.SANDBOX_PIDS, tmpfs=config.TMPFS,
                     labels=None, extra_env=None, entrypoint=None, resolv_conf=None,
                     mounts=None, runtime=config.SANDBOX_RUNTIME, workdir=None,
                     extra_tmpfs=None) -> list:
    """Args after `docker run` for the hardened, gVisor-isolated sandbox container, with
    egress only via the proxy. entrypoint overrides the image's ENTRYPOINT (B1 reuses the
    proxy image as a client).

    resolv_conf: a host file bind-mounted read-only at /etc/resolv.conf so the sandbox
    sends DNS straight to the logger. On a user-defined network Docker otherwise keeps
    127.0.0.11 as the nameserver and only forwards --dns to it, and 127.0.0.11 does not
    work under gVisor, so the logger would never see a query."""
    env = {"HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url,
           "http_proxy": proxy_url, "https_proxy": proxy_url,
           "NO_PROXY": "", "no_proxy": "", "ATP_SANDBOX": "1"}
    env.update(extra_env or {})
    args = ["--detach", "--name", name,
            "--runtime", runtime,                    # gVisor: the untrusted container only
            "--network", network,                    # internal network only -> no route out
            "--dns", dns_ip,
            "--read-only", "--tmpfs", tmpfs,
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", user,
            "--memory", memory, "--cpus", cpus, "--pids-limit", str(pids),
            "--label", f"{config.LABEL}={name}"]
    for path, opts in extra_tmpfs or []:         # e.g. the Node harness's output dir
        args += ["--tmpfs", f"{path}:{opts}"]
    if workdir is not None:
        args += ["--workdir", workdir]
    if resolv_conf is not None:
        args += ["--volume", f"{resolv_conf}:/etc/resolv.conf:ro"]
    args += _mount_args(mounts)                  # canary secrets, read-only
    args += _label_args(labels)
    if entrypoint is not None:
        args += ["--entrypoint", entrypoint]
    for k, v in env.items():
        args += ["--env", f"{k}={v}"]
    args += [image, *command]
    return args


def infra_run_args(*, name, image, network, mounts=None, env=None, entrypoint=None,
                   labels=None) -> list:
    """Args after `docker run` for a trusted infra container (proxy or DNS logger): the
    DEFAULT runtime (runc), not gVisor. Starts on the internal network; the egress network
    is attached afterwards for the proxy, so the sandbox network never gets a route out."""
    args = ["--detach", "--name", name, "--network", network,
            "--label", f"{config.LABEL}={name}"]
    args += _label_args(labels)
    for k, v in (env or {}).items():
        args += ["--env", f"{k}={v}"]
    args += _mount_args(mounts)
    if entrypoint is not None:
        args += ["--entrypoint", entrypoint]
    args.append(image)
    return args
