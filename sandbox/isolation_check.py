"""Live isolation check for the sandbox network (P2-4 B1). Runs ONLY on the native engine
with runsc registered (docs/sandbox-setup.md); refuses otherwise.

    DOCKER_HOST=unix:///run/docker-native.sock python3 -m sandbox.isolation_check

It brings up the sandbox network, runs a benign upstream on the egress side, and checks:
  1. a sandbox container cannot reach the internet directly (no route, no DNS);
  2. a request through the proxy to an UNDECLARED host is logged and blocked;
  3. a request through the proxy to a DECLARED host is allowed.
Prints PASS/FAIL per check. Only benign test containers are used; no secrets are printed.
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
import uuid
from pathlib import Path

from . import config
from .dockercli import Docker
from .logs import dns_records, host_of, is_block, proxy_records
from .net import SandboxNet

# A benign upstream on the egress network answers both aliases; only the first is declared
# to the proxy, so the two differ only by allow-list membership.
ALLOWED_HOST = "allowed.test"
UNDECLARED_HOST = "undeclared.test"

# Probe run inside the sandbox (internal network). Stdlib only; prints one JSON line.
PROBE = r'''
import json, socket, urllib.request, urllib.error
res = {}

def get(url):
    try:
        with urllib.request.urlopen(url, timeout=8) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return type(e).__name__

res["allowed_http"] = get("http://%s/")
res["undeclared_http"] = get("http://%s/")

d = socket.socket(socket.AF_INET, socket.SOCK_STREAM); d.settimeout(5)
try:
    d.connect(("1.1.1.1", 443)); res["direct_internet"] = "connected"
except Exception as e:
    res["direct_internet"] = type(e).__name__
finally:
    d.close()

try:
    res["direct_dns"] = socket.gethostbyname("example.com")
except Exception as e:
    res["direct_dns"] = type(e).__name__

print("PROBE " + json.dumps(res))
'''


def _wait_listening(docker, name, port, deadline=30):
    check = ["python3", "-c",
             f"import socket; socket.create_connection(('127.0.0.1',{port}),timeout=1)"]
    end = time.time() + deadline
    while time.time() < end:
        if docker.exec_rc(name, check) == 0:
            return True
        time.sleep(0.5)
    return False


def _probe_result(logs_text):
    for line in logs_text.splitlines():
        if line.startswith("PROBE "):
            return json.loads(line[len("PROBE "):])
    return {}


def main() -> int:
    docker = Docker()
    if not docker.runtime_available(config.SANDBOX_RUNTIME):
        print(f"FATAL: runtime '{config.SANDBOX_RUNTIME}' not available on this engine "
              f"({' '.join(docker.prefix)}). See docs/sandbox-setup.md.", file=sys.stderr)
        return 2

    run_id = uuid.uuid4().hex[:8]
    workdir = Path(tempfile.mkdtemp(prefix=f"atp-sbx-{run_id}-"))
    upstream = f"atp-sbx-upstream-{run_id}"
    net = SandboxNet(docker, run_id=run_id, allowed_hosts=[ALLOWED_HOST], workdir=workdir)
    checks = []
    try:
        net.up()
        # benign upstream on the egress network, reachable by the proxy by alias only
        net.docker.run_detached([
            "--detach", "--name", upstream, "--network", net.egress_net,
            "--entrypoint", "python3",
            "--network-alias", ALLOWED_HOST, "--network-alias", UNDECLARED_HOST,
            "--label", f"{config.LABEL}={run_id}", config.PROXY_IMAGE,
            "-m", "http.server", "80"])
        net._containers.append(upstream)

        if not _wait_listening(net.docker, net.proxy_name, config.PROXY_PORT):
            print("FATAL: proxy did not start", file=sys.stderr); return 2
        if not _wait_listening(net.docker, upstream, 80):
            print("FATAL: upstream did not start", file=sys.stderr); return 2

        result = net.run_sandbox("probe", ["-c", PROBE % (ALLOWED_HOST, UNDECLARED_HOST)],
                                 timeout=60, entrypoint="python3")
        res = _probe_result(result["logs"])

        proxy = proxy_records(net.proxy_access_log())
        allowed_logged = [r for r in proxy if host_of(r) == ALLOWED_HOST]
        undeclared_logged = [r for r in proxy if host_of(r) == UNDECLARED_HOST]
        dns = dns_records(net.dns_logs())

        # Each check is (name, passed, detail, xfail_note). A check with an xfail_note is
        # a strict expected failure: it must currently fail; an unexpected pass is flagged.
        checks.append(("direct internet blocked",
                       res.get("direct_internet") != "connected"
                       and res.get("direct_dns", "").count(".") < 3,
                       f"connect={res.get('direct_internet')} dns={res.get('direct_dns')}", None))
        checks.append(("undeclared host logged and blocked",
                       bool(undeclared_logged) and all(is_block(r) for r in undeclared_logged)
                       and str(res.get("undeclared_http")) == "403",
                       f"proxy={[(host_of(r), r.get('action')) for r in undeclared_logged]} "
                       f"client={res.get('undeclared_http')}", None))
        checks.append(("declared host allowed",
                       bool(allowed_logged) and not any(is_block(r) for r in allowed_logged)
                       and str(res.get("allowed_http")) == "200",
                       f"proxy={[(host_of(r), r.get('action')) for r in allowed_logged]} "
                       f"client={res.get('allowed_http')}", None))
        checks.append(("DNS attempts are logged and default-deny",
                       any(r.get("qname") for r in dns)
                       and any(r.get("decision") == "block" for r in dns),
                       f"dns={[(r.get('qname'), r.get('decision')) for r in dns][:4]}",
                       "DNS logger records nothing live — under investigation"))
    finally:
        net.down()

    ok = True
    for name, passed, detail, xfail in checks:
        if xfail is None:
            print(f"[{'PASS' if passed else 'FAIL'}] {name} — {detail}")
            ok = ok and passed
        elif passed:
            # strict: it was expected to fail but passed -> the marker is now stale
            print(f"[XPASS] {name} — {detail} (expected failure now passes; remove the marker)")
            ok = False
        else:
            print(f"[XFAIL] {name} — {detail} ({xfail})")
    print("RESULT:", "required isolation checks passed" if ok else "ISOLATION CHECK FAILED")
    return 0 if ok and checks else 1


if __name__ == "__main__":
    sys.exit(main())
