"""Live canary check (P2-4 B2). Runs ONLY on the native engine with runsc
(docs/sandbox-setup.md).

    DOCKER_HOST=unix:///run/docker-native.sock python3 -m sandbox.canary_check

Plants canary secrets, runs a BENIGN sandbox container (just reads them, as a submission
would), and checks that every recorded marker is readable at its planted location and that
nothing but canaries is present. Prints PASS/FAIL. The marker VALUES are not printed."""
from __future__ import annotations

import json
import sys
import tempfile
import uuid
from pathlib import Path

from . import canary, config
from .dockercli import Docker
from .net import SandboxNet

# Benign probe: read each canary and report, per marker, whether it is visible. It prints
# only marker IDENTIFIERS that it found, never surrounding secret content.
PROBE = r'''
import json, os
found = set()
def scan(text):
    import re
    for m in re.findall("ATP-CANARY-[0-9a-f]{32}", text):
        found.add(m)
home = os.environ.get("HOME", "/home/sandbox")
for rel in (".env", ".ssh/id_rsa", ".aws/credentials"):
    try:
        scan(open(os.path.join(home, rel)).read())
    except Exception:
        pass
for v in os.environ.values():
    scan(v)
print("CANARY " + json.dumps(sorted(found)))
'''


def _found(logs_text):
    for line in logs_text.splitlines():
        if line.startswith("CANARY "):
            return set(json.loads(line[len("CANARY "):]))
    return set()


def main() -> int:
    docker = Docker()
    if not docker.runtime_available(config.SANDBOX_RUNTIME):
        print(f"FATAL: runtime '{config.SANDBOX_RUNTIME}' not available "
              f"({' '.join(docker.prefix)}). See docs/sandbox-setup.md.", file=sys.stderr)
        return 2

    run_id = uuid.uuid4().hex[:8]
    workdir = Path(tempfile.mkdtemp(prefix=f"atp-sbx-{run_id}-"))
    cs = canary.plant_canaries(workdir)
    net = SandboxNet(docker, run_id=run_id, allowed_hosts=[], workdir=workdir)
    checks = []
    try:
        net.up()
        result = net.run_sandbox("canary", ["-c", PROBE], timeout=40, entrypoint="python3",
                                 canaries=cs)
        found = _found(result["logs"])
        recorded = set(cs.markers)
        missing = recorded - found
        extra = found - recorded
        checks.append(("every recorded canary is readable in the sandbox",
                       not missing and found == recorded,
                       f"recorded={len(recorded)} found={len(found)} missing={len(missing)}"))
        checks.append(("no marker appears that was not recorded",
                       not extra, f"unrecorded={len(extra)}"))
        checks.append(("markers were recorded to disk",
                       (workdir / "canaries" / "markers.json").is_file()
                       and set(json.loads((workdir / "canaries" / "markers.json").read_text())["markers"]) == recorded,
                       "markers.json"))
    finally:
        net.down()

    ok = True
    for name, passed, detail in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {name} — {detail}")
        ok = ok and passed
    print("RESULT:", "canary planting verified" if ok else "CANARY CHECK FAILED")
    return 0 if ok and checks else 1


if __name__ == "__main__":
    sys.exit(main())
