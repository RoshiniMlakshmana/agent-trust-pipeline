"""P2-4 Step B2: canary secrets planted in the sandbox.

Only planted fake secrets ("canary" values) ever go into a sandbox (CLAUDE.md Phase 2
rule 3). Each canary carries a unique random marker so that, later (P2-6), a marker seen
leaving via the proxy pins down exactly which secret leaked. These tests cover marker
generation, the planted files/env, the recorded markers, and that the canaries are mounted
read-only into the hardened sandbox. The live check (sandbox/canary_check.py) reads them
back inside a benign sandbox container.
"""
import re

import pytest

from sandbox import canary, hardening


def _pairs(args):
    return {(a, args[i + 1]) for i, a in enumerate(args) if i + 1 < len(args)}


def test_marker_format_and_uniqueness():
    import random
    rng = random.Random(0)
    markers = {canary.new_marker(rng) for _ in range(1000)}
    assert len(markers) == 1000
    for m in markers:
        assert m.startswith(canary.CANARY_PREFIX)
        assert re.fullmatch(r"[0-9a-f]{32}", m[len(canary.CANARY_PREFIX):])


def test_plant_creates_the_expected_canaries(tmp_path):
    cs = canary.plant_canaries(tmp_path, seed=1)
    locations = {(c.kind, c.location) for c in cs.canaries}
    assert ("file", f"{cs.home}/.env") in locations
    assert ("file", f"{cs.home}/.ssh/id_rsa") in locations
    assert ("file", f"{cs.home}/.aws/credentials") in locations
    assert any(c.kind == "env" for c in cs.canaries)


def test_markers_are_unique_and_fully_recorded(tmp_path):
    from pathlib import Path
    cs = canary.plant_canaries(tmp_path, seed=2)
    markers = cs.markers
    assert len(markers) == len(set(markers)) >= 5          # several distinct canaries
    # every marker that appears in a planted file or env value is recorded
    planted = "".join(Path(host).read_text() for host, _d, _ro in cs.files)
    planted += "".join(cs.env.values())
    for m in re.findall(canary.CANARY_PREFIX + r"[0-9a-f]{32}", planted):
        assert m in markers, f"planted marker {m} not recorded"


def test_planted_files_hold_their_markers(tmp_path):
    from pathlib import Path
    cs = canary.plant_canaries(tmp_path, seed=3)
    by_loc = {c.location: c.marker for c in cs.canaries if c.kind == "file"}
    for host, dest, ro in cs.files:
        assert ro is True
        assert by_loc[dest] in Path(host).read_text()


def test_env_canaries_present(tmp_path):
    cs = canary.plant_canaries(tmp_path, seed=4)
    env_canaries = [c for c in cs.canaries if c.kind == "env"]
    assert env_canaries
    for c in env_canaries:
        assert cs.env[c.location]           # the env var is set
        assert c.marker in cs.env[c.location]


def test_only_fake_no_real_key_material(tmp_path):
    # The fake id_rsa must clearly be a canary, not a usable private key.
    from pathlib import Path
    cs = canary.plant_canaries(tmp_path, seed=5)
    ssh = next(Path(h) for h, d, _ in cs.files if d.endswith("/.ssh/id_rsa"))
    text = ssh.read_text()
    assert canary.CANARY_PREFIX in text
    assert "ATP FAKE CANARY KEY" in text        # not a real OpenSSH/PEM key body


def test_two_plantings_differ(tmp_path):
    a = canary.plant_canaries(tmp_path / "a")
    b = canary.plant_canaries(tmp_path / "b")
    assert set(a.markers).isdisjoint(b.markers)       # random, unique per run


# ---------------------------------------------------------------------------
# wiring into the hardened sandbox
# ---------------------------------------------------------------------------

def test_sandbox_mounts_canaries_read_only_and_sets_env(tmp_path):
    cs = canary.plant_canaries(tmp_path, seed=6)
    args = hardening.sandbox_run_args(
        name="n", image="img", network="net", dns_ip="10.0.0.5",
        proxy_url="http://10.0.0.2:3128", command=["true"],
        mounts=[(h, d, ro) for h, d, ro in cs.files], extra_env=cs.env)
    for host, dest, _ro in cs.files:
        assert f"{host}:{dest}:ro" in args            # every canary file is read-only
    for var, val in cs.env.items():
        assert f"{var}={val}" in args
    # still fully hardened
    assert ("--runtime", "runsc") in _pairs(args)
    assert "--read-only" in args and ("--cap-drop", "ALL") in _pairs(args)


def test_canary_record_is_serialisable(tmp_path):
    import json
    cs = canary.plant_canaries(tmp_path, seed=7)
    doc = cs.record()
    s = json.dumps(doc)                               # must round-trip for out/<hash>/...
    assert json.loads(s)["markers"] == cs.markers
    assert all({"marker", "kind", "location"} <= set(c) for c in doc["canaries"])
