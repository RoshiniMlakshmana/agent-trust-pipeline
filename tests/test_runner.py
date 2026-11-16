"""Tests for scanners.runner command construction (staged volume vs bind mount)."""
from scanners.runner import _scan_command


def test_bind_mount_when_no_volume():
    cmd = _scan_command(["gitleaks", "dir", "/target"], "/work/x", "img",
                        "none", "/target", None, None)
    joined = " ".join(cmd)
    assert "-v" in cmd
    assert "/target:ro" in joined
    assert ":/target:ro" in joined and "x:/target:ro" in joined   # host path bound
    assert joined.endswith("img gitleaks dir /target")
    assert "--read-only" in cmd and "--network none" in joined


def test_volume_mount_when_volume_given():
    cmd = _scan_command(["gitleaks", "dir", "/target"], "/work/x", "img",
                        "none", "/target", None, volume="atp-stage-abc")
    joined = " ".join(cmd)
    assert "-v atp-stage-abc:/target:ro" in joined
    # the (slow) host path is NOT mounted
    assert "/work/x:/target:ro" not in joined


def test_extra_mounts_still_bound_with_volume():
    cmd = _scan_command(["semgrep"], "/work/x", "img", "none", "/target",
                        [("/repo/rules", "/rules")], volume="vol")
    joined = " ".join(cmd)
    assert "-v vol:/target:ro" in joined
    assert "/rules:ro" in joined


def test_network_passthrough():
    cmd = _scan_command(["osv-scanner"], "/x", "img", "bridge", "/target", None, None)
    assert "--network bridge" in " ".join(cmd)


def test_adapter_timeouts_raised_to_300():
    from scanners.gitleaks.adapter import DEFAULT_TIMEOUT as gl
    from scanners.skillspector.adapter import DEFAULT_TIMEOUT as ss
    from scanners.deps.grype_adapter import DEFAULT_TIMEOUT as gr
    assert gl == 300.0 and ss == 300.0 and gr == 300.0
