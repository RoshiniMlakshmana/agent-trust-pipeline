"""P2-5 (Node): derive a pinned, minimal lockfile for the sandbox's Node dependencies from the
upstream monorepo's package-lock.json, so `npm ci --ignore-scripts` installs exactly the locked,
integrity-checked versions and nothing else. Pure JSON in, JSON out."""
import json
from pathlib import Path

import pytest

from sandbox import node_lock

ROOT = Path(__file__).resolve().parent.parent


def pkg(version, deps=None, **extra):
    e = {"version": version, "resolved": f"https://registry.example/{version}.tgz",
         "integrity": f"sha512-{version}"}
    if deps:
        e["dependencies"] = deps
    e.update(extra)
    return e


def upstream():
    return {"lockfileVersion": 3, "packages": {
        "": {"name": "mono", "workspaces": ["src/*"]},
        "src/a": {"name": "a", "version": "1.0.0", "dependencies": {"x": "^1", "y": "^1"}},
        "src/b": {"name": "b", "version": "1.0.0", "dependencies": {"y": "^1", "w": "^1"}},
        "node_modules/x": pkg("1.2.0", {"z": "^2"}, dev=True),
        "node_modules/y": pkg("1.1.0", {"z": "^1"}, peerDependencies={"p": "^1"},
                              peerDependenciesMeta={"p": {"optional": True}}),
        "node_modules/y/node_modules/z": pkg("1.0.0"),
        "node_modules/z": pkg("2.0.0", devOptional=True),
        "node_modules/w": pkg("1.0.0", optionalDependencies={"gone": "^1", "opt": "^1"}),
        "node_modules/opt": pkg("1.0.0", optional=True),
        "node_modules/unrelated": pkg("9.9.9"),
        "node_modules/typescript": pkg("5.9.3"),
    }}


def derive(workspaces=("src/a",), extras=("typescript",), up=None):
    return node_lock.derive(up or upstream(), list(workspaces), list(extras))


def test_closure_includes_dependencies_with_nesting_and_excludes_the_rest():
    lock, _ = derive()
    keys = set(lock["packages"])
    assert {"node_modules/x", "node_modules/y", "node_modules/z",
            "node_modules/y/node_modules/z", "node_modules/typescript"} <= keys
    assert "node_modules/unrelated" not in keys and "node_modules/w" not in keys


def test_nested_versions_are_kept_where_the_lock_put_them():
    lock, _ = derive()
    assert lock["packages"]["node_modules/y/node_modules/z"]["version"] == "1.0.0"
    assert lock["packages"]["node_modules/z"]["version"] == "2.0.0"


def test_every_package_keeps_resolved_and_integrity():
    lock, _ = derive()
    for path, e in lock["packages"].items():
        if path:
            assert e["resolved"] and e["integrity"], path


def test_dev_flags_are_dropped_because_everything_is_installed():
    lock, _ = derive()
    assert "dev" not in lock["packages"]["node_modules/x"]
    assert "devOptional" not in lock["packages"]["node_modules/z"]


def test_optional_peer_missing_from_the_lock_is_skipped():
    lock, _ = derive()                                    # y's optional peer "p" is not locked
    assert "node_modules/p" not in lock["packages"]


def test_optional_dependency_present_is_included_absent_is_skipped():
    lock, _ = derive(workspaces=("src/b",))
    assert "node_modules/opt" in lock["packages"] and "node_modules/gone" not in lock["packages"]


def test_a_required_dependency_missing_from_the_lock_is_an_error():
    up = upstream()
    up["packages"]["src/a"]["dependencies"]["ghost"] = "^1"
    with pytest.raises(node_lock.LockError) as e:
        derive(up=up)
    assert "ghost" in str(e.value)


def test_root_entry_and_package_json_agree_and_include_extras():
    lock, pj = derive(workspaces=("src/a", "src/b"))
    assert pj["dependencies"] == lock["packages"][""]["dependencies"]
    assert pj["dependencies"] == {"x": "^1", "y": "^1", "w": "^1", "typescript": "5.9.3"}
    assert pj["private"] is True and pj["type"] == "module"
    assert lock["lockfileVersion"] == 3 and lock["requires"] is True


def test_conflicting_ranges_for_the_same_dependency_are_an_error():
    up = upstream()
    up["packages"]["src/b"]["dependencies"]["y"] = "^2"
    with pytest.raises(node_lock.LockError) as e:
        derive(workspaces=("src/a", "src/b"), up=up)
    assert "y" in str(e.value)


def test_a_workspace_level_nested_package_is_rerooted_or_refused():
    up = upstream()
    up["packages"]["src/a/node_modules/x"] = pkg("1.3.0", {"z": "^2"})   # a-specific x
    with pytest.raises(node_lock.LockError):                              # would differ from top-level x
        derive(up=up)


def test_unknown_workspace_is_an_error():
    with pytest.raises(node_lock.LockError):
        derive(workspaces=("src/nope",))


def test_output_is_deterministic():
    a = json.dumps(derive()[0], sort_keys=True)
    up = upstream()
    up["packages"] = dict(reversed(list(up["packages"].items())))
    assert a == json.dumps(derive(up=up)[0], sort_keys=True)


# ---- the committed files -----------------------------------------------------------------------

LOCKS = ROOT / "docker" / "locks" / "node"


def test_committed_lock_is_consistent_and_fully_pinned():
    lock = json.loads((LOCKS / "package-lock.json").read_text(encoding="utf-8"))
    pj = json.loads((LOCKS / "package.json").read_text(encoding="utf-8"))
    assert lock["packages"][""]["dependencies"] == pj["dependencies"]
    assert {"@modelcontextprotocol/server", "zod", "diff", "minimatch", "chalk",
            "typescript"} <= set(pj["dependencies"])
    for path, e in lock["packages"].items():
        if path:
            assert e.get("resolved", "").startswith("https://") and e.get("integrity"), path


def test_committed_lock_matches_what_the_generator_derives_from_the_upstream_lock():
    up = json.loads((LOCKS / "upstream" / "package-lock.json").read_text(encoding="utf-8"))
    lock, pj = node_lock.derive(up, ["src/filesystem", "src/memory", "src/sequentialthinking"],
                                ["typescript"])
    assert lock == json.loads((LOCKS / "package-lock.json").read_text(encoding="utf-8"))
    assert pj == json.loads((LOCKS / "package.json").read_text(encoding="utf-8"))
