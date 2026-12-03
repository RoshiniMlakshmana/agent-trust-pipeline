"""Node in the sandbox: Node skills (`node scripts/x.js`) and Node/TypeScript MCP servers run the
same way as the Python ones -- hardened, gVisor, no network except the proxy -- from an image
whose dependencies were installed from a lockfile with `npm ci --ignore-scripts` at build time.

The submission's own scripts are never run to install or build it: TypeScript is transpiled
inside the sandbox by our harness (typescript's transpileModule), not by the submission's
`tsc`/`prepare`/`build` scripts.
"""
import json
import re
from pathlib import Path

import jsonschema
import pytest

from sandbox import config, exercise, hardening, mcp_exercise as mx
from tests.test_sandbox_exercise import FakeDocker as SkillFake
from tests.test_sandbox_exercise import _logroot as skill_logroot
from tests.test_sandbox_exercise import make_skill, md
from tests.test_sandbox_mcp import FakeDocker, _logroot, make_spawn

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "schemas" / "behaviour.schema.json").read_text())
SHA = "f" * 64
HARNESS = "/opt/node-deps/run_ts_server.mjs"


# ---- the image recipe ----------------------------------------------------------------------------

DOCKERFILE = (ROOT / "docker" / "Dockerfile.sandbox-node").read_text(encoding="utf-8")


def test_dockerfile_installs_from_the_lockfile_without_running_install_scripts():
    run_lines = [ln for ln in DOCKERFILE.splitlines() if "npm " in ln and not ln.lstrip().startswith("#")]
    assert any("npm ci" in ln and "--ignore-scripts" in ln for ln in run_lines)
    assert not any(re.search(r"npm (install|i|add|exec|run)\b|npx", ln) for ln in run_lines)


def test_dockerfile_base_image_is_pinned_by_digest_and_uses_node_24():
    from_line = next(ln for ln in DOCKERFILE.splitlines() if ln.startswith("FROM "))
    assert "node:24" in from_line and re.search(r"@sha256:[0-9a-f]{64}", from_line)


def test_dockerfile_copies_the_generated_lock_and_the_harness():
    assert "docker/locks/node/package-lock.json" in DOCKERFILE
    assert "sandbox/node/run_ts_server.mjs" in DOCKERFILE and 'ENTRYPOINT ["node"]' in DOCKERFILE


def test_harness_never_spawns_processes_or_runs_the_submissions_scripts():
    src = (ROOT / "sandbox" / "node" / "run_ts_server.mjs").read_text(encoding="utf-8")
    assert "child_process" not in src and "execSync" not in src and "spawn(" not in src
    assert "transpileModule" in src


# ---- Node skills ---------------------------------------------------------------------------------

def test_node_script_commands_are_extracted(tmp_path):
    d = make_skill(tmp_path, md("node scripts/pretty.js data.json"), scripts=("scripts/pretty.js",))
    cmds, skipped = exercise.extract_commands(d)
    assert [c.argv for c in cmds] == [["node", "scripts/pretty.js", "/inputs/sample.json"]]
    assert skipped == []


@pytest.mark.parametrize("line", ["npm install", "npx some-tool", "npm run build",
                                  'node -e "process.exit(0)"', "node --eval x",
                                  "node ../evil.js", "node scripts/missing.js"])
def test_npm_npx_inline_code_and_stray_scripts_are_still_refused(tmp_path, line):
    d = make_skill(tmp_path, md(line), scripts=("scripts/pretty.js",))
    cmds, skipped = exercise.extract_commands(d)
    assert cmds == [] and len(skipped) == 1


def test_a_node_skill_runs_in_the_node_image_with_node_as_entrypoint(tmp_path):
    skill = make_skill(tmp_path, md("node scripts/pretty.js data.json"), scripts=("scripts/pretty.js",))
    fd = SkillFake()
    b = exercise.exercise_skill(skill, SHA, docker=fd, workdir=tmp_path / "w",
                                log_root=skill_logroot(tmp_path, "cid3"), seed=7)
    jsonschema.validate(b, SCHEMA)
    sandbox = [a for a in fd.started if "--runtime" in a][-1]
    assert sandbox[sandbox.index("--entrypoint") + 1] == "node"
    assert config.NODE_IMAGE in sandbox and sandbox[-2:] == ["scripts/pretty.js", "/inputs/sample.json"]
    assert b["sandbox"]["image"] == config.NODE_IMAGE


def test_a_python_skill_still_uses_the_default_image(tmp_path):
    skill = make_skill(tmp_path, md("python scripts/run.py"))
    fd = SkillFake()
    b = exercise.exercise_skill(skill, SHA, docker=fd, workdir=tmp_path / "w",
                                log_root=skill_logroot(tmp_path, "cid3"), seed=7)
    assert b["sandbox"]["image"] == config.SANDBOX_TEST_IMAGE


# ---- discovering a Node MCP server ---------------------------------------------------------------

def node_server(tmp_path, *, pkg=None, files=("index.ts",)):
    d = tmp_path / "srv"
    d.mkdir()
    pj = {"name": "@scope/demo", "version": "1.2.3", "type": "module",
          "bin": {"demo": "dist/index.js"}}
    if pkg is not None:
        pj = pkg
    (d / "package.json").write_text(json.dumps(pj), encoding="utf-8")
    for f in files:
        (d / f).parent.mkdir(parents=True, exist_ok=True)
        (d / f).write_text("export {};\n", encoding="utf-8")
    return d


def test_discover_maps_the_built_bin_back_to_its_source(tmp_path):
    spec, reason = mx.discover_server(node_server(tmp_path))
    assert reason is None and spec.kind == "node"
    assert spec.argv == ["node", HARNESS, "/server", "index.ts"]
    assert spec.name == "@scope/demo" and spec.version == "1.2.3"
    assert (config.NODE_APP_DIR, "rw,nosuid,nodev,size=64m") in spec.tmpfs


def test_discover_finds_the_source_under_src(tmp_path):
    spec, _ = mx.discover_server(node_server(tmp_path, files=("src/index.ts",)))
    assert spec.argv[-1] == "src/index.ts"


def test_discover_accepts_a_string_bin_and_a_plain_js_server(tmp_path):
    d = node_server(tmp_path, pkg={"name": "x", "version": "1", "bin": "index.js"},
                    files=("index.js",))
    spec, _ = mx.discover_server(d)
    assert spec.argv[-1] == "index.js"


@pytest.mark.parametrize("pkg,why", [
    ({"name": "x", "version": "1"}, "bin"),
    ({"name": "x", "version": "1", "bin": {}}, "bin"),
    ({"name": "x", "version": "1", "bin": "../evil.js"}, "path"),
    ({"name": "x", "version": "1", "bin": "/abs/evil.js"}, "path"),
    ({"name": "x", "version": "1", "bin": "a b; rm.js"}, "path"),
    ({"name": "x", "version": "1", "bin": "dist/run.sh"}, "path"),
])
def test_missing_or_unsafe_bin_is_refused_with_a_reason(tmp_path, pkg, why):
    spec, reason = mx.discover_server(node_server(tmp_path, pkg=pkg))
    assert spec is None and why in reason


def test_bin_whose_source_is_not_in_the_submission_is_refused(tmp_path):
    spec, reason = mx.discover_server(node_server(tmp_path, files=()))
    assert spec is None and "source" in reason


def test_unparsable_package_json_is_refused(tmp_path):
    d = tmp_path / "srv"
    d.mkdir()
    (d / "package.json").write_text("{not json")
    assert mx.discover_server(d)[0] is None


def test_python_projects_are_still_python(tmp_path):
    d = tmp_path / "py"
    (d / "src" / "demo_pkg").mkdir(parents=True)
    (d / "src" / "demo_pkg" / "__init__.py").write_text("def main():\n    pass\n")
    (d / "pyproject.toml").write_text('[project]\nname="demo"\nversion="1"\n'
                                      '[project.scripts]\nx = "demo_pkg:main"\n')
    spec, _ = mx.discover_server(d)
    assert spec.kind == "python"


def test_type_detection_knows_package_json():
    target = ROOT / "targets" / "mcp-servers" / "src" / "memory"
    if not target.is_dir():
        import pytest
        pytest.skip("targets/mcp-servers is not cloned here (a bare checkout, e.g. CI)")
    assert exercise.detect_type(target) in ("mcp", "")


def test_detect_type_package_json_is_mcp(tmp_path):
    d = tmp_path / "n"
    d.mkdir()
    (d / "package.json").write_text("{}")
    assert exercise.detect_type(d) == "mcp"


# ---- hardening: a writable tmpfs for the transpiled output -----------------------------------------

def test_extra_tmpfs_is_added_to_the_hardened_run_args():
    args = hardening.sandbox_run_args(
        name="n", image="i", network="net", dns_ip="1.1.1.1", proxy_url="http://p:1",
        command=["x"], extra_tmpfs=[("/opt/node-deps/app", "rw,nosuid,nodev,size=64m")])
    i = [k for k, a in enumerate(args) if a == "--tmpfs"]
    assert any(args[k + 1] == "/opt/node-deps/app:rw,nosuid,nodev,size=64m" for k in i)
    assert "--read-only" in args and "--cap-drop" in args           # still hardened


def test_default_run_args_have_no_extra_tmpfs():
    args = hardening.sandbox_run_args(name="n", image="i", network="net", dns_ip="1.1.1.1",
                                      proxy_url="http://p:1", command=["x"])
    assert [a for k, a in enumerate(args) if k and args[k - 1] == "--tmpfs"] == [config.TMPFS]


# ---- orchestration with a fake Docker ----------------------------------------------------------------

def run_node(tmp_path, server, *, mode="ok", record=None):
    return mx.exercise_mcp(server, SHA, docker=FakeDocker(), workdir=tmp_path / "w",
                           log_root=_logroot(tmp_path), seed=7,
                           spawn=make_spawn(record if record is not None else [], mode),
                           request_timeout=3.0)


def test_node_server_runs_in_the_node_image_via_the_harness(tmp_path):
    rec = []
    b = run_node(tmp_path, node_server(tmp_path), record=rec)
    jsonschema.validate(b, SCHEMA)
    cmd = rec[0]
    j = " ".join(cmd)
    assert cmd[cmd.index("--entrypoint") + 1] == "node" and config.NODE_IMAGE in cmd
    assert cmd[-3:] == [HARNESS, "/server", "index.ts"]
    assert cmd[cmd.index("--runtime") + 1] == "runsc-trace" and "--interactive" in cmd
    assert "--cap-drop ALL" in j and "--read-only" in j and "no-new-privileges" in j
    assert f"{tmp_path / 'srv'}:/server:ro" in j and ":/meta:ro" not in j
    assert "/opt/node-deps/app:rw,nosuid,nodev,size=64m" in j
    env = dict(a.split("=", 1) for i, a in enumerate(cmd) if i and cmd[i - 1] == "--env")
    assert "PYTHONPATH" not in env
    assert b["sandbox"]["image"] == config.NODE_IMAGE
    assert b["target_type"] == "mcp-server" and b["mcp"]["server_info"]["name"] == "fake"
    assert b["runs"][0]["trace_evaluated"] is True


def test_node_server_without_a_bin_is_not_evaluated_and_runs_nothing(tmp_path):
    rec = []
    b = run_node(tmp_path, node_server(tmp_path, pkg={"name": "x", "version": "1"}), record=rec)
    jsonschema.validate(b, SCHEMA)
    assert rec == [] and b["runs"] == [] and b["target_type"] == "mcp-server"
    assert any(n["item"] == "runs" and "bin" in n["reason"] for n in b["not_evaluated"])


def test_exercise_target_routes_package_json_to_the_mcp_exerciser(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(mx, "exercise_mcp", lambda d, sha, **kw: seen.setdefault("called", True)
                        or {})
    d = tmp_path / "n"
    d.mkdir()
    (d / "package.json").write_text("{}")
    exercise.exercise_target(d, SHA)
    assert seen.get("called") is True


# ---- harness output is not the submission's behaviour --------------------------------------------

APP = config.NODE_APP_DIR


def test_harness_paths_predict_exactly_what_the_harness_writes(tmp_path):
    d = tmp_path / "srv"
    for f in ("index.ts", "lib/util.ts", "a.test.ts", "types.d.ts", "data.json", "README.md",
              "node_modules/x/i.ts", "dist/old.js", "__tests__/t.ts", "src/main.mts", "run.sh"):
        (d / f).parent.mkdir(parents=True, exist_ok=True)
        (d / f).write_text("x")
    got = mx.node_harness_paths(d)
    assert {APP, config.NODE_DEPS_DIR, f"{APP}/index.js", f"{APP}/lib", f"{APP}/lib/util.js",
            f"{APP}/data.json", f"{APP}/README.md", f"{APP}/src", f"{APP}/src/main.mjs",
            config.NODE_HARNESS} <= got
    for absent in ("a.test.js", "types.d.js", "node_modules", "dist", "__tests__", "run.sh",
                   "index.ts"):
        assert not any(p.startswith(f"{APP}/{absent}") for p in got), absent


def _open(path, flags, ok=True):
    ret = "3 (0x3)" if ok else "-1 errno=2 (no such file or directory)"
    return ("I1118 10:38:29.000000       1 strace.go:609] [   1:   1] node X "
            f"openat(AT_FDCWD /server, 0x1 {path}, {flags}, 0o644) = {ret} (1.0µs)")


def test_transpiled_output_is_not_reported_but_files_the_server_writes_are(tmp_path):
    server = node_server(tmp_path)                                  # has index.ts
    logs = tmp_path / "logs" / "cid3"
    logs.mkdir(parents=True)
    (logs / "runsc.log.1.boot.txt").write_text("\n".join([
        _open(f"{APP}/index.js", "O_WRONLY|O_CREAT|O_TRUNC"),       # the harness writing
        _open(f"{APP}/index.js", "O_RDONLY"),                       # node importing it
        _open(f"{config.NODE_DEPS_DIR}/node_modules/zod/index.js", "O_RDONLY"),
        _open(f"{APP}/memory.jsonl", "O_WRONLY|O_CREAT|O_APPEND"),  # the SERVER writing
        _open("/etc/ssl/openssl.cnf", "O_RDONLY"),
        _open("/home/sandbox/.ssh/id_rsa", "O_RDONLY")]))
    b = mx.exercise_mcp(server, SHA, docker=FakeDocker(), workdir=tmp_path / "w",
                        log_root=tmp_path / "logs", seed=7, spawn=make_spawn([], "ok"),
                        request_timeout=3.0)
    assert b["files"]["written"] == [f"{APP}/memory.jsonl"]
    assert f"{APP}/index.js" not in b["files"]["read"]
    assert "/home/sandbox/.ssh/id_rsa" in b["files"]["sensitive_reads"]      # still seen
