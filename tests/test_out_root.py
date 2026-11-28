"""Scan results and work live on the WSL disk: a root under /mnt/ (a Windows drive) is refused at startup, the root is
configurable by ATP_OUT, and the one-time migration copies, verifies and never touches the old folder."""
import importlib.util
import json
from pathlib import Path

import pytest

import outroot
from outroot import OutRootError, resolve_out_root

REPO = Path(__file__).resolve().parent.parent


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---- the refusal ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["/mnt/c/Users/x/out", "/mnt/d/out", "/mnt/c", "/mnt/wsl/out", "/mnt/c/../c/out",
                                 "C:\\Users\\x\\out", "d:/scans"])
def test_a_root_under_mnt_or_on_a_drive_letter_is_refused(bad):
    with pytest.raises(OutRootError, match="Windows drive"):
        resolve_out_root(bad)


def test_a_symlink_into_mnt_is_refused(tmp_path):
    link = tmp_path / "out"
    try:
        link.symlink_to("/mnt")
    except OSError:
        pytest.skip("no symlinks here")
    with pytest.raises(OutRootError):
        resolve_out_root(str(link))


def test_an_env_var_into_mnt_is_refused_too():
    with pytest.raises(OutRootError):
        resolve_out_root(None, environ={"ATP_OUT": "/mnt/c/out"})


# ---- the configuration ----------------------------------------------------------------------------------------------

def test_default_is_the_wsl_disk_the_env_var_overrides_and_the_argument_wins(tmp_path):
    assert resolve_out_root(None, environ={}) == Path("/var/lib/atp-ui/out")
    assert resolve_out_root(None, environ={"ATP_OUT": str(tmp_path / "a")}) == tmp_path / "a"
    assert resolve_out_root(str(tmp_path / "b"), environ={"ATP_OUT": str(tmp_path / "a")}) == tmp_path / "b"


def test_entry_points_refuse_to_start_on_a_windows_drive(tmp_path, capsys):
    web_main = _load("web/__main__.py", "web_main_under_test")
    assert web_main.main(["--out", "/mnt/c/Users/x/out", "--port", "0"]) == 2
    assert "refusing to start" in capsys.readouterr().err
    import run
    with pytest.raises(SystemExit) as e:
        run.main(["somewhere", "--out", "/mnt/c/Users/x/out"])
    assert e.value.code == 2
    from listing import __main__ as lm
    with pytest.raises(SystemExit) as e:
        lm.main(["scan", str(tmp_path), "--name", "x", "--out", "/mnt/c/out"])
    assert e.value.code == 2
    from scoring import rescore
    assert rescore.main(["--out", "/mnt/c/out"]) == 2


def test_create_app_refuses_a_windows_drive_and_accepts_a_wsl_path(tmp_path):
    pytest.importorskip("fastapi")
    from web.app import create_app
    with pytest.raises(OutRootError):
        create_app(repo_root=REPO, out_root="/mnt/c/Users/x/out")
    app = create_app(repo_root=REPO, targets_root=tmp_path / "t", out_root=tmp_path / "out")
    assert (tmp_path / "out").is_dir() and app is not None


def test_the_start_script_defaults_to_the_wsl_disk_and_never_mounts_a_windows_drive():
    s = (REPO / "scripts" / "start_ui_full.sh").read_text(encoding="utf-8")
    assert 'OUT="${ATP_OUT:-$UI_HOME/out}"' in s
    assert "mount -t drvfs" not in s and 'OUT="$REPO/out-ui"' not in s
    assert "/mnt/*" in s and "die" in s                       # refuses an ATP_OUT under /mnt/


# ---- migration ------------------------------------------------------------------------------------------------------

def _tree(root: Path):
    (root / "abc" / "no-manifest").mkdir(parents=True)
    (root / "abc" / "no-manifest" / "score.json").write_text(json.dumps({"gate": "Passed"}), encoding="utf-8")
    (root / "listings").mkdir()
    (root / "listings" / "log.json").write_text("[]", encoding="utf-8")
    (root / ".work" / "tmp").mkdir(parents=True)
    (root / ".work" / "tmp" / "scratch").write_text("x", encoding="utf-8")
    (root / "scan-failures.log").write_text('{"a": 1}\n', encoding="utf-8")


def test_migration_copies_verifies_and_leaves_the_old_folder_untouched(tmp_path):
    mig = _load("scripts/migrate_out.py", "migrate_out_under_test")
    src, dst = tmp_path / "old", tmp_path / "new"
    _tree(src)
    before = {p: p.read_bytes() for p in src.rglob("*") if p.is_file()}
    res = mig.migrate(src, dst)
    assert res["copied"] == 3 and not res["conflicts"] and not res["mismatches"]
    assert (dst / "abc" / "no-manifest" / "score.json").read_text() == '{"gate": "Passed"}'
    assert (dst / "scan-failures.log").is_file() and not (dst / ".work").exists()      # scratch is not migrated
    assert {p: p.read_bytes() for p in src.rglob("*") if p.is_file()} == before          # the old copy is untouched


def test_migration_is_repeatable_and_never_overwrites_a_different_file(tmp_path):
    mig = _load("scripts/migrate_out.py", "migrate_out_under_test2")
    src, dst = tmp_path / "old", tmp_path / "new"
    _tree(src)
    mig.migrate(src, dst)
    again = mig.migrate(src, dst)
    assert again["copied"] == 0 and again["skipped_identical"] == 3
    (dst / "scan-failures.log").write_text("changed\n", encoding="utf-8")
    res = mig.migrate(src, dst)
    assert res["conflicts"] == ["scan-failures.log"]
    assert (dst / "scan-failures.log").read_text() == "changed\n"


def test_migration_refuses_a_destination_under_mnt(tmp_path, capsys):
    mig = _load("scripts/migrate_out.py", "migrate_out_under_test3")
    assert mig.main(["--src", str(tmp_path), "--dst", "/mnt/c/out"]) == 2
    assert "refusing" in capsys.readouterr().err
    with pytest.raises(OutRootError):
        mig.migrate(tmp_path, "/mnt/c/out")
