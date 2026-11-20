"""Input validation for the local web UI (web/validate.py).

Only https git URLs on github.com are accepted (owner/repo, optional .git). Everything
else is rejected before anything is cloned. A commit is optional hex (7-40). A folder
must be one of the scannable folders listed under targets/ -- never an arbitrary path.
"""
import pytest

from web.validate import (ValidationError, list_target_folders, validate_commit,
                          validate_folder, validate_git_url)


@pytest.mark.parametrize("url,expected", [
    ("https://github.com/modelcontextprotocol/servers", "https://github.com/modelcontextprotocol/servers.git"),
    ("https://github.com/modelcontextprotocol/servers.git", "https://github.com/modelcontextprotocol/servers.git"),
    ("https://github.com/anthropics/skills/", "https://github.com/anthropics/skills.git"),
    ("  https://github.com/a-b/c_d.e  ", "https://github.com/a-b/c_d.e.git"),
    ("https://GitHub.com/Owner/Repo", "https://github.com/Owner/Repo.git"),
])
def test_valid_github_urls_are_normalised(url, expected):
    assert validate_git_url(url) == expected


@pytest.mark.parametrize("url", [
    "",
    "http://github.com/a/b",                       # not https
    "git@github.com:a/b.git",                      # ssh
    "ssh://git@github.com/a/b.git",
    "git://github.com/a/b.git",
    "file:///etc/passwd",
    "github.com/a/b",                              # no scheme
    "https://gitlab.com/a/b",                      # other host
    "https://github.com.evil.example/a/b",         # look-alike host
    "https://evil.example/github.com/a/b",
    "https://www.github.com/a/b",
    "https://raw.githubusercontent.com/a/b",
    "https://user@github.com/a/b",                 # userinfo
    "https://user:pw@github.com/a/b",
    "https://github.com:443/a/b",                  # port
    "https://github.com/a/b?x=1",                  # query
    "https://github.com/a/b#frag",                 # fragment
    "https://github.com/a/b/tree/main",            # extra path
    "https://github.com/a",                        # no repo
    "https://github.com/a/..",
    "https://github.com/a/.",
    "https://github.com/../b",
    "https://github.com/a/%2e%2e",                 # percent-encoding
    "https://github.com/-a/b",                     # option-looking owner
    "https://github.com/a/-b",
    "https://github.com/a/b\nhttps://github.com/c/d",
    "https://github.com/a/b c",
    "https://github.com/a/b\\c",
    "https://github.com/" + "a" * 40 + "/b",       # owner too long
    "https://github.com/a/" + "b" * 101,           # repo too long
])
def test_everything_else_is_rejected(url):
    with pytest.raises(ValidationError):
        validate_git_url(url)


@pytest.mark.parametrize("commit,expected", [
    ("", ""), (None, ""), ("  ", ""),
    ("e1dc4b1", "e1dc4b1"),
    ("E1DC4B18DBB948921DA37F3D4224A628730B43B0", "e1dc4b18dbb948921da37f3d4224a628730b43b0"),
])
def test_valid_commits(commit, expected):
    assert validate_commit(commit) == expected


@pytest.mark.parametrize("commit", ["HEAD", "main", "-x", "abc", "e1dc4b1z", "a" * 41,
                                    "--upload-pack=x", "e1dc4b1 e1dc4b1"])
def test_invalid_commits(commit):
    with pytest.raises(ValidationError):
        validate_commit(commit)


def _targets(tmp_path):
    t = tmp_path / "targets"
    (t / "mcp-servers" / "src" / "time").mkdir(parents=True)
    (t / "mcp-servers" / "src" / "time" / "pyproject.toml").write_text("x", encoding="utf-8")
    (t / "anthropics-skills" / "skills" / "pdf").mkdir(parents=True)
    (t / "anthropics-skills" / "skills" / "pdf" / "SKILL.md").write_text("x", encoding="utf-8")
    (t / "empty-dir").mkdir()
    (t / "TARGETS.md").write_text("x", encoding="utf-8")
    return t


def test_list_target_folders(tmp_path):
    t = _targets(tmp_path)
    assert list_target_folders(t) == ["anthropics-skills/skills/pdf", "mcp-servers/src/time"]


def test_list_target_folders_missing_dir(tmp_path):
    assert list_target_folders(tmp_path / "nope") == []


def test_validate_folder_accepts_only_listed_folders(tmp_path):
    t = _targets(tmp_path)
    assert validate_folder("mcp-servers/src/time", t) == (t / "mcp-servers" / "src" / "time").resolve()


@pytest.mark.parametrize("folder", ["", "empty-dir", "../", "..", "/etc", "C:\\Windows",
                                    "mcp-servers/src/time/../../..", "mcp-servers/src",
                                    "../fixtures/malicious", "mcp-servers/src/time/"])
def test_validate_folder_rejects(folder, tmp_path):
    t = _targets(tmp_path)
    with pytest.raises(ValidationError):
        validate_folder(folder, t)


# ---- extra scan roots (fixtures) -----------------------------------------------------------------------------------------------

def _tree(root, names):
    for n in names:
        (root / n).mkdir(parents=True)
        (root / n / "SKILL.md").write_text("# x\n")
    return root


def test_extra_roots_are_listed_with_their_label(tmp_path):
    from web.validate import list_scan_folders
    t = _tree(tmp_path / "targets", ["a/skill"])
    b = _tree(tmp_path / "fx" / "benign", ["greeter", "slugify"])
    m = _tree(tmp_path / "fx" / "malicious", ["env-exfil"])
    got = list_scan_folders(t, {"fixtures/benign": b, "fixtures/malicious": m})
    assert got == ["a/skill", "fixtures/benign/greeter", "fixtures/benign/slugify", "fixtures/malicious/env-exfil"]
    assert list_scan_folders(t, None) == ["a/skill"] and list_scan_folders(t, {"x": tmp_path / "nope"}) == ["a/skill"]


def test_validate_folder_resolves_extra_roots_and_rejects_everything_else(tmp_path):
    t = _tree(tmp_path / "targets", ["a/skill"])
    b = _tree(tmp_path / "fx" / "benign", ["greeter"])
    extra = {"fixtures/benign": b}
    assert validate_folder("fixtures/benign/greeter", t, extra) == (b / "greeter").resolve()
    assert validate_folder("a/skill", t, extra) == (t / "a" / "skill").resolve()
    for bad in ("fixtures/benign/../../targets/a/skill", "fixtures/benign", "fixtures/benign/nope", "", "/etc"):
        with pytest.raises(ValidationError):
            validate_folder(bad, t, extra)
