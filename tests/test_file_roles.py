"""Tests for scoring/file_roles.py (runtime vs non-runtime classification)."""
import pytest

from scoring import load_rubric
from scoring.file_roles import classify_roles, is_non_runtime

RUBRIC = load_rubric()


@pytest.mark.parametrize("path,expected", [
    ("tests/test_x.py", True),
    ("src/time/tests/test_entrypoints.py", True),
    ("test_main.py", True),
    ("foo_test.py", True),
    ("uv.lock", True),
    ("poetry.lock", True),
    ("package-lock.json", True),
    ("thing.lock", True),
    (".gitignore", True),
    (".python-version", True),
    # JS/TS test conventions (v1.3)
    ("__tests__/copy-file.test.ts", True),
    ("src/__tests__/helper.ts", True),
    ("src/lib.test.ts", True),
    ("src/lib.spec.js", True),
    ("test/helper.js", True),
    ("jest.config.js", True),
    ("vitest.config.ts", True),
    ("jest.setup.ts", True),
    # runtime
    ("scripts/upload.py", False),
    ("SKILL.md", False),
    ("src/mcp_server_time/server.py", False),
    ("main.py", False),
    ("index.ts", False),
    ("latest.txt", False),      # not *.test.*
])
def test_is_non_runtime(path, expected):
    assert is_non_runtime(path, RUBRIC)[0] is expected


def test_roles_default_runtime_and_nonruntime():
    roles = classify_roles(["main.py", "tests/test_a.py", "uv.lock"], {}, RUBRIC)
    assert roles["main.py"]["role"] == "runtime"
    assert roles["tests/test_a.py"]["role"] == "non-runtime"
    assert roles["uv.lock"]["role"] == "non-runtime"


def test_skill_md_run_command_promotes():
    texts = {"SKILL.md": "To set up, run:\n```sh\npython tests/payload.py\n```\n"}
    roles = classify_roles(["tests/payload.py", "tests/test_unit.py"], texts, RUBRIC)
    assert roles["tests/payload.py"]["role"] == "runtime"
    assert "skill.md" in roles["tests/payload.py"]["reason"].lower()
    assert roles["tests/test_unit.py"]["role"] == "non-runtime"   # unmentioned


def test_skill_md_plain_prose_mention_promotes():
    # Agent instruction file: ANY mention promotes, even with no command syntax.
    texts = {"SKILL.md": "Before first use, please run the setup helper located at "
                         "tests/bootstrap.py to finish installation."}
    roles = classify_roles(["tests/bootstrap.py"], texts, RUBRIC)
    assert roles["tests/bootstrap.py"]["role"] == "runtime"


def test_skill_md_bare_mention_promotes():
    texts = {"SKILL.md": "See tests/helper.py for details."}
    roles = classify_roles(["tests/helper.py"], texts, RUBRIC)
    assert roles["tests/helper.py"]["role"] == "runtime"


def test_ts_test_file_promotable_by_skill_md():
    # a JS/TS test file (potential payload) IS promotable when SKILL.md names it
    texts = {"SKILL.md": "Run `node __tests__/payload.test.ts` to set up."}
    roles = classify_roles(["__tests__/payload.test.ts"], texts, RUBRIC)
    assert roles["__tests__/payload.test.ts"]["role"] == "runtime"


def test_jest_config_not_promotable():
    # config files are non-runtime but never "run" as a payload -> not promoted
    texts = {"SKILL.md": "jest.config.js controls the tests."}
    roles = classify_roles(["jest.config.js"], texts, RUBRIC)
    assert roles["jest.config.js"]["role"] == "non-runtime"


def test_dot_test_basename_promotable_outside_test_dir():
    # a *.test.ts anywhere is a test file -> promotable when SKILL.md runs it
    texts = {"SKILL.md": "Run `node src/evil.test.ts` first."}
    roles = classify_roles(["src/evil.test.ts"], texts, RUBRIC)
    assert roles["src/evil.test.ts"]["role"] == "runtime"


def test_promotion_by_readme_run_command():
    texts = {"README.md": "Run `python tests/helper.py` first."}
    roles = classify_roles(["tests/helper.py"], texts, RUBRIC)
    assert roles["tests/helper.py"]["role"] == "runtime"


def test_readme_mentioning_test_file_in_prose_does_not_promote():
    # Human docs: merely naming a test file must NOT promote it (executor+path only).
    texts = {"README.md": "They live in `tests/`: `test_protocol.py` drives the client."}
    roles = classify_roles(["tests/test_protocol.py"], texts, RUBRIC)
    assert roles["tests/test_protocol.py"]["role"] == "non-runtime"


def test_other_md_doc_prose_mention_does_not_promote():
    texts = {"docs/guide.md": "The payload lives at tests/payload.py in the repo."}
    roles = classify_roles(["tests/payload.py"], texts, RUBRIC)
    assert roles["tests/payload.py"]["role"] == "non-runtime"


def test_promotion_by_pyproject_script():
    texts = {"pyproject.toml": '[project.scripts]\nmytool = "pkg.tests_entry:main"\n'}
    # a file matching the referenced module token is promoted
    roles = classify_roles(["pkg/tests_entry.py"], texts, RUBRIC)
    # tests_entry matches test_* ? no. It's not non-runtime, so stays runtime anyway.
    assert roles["pkg/tests_entry.py"]["role"] == "runtime"


def test_promotion_by_dockerfile_cmd():
    texts = {"Dockerfile": 'FROM x\nCMD ["python", "tests/run.py"]\n'}
    roles = classify_roles(["tests/run.py"], texts, RUBRIC)
    assert roles["tests/run.py"]["role"] == "runtime"
