"""Strict zip upload (web/upload.py): size and file-count caps, no symlinks, no absolute paths or "..", nested
archives are never extracted, and the folder it writes is what intake reads. Plus the multipart form parser."""
import io
import os
import stat
import zipfile
from pathlib import Path

import pytest

from web import upload
from web.upload import UploadError


def make_zip(entries, *, symlink=()):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
        for name, target in symlink:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, target)
    return buf.getvalue()


def test_a_normal_zip_is_extracted_as_files_only(tmp_path):
    data = make_zip({"SKILL.md": "# hi\n", "scripts/run.py": "print(1)\n"})
    n = upload.extract_zip(data, tmp_path / "x")
    assert n == 2
    assert (tmp_path / "x" / "SKILL.md").read_text() == "# hi\n"
    assert (tmp_path / "x" / "scripts" / "run.py").is_file()


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py", "/etc/passwd", "C:/x.txt", "c:\\x.txt",
                                  "..\\evil.py", "a/./../../b", "\\\\server\\share\\f"])
def test_dangerous_paths_are_refused(tmp_path, name):
    with pytest.raises(UploadError):
        upload.extract_zip(make_zip({name: "x"}), tmp_path / "x")
    assert not any((tmp_path / "x").rglob("*")) if (tmp_path / "x").exists() else True
    assert not (tmp_path / "evil.py").exists()


def test_symlink_entries_are_refused(tmp_path):
    with pytest.raises(UploadError, match="symbolic link"):
        upload.extract_zip(make_zip({"SKILL.md": "x"}, symlink=[("link", "/etc/passwd")]), tmp_path / "x")


def test_nested_archives_are_kept_as_plain_files_never_opened(tmp_path):
    inner = make_zip({"inner.py": "print('inner')\n"})
    data = make_zip({"SKILL.md": "x", "payload.zip": inner})
    upload.extract_zip(data, tmp_path / "x")
    assert (tmp_path / "x" / "payload.zip").read_bytes() == inner         # written as bytes, not extracted
    assert not (tmp_path / "x" / "inner.py").exists()
    assert sorted(p.name for p in (tmp_path / "x").iterdir()) == ["SKILL.md", "payload.zip"]


def test_file_count_cap(tmp_path):
    data = make_zip({f"f{i}.md": "x" for i in range(6)})
    with pytest.raises(UploadError, match="more than 5 files"):
        upload.extract_zip(data, tmp_path / "x", max_files=5)
    assert not (tmp_path / "x").exists() or not any((tmp_path / "x").rglob("*"))


def test_total_uncompressed_size_cap_stops_a_zip_bomb(tmp_path):
    data = make_zip({"big.txt": "A" * 5_000_000})           # tiny when compressed
    assert len(data) < 50_000
    with pytest.raises(UploadError, match="unpacked size"):
        upload.extract_zip(data, tmp_path / "x", max_total=1_000_000)
    assert not (tmp_path / "x").exists() or not any((tmp_path / "x").rglob("*"))


def test_single_file_size_cap(tmp_path):
    with pytest.raises(UploadError, match="larger than"):
        upload.extract_zip(make_zip({"a.txt": "A" * 2000}), tmp_path / "x", max_file=1000)


def test_not_a_zip_and_empty_and_encrypted(tmp_path):
    with pytest.raises(UploadError, match="not a zip"):
        upload.extract_zip(b"hello", tmp_path / "x")
    with pytest.raises(UploadError, match="empty"):
        upload.extract_zip(make_zip({}), tmp_path / "x")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "x")
    raw = bytearray(buf.getvalue())
    raw[6] |= 1                                               # general purpose flag: encrypted (local header)
    cd = raw.rfind(b"PK\x01\x02")
    raw[cd + 8] |= 1                                          # and in the central directory
    with pytest.raises(UploadError, match="encrypted"):
        upload.extract_zip(bytes(raw), tmp_path / "x")


def test_duplicate_and_case_colliding_names_are_refused(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("A.md", "1")
        z.writestr("a.md", "2")
    with pytest.raises(UploadError, match="same name"):
        upload.extract_zip(buf.getvalue(), tmp_path / "x")


def test_a_file_and_a_directory_cannot_share_a_name(tmp_path):
    with pytest.raises(UploadError):
        upload.extract_zip(make_zip({"a": "x", "a/b.md": "y"}), tmp_path / "x")


def test_nothing_is_executed_or_marked_executable(tmp_path):
    data = make_zip({"run.sh": "#!/bin/sh\necho hi\n"})
    upload.extract_zip(data, tmp_path / "x")
    if os.name != "nt":
        assert not os.access(tmp_path / "x" / "run.sh", os.X_OK)


def test_label_comes_from_the_filename_and_is_sanitised():
    assert upload.label_for("my-skill.zip") == "my-skill"
    assert upload.label_for("../../x<script>.zip") == "x_script"
    assert upload.label_for("") == "upload"
    assert len(upload.label_for("a" * 500 + ".zip")) <= 60


# ---- multipart ------------------------------------------------------------------------------------------------------

def body(fields, files, boundary="XBOUNDARYX"):
    out = b""
    for k, v in fields.items():
        out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").encode()
    for k, (fn, data) in files.items():
        out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{fn}\"\r\n"
                "Content-Type: application/zip\r\n\r\n").encode() + data + b"\r\n"
    return out + f"--{boundary}--\r\n".encode()


def test_multipart_fields_and_file():
    b = body({"kind": "zip", "judge": "1"}, {"zipfile": ("a.zip", b"PK\x03\x04binary\x00data")})
    fields, files = upload.parse_multipart("multipart/form-data; boundary=XBOUNDARYX", b)
    assert fields == {"kind": "zip", "judge": "1"}
    assert files["zipfile"] == ("a.zip", b"PK\x03\x04binary\x00data")


def test_multipart_rejects_wrong_content_type_and_garbage():
    with pytest.raises(UploadError):
        upload.parse_multipart("text/plain", b"x")
    with pytest.raises(UploadError):
        upload.parse_multipart("multipart/form-data", b"x")                    # no boundary
    with pytest.raises(UploadError):
        upload.parse_multipart("multipart/form-data; boundary=B", b"no parts here")


def test_multipart_caps_field_count_and_text_field_size():
    many = body({f"f{i}": "x" for i in range(40)}, {})
    with pytest.raises(UploadError, match="too many"):
        upload.parse_multipart("multipart/form-data; boundary=XBOUNDARYX", many)
    big = body({"url": "x" * 5000}, {})
    with pytest.raises(UploadError, match="too large"):
        upload.parse_multipart("multipart/form-data; boundary=XBOUNDARYX", big)
