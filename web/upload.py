"""Strict .zip upload for the scan form, and a small multipart/form-data reader (stdlib only).

Nothing in an uploaded archive is run, imported or installed (CLAUDE.md rule 1): entries are validated first, then
written as plain bytes into a new folder, which is then handed to intake like any other folder. Refused:
  - more than MAX_FILES files, an unpacked size over MAX_TOTAL, one file over MAX_FILE (a zip bomb is tiny when
    compressed, so the declared sizes are checked before anything is written, and the bytes actually read again),
  - symbolic links, absolute paths (/x, C:\\x, \\\\server\\share), any ".." component, NUL in a name,
  - encrypted entries, two entries with the same name (case-insensitive), a file that is also a directory.
A nested archive (.zip inside the .zip) is written as an ordinary file and never opened; intake then records it as a
rejected file type. Nothing is marked executable.
"""
from __future__ import annotations

import email.policy
import io
import re
import shutil
import stat
import zipfile
from email.parser import BytesParser
from pathlib import Path

MAX_ZIP_BYTES = 20 * 1024 * 1024        # the uploaded file itself
MAX_FILES = 500
MAX_TOTAL = 60 * 1024 * 1024            # unpacked
MAX_FILE = 10 * 1024 * 1024
MAX_FORM_BYTES = MAX_ZIP_BYTES + 64 * 1024
MAX_FIELDS = 30
MAX_TEXT_FIELD = 2048

_DRIVE = re.compile(r"^[A-Za-z]:")


class UploadError(ValueError):
    """The upload was refused; the message is safe to show (it never contains file contents)."""


def label_for(filename: str) -> str:
    """A short display label from the uploaded file's name: letters, digits, . _ - only, at most 60 characters."""
    name = (filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    if name.lower().endswith(".zip"):
        name = name[:-4]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("._")
    return name[:60] or "upload"


def _clean_name(raw: str) -> str:
    if "\x00" in raw:
        raise UploadError("A file name in the zip contains a NUL character.")
    name = raw.replace("\\", "/")
    if name.startswith("/") or _DRIVE.match(name):
        raise UploadError("The zip contains an absolute path, which is not accepted.")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise UploadError("The zip contains a path with '..', which is not accepted.")
    if not parts:
        raise UploadError("The zip contains an empty file name.")
    return "/".join(parts)


def extract_zip(data: bytes, dest, *, max_files: int = MAX_FILES, max_total: int = MAX_TOTAL,
                max_file: int = MAX_FILE) -> int:
    """Validate, then write the archive's files under dest (created; removed again on any failure). -> file count."""
    dest = Path(dest)
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError):
        raise UploadError("That is not a zip file.") from None
    with zf:
        infos = zf.infolist()
        files = [i for i in infos if not i.is_dir()]
        if not files:
            raise UploadError("The zip file is empty.")
        if len(files) > max_files:
            raise UploadError(f"The zip has more than {max_files} files.")
        plan, seen, dirs = [], set(), set()
        total = 0
        for info in files:
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise UploadError("The zip contains a symbolic link, which is not accepted.")
            if info.flag_bits & 0x1:
                raise UploadError("The zip contains an encrypted file, which cannot be scanned.")
            name = _clean_name(info.filename)
            if name.lower() in seen:
                raise UploadError("The zip contains two files with the same name.")
            seen.add(name.lower())
            parts = name.split("/")
            for i in range(1, len(parts)):
                dirs.add("/".join(parts[:i]).lower())
            if info.file_size > max_file:
                raise UploadError(f"A file in the zip is larger than {max_file // 1024 // 1024 or 1} MB.")
            total += info.file_size
            if total > max_total:
                raise UploadError(f"The zip's unpacked size is over {max_total // 1024 // 1024} MB.")
            plan.append((info, name))
        if seen & dirs:
            raise UploadError("The zip has a file and a folder with the same name.")

        root = dest.resolve()
        try:
            root.mkdir(parents=True, exist_ok=False)
            written = 0
            for info, name in plan:
                target = (root / name)
                if root not in target.resolve().parents:
                    raise UploadError("The zip contains a path outside its own folder, which is not accepted.")
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as out:
                    n = 0
                    while True:
                        chunk = src.read(1 << 16)
                        if not chunk:
                            break
                        n += len(chunk)
                        written += len(chunk)
                        if n > max_file or written > max_total:
                            raise UploadError(f"The zip's unpacked size is over {max_total // 1024 // 1024} MB.")
                        out.write(chunk)
        except UploadError:
            shutil.rmtree(root, ignore_errors=True)
            raise
        except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
            shutil.rmtree(root, ignore_errors=True)
            raise UploadError("The zip could not be unpacked (a file name this computer cannot write, or a "
                              "damaged archive).") from None
    return len(plan)


def parse_multipart(content_type: str, body: bytes):
    """-> (fields {name: str}, files {name: (filename, bytes)}). Raises UploadError. Text fields are capped."""
    ct = (content_type or "").strip()
    if not ct.lower().startswith("multipart/form-data") or "boundary=" not in ct.lower():
        raise UploadError("The form could not be read.")
    msg = BytesParser(policy=email.policy.HTTP).parsebytes(
        b"MIME-Version: 1.0\r\nContent-Type: " + ct.encode("latin-1", "replace") + b"\r\n\r\n" + body)
    if not msg.is_multipart():
        raise UploadError("The form could not be read.")
    parts = list(msg.iter_parts())
    if not parts:
        raise UploadError("The form could not be read.")
    if len(parts) > MAX_FIELDS:
        raise UploadError("The form has too many fields.")
    fields, files = {}, {}
    for part in parts:
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        payload = part.get_payload(decode=True) or b""
        filename = part.get_filename()
        if filename is not None:
            files[str(name)] = (str(filename), payload)
        else:
            if len(payload) > MAX_TEXT_FIELD:
                raise UploadError("A form field is too large.")
            fields[str(name)] = payload.decode("utf-8", "replace")
    return fields, files
