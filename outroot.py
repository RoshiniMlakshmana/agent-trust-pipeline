"""Where scan results and scan work live: on the WSL distro's own disk, never on a Windows drive (/mnt/<drive>).

A Windows drive mounted into WSL refuses chmod/utime and file copies at random ("Operation not permitted"), which made
scans unreadable. So every entry point (the UI, the CLI, the listing CLI, re-scoring) resolves its output root here:

    value given on the command line  >  ATP_OUT environment variable  >  /var/lib/atp-ui/out

and refuses, before anything is written, a root that is under /mnt/ or on a Windows drive letter.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

ENV = "ATP_OUT"
DEFAULT = "/var/lib/atp-ui/out"
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


class OutRootError(ValueError):
    """The configured output root is not allowed (fail closed: nothing is scanned)."""


def refuse_windows_drive(path) -> None:
    raw = str(path)
    probes = [raw.replace("\\", "/")]
    try:
        probes.append(os.path.realpath(raw).replace("\\", "/"))      # a symlink into /mnt/ is under /mnt/ too
    except OSError:
        pass
    for p in probes:
        norm = os.path.normpath(p).replace("\\", "/") if not _DRIVE.match(p) else p
        if norm == "/mnt" or norm.startswith("/mnt/") or _DRIVE.match(norm):
            raise OutRootError(
                f"The output folder {raw} is on a Windows drive (under /mnt/). Scan results and work files must live on "
                f"the WSL disk: set {ENV} to a folder such as {DEFAULT}.")


def resolve_out_root(value=None, environ=None) -> Path:
    env = os.environ if environ is None else environ
    chosen = value or env.get(ENV) or DEFAULT
    refuse_windows_drive(chosen)
    return Path(chosen)
