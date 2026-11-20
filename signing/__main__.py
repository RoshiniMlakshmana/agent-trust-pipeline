"""python -m signing  keygen | install-cosign | verify

  verify <dir> --attestation attestation.sigstore.json --pubkey cosign.pub [--manifest manifest.json]
      Check downloaded files against the marketplace's attestation. Needs the `cosign` binary
      (python -m signing install-cosign, or your own). Exit 0 = signature valid for exactly these files and the final
      gate is Passed; 1 = not verified; 3 = signature valid but the final gate is not Passed.
  keygen [--dir DIR]
      Create the marketplace's local signing key pair (COSIGN_PASSWORD must be set in the environment). Without --dir
      it writes to the path in ATP_SIGNING_KEY (a .key file outside the repository; the directory is made mode 700,
      the key mode 600) and the public key beside it as <name>.pub.
  install-cosign [--dest tools/bin]
      Download the pinned cosign release and check its SHA-256.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import attest
from .cosign import REPO, Cosign, SigningError, install


def make_cosign():
    return Cosign()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m signing")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify downloaded files against an attestation")
    v.add_argument("directory")
    v.add_argument("--attestation", required=True)
    v.add_argument("--pubkey", required=True)
    v.add_argument("--manifest", default=None)
    k = sub.add_parser("keygen", help="create the signing key pair")
    k.add_argument("--dir", default=None, help="directory for cosign.key / cosign.pub (default: from ATP_SIGNING_KEY)")
    i = sub.add_parser("install-cosign", help="download the pinned cosign release")
    i.add_argument("--dest", default=str(REPO / "tools" / "bin"))
    a = ap.parse_args(argv)
    try:
        if a.cmd == "install-cosign":
            print(f"installed {install(a.dest)}")
            return 0
        if a.cmd == "keygen":
            if "COSIGN_PASSWORD" not in os.environ:
                print("error: set COSIGN_PASSWORD in the environment first (an empty value is allowed but not recommended)",
                      file=sys.stderr)
                return 2
            if a.dir:
                directory, prefix = a.dir, "cosign"
            else:
                raw = os.environ.get(attest.KEY_ENV)
                if not raw:
                    print(f"error: {attest.KEY_ENV} is not set. Set it to the path of the key to create (outside the "
                          "repository, ending in .key), or pass --dir", file=sys.stderr)
                    return 2
                target = Path(raw)
                if target.suffix != ".key":
                    print(f"error: {attest.KEY_ENV} must end in .key (cosign writes <name>.key and <name>.pub), got {raw}",
                          file=sys.stderr)
                    return 2
                directory, prefix = target.parent, target.stem
            key, pub = make_cosign().generate_key(directory, password=os.environ["COSIGN_PASSWORD"], prefix=prefix)
            if not a.dir:
                try:
                    Path(directory).chmod(0o700)
                except OSError:
                    pass
            print(f"wrote {key} (keep it private) and {pub} (publish it for buyers)")
            return 0
        if not Path(a.directory).is_dir():
            print(f"error: {a.directory} is not a directory", file=sys.stderr)
            return 2
        r = attest.verify_directory(a.directory, bundle=a.attestation, pubkey=a.pubkey, cosign=make_cosign(),
                                    manifest=a.manifest)
    except SigningError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(r.message)
    if r.predicate:
        p = r.predicate
        print(f"  files hash:  {r.files_sha256}\n  manifest:    {p.get('manifest_sha256')}\n  final gate:  {p.get('final_gate')} "
              f"(phase 1 {p.get('phase1_gate')}, phase 2 {p.get('phase2_gate')})\n  rubric:      {p.get('rubric_version')}\n"
              f"  versions:    " + ", ".join(f"{k}={v}" for k, v in sorted((p.get('versions') or {}).items())) +
              f"\n  signed at:   {p.get('signed_at')} (the signer's own clock; no transparency log is used)")
    return r.exit_code


if __name__ == "__main__":
    sys.exit(main())
