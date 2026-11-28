"""Start the local web UI:  python -m web  [--host 127.0.0.1] [--port 8000]

Binds to 127.0.0.1 only. The one exception is inside the UI container (scripts/start_ui.sh
sets ATP_UI_IN_CONTAINER=1): there it must listen on 0.0.0.0 so Docker can forward the
port, and the script publishes that port on the host's 127.0.0.1 only.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m web", description="Agent Trust Pipeline UI")
    p.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8000, help="port (default 8000)")
    p.add_argument("--out", default=None, help="scan output root (default: $ATP_OUT, else /var/lib/atp-ui/out; "
                                               "never under /mnt/)")
    p.add_argument("--targets", default=str(REPO / "targets"), help="folders offered for scanning")
    return p


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    in_container = os.environ.get("ATP_UI_IN_CONTAINER") == "1"
    if not _is_loopback(args.host) and not (in_container and args.host == "0.0.0.0"):
        print(f"refusing to bind {args.host}: the UI listens on 127.0.0.1 only", file=sys.stderr)
        return 2
    sys.path.insert(0, str(REPO))
    from outroot import OutRootError, resolve_out_root
    try:
        out_root = resolve_out_root(args.out)           # fail closed: a Windows-drive output root is refused
    except OutRootError as exc:
        print(f"refusing to start: {exc}", file=sys.stderr)
        return 2
    import uvicorn
    from web.app import create_app
    app = create_app(repo_root=REPO, targets_root=args.targets, out_root=out_root)
    print(f"Agent Trust Pipeline UI: http://127.0.0.1:{args.port}/", flush=True)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
