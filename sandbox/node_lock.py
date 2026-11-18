"""Derive the Node sandbox image's dependency lock from the upstream monorepo's lockfile.

The MCP servers we exercise live in a workspace monorepo whose one package-lock.json pins every
dependency (version, tarball URL, SHA-512 integrity). Our sparse checkouts do not include it, so
this takes a copy of that file at the pinned commit (docker/locks/node/upstream/) and cuts out
the dependency closure of just the workspaces we run, plus a few tools of our own (typescript,
used by the in-sandbox transpile harness), keeping every locked version and integrity hash:

    python -m sandbox.node_lock --upstream docker/locks/node/upstream/package-lock.json \\
        --workspaces src/filesystem src/memory src/sequentialthinking \\
        --extra typescript --out docker/locks/node

The result (package.json + package-lock.json) is installed at image build time with
`npm ci --ignore-scripts`, so nothing floats and no install script from any package ever runs.
Pure JSON in, JSON out; it never contacts a registry.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

NAME = "atp-node-deps"
DROP_FLAGS = ("dev", "devOptional")          # everything is installed, nothing is "dev-only"


class LockError(Exception):
    pass


def _resolve(packages: dict, frm: str, name: str):
    """The lock path npm would resolve `name` to from package path `frm` ("" = project root):
    frm/node_modules/name, then each parent's, up to the top level."""
    base = frm
    while True:
        cand = (base + "/" if base else "") + "node_modules/" + name
        if cand in packages:
            return cand
        if not base:
            return None
        idx = base.rfind("node_modules/")
        base = base[:idx].rstrip("/") if idx > 0 else ""


def _roots(packages: dict, workspaces, extras) -> dict:
    roots: dict = {}
    for ws in workspaces:
        entry = packages.get(ws)
        if entry is None:
            raise LockError(f"workspace {ws!r} is not in the upstream lockfile")
        for dep, rng in (entry.get("dependencies") or {}).items():
            if f"{ws}/node_modules/{dep}" in packages:
                raise LockError(f"{dep} has a workspace-specific version under {ws}; the "
                                "shared dependency set would differ from the upstream lock")
            if roots.setdefault(dep, rng) != rng:
                raise LockError(f"conflicting ranges for {dep}: {roots[dep]} vs {rng}")
    for name in extras:
        top = packages.get(f"node_modules/{name}")
        if top is None:
            raise LockError(f"extra package {name!r} is not in the upstream lockfile")
        if roots.setdefault(name, top["version"]) != top["version"]:
            raise LockError(f"conflicting ranges for {name}")
    return dict(sorted(roots.items()))


def derive(upstream: dict, workspaces, extras=()):
    """-> (package-lock dict, package.json dict) for the closure of the workspaces' dependencies."""
    packages = upstream["packages"]
    roots = _roots(packages, list(workspaces), list(extras))
    keep: dict = {}
    todo = []
    for name in roots:
        path = _resolve(packages, "", name)
        if path is None:
            raise LockError(f"{name} is not in the upstream lockfile")
        todo.append(path)
    while todo:
        path = todo.pop()
        if path in keep:
            continue
        entry = packages[path]
        keep[path] = {k: v for k, v in entry.items() if k not in DROP_FLAGS}
        for field, required in (("dependencies", True), ("optionalDependencies", False),
                                ("peerDependencies", True)):
            for dep in (entry.get(field) or {}):
                hit = _resolve(packages, path, dep)
                if hit is None:
                    optional_peer = field == "peerDependencies" and bool(
                        ((entry.get("peerDependenciesMeta") or {}).get(dep) or {}).get("optional"))
                    if required and not optional_peer:
                        raise LockError(f"{dep} (needed by {path}) is not in the upstream lockfile")
                    continue
                todo.append(hit)
    lock = {"name": NAME, "version": "0.0.0", "lockfileVersion": 3, "requires": True,
            "packages": {"": {"name": NAME, "version": "0.0.0", "dependencies": roots},
                         **dict(sorted(keep.items()))}}
    pkg = {"name": NAME, "version": "0.0.0", "private": True, "type": "module",
           "dependencies": roots}
    return lock, pkg


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Derive the sandbox's Node lock from the upstream one.")
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--workspaces", nargs="+", required=True)
    ap.add_argument("--extra", nargs="*", default=[])
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        lock, pkg = derive(json.loads(Path(a.upstream).read_text(encoding="utf-8")),
                           a.workspaces, a.extra)
    except LockError as exc:
        print(f"FAILURE: {exc}", file=sys.stderr)
        return 2
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, doc in (("package-lock.json", lock), ("package.json", pkg)):
        (out / name).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n",
                                encoding="utf-8", newline="\n")
    print(f"wrote {len(lock['packages']) - 1} locked packages to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
