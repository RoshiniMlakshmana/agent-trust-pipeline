"""Sandbox constants. The native engine is required, and runsc must be registered for the
sandbox container; the proxy and DNS logger run under the default runtime (runc).
See docs/sandbox-setup.md."""
from __future__ import annotations

import os

# Ubuntu's own Docker Engine (NOT Docker Desktop), where runsc is registered.
NATIVE_DOCKER_HOST = "unix:///run/docker-native.sock"
SANDBOX_RUNTIME = "runsc"           # gVisor, for the untrusted sandbox container only

PROXY_IMAGE = "atp-sandbox-proxy:latest"
# B1 has no submission image yet; the benign proxy image (it ships python3) doubles as the
# sandbox client and the upstream in the isolation check. B2 introduces the real one.
SANDBOX_TEST_IMAGE = PROXY_IMAGE

PROXY_PORT = 3128
DNS_PORT = 53

# Hardening defaults for the sandbox container (the one that runs submitted code).
SANDBOX_USER = "10001:10001"
SANDBOX_MEMORY = "512m"
SANDBOX_CPUS = "1.0"
SANDBOX_PIDS = 256
SANDBOX_TIMEOUT = 60
TMPFS = "/tmp:rw,noexec,nosuid,nodev,size=64m"

LABEL = "atp-sandbox"


def docker_prefix() -> list:
    """`docker` CLI prefix for the native engine. ATP_DOCKER_HOST overrides (tests/CI)."""
    host = os.environ.get("ATP_DOCKER_HOST") or os.environ.get("DOCKER_HOST") or NATIVE_DOCKER_HOST
    return ["docker", "--host", host]

# B3: the same gVisor, registered a second time with --strace (scripts/sandbox_setup_gvisor.sh).
# runsc writes one log directory per container, named by the full container id.
TRACE_RUNTIME = "runsc-trace"
TRACE_LOG_ROOT = "/var/log/runsc-trace"

# P2-5b: image holding only the target's hash-locked third-party deps
# (docker/Dockerfile.sandbox-mcp); the submitted server is mounted read-only and put on
# PYTHONPATH at run time.
MCP_IMAGE = "atp-sandbox-mcp-time:latest"
MCP_DEPS_PATH = "/opt/mcp-deps"

# Node (skills and Node/TypeScript MCP servers): docker/Dockerfile.sandbox-node. Dependencies are
# installed at build time from a lockfile with `npm ci --ignore-scripts`; the TypeScript harness
# transpiles the read-only submission into a tmpfs beside node_modules.
NODE_IMAGE = "atp-sandbox-node:latest"
NODE_DEPS_DIR = "/opt/node-deps"
NODE_HARNESS = NODE_DEPS_DIR + "/run_ts_server.mjs"
NODE_APP_DIR = NODE_DEPS_DIR + "/app"
NODE_APP_TMPFS = "rw,nosuid,nodev,size=64m"
