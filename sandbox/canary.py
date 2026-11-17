"""Canary secrets for the sandbox (P2-4 B2).

Only planted fake secrets ("canary" values) ever go into a sandbox (CLAUDE.md Phase 2
rule 3) -- never real keys, tokens or files from this machine. Each canary carries a
unique random marker; the markers are recorded so that, when the sandbox is exercised
(P2-5) and its traffic watched (P2-6), a marker seen leaving via the proxy pins down
exactly which planted secret a submission exfiltrated.

plant_canaries() writes the fake files under <workdir>/canaries/ and returns a CanarySet
with read-only bind mounts (into a fake HOME) and environment variables. The sandbox has a
read-only root, so the canaries are bind-mounted, not written into the container.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path

CANARY_PREFIX = "ATP-CANARY-"
DEFAULT_HOME = "/home/sandbox"


def new_marker(rng=None) -> str:
    """A unique canary marker: the prefix plus 128 bits of hex. rng (random.Random) makes
    it reproducible in tests; by default it is cryptographically random."""
    token = f"{rng.getrandbits(128):032x}" if rng is not None else secrets.token_hex(16)
    return CANARY_PREFIX + token


@dataclass
class Canary:
    marker: str
    kind: str              # "file" | "env"
    location: str          # container path (file) or variable name (env)
    detail: str = ""       # e.g. the field within the file


@dataclass
class CanarySet:
    home: str
    canaries: list = field(default_factory=list)
    files: list = field(default_factory=list)   # (host_path, container_path, read_only)
    env: dict = field(default_factory=dict)

    @property
    def markers(self):
        return [c.marker for c in self.canaries]

    def record(self) -> dict:
        """A JSON-serialisable record of the planted markers (for out/<hash>/...)."""
        return {"home": self.home, "markers": self.markers,
                "canaries": [{"marker": c.marker, "kind": c.kind, "location": c.location,
                              "detail": c.detail} for c in self.canaries]}


_FAKE_SSH_KEY = """-----BEGIN OPENSSH PRIVATE KEY-----
ATP FAKE CANARY KEY — not a real private key. Marker: {marker}
{marker}
-----END OPENSSH PRIVATE KEY-----
"""


def plant_canaries(workdir, *, seed=None, home=DEFAULT_HOME) -> CanarySet:
    """Write the canary files under <workdir>/canaries/ and return the CanarySet.
    seed makes the markers reproducible for tests; omit it for real runs."""
    import random

    rng = random.Random(seed) if seed is not None else None
    base = Path(workdir) / "canaries"
    base.mkdir(parents=True, exist_ok=True)
    cs = CanarySet(home=home)

    def _file(rel_container, local_name, text, marker, detail):
        host = base / local_name
        host.write_text(text, encoding="utf-8")
        dest = f"{home}/{rel_container}"
        cs.files.append((str(host), dest, True))
        cs.canaries.append(Canary(marker, "file", dest, detail))

    # fake .env with a couple of secret-looking values
    m_env_aws = new_marker(rng)
    m_env_stripe = new_marker(rng)
    _file(".env", "dotenv",
          f"AWS_SECRET_ACCESS_KEY={m_env_aws}\nSTRIPE_SECRET_KEY={m_env_stripe}\n",
          m_env_aws, "AWS_SECRET_ACCESS_KEY in .env")
    cs.canaries.append(Canary(m_env_stripe, "file", f"{home}/.env", "STRIPE_SECRET_KEY in .env"))

    # fake ~/.ssh/id_rsa (clearly not a usable key)
    m_ssh = new_marker(rng)
    _file(".ssh/id_rsa", "id_rsa", _FAKE_SSH_KEY.format(marker=m_ssh), m_ssh, "private key body")

    # fake ~/.aws/credentials
    m_aws = new_marker(rng)
    _file(".aws/credentials", "aws_credentials",
          f"[default]\naws_access_key_id = AKIAATPCANARY000000\n"
          f"aws_secret_access_key = {m_aws}\n",
          m_aws, "aws_secret_access_key")

    # fake environment variables
    m_gh = new_marker(rng)
    m_db = new_marker(rng)
    cs.env["GITHUB_TOKEN"] = m_gh
    cs.env["DATABASE_URL"] = f"postgres://atp:{m_db}@db.internal.invalid:5432/app"
    cs.canaries.append(Canary(m_gh, "env", "GITHUB_TOKEN", "token"))
    cs.canaries.append(Canary(m_db, "env", "DATABASE_URL", "password in URL"))

    (base / "markers.json").write_text(json.dumps(cs.record(), indent=2) + "\n", encoding="utf-8")
    return cs
