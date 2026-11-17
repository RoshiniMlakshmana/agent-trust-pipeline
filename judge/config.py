"""Load judge/config.yaml. The config never holds a key (NVIDIA_API_KEY env var only)."""
from __future__ import annotations

import copy
from pathlib import Path

import yaml

CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"


def load_config(path: str | Path | None = None) -> dict:
    data = yaml.safe_load(Path(path or CONFIG_PATH).read_text(encoding="utf-8"))
    return copy.deepcopy(data)
