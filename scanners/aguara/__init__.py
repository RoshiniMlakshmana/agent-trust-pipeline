"""Aguara adapter: prompt-injection / exfiltration / supply-chain findings."""
from .adapter import ENGINE, normalize_findings, run

__all__ = ["ENGINE", "normalize_findings", "run"]
