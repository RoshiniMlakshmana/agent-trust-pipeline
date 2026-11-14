"""gitleaks adapter: hardcoded-secret findings -> normalised finding rows."""
from .adapter import ENGINE, normalize_findings, run

__all__ = ["ENGINE", "normalize_findings", "run"]
