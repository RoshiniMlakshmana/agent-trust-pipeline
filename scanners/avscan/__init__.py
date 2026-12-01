"""avscan adapter: ClamAV + signature-base YARA -> normalised finding rows (policy in policy.py)."""
from .adapter import ENGINE, run
from .policy import freshness_warnings

__all__ = ["ENGINE", "run", "freshness_warnings"]
