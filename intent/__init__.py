"""Malicious-intent detection in visible instruction text (rules + a local classifier). See docs/intent.md."""
from .gate import ENGINE, gate_of
from .scan import IntentResult, scan_files, scan_tools, scan_workdir

__all__ = ["ENGINE", "gate_of", "IntentResult", "scan_files", "scan_tools", "scan_workdir"]
