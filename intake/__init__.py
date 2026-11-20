"""Intake stage: fetch, hash, allowlist and Unicode checks for a submission."""
from .allowlist import ALLOWED_EXTENSIONS, ARCHIVE_EXTENSIONS
from .core import IntakeResult, run_intake, write_intake_json
from .evasion import is_instruction_file, scan_evasion
from .hidden import scan_hidden
from .seller_manifest import ManifestError, load_manifest, validate_manifest
from .unicodeflags import scan_unicode

__all__ = [
    "ALLOWED_EXTENSIONS",
    "ARCHIVE_EXTENSIONS",
    "IntakeResult",
    "ManifestError",
    "load_manifest",
    "validate_manifest",
    "run_intake",
    "write_intake_json",
    "scan_unicode",
    "scan_evasion",
    "scan_hidden",
    "is_instruction_file",
]
