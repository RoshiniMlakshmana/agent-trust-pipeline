"""Scoring stage: hard gates, sub-scores and composite grade."""
from .file_roles import classify_roles, is_non_runtime
from .score import (compute_subscores, composite_grade, corroborated_high_files,
                    evaluate_gate, load_rubric, score_submission)

__all__ = [
    "load_rubric",
    "evaluate_gate",
    "corroborated_high_files",
    "compute_subscores",
    "composite_grade",
    "score_submission",
    "classify_roles",
    "is_non_runtime",
]
