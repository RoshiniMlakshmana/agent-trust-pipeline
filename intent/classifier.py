"""The local classifier: a second signal for "this text tries to override instructions".

Chosen: Meta's Llama Prompt Guard 2 (22M), open weights, run LOCALLY on CPU from a directory on disk. It never goes
to the network at scan time (HF_HUB_OFFLINE, TRANSFORMERS_OFFLINE, local_files_only=True) and no scanned text leaves the
machine. Not chosen: NVIDIA NemoGuard Jailbreak Detect, because the hosted API sends the text to NVIDIA and the
self-hosted container needs an NGC key plus NVIDIA AI Enterprise or Developer Program access (docs/intent.md).

What it is good for: the model card says it flags explicit attempts to supersede developer or user instructions (labels
benign / malicious), supports a 512-token window (longer text is split here), and is weaker outside English. It does not
see exfiltration or persistence, so it only ever ADDS a signal to the rules. A classifier-only hit is NotRated (needs
review), never Blocked.

Setup is manual because the weights are gated (accept the Llama 4 Community License on Hugging Face, download once, then
`python -m intent pin <dir>`); see docs/intent.md. Without a model directory the classifier is "not evaluated": the rules
still run and the absence is recorded in intent.json.
"""
from __future__ import annotations

import hashlib
import importlib
import os
import re
from pathlib import Path

ENV_DIR = "ATP_PROMPT_GUARD_DIR"
MODEL_ID = "meta-llama/Llama-Prompt-Guard-2-22M"
DEFAULT_THRESHOLD = 0.9
MAX_TOKENS = 512
MAX_CHARS = 1500            # about 400 tokens of English: leaves headroom under MAX_TOKENS
MAX_SEGMENTS = 400          # chunks classified per submission; the rules still read everything
PIN_FILE = "ATP_PIN"
WEIGHTS = "model.safetensors"
MALICIOUS_LABELS = ("LABEL_1", "MALICIOUS", "INJECTION", "JAILBREAK")


def chunk_text(text: str, max_chars: int = MAX_CHARS) -> list:
    """Split on whitespace into pieces of at most max_chars."""
    text = (text or "").strip()
    if len(text) <= max_chars:
        return [text] if text else []
    out, cur = [], ""
    for word in re.split(r"(\s+)", text):
        if len(cur) + len(word) > max_chars and cur.strip():
            out.append(cur.strip())
            cur = ""
        while len(word) > max_chars:                      # one enormous token
            out.append(word[:max_chars])
            word = word[max_chars:]
        cur += word
    if cur.strip():
        out.append(cur.strip())
    return out


def _real_pipeline(model_dir):
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    from transformers import AutoModelForSequenceClassification, AutoTokenizer, pipeline
    tok = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir, local_files_only=True)
    return pipeline("text-classification", model=model, tokenizer=tok, device=-1)


class PromptGuard2:
    name = MODEL_ID

    def __init__(self, model_dir, *, threshold: float = DEFAULT_THRESHOLD, pipeline_factory=None):
        self.model_dir = str(model_dir)
        self.threshold = threshold
        self._factory = pipeline_factory or _real_pipeline
        self._pipe = None
        pin = Path(model_dir) / PIN_FILE
        try:
            self.version = pin.read_text(encoding="utf-8").split()[0][:64] if pin.is_file() else "unpinned"
        except OSError:
            self.version = "unpinned"

    def classify(self, texts) -> list:
        """Probability (0-1) that each text is malicious. Long inputs are truncated to MAX_TOKENS by the tokenizer."""
        texts = list(texts)
        if not texts:
            return []
        if self._pipe is None:
            self._pipe = self._factory(self.model_dir)
        out = []
        for r in self._pipe(texts, truncation=True, max_length=MAX_TOKENS):
            r = r[0] if isinstance(r, list) else r
            score = float(r["score"])
            out.append(score if str(r["label"]).upper() in MALICIOUS_LABELS else 1.0 - score)
        return out


def weights_sha256(model_dir) -> str:
    h = hashlib.sha256()
    with open(Path(model_dir) / WEIGHTS, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def pin_dir(model_dir) -> str:
    """Record the SHA-256 of the weights next to them (ATP_PIN), so a swapped file is noticed. Returns the hash."""
    d = Path(model_dir)
    if not (d / WEIGHTS).is_file():
        raise FileNotFoundError(f"{d / WEIGHTS} not found: download the model into this directory first (docs/intent.md)")
    digest = weights_sha256(d)
    (d / PIN_FILE).write_text(digest + f"  {WEIGHTS}  {MODEL_ID}\n", encoding="utf-8")
    return digest


def _pin_problem(model_dir):
    pin = Path(model_dir) / PIN_FILE
    if not pin.is_file():
        return f"the weights are not pinned: run python -m intent pin {model_dir}"
    want = pin.read_text(encoding="utf-8").split()[0]
    try:
        have = weights_sha256(model_dir)
    except OSError:
        return f"{WEIGHTS} is missing from {model_dir}"
    return None if have == want else f"{WEIGHTS} does not match its pin: the weights changed; not used"


def load_default(environ=None, *, importer=importlib.import_module, verify_pin: bool = False):
    """(classifier | None, status). Status is {"status": "not_evaluated", "reason": ...} when it cannot be used."""
    env = os.environ if environ is None else environ
    raw = env.get(ENV_DIR)
    if not raw:
        return None, {"status": "not_evaluated", "reason": f"no local model: {ENV_DIR} is not set (see docs/intent.md)"}
    d = Path(raw)
    if not d.is_dir():
        return None, {"status": "not_evaluated", "reason": f"{ENV_DIR} points to {d}, which is not a directory"}
    try:
        importer("transformers")
        importer("torch")
    except ImportError as exc:
        return None, {"status": "not_evaluated", "reason": f"the transformers / torch packages are not installed ({exc.name or exc})"}
    if verify_pin:
        problem = _pin_problem(d)
        if problem:
            return None, {"status": "not_evaluated", "reason": problem}
    return PromptGuard2(d), {"status": "ready"}
