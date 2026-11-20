"""Local RAG over filtered threat-intel items for the advisory judge (P3-5).

    python -m intel.rag build [--db out/intel/intel.sqlite]     embed the topic-relevant items (Ollama nomic-embed-text)
    python -m intel.rag query "text"                             show the top 5 items for a query

Everything stays on this machine: embeddings come from a LOCAL Ollama (127.0.0.1 / localhost / host.docker.internal
only), the index is a JSON file under out/intel/. Only items the topic filter (intel.draft_rules --filter-only)
marked relevant are indexed. Item text is public but untrusted: it reaches the judge only as delimited reference
data (judge/prompt.py), never as instructions, and the judge stays advisory (nothing here can touch a score or gate).

A missing index, a model mismatch or an unreachable Ollama never breaks a scan: the Retriever returns no items and
says why, and the judge runs without reference data.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parent.parent
DEFAULT_DB = REPO / "out" / "intel" / "intel.sqlite"
DEFAULT_INDEX = REPO / "out" / "intel" / "rag_index.json"
EMBED_MODEL = "nomic-embed-text"
# nomic-embed-text is trained with task prefixes (its model card): documents and queries are embedded differently.
DOC_PREFIX, QUERY_PREFIX = "search_document: ", "search_query: "
CHUNK_CHARS = 1500
MAX_CHUNKS_PER_ITEM = 8
TOP_K = 5
EXCERPT_CHARS = 1200
QUERY_CHARS = 3000
_LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1", "host.docker.internal")


class EmbedError(RuntimeError):
    pass


# ---- chunking ------------------------------------------------------------------------------------------------------

def chunk_text(text: str, size: int = CHUNK_CHARS, max_chunks: int = MAX_CHUNKS_PER_ITEM) -> list:
    """Paragraph-aware chunks of at most ~size characters; at most max_chunks; never empty."""
    paras = [p.strip() for p in str(text or "").split("\n\n") if p.strip()]
    chunks, cur = [], ""
    for p in paras:
        while len(p) > size:                                   # a very long paragraph is cut
            if cur:
                chunks.append(cur)
                cur = ""
            chunks.append(p[:size])
            p = p[size:].lstrip()
        if cur and len(cur) + len(p) + 2 > size:
            chunks.append(cur)
            cur = p
        else:
            cur = f"{cur}\n\n{p}" if cur else p
    if cur:
        chunks.append(cur)
    return [c for c in chunks if c.strip()][:max_chunks]


# ---- embedding (local Ollama) --------------------------------------------------------------------------------------------

class OllamaEmbedder:
    def __init__(self, base_url: str, model: str = EMBED_MODEL, *, transport=None, batch: int = 16, timeout: float = 120):
        if urlsplit(base_url).hostname not in _LOCAL_HOSTS:
            raise ValueError("embeddings come only from a local Ollama (127.0.0.1)")
        self.base_url, self.model, self.batch, self.timeout = base_url.rstrip("/"), model, int(batch), timeout
        if transport is None:
            from judge.client import urllib_transport
            transport = urllib_transport
        self._transport = transport

    def embed(self, texts, kind: str = "document") -> list:
        prefix = QUERY_PREFIX if kind == "query" else DOC_PREFIX
        out = []
        for i in range(0, len(texts), self.batch):
            part = [prefix + t for t in texts[i:i + self.batch]]
            try:
                resp = self._transport(self.base_url + "/api/embed", {"Content-Type": "application/json"},
                                       {"model": self.model, "input": part}, self.timeout)
            except Exception as exc:
                raise EmbedError(f"ollama unreachable ({type(exc).__name__})") from None
            if resp.status != 200:
                raise EmbedError(f"HTTP {resp.status} from ollama")
            try:
                vectors = json.loads(resp.text)["embeddings"]
            except (ValueError, KeyError, TypeError):
                raise EmbedError("ollama returned no embeddings") from None
            if not isinstance(vectors, list) or len(vectors) != len(part) or \
                    not all(isinstance(v, list) and v and all(isinstance(x, (int, float)) for x in v) for v in vectors):
                raise EmbedError("ollama returned the wrong number or shape of embeddings")
            out += [[float(x) for x in v] for v in vectors]
        return out


# ---- the index -------------------------------------------------------------------------------------------------------------

def build_index(items: list, embedder, *, existing=None) -> dict:
    """Chunk and embed items ({source, id, date, title, raw_text, url, hash}). Chunks of items whose content hash is
    already in `existing` (same model) are reused, so only new or changed items are embedded."""
    old = {}
    if isinstance(existing, dict) and existing.get("model") == getattr(embedder, "model", EMBED_MODEL):
        for c in existing.get("chunks", []):
            old.setdefault(c.get("hash"), []).append(c)
    chunks, todo = [], []
    for it in sorted(items, key=lambda i: (i.get("source", ""), i.get("id", ""))):
        if it["hash"] in old:
            chunks += old[it["hash"]]
            continue
        for text in chunk_text(it.get("raw_text", "")):
            todo.append((it, text))
    if todo:
        vectors = embedder.embed([f"{it['title']}. {text}" for it, text in todo], kind="document")
        for (it, text), v in zip(todo, vectors):
            chunks.append({"source": it["source"], "id": it["id"], "title": it["title"], "url": it.get("url", ""),
                           "date": it.get("date"), "hash": it["hash"], "text": text, "vector": v})
    chunks.sort(key=lambda c: (c["source"], c["id"]))
    return {"model": getattr(embedder, "model", EMBED_MODEL), "dim": len(chunks[0]["vector"]) if chunks else 0,
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "chunks": chunks}


def save_index(index: dict, path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(index, separators=(",", ":")), encoding="utf-8", newline="\n")
    tmp.replace(p)


def load_index(path, model=None):
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("chunks"), list) or (model and doc.get("model") != model):
        return None
    return doc


def relevant_items(store, topic_cache) -> list:
    """Store items the topic filter marked relevant (intel.draft_rules.filter_items cache); unjudged ones are left out."""
    try:
        cache = json.loads(Path(topic_cache).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [i for i in store.items() if isinstance(cache.get(i["hash"]), dict) and cache[i["hash"]].get("relevant") is True]


# ---- retrieval ---------------------------------------------------------------------------------------------------------------

def cosine(a, b) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def retrieve(index, qvec, k: int = TOP_K) -> list:
    """The k most similar DISTINCT items (best chunk each), most similar first."""
    best = {}
    for c in (index or {}).get("chunks", []):
        s = cosine(qvec, c["vector"])
        key = (c["source"], c["id"])
        if key not in best or s > best[key][0]:
            best[key] = (s, c)
    ranked = sorted(best.values(), key=lambda t: t[0], reverse=True)[:k]
    return [{"source": c["source"], "id": c["id"], "title": c["title"], "url": c["url"], "date": c["date"],
             "hash": c["hash"], "score": s, "excerpt": c["text"][:EXCERPT_CHARS]} for s, c in ranked]


def build_query(rows, flags, declared, excerpts) -> str:
    """What this submission looks like, for retrieval: scanner finding summaries, intake flags and file excerpts.
    Built from the submission itself, never from reference text."""
    lines = ["scanner findings:"]
    for r in list(rows)[:20]:
        lines.append(f"{r.get('rule_id')} {r.get('message')} ({r.get('file')})")
    if flags:
        lines.append("intake flags: " + json.dumps(flags, ensure_ascii=True)[:300])
    if declared:
        lines.append("declared: " + ", ".join(sorted(declared)) if isinstance(declared, dict) else "declared a manifest")
    lines.append("file excerpts:")
    for path, text in list(excerpts.items())[:3]:
        lines.append(f"{path}\n{text[:700]}")
    return "\n".join(lines)[:QUERY_CHARS]


class Retriever:
    """retriever(query) -> (items, info). Never raises."""
    def __init__(self, index, embedder, k: int = TOP_K):
        self.index, self.embedder, self.k = index, embedder, k

    def __call__(self, query: str):
        if not self.index or not self.index.get("chunks"):
            return [], {"enabled": False, "reason": "no RAG index (python -m intel.rag build)"}
        try:
            qvec = self.embedder.embed([query[:QUERY_CHARS]], kind="query")[0]
        except Exception as exc:
            return [], {"enabled": False, "reason": f"embedding failed: {str(exc)[:160]}"}
        hits = retrieve(self.index, qvec, self.k)
        return hits, {"enabled": True, "embedding_model": getattr(self.embedder, "model", EMBED_MODEL), "k": self.k,
                      "index_created": self.index.get("created"),
                      "retrieved": [{"id": h["id"], "source": h["source"], "title": h["title"], "score": round(h["score"], 4)}
                                    for h in hits]}


def default_retriever(index_path=DEFAULT_INDEX, base_url=None, k: int = TOP_K):
    """A Retriever over the local index, or None when there is no usable index."""
    idx = load_index(index_path, model=EMBED_MODEL)
    if idx is None:
        return None
    url = base_url or os.environ.get("ATP_OLLAMA_BASE_URL") or "http://127.0.0.1:11434"
    try:
        return Retriever(idx, OllamaEmbedder(url), k)
    except ValueError:
        return None


# ---- command line ----------------------------------------------------------------------------------------------------------------

def main(argv=None) -> int:
    from .store import IntelStore
    ap = argparse.ArgumentParser(prog="python -m intel.rag")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="embed the topic-relevant intel items into the local index")
    b.add_argument("--db", default=str(DEFAULT_DB))
    b.add_argument("--index", default=str(DEFAULT_INDEX))
    b.add_argument("--topic-cache", default=None, help="default: topic_relevance.json beside the store")
    b.add_argument("--base-url", default=os.environ.get("ATP_OLLAMA_BASE_URL") or "http://127.0.0.1:11434")
    q = sub.add_parser("query", help="show the top items for a text")
    q.add_argument("text")
    q.add_argument("--index", default=str(DEFAULT_INDEX))
    q.add_argument("--k", type=int, default=TOP_K)
    q.add_argument("--base-url", default=os.environ.get("ATP_OLLAMA_BASE_URL") or "http://127.0.0.1:11434")
    a = ap.parse_args(argv)
    try:
        emb = OllamaEmbedder(a.base_url)
        if a.cmd == "build":
            if not Path(a.db).is_file():
                print("error: no intel store; run python -m intel.collect first", file=sys.stderr)
                return 2
            store = IntelStore(a.db)
            try:
                items = relevant_items(store, a.topic_cache or Path(a.db).parent / "topic_relevance.json")
            finally:
                store.close()
            if not items:
                print("error: no topic-relevant items (run python -m intel.draft_rules --filter-only first)", file=sys.stderr)
                return 2
            index = build_index(items, emb, existing=load_index(a.index, model=EMBED_MODEL))
            save_index(index, a.index)
            print(f"indexed {len(items)} items ({len(index['chunks'])} chunks) with {index['model']} -> {a.index}")
            return 0
        index = load_index(a.index, model=EMBED_MODEL)
        if index is None:
            print("error: no usable index (python -m intel.rag build)", file=sys.stderr)
            return 2
        hits, info = Retriever(index, emb, a.k)(a.text)
        if not hits:
            print(f"nothing retrieved: {info.get('reason')}")
            return 1
        for h in hits:
            print(f"{h['score']:.3f} | {h['title']} | {h['url']}")
        return 0
    except (ValueError, EmbedError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
