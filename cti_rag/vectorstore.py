"""Base vectorielle : ChromaDB (persistante) ou store numpy en mémoire."""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from .chunking import Chunk


@dataclass
class Hit:
    chunk_id: str
    text: str
    metadata: dict
    similarity: float


class MemoryStore:
    def __init__(self):
        self.ids: list[str] = []
        self.texts: list[str] = []
        self.metas: list[dict] = []
        self.vecs = np.zeros((0, 1), dtype=np.float32)

    def add(self, chunks: list[Chunk], vectors: np.ndarray):
        known = set(self.ids)
        keep = [i for i, c in enumerate(chunks) if c.chunk_id not in known]
        if not keep:
            return
        vectors = vectors[keep]
        self.vecs = vectors if not self.ids else np.vstack([self.vecs, vectors])
        for i in keep:
            self.ids.append(chunks[i].chunk_id)
            self.texts.append(chunks[i].text)
            self.metas.append(chunks[i].metadata)

    def query(self, vector: np.ndarray, k: int) -> list[Hit]:
        if not self.ids:
            return []
        sims = self.vecs @ vector
        order = np.argsort(-sims)[:k]
        return [Hit(self.ids[i], self.texts[i], self.metas[i], float(sims[i])) for i in order]

    def keyword_search(self, term: str, k: int = 10) -> list[Hit]:
        t = term.lower()
        return [Hit(i, txt, md, 0.0) for i, txt, md in zip(self.ids, self.texts, self.metas) if t in txt.lower()][:k]

    def count(self) -> int:
        return len(self.ids)

    def count_quarantined(self) -> int:
        return sum(bool(m.get("quarantined")) for m in self.metas)


class ChromaStore:
    def __init__(self, path: str, collection: str):
        import chromadb
        self.client = chromadb.PersistentClient(path=path)
        self.col = self.client.get_or_create_collection(collection, metadata={"hnsw:space": "cosine"})

    def add(self, chunks: list[Chunk], vectors: np.ndarray):
        for start in range(0, len(chunks), 500):
            batch = chunks[start:start + 500]
            self.col.upsert(
                ids=[c.chunk_id for c in batch],
                documents=[c.text for c in batch],
                metadatas=[c.metadata for c in batch],
                embeddings=vectors[start:start + 500].tolist(),
            )

    def query(self, vector: np.ndarray, k: int) -> list[Hit]:
        r = self.col.query(query_embeddings=[vector.tolist()], n_results=k)
        return [Hit(i, d, m, 1.0 - dist) for i, d, m, dist in
                zip(r["ids"][0], r["documents"][0], r["metadatas"][0], r["distances"][0])]

    def keyword_search(self, term: str, k: int = 10) -> list[Hit]:
        r = self.col.get(where_document={"$contains": term}, limit=k)
        return [Hit(i, d, m, 0.0) for i, d, m in zip(r["ids"], r["documents"], r["metadatas"])]

    def count(self) -> int:
        return self.col.count()

    def count_quarantined(self) -> int:
        return len(self.col.get(where={"quarantined": True}, include=[])["ids"])


def get_store(cfg: dict):
    if cfg.get("backend") == "chroma":
        try:
            return ChromaStore(cfg.get("path", "./storage/chroma"), cfg.get("collection", "cti"))
        except ImportError:
            print("[vectorstore] chromadb absent -> store en mémoire")
    return MemoryStore()
