"""Embeddings : sentence-transformers (recommandé) ou encodeur par hachage (secours, sans dépendance)."""
from __future__ import annotations

import hashlib
import re

import numpy as np


class HashingEmbedder:
    """Sac de mots + bigrammes hachés, normalisé L2. Ne remplace pas un vrai modèle,
    mais permet de lancer le projet et les tests sans GPU ni téléchargement."""

    def __init__(self, dim: int = 1024):
        self.dim = dim

    def _tokens(self, text: str) -> list[str]:
        words = re.findall(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*", text.lower())
        return words + [f"{a}_{b}" for a, b in zip(words, words[1:])]

    def encode(self, texts: list[str]) -> np.ndarray:
        out = np.zeros((len(texts), self.dim), dtype=np.float32)
        for i, t in enumerate(texts):
            for tok in self._tokens(t):
                h = int(hashlib.md5(tok.encode()).hexdigest(), 16)
                out[i, h % self.dim] += 1.0 if (h >> 64) & 1 else -1.0
            n = np.linalg.norm(out[i])
            if n:
                out[i] /= n
        return out


class SentenceTransformerEmbedder:
    def __init__(self, model_name: str):
        from sentence_transformers import SentenceTransformer
        self.model = SentenceTransformer(model_name)

    def encode(self, texts: list[str]) -> np.ndarray:
        return np.asarray(self.model.encode(texts, normalize_embeddings=True, show_progress_bar=False), dtype=np.float32)


def get_embedder(cfg: dict):
    if cfg.get("backend") == "sentence-transformers":
        try:
            return SentenceTransformerEmbedder(cfg.get("model", "sentence-transformers/all-MiniLM-L6-v2"))
        except ImportError:
            print("[embeddings] sentence-transformers absent -> encodeur par hachage")
    return HashingEmbedder()
