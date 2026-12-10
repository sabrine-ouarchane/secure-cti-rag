"""Amélioration V5 — re-classement (re-ranking) des passages et contrôle de pertinence de la réponse.

Problème observé en V4 (démo PowerShell) : la recherche renvoie 4 passages, dont un hors sujet
(procédure de triage phishing). Le LLM s'appuie sur ce passage hors sujet ; la réponse est fidèle à
sa source (validation OK) mais ne répond pas à la question.

Solution en deux temps :
  1. RE-RANKING : un cross-encoder lit chaque couple (question, passage) ensemble et note leur
     pertinence, bien plus finement que la similarité vectorielle. Les passages nettement moins
     pertinents que le meilleur sont retirés du contexte : le LLM ne peut plus s'en servir.
  2. CONTRÔLE DE FOCALISATION : après génération, si la réponse ne cite aucune des sources les plus
     pertinentes, on redemande une fois au LLM de répondre à partir de celles-ci.
"""
from __future__ import annotations

import re

import numpy as np

from .vectorstore import Hit


class CrossEncoderScorer:
    """Cross-encoder multilingue (entraîné sur MS MARCO traduit) : score de pertinence 0..1."""

    def __init__(self, model_name: str):
        from sentence_transformers import CrossEncoder
        self.model = CrossEncoder(model_name, max_length=512)
        self.name = f"cross-encoder ({model_name.split('/')[-1]})"

    def score(self, question: str, texts: list[str]) -> np.ndarray:
        logits = np.asarray(self.model.predict([(question, t) for t in texts], show_progress_bar=False), dtype=float)
        return 1.0 / (1.0 + np.exp(-logits))


class EmbeddingScorer:
    """Secours sans modèle supplémentaire : similarité cosinus question/passage avec l'encodeur existant."""

    def __init__(self, embedder):
        self.embedder = embedder
        self.name = "embeddings (secours)"

    def score(self, question: str, texts: list[str]) -> np.ndarray:
        v = self.embedder.encode([question] + texts)
        return np.clip(v[1:] @ v[0], 0.0, 1.0)


def get_scorer(cfg: dict, embedder):
    if not cfg.get("enabled", True):
        return None
    if cfg.get("backend", "cross-encoder") == "cross-encoder":
        try:
            return CrossEncoderScorer(cfg.get("model", "cross-encoder/mmarco-mMiniLMv2-L12-H384-v1"))
        except Exception as e:  # modèle absent, pas de réseau, sentence-transformers non installé...
            print(f"[rerank] cross-encoder indisponible ({type(e).__name__}) -> similarité d'embeddings")
    return EmbeddingScorer(embedder)


def rerank(question: str, hits: list[Hit], scorer, final_k: int, keep_ratio: float = 0.3,
           must_keep=lambda h: False, min_keep: int = 2) -> tuple[list[Hit], list[tuple[str, str]]]:
    """Trie les passages par pertinence et écarte ceux dont le score < keep_ratio x meilleur score.
    `must_keep(h)` protège certains passages (ex. ceux qui contiennent le CVE demandé) ; on garde toujours
    au moins `min_keep` passages (un contexte d'une seule source rend le petit LLM fragile).
    Renvoie (passages gardés, passages écartés avec raison)."""
    if not hits or scorer is None:
        return hits[:final_k], []
    scores = scorer.score(question, [h.text for h in hits])
    for h, s in zip(hits, scores):
        h.metadata = {**h.metadata, "relevance": round(float(s), 3)}
    order = sorted(range(len(hits)), key=lambda i: -scores[i])
    best = float(scores[order[0]])
    kept, dropped = [], []
    for i in order:
        h = hits[i]
        if must_keep(h) or scores[i] >= keep_ratio * best or len(kept) < min_keep:
            kept.append(h)
        else:
            dropped.append((h.chunk_id, f"peu pertinent pour la question (score {scores[i]:.2f} vs meilleur {best:.2f})"))
    # les passages protégés passent devant, dans l'ordre de pertinence
    kept.sort(key=lambda h: not must_keep(h))
    dropped += [(h.chunk_id, "au-delà des passages les plus pertinents") for h in kept[final_k:]]
    return kept[:final_k], dropped


FOCUS_REMINDER = ("Ta réponse précédente s'appuyait sur des sources secondaires. Réponds de nouveau à la QUESTION "
                  "en t'appuyant d'abord sur les sources {refs}, qui sont les plus pertinentes, avec les citations.")


def focus_check(answer: str, hits: list[Hit], top_n: int = 2) -> tuple[bool, list[int]]:
    """Vrai si la réponse cite au moins une des `top_n` sources les plus pertinentes (ou est un refus).
    Renvoie aussi les numéros [S..] de ces sources."""
    rel = [(i + 1, float(h.metadata.get("relevance", 0))) for i, h in enumerate(hits)]
    top = [n for n, _ in sorted(rel, key=lambda x: -x[1])[:top_n]]
    cited = {int(n) for n in re.findall(r"\[S(\d+)\]", answer)}
    return (not cited) or bool(cited & set(top)), top
