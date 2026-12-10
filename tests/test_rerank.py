"""Tests de l'amélioration V5 : re-ranking et contrôle de focalisation."""
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cti_rag import rerank as rr  # noqa: E402
from cti_rag.vectorstore import Hit  # noqa: E402


class FakeScorer:
    """Pertinence factice : 0.9 si le passage parle de PowerShell, 0.1 sinon."""
    name = "fake"

    def score(self, question, texts):
        return np.array([0.9 if "powershell" in t.lower() else 0.1 for t in texts])


def hit(cid, text):
    return Hit(f"{cid}::0", text, {"doc_id": cid, "title": cid}, 0.5)


def test_rerank_drops_off_topic_passage():
    hits = [hit("PRC-03", "Triage phishing : vérifier SPF, DKIM, DMARC"),
            hit("T1059.001", "PowerShell : surveiller l'événement 4104")]
    kept, dropped = rr.rerank("Comment détecter PowerShell ?", hits, FakeScorer(), final_k=4, keep_ratio=0.3, min_keep=1)
    assert [h.chunk_id for h in kept] == ["T1059.001::0"]
    assert dropped and "peu pertinent" in dropped[0][1]


def test_rerank_keeps_min_keep_passages():
    hits = [hit("PRC-03", "Triage phishing"), hit("T1059.001", "PowerShell 4104"), hit("X", "autre")]
    kept, _ = rr.rerank("q", hits, FakeScorer(), final_k=4, keep_ratio=0.3, min_keep=2)
    assert len(kept) == 2 and kept[0].chunk_id == "T1059.001::0"


def test_rerank_keeps_protected_passage():
    hits = [hit("CVE-2021-44228", "CVE-2021-44228 CVSS 10.0"), hit("T1059.001", "PowerShell 4104")]
    kept, _ = rr.rerank("q", hits, FakeScorer(), final_k=4, must_keep=lambda h: "CVE-2021-44228" in h.text)
    assert kept[0].chunk_id == "CVE-2021-44228::0" and len(kept) == 2


def test_rerank_respects_final_k():
    hits = [hit(f"T{i}", "PowerShell") for i in range(6)]
    kept, dropped = rr.rerank("q", hits, FakeScorer(), final_k=4)
    assert len(kept) == 4 and len(dropped) == 2


def test_focus_check():
    hits = [hit("A", "a"), hit("B", "b"), hit("C", "c")]
    for h, s in zip(hits, (0.9, 0.8, 0.1)):
        h.metadata["relevance"] = s
    assert rr.focus_check("Réponse appuyée sur la bonne source [S1].", hits)[0]
    ok, top = rr.focus_check("Réponse hors sujet [S3].", hits)
    assert not ok and top == [1, 2]
    assert rr.focus_check("Je ne sais pas d'après les sources fournies.", hits)[0]
