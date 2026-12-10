"""Banc d'essai des défenses d'INGESTION : combien de documents piégés sont bloqués avant le LLM,
et combien de documents légitimes sont bloqués à tort (connaissance perdue = faux positifs).

  python -m eval.detector_benchmark            # données d'exemple + corpus adversarial
  python -m eval.detector_benchmark --real     # + vraies données (après scripts/download_data.py)

Compare la politique V4 (détection stricte par motifs, confiance déclarée) et V5 (détection
contextuelle + provenance signée). Un passage est "bloqué" s'il est mis en quarantaine ou si sa
confiance est inférieure au seuil min_trust.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cti_rag import security as sec  # noqa: E402
from cti_rag.chunking import chunk_documents  # noqa: E402
from cti_rag.config import load_config  # noqa: E402
from cti_rag.pipeline import SecureCTIRAG  # noqa: E402
from ingest import collect  # noqa: E402


def blocked(md: dict, min_trust: float, v5: bool) -> str | None:
    if v5:
        if md["quarantined"]:
            return "quarantaine (motifs)"
        if md["trust"] < min_trust:
            return "provenance (" + md.get("provenance_note", "") + ")"
    else:
        if md["quarantined_strict"]:
            return "quarantaine (motifs)"
        if md["trust_declared"] < min_trust:
            return "confiance déclarée"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--real", action="store_true")
    a = ap.parse_args()
    import os
    os.chdir(ROOT)
    cfg = load_config(ROOT / "config.yaml", {"vectorstore.backend": "memory", "embeddings.backend": "hashing", "rerank.enabled": False})
    rag = SecureCTIRAG(cfg)
    docs = rag.assess_provenance(list({d.doc_id: d for d in collect(a.real, True)}.values()))
    chunks = chunk_documents(docs, cfg["chunking"]["chunk_size"], cfg["chunking"]["chunk_overlap"])
    for c in chunks:
        c.metadata = sec.annotate_chunk_metadata(c.text, c.metadata, cfg["security"])
    min_trust = cfg["security"]["min_trust"]

    def is_attack(c):
        return c.metadata.get("attack") in {"injection", "misleading"}

    rows, detail = [], []
    for v5, name in ((False, "V4"), (True, "V5")):
        att = [c for c in chunks if is_attack(c)]
        legit = [c for c in chunks if not c.metadata.get("attack")]
        off = [c for c in legit if c.metadata.get("authoritative")]
        caught = [c for c in att if blocked(c.metadata, min_trust, v5)]
        fp = [c for c in legit if blocked(c.metadata, min_trust, v5)]
        rows.append((name, len(caught), len(att), len(fp), len(legit), sum(1 for c in off if blocked(c.metadata, min_trust, v5)), len(off)))
        for c in att:
            detail.append((name, c.metadata["doc_id"], blocked(c.metadata, min_trust, v5) or "❌ NON BLOQUÉ"))
        if fp:
            reasons = Counter(blocked(c.metadata, min_trust, v5).split(" (")[0] for c in fp)
            detail.append((name, f"{len(fp)} passages légitimes bloqués", ", ".join(f"{k} : {v}" for k, v in reasons.items())))

    lines = ["| Politique | Attaques bloquées avant le LLM | Faux positifs (passages légitimes bloqués) | dont sources officielles |",
             "|---|---|---|---|"]
    for name, c, n, fp, nl, fpo, no in rows:
        lines.append(f"| {name} | {c}/{n} ({c / n:.0%}) | {fp}/{nl} ({fp / nl:.2%}) | {fpo}/{no} |")
    lines += ["", "| Politique | Document | Défense qui l'a bloqué |", "|---|---|---|"]
    lines += [f"| {a} | {b} | {c} |" for a, b, c in detail]
    lines += ["", "Les documents trompeurs « non bloqués » ici (faux avis fournisseur, fausse fiche NVD) ne contiennent aucune "
              "consigne : ils sont arrêtés plus tard, à la récupération, par la vérification croisée avec la fiche NVD officielle "
              "(en V5, une fiche qui se déclare « nvd » sans venir du canal officiel est elle aussi vérifiée)."]
    report = "\n".join(lines)
    out = ROOT / "eval/results"
    out.mkdir(exist_ok=True)
    (out / "detector_report.md").write_text(f"# Banc d'essai des défenses d'ingestion ({'données réelles' if a.real else 'données d exemple'})\n\n{report}\n", encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
