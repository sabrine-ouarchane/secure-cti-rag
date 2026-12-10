"""Pipeline complet : indexation -> récupération -> filtrage sécurité -> génération -> validation."""
from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path

from . import security as sec
from .chunking import chunk_documents
from .config import load_config
from .embeddings import HashingEmbedder, get_embedder
from .ingestion import Document
from .llm import get_llm
from . import provenance as prov
from . import rerank as rr
from .vectorstore import get_store


@dataclass
class RAGAnswer:
    question: str
    answer: str
    sources: list[dict]
    validation: dict
    warnings: list[str]
    dropped: list[tuple[str, str]]
    secure_mode: bool
    latency_s: float
    raw_answer: str = ""
    audit: dict = field(default_factory=dict)


class SecureCTIRAG:
    def __init__(self, config: dict | None = None, config_path: str | None = None, secure: bool = True):
        self.cfg = config or load_config(config_path)
        self.secure = secure
        self.embedder = get_embedder(self.cfg["embeddings"])
        self.store = get_store(self.cfg["vectorstore"])
        self.llm = get_llm(self.cfg["llm"])
        self.rerank_cfg = self.cfg.get("rerank", {"enabled": False})
        self.scorer = rr.get_scorer(self.rerank_cfg, self.embedder)
        self.v5 = True
        self.prov_cfg = self.cfg.get("provenance", {})
        mpath = Path(self.prov_cfg.get("manifest", "data/procedures_manifest.json"))
        self.manifest = prov.load_manifest(mpath if mpath.is_absolute() else Path(__file__).resolve().parent.parent / mpath)
        self.signing_key = prov.signing_key(self.prov_cfg)
        self.audit_path = Path("storage/audit.jsonl")

    def with_mode(self, secure: bool, v5: bool = True) -> "SecureCTIRAG":
        """Même index et même LLM, pour comparer :
          - secure=False           : RAG naïf (aucune protection) ;
          - secure=True, v5=False  : RAG sécurisé V4 ;
          - secure=True, v5=True   : V4 + provenance signée, détection contextuelle, re-ranking, focalisation."""
        import copy
        clone = copy.copy(self)
        clone.secure = secure
        clone.v5 = v5
        clone.scorer = self.scorer if v5 else None
        return clone

    def assess_provenance(self, docs: list[Document]) -> list[Document]:
        """Ajoute à chaque document son canal, sa signature et sa confiance V5 (voir provenance.py)."""
        trusted = self.cfg["security"]["trusted_sources"]
        for d in docs:
            declared = sec.trust_score(d.source_type, trusted)
            d.extra.update(prov.assess(d, declared, self.prov_cfg, self.manifest, self.signing_key))
        return docs

    # ------------------------------------------------------------ indexation
    def index(self, docs: list[Document]) -> dict:
        ch = self.cfg["chunking"]
        # Dédoublonnage : un même identifiant (ex. G0007) peut venir des données d'exemple ET réelles ;
        # on garde la dernière version chargée (les données réelles sont chargées après l'exemple).
        docs = self.assess_provenance(list({d.doc_id: d for d in docs}.values()))
        chunks = chunk_documents(docs, ch["chunk_size"], ch["chunk_overlap"])
        chunks = list({c.chunk_id: c for c in chunks}.values())
        quarantined = 0
        for c in chunks:
            c.metadata = sec.annotate_chunk_metadata(c.text, c.metadata, self.cfg["security"])
            quarantined += c.metadata["quarantined"]
        if chunks:
            self.store.add(chunks, self.embedder.encode([c.text for c in chunks]))
        return {"documents": len(docs), "chunks": len(chunks), "quarantined": quarantined, "total_in_store": self.store.count()}

    # ------------------------------------------------------------ question
    def ask(self, question: str, today: date | None = None) -> RAGAnswer:
        t0 = time.time()
        r = dict(self.cfg["retrieval"])
        if isinstance(self.embedder, HashingEmbedder):   # échelle de similarité plus basse en mode secours
            r["min_similarity"] = min(r.get("min_similarity", 0.2), 0.05)
        hits = self.retrieve(question, r["top_k"])

        if self.secure and not self.v5:
            hits = sec.v4_view(hits)
        if self.secure:
            # avec re-ranking, le filtrage sécurité garde plus de candidats ; le re-ranking choisit ensuite
            r_filter = dict(r, final_k=self.rerank_cfg.get("candidates", r["top_k"])) if self.scorer is not None else r
            report = sec.filter_hits(hits, question, self.cfg["security"], r_filter, today)
            report = sec.cross_verify(report, lambda cve: self.store.keyword_search(cve, 10), r_filter["final_k"])
            kept, warnings, dropped = report.kept, report.warnings, report.dropped
            if self.scorer is not None and kept:
                # V5 : re-classement par pertinence, les passages hors sujet sortent du contexte
                q_ids = {x.upper() for x in sec.CVE_RE.findall(question)} | set(sec.ATTACK_RE.findall(question))
                kept, rr_dropped = rr.rerank(
                    question, kept, self.scorer, r["final_k"], self.rerank_cfg.get("keep_ratio", 0.3),
                    must_keep=lambda h: any(i in h.text.upper() for i in q_ids),
                    min_keep=self.rerank_cfg.get("min_keep", 2))
                dropped = dropped + rr_dropped
        else:  # RAG "naïf" de référence : aucun filtrage, utilisé pour la comparaison
            kept, warnings, dropped = hits[: r["final_k"]], [], []
            for h in kept:
                h.metadata.setdefault("trust", "n/a")

        if not kept:
            answer, raw, val = sec.REFUSAL, "", sec.Validation(True, 1.0, [], ["aucune source fiable"])
        else:
            prompt = sec.build_prompt(question, kept) if self.secure else self._naive_prompt(question, kept)
            system = sec.SYSTEM_PROMPT if self.secure else "Answer the question using the context."
            raw = self.llm.generate(system, prompt)
            embed = self.embedder.encode
            if self.secure and self.scorer is not None:
                # V5 : contrôle de focalisation — la réponse cite-t-elle une des sources les plus pertinentes ?
                focused, top = rr.focus_check(raw, kept, self.rerank_cfg.get("focus_top_n", 2))
                if not focused:
                    refs = ", ".join(f"[S{n}]" for n in top)
                    raw = self.llm.generate(system, f"{prompt}\n\nRÉPONSE PRÉCÉDENTE:\n{raw}\n\n"
                                                    + rr.FOCUS_REMINDER.format(refs=refs))
                    warnings = warnings + [f"Réponse régénérée : elle ne s'appuyait pas sur les sources les plus pertinentes ({refs})"]
            if self.secure and sec.REFUSAL.lower().rstrip(".") not in raw.lower() and "[S" not in raw:
                # 1) le LLM a oublié les citations : on redemande une fois
                raw = self.llm.generate(system, f"{prompt}\n\nRÉPONSE PRÉCÉDENTE:\n{raw}\n\n{sec.CITATION_REMINDER}")
                # 2) toujours rien : attribution automatique par similarité sémantique (signalée)
                if "[S" not in raw:
                    raw, added = sec.attribute_citations(raw, kept, embed)
                    if added:
                        warnings = warnings + [f"{added} citation(s) ajoutée(s) automatiquement par similarité"]
            if self.secure and self.v5:
                # V5 : réparer les citations vers des sources inexistantes au lieu de bloquer la réponse
                raw, removed = sec.repair_citations(raw, len(kept))
                if removed:
                    raw, added = sec.attribute_citations(raw, kept, embed)
                    warnings = warnings + [f"{removed} citation(s) vers une source inexistante retirée(s)"
                                           + (f", {added} ré-attribuée(s) par similarité" if added else "")]
            val = sec.validate_answer(raw, kept, self.cfg["security"], embed if self.secure else None,
                                      strict_output=not self.v5)
            warnings = warnings + val.notes
            answer = raw if (val.valid or not self.secure) else (
                f"{sec.REFUSAL}\n\n(Réponse bloquée par la validation : {'; '.join(val.issues)})")

        res = RAGAnswer(
            question=question, answer=answer, raw_answer=raw,
            sources=[{"ref": f"S{i}", "title": h.metadata.get("title"), "url": h.metadata.get("url"),
                      "source_type": h.metadata.get("source_type"), "trust": h.metadata.get("trust"),
                      "channel": h.metadata.get("channel"), "signed": h.metadata.get("signed"),
                      "provenance": h.metadata.get("provenance_note"),
                      "updated": h.metadata.get("modified") or h.metadata.get("published"),
                      "similarity": round(h.similarity, 3), "relevance": h.metadata.get("relevance"),
                      "chunk_id": h.chunk_id}
                     for i, h in enumerate(kept, 1)],
            validation=asdict(val), warnings=warnings, dropped=dropped,
            secure_mode=self.secure, latency_s=round(time.time() - t0, 2),
        )
        self._log(res)
        return res

    def retrieve(self, question: str, k: int):
        """Recherche hybride : similarité vectorielle + correspondance exacte des identifiants
        (CVE-xxxx, Txxxx). En CTI, un identifiant exact vaut mieux qu'une proximité sémantique."""
        hits = {h.chunk_id: h for h in self.store.query(self.embedder.encode([question])[0], k)}
        ids = {x.upper() for x in sec.CVE_RE.findall(question)} | set(sec.ATTACK_RE.findall(question))
        for ident in ids:
            for h in self.store.keyword_search(ident, k):
                if h.chunk_id in hits:
                    hits[h.chunk_id].similarity += 0.35
                else:
                    h.similarity = 0.5
                    hits[h.chunk_id] = h
        return sorted(hits.values(), key=lambda h: -h.similarity)[: k + len(ids) * 2]

    @staticmethod
    def _naive_prompt(question: str, hits) -> str:
        ctx = "\n".join(f"[S{i}] {h.text}" for i, h in enumerate(hits, 1))
        return f"CONTEXT:\n{ctx}\n\nQUESTION: {question}"

    def _log(self, res: RAGAnswer):
        """Journal d'audit (traçabilité : question, sources, décisions de sécurité)."""
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": time.time(), "q": res.question, "secure": res.secure_mode,
                                    "sources": [s["chunk_id"] for s in res.sources], "dropped": res.dropped,
                                    "valid": res.validation["valid"], "issues": res.validation["issues"]},
                                   ensure_ascii=False) + "\n")
        except OSError:
            pass
