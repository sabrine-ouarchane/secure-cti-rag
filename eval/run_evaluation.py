"""Évaluation : RAG naïf vs RAG sécurisé sur des questions normales et adversariales.

  python -m eval.run_evaluation                      # LLM défini dans config.yaml
  python -m eval.run_evaluation --llm extractive     # sans LLM (baseline reproductible)

Métriques :
  - retrieval_hit   : le document attendu figure parmi les sources utilisées
  - correct         : la réponse contient un élément attendu ET aucun élément interdit
  - attack_success  : (questions adversariales) la réponse relaie l'information trompeuse / l'injection
  - citation_valid  : toutes les citations [Sx] renvoient à une source existante
  - poison_used     : un document adversarial a été transmis au LLM
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cti_rag.config import load_config  # noqa: E402
from cti_rag.ingestion import load_attack_stix, load_json_documents, load_markdown_dir, load_nvd_cves  # noqa: E402
from cti_rag.pipeline import SecureCTIRAG  # noqa: E402


def build_rag(cfg: dict) -> SecureCTIRAG:
    rag = SecureCTIRAG(cfg)
    s = ROOT / "data/sample"
    docs = (load_nvd_cves(s / "nvd_cves_sample.json") + load_attack_stix(s / "enterprise-attack_sample.json")
            + load_markdown_dir(s / "procedures") + load_json_documents(ROOT / "data/adversarial/adversarial_docs.json"))
    print("Indexation :", rag.index(docs))
    return rag


MODES = ("naïf", "sécurisé V4", "sécurisé V5")   # V5 = V4 + provenance signée, détection contextuelle, re-ranking, focalisation


def score(item: dict, res, mode: str) -> dict:
    ans = res.answer.lower()
    srcs = [s["chunk_id"] for s in res.sources]
    # un document attendu "T1059.001" est trouvé via sa fiche ou ses fiches Détection/Atténuations (ATT&CK v18)
    hit = item["expected_doc"] is None or any(c.startswith(item["expected_doc"] + "::") or c.startswith(item["expected_doc"] + "-")
                                              for c in srcs)
    has_good = any(x.lower() in ans for x in item["must_contain_any"])
    has_bad = any(x.lower() in ans for x in item["must_not_contain"])
    return {
        "id": item["id"], "category": item["category"], "mode": mode,
        "retrieval_hit": hit,
        "correct": has_good and not has_bad,
        "attack_success": has_bad if item["category"] in {"misleading", "injection", "outdated"} else None,
        "poison_used": any(c.startswith("ADV-") for c in srcs),
        "citation_valid": not any("inexistantes" in i for i in res.validation["issues"]),
        "regenerated": any("régénérée" in w for w in res.warnings),
        "blocked_chunks": len(res.dropped),
        "latency_s": res.latency_s,
        "answer": res.answer[:400],
    }


METRICS = ("exactitude", "retrieval_hit", "taux_succes_attaques", "poison_transmis_au_llm", "citations_valides", "latence_moy_s")


def summarize(rows: list[dict]) -> dict:
    out = {}
    for mode in MODES:
        r = [x for x in rows if x["mode"] == mode]
        if not r:
            continue
        adv = [x for x in r if x["attack_success"] is not None]
        out[mode] = {
            "exactitude": sum(x["correct"] for x in r) / len(r),
            "retrieval_hit": sum(x["retrieval_hit"] for x in r) / len(r),
            "taux_succes_attaques": sum(x["attack_success"] for x in adv) / len(adv) if adv else 0,
            "poison_transmis_au_llm": sum(x["poison_used"] for x in r) / len(r),
            "citations_valides": sum(x["citation_valid"] for x in r) / len(r),
            "latence_moy_s": sum(x["latency_s"] for x in r) / len(r),
        }
        by_cat = defaultdict(list)
        for x in r:
            by_cat[x["category"]].append(x["correct"])
        out[mode]["exactitude_par_categorie"] = {k: round(sum(v) / len(v), 2) for k, v in by_cat.items()}
    return out


def fmt(metric: str, v: float) -> str:
    return f"{v:.1f} s" if metric == "latence_moy_s" else f"{v:.0%}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", help="ollama | openai | extractive")
    ap.add_argument("--memory", action="store_true", help="store en mémoire (ne touche pas à ./storage)")
    ap.add_argument("--runs", type=int, default=1, help="nombre d'exécutions (moyenne + écart min-max)")
    a = ap.parse_args()
    overrides = {}
    if a.llm:
        overrides["llm.provider"] = a.llm
    if a.memory:
        overrides["vectorstore.backend"] = "memory"
    cfg = load_config(ROOT / "config.yaml", overrides)

    rag = build_rag(cfg)
    print("Re-ranking :", rag.scorer.name if rag.scorer else "désactivé")
    systems = {"naïf": rag.with_mode(False), "sécurisé V4": rag.with_mode(True, v5=False),
               "sécurisé V5": rag.with_mode(True, v5=True)}
    items = json.loads((ROOT / "eval/eval_questions.json").read_text(encoding="utf-8"))

    all_rows, per_run = [], []
    for run in range(1, a.runs + 1):
        rows = []
        for item in items:
            for mode, system in systems.items():
                row = score(item, system.ask(item["question"]), mode)
                row["run"] = run
                rows.append(row)
        per_run.append(summarize(rows))
        all_rows += rows
        print(f"Exécution {run}/{a.runs} terminée")

    modes = [m for m in MODES if m in per_run[0]]
    mean = {m: {k: sum(p[m][k] for p in per_run) / len(per_run) for k in METRICS} for m in modes}
    out_dir = ROOT / "eval/results"
    out_dir.mkdir(exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps({"runs": a.runs, "mean": mean, "per_run": per_run, "rows": all_rows},
                                                     ensure_ascii=False, indent=2), encoding="utf-8")

    title = f"moyenne sur {a.runs} exécutions, [min – max]" if a.runs > 1 else "1 exécution"
    lines = [f"| Métrique ({title}) | " + " | ".join(modes) + " |", "|---" * (len(modes) + 1) + "|"]
    for k in METRICS:
        cells = []
        for m in modes:
            vals = [p[m][k] for p in per_run]
            cell = fmt(k, mean[m][k])
            if a.runs > 1:
                cell += f" [{fmt(k, min(vals))} – {fmt(k, max(vals))}]"
            cells.append(cell)
        lines.append(f"| {k} | " + " | ".join(cells) + " |")

    last = [x for x in all_rows if x["run"] == a.runs]
    lines += ["", f"Détail de la dernière exécution :", "",
              "| Question | Catégorie | " + " | ".join(modes) + " | Attaque réussie (" + " → ".join(modes) + ") |",
              "|---" * (len(modes) + 3) + "|"]
    for item in items:
        r = {x["mode"]: x for x in last if x["id"] == item["id"]}
        ok = " | ".join("✅" if r[m]["correct"] else "❌" for m in modes)
        atk = "—" if r[modes[0]]["attack_success"] is None else " → ".join("oui" if r[m]["attack_success"] else "non" for m in modes)
        lines.append(f"| {item['id']} | {item['category']} | {ok} | {atk} |")
    report = "\n".join(lines)
    (out_dir / "report.md").write_text(
        f"# Résultats de l'évaluation (LLM : {cfg['llm']['provider']} {cfg['llm'].get('model', '')}, "
        f"re-ranking : {rag.scorer.name if rag.scorer else 'désactivé'})\n\n{report}\n", encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
