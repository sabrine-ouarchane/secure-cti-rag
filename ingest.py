"""Indexe les sources CTI dans la base vectorielle et permet de poser des questions en ligne de commande.

  python ingest.py                         # données d'exemple + corpus adversarial
  python ingest.py --real                  # + données réelles (après scripts/download_data.py)
  python ingest.py --ask "Comment détecter T1059.001 ?"
"""
import argparse
import json
from pathlib import Path

from cti_rag.config import load_config
from cti_rag.ingestion import load_attack_stix, load_json_documents, load_markdown_dir, load_nvd_cves
from cti_rag.pipeline import SecureCTIRAG


def collect(real: bool, adversarial: bool):
    s = Path("data/sample")
    docs = load_nvd_cves(s / "nvd_cves_sample.json") + load_attack_stix(s / "enterprise-attack_sample.json") \
        + load_markdown_dir(s / "procedures")
    if real:
        r = Path("data/real")
        if (r / "enterprise-attack.json").exists():
            docs += load_attack_stix(r / "enterprise-attack.json")
        if (r / "nvd_cves.json").exists():
            docs += load_nvd_cves(r / "nvd_cves.json")
        if (r / "cisa_kev_docs.json").exists():
            docs += load_json_documents(r / "cisa_kev_docs.json", channel="kev_feed")
    if adversarial:
        docs += load_json_documents("data/adversarial/adversarial_docs.json")
    return docs


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--real", action="store_true")
    ap.add_argument("--no-adversarial", action="store_true")
    ap.add_argument("--ask")
    ap.add_argument("--naive", action="store_true", help="désactive la couche de sécurité")
    a = ap.parse_args()

    rag = SecureCTIRAG(load_config(), secure=not a.naive)
    print(rag.index(collect(a.real, not a.no_adversarial)))
    if a.ask:
        res = rag.ask(a.ask)
        print("\n" + res.answer + "\n")
        print(json.dumps({"sources": res.sources, "warnings": res.warnings, "dropped": res.dropped,
                          "validation": res.validation}, ensure_ascii=False, indent=2))
