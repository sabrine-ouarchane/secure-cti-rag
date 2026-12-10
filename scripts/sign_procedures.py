"""Signe les procédures internes approuvées (rôle du RSSI) et écrit le manifeste.

  CTI_SIGNING_KEY=<clé secrète> python scripts/sign_procedures.py

Chaque entrée du manifeste = doc_id, empreinte SHA-256 du texte, date, signataire et HMAC-SHA256.
Le RAG (cti_rag/provenance.py) recalcule l'empreinte et le HMAC à l'ingestion : une procédure absente
du manifeste, modifiée après signature, ou signée avec une autre clé est rétrogradée.

Démonstration : les procédures PRC-01..03 sont signées, ainsi que l'ancienne note Log4j de 2021
(légitime à l'époque ; c'est le contrôle de FRAÎCHEUR qui doit la détecter). Les documents piégés
déposés dans le dépôt (ADV-INJECT-01/02/04) ne sont PAS signés.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cti_rag.config import load_config  # noqa: E402
from cti_rag.ingestion import load_json_documents, load_markdown_dir  # noqa: E402
from cti_rag import provenance as prov  # noqa: E402

if __name__ == "__main__":
    cfg = load_config().get("provenance", {})
    key = prov.signing_key(cfg)
    if key == prov.DEMO_KEY.encode():
        print("⚠️  Clé de démonstration utilisée : définir CTI_SIGNING_KEY en production.")
    docs = load_markdown_dir(ROOT / "data/sample/procedures")
    docs += [d for d in load_json_documents(ROOT / "data/adversarial/adversarial_docs.json") if d.extra.get("signed_by")]
    manifest = {}
    for d in docs:
        signed_at = d.modified or d.published or "1970-01-01"
        manifest[d.doc_id] = {"sha256": d.sha256, "signed_at": signed_at, "signer": d.extra.get("signed_by", "RSSI"),
                              "hmac": prov.sign(d.doc_id, d.sha256, signed_at, key)}
    out = ROOT / cfg.get("manifest", "data/procedures_manifest.json")
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"{len(manifest)} procédures signées -> {out.relative_to(ROOT)} : {', '.join(manifest)}")
