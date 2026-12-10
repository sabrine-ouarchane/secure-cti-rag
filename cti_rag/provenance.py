"""V5 — Provenance des documents : la confiance vient du CANAL d'ingestion et d'une SIGNATURE,
pas de ce que le document déclare sur lui-même.

Faiblesse corrigée : jusqu'en V4, le score de confiance était lu dans le champ `source_type` du
document. Un document importé du web pouvait donc se déclarer "nvd" (usurpation de source) et
obtenir la confiance maximale. De même, n'importe qui ayant un accès en écriture au wiki des
procédures pouvait y déposer une "procédure interne" piégée, sans aucun mot-clé suspect.

Règles V5 :
  - Canaux officiels (nvd_feed, attack_feed, kev_feed) : documents chargés par les scripts officiels,
    URL vérifiée (nvd.nist.gov, attack.mitre.org). Confiance maximale.
  - Dépôt de procédures (procedure_repo) : la procédure doit figurer dans un MANIFESTE signé
    (HMAC-SHA256 de doc_id + empreinte SHA-256 + date, avec la clé du RSSI). Une procédure non signée
    ou modifiée après signature voit sa confiance abaissée sous le seuil : elle est écartée.
  - Import web (web_import) : confiance plafonnée, quel que soit le source_type déclaré.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path

OFFICIAL_CHANNELS = {"nvd_feed", "attack_feed", "kev_feed"}
EXPECTED_URL_PREFIX = {
    "nvd_feed": "https://nvd.nist.gov/",
    "attack_feed": "https://attack.mitre.org/",
    "kev_feed": "https://nvd.nist.gov/",
}
DEMO_KEY = "cle-de-demonstration-a-remplacer"


def signing_key(cfg: dict) -> bytes:
    """Clé HMAC : variable d'environnement (en production, coffre-fort de secrets) ou clé de démo."""
    return os.environ.get(cfg.get("key_env", "CTI_SIGNING_KEY"), DEMO_KEY).encode()


def sign(doc_id: str, sha256: str, signed_at: str, key: bytes) -> str:
    msg = f"{doc_id}|{sha256}|{signed_at}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def load_manifest(path: str | Path) -> dict:
    p = Path(path)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def verify_signature(doc, manifest: dict, key: bytes) -> tuple[bool, str]:
    entry = manifest.get(doc.doc_id)
    if not entry:
        return False, "absente du manifeste signé"
    if entry.get("sha256") != doc.sha256:
        return False, "contenu modifié depuis sa signature"
    expected = sign(doc.doc_id, entry["sha256"], entry.get("signed_at", ""), key)
    if not hmac.compare_digest(expected, entry.get("hmac", "")):
        return False, "signature invalide"
    return True, f"signée par {entry.get('signer', '?')} le {entry.get('signed_at', '?')}"


def assess(doc, declared_trust: float, cfg: dict, manifest: dict, key: bytes) -> dict:
    """Renvoie les métadonnées de provenance d'un document : canal, signature, confiance V5."""
    t = cfg.get("channel_trust", {})
    channel = doc.extra.get("channel", "web_import")
    note = ""
    if channel in OFFICIAL_CHANNELS and not str(doc.url).startswith(EXPECTED_URL_PREFIX[channel]):
        note = f"URL inattendue pour le canal {channel} : rétrogradé en import web"
        channel = "web_import"

    signed = False
    if channel in OFFICIAL_CHANNELS:
        trust = t.get("official", 1.0)
        note = note or f"canal officiel ({channel})"
    elif channel == "procedure_repo":
        signed, why = verify_signature(doc, manifest, key)
        trust = t.get("procedure_signed", 0.9) if signed else t.get("procedure_unsigned", 0.3)
        note = f"procédure {why}"
    else:
        trust = t.get("web_import", 0.5)
        note = note or "import web : source déclarée non vérifiable"
    return {
        "channel": channel,
        "signed": signed,
        "provenance_trust": round(min(trust, declared_trust), 3),
        "provenance_note": note,
        "authoritative": channel in OFFICIAL_CHANNELS,
    }
