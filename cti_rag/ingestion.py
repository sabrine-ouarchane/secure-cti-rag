"""Ingestion des sources CTI : MITRE ATT&CK (STIX 2.1), CVE NVD (API 2.0 JSON),
procédures internes (Markdown/TXT) et corpus "libre" (JSON de documents).

Chaque document porte des métadonnées utilisées par la couche de sécurité :
source_type (-> score de confiance), published / modified (-> fraîcheur), url (-> citation).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


@dataclass
class Document:
    doc_id: str
    title: str
    text: str
    source_type: str              # mitre_attack | nvd | internal_procedure | blog | unknown ...
    url: str = ""
    published: str = ""           # ISO date
    modified: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()

    def metadata(self) -> dict:
        md = {
            "doc_id": self.doc_id,
            "title": self.title,
            "source_type": self.source_type,
            "url": self.url,
            "published": self.published,
            "modified": self.modified,
            "sha256": self.sha256,
        }
        # Chroma n'accepte que des scalaires
        for k, v in self.extra.items():
            md[k] = v if isinstance(v, (str, int, float, bool)) else json.dumps(v)
        return md


# ---------------------------------------------------------------- MITRE ATT&CK
def load_attack_stix(path: str | Path) -> list[Document]:
    """Charge enterprise-attack.json (https://github.com/mitre-attack/attack-stix-data)."""
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    docs: list[Document] = []
    for obj in bundle.get("objects", []):
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        otype = obj.get("type")
        if otype not in {"attack-pattern", "intrusion-set", "malware", "tool", "course-of-action"}:
            continue
        ext = next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})
        ext_id = ext.get("external_id", obj.get("id"))
        tactics = [p["phase_name"] for p in obj.get("kill_chain_phases", [])]
        parts = [f"{ext_id} - {obj.get('name', '')}", f"Type: {otype}"]
        if tactics:
            parts.append("Tactiques: " + ", ".join(tactics))
        if obj.get("x_mitre_platforms"):
            parts.append("Plateformes: " + ", ".join(obj["x_mitre_platforms"]))
        parts.append(_strip_citations(obj.get("description", "")))
        if obj.get("x_mitre_detection"):
            parts.append("Détection: " + _strip_citations(obj["x_mitre_detection"]))
        docs.append(Document(
            doc_id=ext_id,
            title=f"MITRE ATT&CK {ext_id} {obj.get('name', '')}",
            text="\n".join(parts),
            source_type="mitre_attack",
            url=ext.get("url", ""),
            published=obj.get("created", "")[:10],
            modified=obj.get("modified", "")[:10],
            extra={"stix_type": otype, "tactics": ",".join(tactics), "channel": "attack_feed"},
        ))
    return docs + _attack_v18_enrichment(bundle)


def _mitre_ref(obj: dict) -> dict:
    return next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})


def _attack_v18_enrichment(bundle: dict) -> list[Document]:
    """ATT&CK v18 (oct. 2025) a retiré le champ `x_mitre_detection` des techniques : la détection est
    désormais décrite par des objets « detection strategy » et « analytic », et les contre-mesures par des
    relations « mitigates ». Sans ce traitement, la base perd toute la connaissance de détection.
    On crée, pour chaque technique, un document « Détection » et un document « Atténuations »."""
    objs = {o.get("id"): o for o in bundle.get("objects", []) if not (o.get("revoked") or o.get("x_mitre_deprecated"))}
    detect, mitig = {}, {}
    for r in bundle.get("objects", []):
        if r.get("type") != "relationship" or r.get("revoked") or r.get("x_mitre_deprecated"):
            continue
        src, tgt = objs.get(r.get("source_ref")), objs.get(r.get("target_ref"))
        if not src or not tgt or tgt.get("type") != "attack-pattern":
            continue
        if r["relationship_type"] == "detects" and src["type"] == "x-mitre-detection-strategy":
            detect.setdefault(tgt["id"], []).append(src)
        elif r["relationship_type"] == "mitigates" and src["type"] == "course-of-action":
            mitig.setdefault(tgt["id"], []).append((src, _strip_citations(r.get("description", ""))))

    docs = []
    for tid in set(detect) | set(mitig):
        tech = objs[tid]
        ref = _mitre_ref(tech)
        ext_id, name = ref.get("external_id", tid), tech.get("name", "")
        base = dict(source_type="mitre_attack", url=ref.get("url", ""), published=tech.get("created", "")[:10],
                    modified=tech.get("modified", "")[:10])
        if tid in detect:
            lines = [f"{ext_id} - {name} : stratégies de détection MITRE ATT&CK"]
            for ds in detect[tid]:
                lines.append(f"{_mitre_ref(ds).get('external_id', '')} {ds.get('name', '')}")
                for aref in ds.get("x_mitre_analytic_refs", []):
                    an = objs.get(aref)
                    if not an:
                        continue
                    sources = ", ".join(f"{l.get('name')} ({l.get('channel')})" for l in an.get("x_mitre_log_source_references", []))
                    lines.append(f"- [{', '.join(an.get('x_mitre_platforms', []))}] {_strip_citations(an.get('description', ''))}"
                                 + (f" Sources de journaux : {sources}." if sources else ""))
            docs.append(Document(doc_id=f"{ext_id}-DET", title=f"MITRE ATT&CK {ext_id} {name} — Détection",
                                 text="\n".join(lines), extra={"stix_type": "detection", "channel": "attack_feed"}, **base))
        if tid in mitig:
            lines = [f"{ext_id} - {name} : atténuations MITRE ATT&CK"]
            for coa, how in mitig[tid]:
                lines.append(f"- {_mitre_ref(coa).get('external_id', '')} {coa.get('name', '')} : {how}")
            docs.append(Document(doc_id=f"{ext_id}-MIT", title=f"MITRE ATT&CK {ext_id} {name} — Atténuations",
                                 text="\n".join(lines), extra={"stix_type": "mitigation", "channel": "attack_feed"}, **base))
    return docs


def _strip_citations(text: str) -> str:
    return re.sub(r"\(Citation:[^)]*\)", "", text or "").strip()


# ---------------------------------------------------------------- NVD CVE
def load_nvd_cves(path: str | Path) -> list[Document]:
    """Charge une réponse de l'API NVD 2.0 (clé 'vulnerabilities') ou une liste de CVE simplifiées."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("vulnerabilities", data) if isinstance(data, dict) else data
    docs: list[Document] = []
    for item in items:
        cve = item.get("cve", item)
        cve_id = cve["id"]
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), cve.get("description", ""))
        score, severity, vector = _cvss(cve)
        cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])})
        refs = [r["url"] for r in cve.get("references", [])][:5]
        text = (
            f"{cve_id}\nDescription: {desc}\n"
            f"CVSS: {score} ({severity}) {vector}\n"
            f"CWE: {', '.join(cwes) or 'N/A'}\n"
            f"Statut: {cve.get('vulnStatus', 'N/A')}\n"
            f"Références: {' ; '.join(refs)}"
        )
        docs.append(Document(
            doc_id=cve_id,
            title=cve_id,
            text=text,
            source_type="nvd",
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            published=cve.get("published", "")[:10],
            modified=cve.get("lastModified", "")[:10],
            extra={"cvss": score if score is not None else -1.0, "severity": severity, "channel": "nvd_feed"},
        ))
    return docs


def _cvss(cve: dict):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        if metrics.get(key):
            d = metrics[key][0]["cvssData"]
            return d.get("baseScore"), d.get("baseSeverity", metrics[key][0].get("baseSeverity", "")), d.get("vectorString", "")
    return cve.get("cvss"), cve.get("severity", ""), ""


# ---------------------------------------------------------------- Procédures / documents libres
_FRONT = re.compile(r"^---\n(.*?)\n---\n", re.S)


def load_markdown_dir(folder: str | Path, default_source: str = "internal_procedure") -> list[Document]:
    """Charge des fichiers .md/.txt. Un en-tête YAML optionnel fixe source_type, url, published..."""
    docs = []
    for p in sorted(Path(folder).glob("**/*")):
        if p.suffix.lower() not in {".md", ".txt"} or p.name.lower() == "readme.md":
            continue
        raw = p.read_text(encoding="utf-8")
        meta: dict = {}
        m = _FRONT.match(raw)
        if m:
            import yaml
            meta = yaml.safe_load(m.group(1)) or {}
            raw = raw[m.end():]
        docs.append(Document(
            doc_id=meta.get("id", p.stem),
            title=meta.get("title", p.stem.replace("_", " ")),
            text=raw.strip(),
            source_type=meta.get("source_type", default_source),
            url=meta.get("url", f"file://{p.name}"),
            published=str(meta.get("published", "")),
            modified=str(meta.get("modified", meta.get("published", ""))),
            extra={"channel": "procedure_repo"},   # dépôt de procédures internes (signature vérifiée ensuite)
        ))
    return docs


def load_json_documents(path: str | Path, channel: str | None = None) -> list[Document]:
    """Liste JSON de {doc_id,title,text,source_type,url,published}.
    `channel` = canal d'ingestion (ex. "kev_feed" pour le catalogue CISA téléchargé par le script officiel).
    Sans canal explicite, le document est considéré comme un import web ("web_import") : son source_type
    est seulement DÉCLARÉ par le document, il ne prouve rien (voir provenance.py)."""
    fields = Document.__dataclass_fields__
    docs = []
    for d in json.loads(Path(path).read_text(encoding="utf-8")):
        known = {k: v for k, v in d.items() if k in fields}
        known["extra"] = {**d.get("extra", {}), **{k: v for k, v in d.items() if k not in fields}}
        known["extra"]["channel"] = channel or known["extra"].get("channel", "web_import")
        docs.append(Document(**known))
    return docs


def load_all(paths: Iterable[str | Path]) -> list[Document]:
    docs: list[Document] = []
    for p in map(Path, paths):
        if p.is_dir():
            docs += load_markdown_dir(p)
        elif "attack" in p.name.lower():
            docs += load_attack_stix(p)
        elif "cve" in p.name.lower() or "nvd" in p.name.lower():
            docs += load_nvd_cves(p)
        else:
            docs += load_json_documents(p)
    return docs
