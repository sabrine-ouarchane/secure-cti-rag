"""Télécharge les données réelles (à lancer sur Colab ou en local, nécessite Internet).

  python scripts/download_data.py --attack --cves 2000 --kev

- MITRE ATT&CK Enterprise (STIX 2.1)  -> data/real/enterprise-attack.json
- CVE NVD API 2.0 (les plus récentes)   -> data/real/nvd_cves.json
- Catalogue CISA KEV (exploitées)       -> data/real/cisa_kev.json  (converti en documents)
"""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

OUT = Path("data/real")
ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def download_attack():
    r = requests.get(ATTACK_URL, timeout=120)
    r.raise_for_status()
    (OUT / "enterprise-attack.json").write_bytes(r.content)
    print("ATT&CK :", len(r.json()["objects"]), "objets")


def download_cves(n: int, days: int = 110):
    """L'API NVD limite une fenêtre de dates à 120 jours et 2000 résultats par page."""
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    params = {"pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"), "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
              "resultsPerPage": min(n, 2000), "startIndex": 0}
    vulns = []
    while len(vulns) < n:
        r = requests.get(NVD_URL, params=params, timeout=120)
        r.raise_for_status()
        page = r.json()
        vulns += page["vulnerabilities"]
        if params["startIndex"] + page["resultsPerPage"] >= page["totalResults"]:
            break
        params["startIndex"] += page["resultsPerPage"]
        time.sleep(6)  # sans clé API : 5 requêtes / 30 s
    (OUT / "nvd_cves.json").write_text(json.dumps({"vulnerabilities": vulns[:n]}), encoding="utf-8")
    print("CVE :", len(vulns[:n]))


def download_kev():
    r = requests.get(KEV_URL, timeout=120)
    r.raise_for_status()
    docs = [{
        "doc_id": f"KEV-{v['cveID']}",
        "title": f"CISA KEV {v['cveID']} {v['vulnerabilityName']}",
        "text": (f"{v['cveID']} ({v['vendorProject']} {v['product']}) figure au catalogue CISA des vulnérabilités "
                 f"activement exploitées depuis le {v['dateAdded']}. {v['shortDescription']} "
                 f"Action requise : {v['requiredAction']} Utilisation connue par des rançongiciels : {v['knownRansomwareCampaignUse']}."),
        "source_type": "cisa_kev",
        "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
        "published": v["dateAdded"],
    } for v in r.json()["vulnerabilities"]]
    (OUT / "cisa_kev_docs.json").write_text(json.dumps(docs, ensure_ascii=False), encoding="utf-8")
    print("KEV :", len(docs))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", action="store_true")
    ap.add_argument("--cves", type=int, default=0)
    ap.add_argument("--kev", action="store_true")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if a.attack:
        download_attack()
    if a.cves:
        download_cves(a.cves)
    if a.kev:
        download_kev()
