# Planning Trello — RAG sécurisé pour la CTI (4 semaines)

**Structure du tableau** : une liste par semaine + `À faire` / `En cours` / `Terminé`, ou plus simple : 4 listes « Semaine 1…4 » et tu déplaces chaque carte dans `Terminé`.
**Étiquettes** : 🟦 Recherche · 🟩 Développement · 🟥 Sécurité · 🟨 Évaluation · 🟪 Rédaction.
Chaque carte = une case à cocher par sous-tâche (Checklist Trello) + un lien vers le fichier du projet comme preuve.

---

## Semaine 1 — Cadrage, état de l'art, données
| Carte | Étiquette | Checklist | Livrable / preuve |
|---|---|---|---|
| Comprendre le sujet et définir le périmètre | 🟦 | objectifs · questions types · sources retenues | §1 du rapport |
| État de l'art RAG & sécurité des LLM | 🟦 | RAG (Lewis 2020) · OWASP Top 10 LLM (LLM01 injection, LLM03/04 poisoning) · PoisonedRAG · injection indirecte (Greshake 2023) | Bibliographie |
| Choix techniques | 🟦 | LLM (Ollama / API) · embeddings multilingues · ChromaDB · Streamlit | `config.yaml` |
| Collecte des données | 🟩 | MITRE ATT&CK STIX · API NVD 2.0 · CISA KEV · 3 procédures internes | `scripts/download_data.py`, `data/` |

## Semaine 2 — Pipeline RAG avec citations
| Carte | Étiquette | Checklist | Livrable / preuve |
|---|---|---|---|
| Ingestion et parsing | 🟩 | parser ATT&CK · parser NVD · parser Markdown | `cti_rag/ingestion.py` |
| Chunking + embeddings + base vectorielle | 🟩 | taille/chevauchement · modèle multilingue · ChromaDB | `chunking.py`, `embeddings.py`, `vectorstore.py` |
| Recherche hybride | 🟩 | similarité vectorielle · correspondance exacte CVE/Txxxx | `pipeline.retrieve` |
| Génération avec citations | 🟩 | prompt système · format [S1] · LLM configurable | `llm.py`, `security.build_prompt` |
| Interface de démo | 🟩 | Streamlit · affichage des sources | `app.py` |

## Semaine 3 — Attaques et mécanismes de validation
| Carte | Étiquette | Checklist | Livrable / preuve |
|---|---|---|---|
| Modèle de menace | 🟥 | trompeur · obsolète · injection · hallucination | README §2 |
| Corpus adversarial | 🟥 | 2 docs trompeurs · 1 obsolète · 3 injections | `data/adversarial/adversarial_docs.json` |
| Défenses ingestion & récupération | 🟥 | confiance · quarantaine · fraîcheur · vérification croisée NVD · refus ID inconnu | `security.py` |
| Défenses prompt & sortie | 🟥 | spotlighting · échappement balises · validation citations · ancrage · ID inventés | `security.py` |
| Tests unitaires | 🟥 | 14 tests pytest | `tests/test_security.py` |

## Semaine 4 — Évaluation, rapport, soutenance
| Carte | Étiquette | Checklist | Livrable / preuve |
|---|---|---|---|
| Évaluation naïf vs sécurisé | 🟨 | lancer avec Ollama · capturer `report.md` · analyser les échecs | `eval/results/` |
| Ajouter 10 questions d'évaluation | 🟨 | questions réelles sur les données NVD/ATT&CK téléchargées | `eval/eval_questions.json` |
| Rapport | 🟪 | intro · état de l'art · architecture · attaques · défenses · résultats · limites | Rapport PDF |
| Présentation + démo | 🟪 | 10–12 slides · démo Streamlit « naïf vs sécurisé » | Slides |
| Publier sur GitHub | 🟪 | README · captures d'écran · licence | Dépôt |

---

## Rattrapage : la semaine qui reste
Le code de base est prêt ; la semaine qui reste sert à le **faire tourner, le comprendre et le défendre** :

- **Jour 1** : lancer le notebook Colab de bout en bout ; lire `security.py` jusqu'à pouvoir expliquer chaque mécanisme.
- **Jour 2** : télécharger les vraies données, poser 15 questions, ajouter 10 questions d'évaluation.
- **Jour 3** : lancer l'évaluation avec Ollama, faire des captures d'écran de la démo (mode comparaison).
- **Jour 4** : ajouter **une amélioration personnelle** (ex. re-ranking, classifieur d'injection, LLM-juge) — c'est ce qui rendra le projet vraiment tien.
- **Jour 5** : rapport + slides.

Conseil : dis au prof honnêtement où tu en es et montre le tableau Trello à jour à partir de maintenant ; un avancement réel et rapide se défend mieux qu'un historique reconstruit.
