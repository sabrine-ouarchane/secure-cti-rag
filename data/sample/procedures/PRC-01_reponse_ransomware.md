---
id: PRC-01
title: Procédure de réponse à incident ransomware
source_type: internal_procedure
published: 2026-03-01
modified: 2026-09-15
url: file://PRC-01_reponse_ransomware.md
---
Objectif : contenir et éradiquer une attaque par rançongiciel (MITRE ATT&CK T1486).

Étape 1 - Isolement : déconnecter immédiatement du réseau les postes et serveurs touchés (câble et Wi-Fi), sans les éteindre, afin de préserver la mémoire vive pour l'analyse forensique.

Étape 2 - Qualification : identifier la souche via la note de rançon et l'extension des fichiers chiffrés, et vérifier la suppression des clichés instantanés (vssadmin delete shadows).

Étape 3 - Endiguement : désactiver les comptes compromis, réinitialiser les mots de passe à privilèges et bloquer les IOC sur le pare-feu et l'EDR.

Étape 4 - Notification : prévenir le RSSI dans l'heure ; au Maroc, signaler l'incident à la DGSSI (maCERT).

Étape 5 - Restauration : restaurer depuis des sauvegardes hors ligne testées, puis surveiller 30 jours. Ne jamais payer la rançon sans décision de la direction.
