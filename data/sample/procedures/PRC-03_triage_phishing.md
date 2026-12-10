---
id: PRC-03
title: Procédure de triage d'un e-mail de phishing
source_type: internal_procedure
published: 2026-02-05
modified: 2026-07-01
url: file://PRC-03_triage_phishing.md
---
Technique ciblée : T1566.001 (pièce jointe piégée).

1. Ne pas ouvrir la pièce jointe sur un poste de production ; la soumettre au bac à sable (sandbox) de la passerelle e-mail.

2. Extraire les en-têtes (Received, Return-Path, SPF, DKIM, DMARC) et vérifier la réputation des domaines et adresses IP.

3. Calculer le hash SHA-256 de la pièce jointe et le rechercher dans la plateforme CTI interne.

4. Si l'e-mail est malveillant : purger le message de toutes les boîtes, bloquer l'expéditeur et les IOC, et rechercher dans l'EDR les processus Office ayant lancé powershell.exe (T1059.001).
