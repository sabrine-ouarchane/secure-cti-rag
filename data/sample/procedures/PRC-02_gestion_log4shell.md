---
id: PRC-02
title: Procédure de remédiation Log4Shell (version 2026)
source_type: internal_procedure
published: 2026-01-10
modified: 2026-08-20
url: file://PRC-02_gestion_log4shell.md
---
Périmètre : CVE-2021-44228 et vulnérabilités associées (CVE-2021-45046, CVE-2021-45105).

1. Inventorier toutes les applications Java embarquant log4j-core (SBOM, scan des fichiers JAR, y compris les JAR imbriqués).

2. Mettre à jour log4j-core vers la version 2.17.1 ou supérieure (2.12.4 pour Java 7, 2.3.2 pour Java 6). La seule option formatMsgNoLookups=true n'est PAS une mitigation suffisante : elle a été contournée (CVE-2021-45046).

3. En attendant le correctif, supprimer la classe JndiLookup du classpath : zip -q -d log4j-core-*.jar org/apache/logging/log4j/core/lookup/JndiLookup.class

4. Détection : rechercher les chaînes ${jndi: (et leurs variantes obfusquées) dans les journaux web et les en-têtes HTTP, et bloquer les connexions LDAP/RMI sortantes.
