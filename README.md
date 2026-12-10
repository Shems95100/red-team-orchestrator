# Red Team Orchestrator

[![CI](https://github.com/Shems95100/red-team-orchestrator/actions/workflows/ci.yml/badge.svg)](https://github.com/Shems95100/red-team-orchestrator/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Orchestrateur de pentest automatisé en Python : reconnaissance Nmap, énumération
web/SMB/AD, matching CVE auprès du NVD, **raisonnement pondéré** (hypothèses,
chemins d'attaque, plan de vérification), exploitation contrôlée et rapport
technique **et** exécutif — avec un plan de remédiation Blue Team priorisé.

> **Ce qui distingue l'outil** : il ne « trouve » pas des vulnérabilités pour
> remplir un rapport. Chaque constat porte un niveau de confiance, chaque score
> est justifié par des métriques CVSS 3.1, et le bot explique *pourquoi* il a
> décidé de tester une piste plutôt qu'une autre.

---

## Sommaire

- [Pourquoi cet outil](#pourquoi-cet-outil)
- [Architecture](#architecture)
- [Modules](#modules)
- [Installation (3 commandes)](#installation-3-commandes)
- [Lab de démonstration](#lab-de-démonstration)
- [Utilisation](#utilisation)
- [Le rapport](#le-rapport)
- [Configuration](#configuration)
- [Qualité & tests](#qualité--tests)
- [Limites connues](#limites-connues)
- [Modèle de confiance](#modèle-de-confiance)
- [Usage éthique et légal](#usage-éthique-et-légal)
- [Roadmap](#roadmap)

---

## Pourquoi cet outil

Un scanner classique produit une liste. Un pentester produit un **raisonnement**.
Ce projet automatise le second autant que possible :

| Problème classique | Réponse implémentée |
|---|---|
| Faux positifs présentés comme des faits | `confidence` obligatoire : `confirmed`, `firm`, `tentative`, `scanner`. Un match NVD n'est jamais « confirmé ». |
| Score de risque décoratif | CVSS 3.1 recalculé localement (`core/cvss.py`) + score par cible pondéré par l'exposition (`core/scoring.py`). |
| « Exploit réussi » sans preuve | `--require-evidence` **activé par défaut** (CLI et GUI) + `exploit_evidence_state()` : sans preuve, le PoC n'est pas autorisé. `--no-require-evidence` pour déroger explicitement. |
| Rapport illisible pour un décideur | Résumé exécutif non technique + tableau de risque en page 1. |
| Aucune aide à la correction | Plan P1→P4 avec SLA, référentiels CIS / ANSSI et procédure de vérification. |
| Scope « à peu près » respecté | Scope gate fail-closed : hôte **et** port **et** protocole, DNS vérifié, redirections contrôlées. |
| Une cible hostile qui réécrit le rapport | Bannière et titres venant de la cible aplatis sur une ligne (`one_line`), métacaractères Markdown neutralisés (`md_text`) : une réponse `nginx\n\n## 5. CONCLUSION` ne crée plus de fausse section. |

---

## Architecture

```mermaid
flowchart TD
    CLI[main.py<br/>CLI] --> CFG[core/config.py<br/>YAML + env RTO_*]
    CLI --> SCOPE[core/scope.py<br/>scope gate fail-closed]
    CLI --> ENGINE[core/engine.py<br/>orchestrateur de phases]

    subgraph Phases
        R[recon<br/>Nmap · OSINT]
        E[enum<br/>HTTP · WebProbe · SMB · AD · WinRM]
        V[vuln<br/>AiPlanner · NVD · Investigation · Adaptive]
        X[exploit<br/>creds par défaut · injections<br/>SSH · Web]
        P[post<br/>constats non destructifs]
        REP[report<br/>MD · JSON · HTML · PDF]
    end

    ENGINE --> R --> E --> V --> X --> P --> REP

    V --> BRAIN[core/reasoning.py<br/>hypothèses bayésiennes<br/>chemins d'attaque<br/>plan de vérification]
    V --> LOOP[core/adaptive.py<br/>plan exécuté en<br/>lecture seule<br/>probabilités révisées]
    LOOP --> BRAIN
    X --> SESS[core/session.py<br/>session réutilisable<br/>après authentification]
    SESS --> E
    REP --> DEDUP[core/dedup.py<br/>fusion par cause racine]
    REP --> SCORE[core/scoring.py<br/>risque par cible]
    REP --> REM[core/remediation.py<br/>P1-P4 · CIS/ANSSI]
    REP --> DET[core/detection.py<br/>règles Sigma<br/>ATT&CK · D3FEND]
    REP --> CAL[core/calibration.py<br/>fiabilité des<br/>probabilités annoncées]
    REP --> RED[core/redact.py<br/>masquage des secrets]
    E --> NET[core/net.py<br/>client HTTP durci<br/>timeouts · retries · périmètre]
    V --> NET
```

Le `Context` (`core/context.py`) est l'état partagé : chaque phase l'enrichit, et
les décisions des phases suivantes dépendent de ce qui a réellement été observé.
Un module ne peut donc pas « supposer » : il lit ce que la phase précédente a
réellement obtenu (bannière, réponse HTTP, session authentifiée).

---

## Modules

Chaque module est une brique indépendante (`modules/`) enregistrée dans `main.py`.
La colonne « preuve » indique ce qui doit exister pour qu'un constat soit écrit
dans le rapport : sans elle, le module ne produit rien plutôt que de deviner.

| Phase | Module | Rôle | Preuve exigée |
|---|---|---|---|
| recon | `NmapRecon` | Ports, services, versions ; distingue un service **sondé** d'une simple hypothèse de table de ports | Sortie XML nmap |
| recon | `ScannerImport` | Réinjecte un export **Nessus v2** ou **OpenVAS/GVM** (format détecté à la racine) : hôtes, services, constats, CVSS et CVE | Fichier fourni, périmètre appliqué au fichier |
| recon | `OsintRecon` | OSINT passif (dorks, secrets exposés) sans trafic vers la cible | Source publique citée |
| enum | `HttpEnum` | Pages, technologies, en-têtes de sécurité | Réponse HTTP capturée |
| enum | `WebProbe` | Preuves web réelles, captures conservées sur disque | Corps + en-têtes |
| enum | `SmbEnum` | Négociation SMB réelle (SMB1/SMB2) sur tout port, puis énumération des partages par `smbclient` (natif ou conteneurisé) | Trame acceptée ou listing `-N` réel |
| enum | `AdEnum`, `WinRmEnum`, `IdentityEnum` | AD/LDAP/Kerberos, WinRM/RDP, surfaces d'identité | Réponse du service |
| vuln | `AiPlanner` | Hypothèses, chemins d'attaque et plan de vérification déduits de l'observé | Rien d'inventé : tout part d'un fait |
| vuln | `CveLookup` | Matching CVE réel via l'API NVD (clé en variable d'environnement) | Produit + version observés |
| vuln | `InvestigationModule` | Confirme ou **réfute** un finding (anti-faux-positif) | Nouvelle requête dédiée |
| vuln | `AdaptiveLoop` | Exécute le plan de vérification (probes en lecture seule) et révise les probabilités | Requêtes `GET` ciblées, bornées par `adaptive_budget` |
| exploit | `DefaultCredsHTTP` | Identifiants par défaut, puis session réutilisable pour tester derrière le login | Authentification réussie |
| exploit | `WebInjection` | SQLi (erreur, UNION, booléenne à l'aveugle) et XSS réfléchie | Marqueur extrait ou différentiel stable |
| exploit | `CommandInjection` | RCE prouvée par `echo <marqueur>` + rebond temporel, avec contrôle négatif | Marqueur unique ou délai |
| exploit | `ExploitSSH` | Vérifie réellement l'accès SSH (plus de critique attribué à une simple bannière) | Authentification ou bannière seule |
| exploit | `ExploitWeb` | Empreinte des surfaces web connues | Réponse HTTP |
| post | `PostExploit` | Constats non destructifs, uniquement si la politique d'exploit l'autorise | Politique d'exploit |
| report | `ReportModule` | Déduplication, scoring, remédiation, 4 formats | — |

Règles appliquées par tous les modules d'exploitation :

1. **Contrôle positif d'abord** — on prouve que l'entrée légitime fonctionne avant
   d'envoyer la charge, sinon un échec ne distingue pas « non vulnérable » de
   « requête mal formée ».
2. **Contrôle négatif ensuite** — une valeur inoffensive doit échouer ; si elle
   réussit aussi, le test ne mesure rien.
3. **Anti-réflexion** — un marqueur simplement renvoyé dans la page n'est pas une
   exécution : `CommandInjection` rejette les réponses qui contiennent la charge
   elle-même.
4. **Budget borné** — pages, points d'injection, requêtes et délais sont plafonnés
   par module et par profil de furtivité.

---

## Installation (3 commandes)

```bash
git clone https://github.com/Shems95100/red-team-orchestrator.git && cd red-team-orchestrator
python -m pip install -r requirements.txt
python main.py --help
```

Prérequis : Python 3.11+, et `nmap` dans le `PATH` pour la phase de reconnaissance.
Optionnel : une clé API NVD gratuite pour accélérer le matching CVE.

---

## Lab de démonstration

Le dépôt fournit un `docker-compose.yml` avec des cibles **volontairement
vulnérables**, publiées **uniquement sur `127.0.0.1`** :

```bash
docker compose up -d
python main.py --scope scope.lab.yaml --targets 127.0.0.1 --mode audit
```

| Service | URL locale | Intérêt |
|---|---|---|
| DVWA | <http://127.0.0.1:8080> | Injections, XSS, upload, faiblesses de session |
| OWASP Juice Shop | <http://127.0.0.1:3000> | Application moderne (API, JWT, logique métier) |
| Metasploitable *(profil optionnel)* | 2121 FTP · 2222 SSH · 8022 HTTP · 3307 MySQL · 5433 PostgreSQL · 8181 Tomcat · 4445/4139 SMB | SSH, FTP, SMB, bases de données, Tomcat |

SMB est publié sur **4445** et **4139** côté hôte : sous Windows, `445` et `139`
sont déjà occupés par le système. C'est justement le cas que le module `SmbEnum`
gère par **négociation de protocole** plutôt que par numéro de port : il envoie
une vraie trame `NEGOTIATE` SMB1 et reconnaît le serveur à sa réponse.

Une fois SMB confirmé, le module énumère les partages avec `smbclient -L -N`
(session anonyme). Ce binaire n'existe pas sous Windows : s'il est absent mais
que Docker est présent, le client est exécuté dans une image dédiée et joint le
port publié via `host.docker.internal`. Face à Samba 3.0.x, qui ne parle que
SMB1, un second essai force `NT1` — mais **seulement** si l'échec est un échec
de négociation, jamais après un refus d'authentification.

Le module lance aussi les scripts nmap `smb-os-discovery`, `smb-enum-shares`,
`smb-enum-users` et `smb-security-mode`. Ces scripts sont des « hostrule » : ils
résolvent eux-mêmes leur port et ne regardent, sans indication, que 445 et 139 —
sur un port haut, ils ne s'exécutent pas et nmap ne signale aucune erreur. Le
module passe donc `--script-args=smbport=<port>` (une passe par port, l'argument
étant global au scan). Le XML est lu sans son `<!DOCTYPE>`, et les droits
anonymes par partage en sont extraits : une écriture anonyme (`tmp` en
`READ/WRITE`) est un constat `high`, une simple lecture un `medium`.

À travers le port publié par Docker Desktop, `smb-enum-shares` fonctionne
(5 partages, `tmp` en `READ/WRITE`) mais `smb-enum-users` ne rend aucun compte :
le proxy de port rompt l'énumération SAMR. Le module journalise cet échec au lieu
d'en faire un constat. Mesures, interprétation et contournements :
[Limites connues](#limites-connues).

Le healthcheck de DVWA utilise PHP et non `curl` : l'image `vulnerables/web-dvwa`
ne contient ni `curl` ni `wget`, si bien qu'un healthcheck `curl` échouait
systématiquement (« not found ») et affichait le conteneur `unhealthy` alors que
l'application répondait `200`.

```bash
docker compose --profile metasploitable up -d
python main.py --scope scope.lab.yaml --targets 127.0.0.1 --mode validate \
               --allow-exploit --report-dir out
```

`scope.lab.yaml` n'autorise que la boucle locale et les ports publiés : le lab
n'est jamais joignable depuis le réseau local ou Internet.

---

## Utilisation

```bash
# 1) Audit prudent (aucun exploit) sur un périmètre déclaré
python main.py --scope scope.yaml --targets 10.10.10.0/24 --mode audit

# 2) Validation : PoC autorisés uniquement sur des constats prouvés
export RTO_NVD_API_KEY="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
python main.py --scope scope.yaml --targets 10.10.10.10 \
  --mode validate --require-evidence --exploit-min-severity medium

# 3) Exploitation contrôlée en lab (jamais sur une cible de production)
python main.py --scope scope.lab.yaml --targets 127.0.0.1 \
  --mode exploit --allow-exploit --require-evidence

# 4) Mission complète automatisée + rapport HTML/PDF
python main.py --auto --scope scope.lab.yaml --targets 127.0.0.1 --report reports/mission.md

# 5) Repartir d'un scan existant, sans rescanner (Nessus ou OpenVAS :
#    le format est détecté à la racine du fichier)
python main.py --scope scope.yaml --import-scan audit.nessus --mode audit
python main.py --scope scope.yaml --import-scan export-gvm.xml --mode audit
```

Sorties générées à côté du rapport : `.md`, `.json`, `.html`, `.pdf`, plus les
preuves HTTP capturées dans `reports/evidence/`.

### Options utiles

| Option | Effet |
|---|---|
| `--config rto.yaml` | Charge une configuration explicite (sinon `rto.yaml` à la racine s'il existe). |
| `--stealth ghost\|quiet\|normal` | Profil de discrétion (pacing + jitter). |
| `--mode audit\|validate\|exploit` | Niveau d'agressivité ; `audit` par défaut. |
| `--require-evidence` | Refuse d'exploiter un constat sans preuve. **Activé par défaut** ; `--no-require-evidence` pour le désactiver (déconseillé). |
| `--exploit-min-severity` | Seuil de gravité minimal avant PoC. |
| `--dry-run` | Vérifie les préconditions sans lancer les PoC. |
| `--report-dir` | Dossier des rapports (défaut `reports/`) et des preuves. |
| `--report chemin.md` | Nom et dossier explicites du rapport ; les formats JSON/HTML/PDF et le fichier Sigma `-detection.yml` suivent. |
| `--import-scan` | Repartir d'un export scanner (Nessus v2 ou OpenVAS) au lieu de rescanner. |
| `RTO_MAX_PARALLEL_HOSTS` | Hôtes scannés simultanément (défaut 4, `1` = séquentiel). |

### Repartir d'un scan existant (`--import-scan`)

Sur un vrai terrain, le scan est souvent déjà fait. Ce mode reprend un export de
scanner et réinjecte ses **hôtes**, ses **services** et ses **constats** dans la
même chaîne : raisonnement, scoring, remédiation, rapport en quatre formats. Le
format est détecté sans option : la racine du document suffit
(`NessusClientData_v2` pour Nessus, `get_reports_response` pour OpenVAS/GVM).

```bash
python main.py --scope scope.yaml --import-scan audit.nessus --mode audit
python main.py --scope scope.yaml --import-scan export-gvm.xml --mode audit
```

`--import-nessus` reste accepté comme alias. Aucune cible en argument n'est
nécessaire : les hôtes viennent du fichier. Et `nmap` n'est **pas** relancé — le
module d'import passe en premier, si bien que la reconstruction de la cartographie
devient sans objet (`nmap-recon` est marqué « sans objet » dans le journal). C'est
un gain de temps réel sur un périmètre déjà cartographié.

Les deux formats ne se lisent pas de la même façon, et le connecteur suit le
format plutôt que de le normaliser à l'aveugle :

| Donnée | Nessus v2 | OpenVAS / GVM |
|---|---|---|
| Sévérité | `severity` numérique du `ReportItem` (0–4) | bande CVSS calculée sur le score du résultat, sinon `threat` (`Low`/`Medium`/`High`…) |
| Score CVSS | `cvss3_base_score` | `severity` du résultat (0–10), sinon `nvt/cvss_base` |
| Port | attribut `port` | texte `443/tcp` du nœud `<port>` |
| Identité du constat | `pluginID` + `pluginName` | `oid` du `nvt` + `name` |
| Références | `cve` / `xref` | `<refs><ref type="cve">` |
| Remédiation | `solution` du plugin | `solution` du `nvt` |

Ce qui est **mesuré** sur un export GVM réel importé de bout en bout : format
reconnu `openvas`, 1 hôte, 3 constats, mention « 3 score(s) CVSS repris du
scanner », score de mission **34 (FAIBLE)**, et `nmap-recon` bien passé en « sans
objet ».

Cet essai a aussi montré pourquoi la provenance est affichée : le fichier annonçait
`443/tcp`, `8443/tcp` et `445/tcp`, alors que `netstat -ano` n'en voyait qu'**un
seul** en écoute (`445`, PID 4). Un rapport qui aurait titré « 3 services
joignables » aurait donc énoncé deux faits faux. Il écrit désormais « 3 service(s)
issu(s) d'un import scanner, non recontacté(s) », et chaque ligne de la surface
d'attaque porte la mention correspondante.

Quatre garanties sont conservées, parce qu'importer un fichier ne doit pas
contourner les règles du bot :

| Règle | Comportement |
|---|---|
| **Périmètre** | Un hôte du fichier hors périmètre est ignoré, et l'ignorance est déclarée dans le rapport. |
| **Ports autorisés** | Un constat sur un port non autorisé est écarté et déclaré. |
| **Preuve** | Un constat importé reste `confidence: scanner` : le fichier affirme, le bot n'a pas vérifié. Il ne devient jamais « confirmé » par simple import. |
| **Bruit** | Les plugins de sévérité 0 (informations de scan) sont comptés, pas rapportés. |

Chaque constat cite sa provenance — fichier, `pluginID`, port, extrait de
`plugin_output` — et reprend le `cvss3_base_score` du scanner comme une **mesure**,
pas comme une estimation. La solution proposée par le plugin sert de remédiation
quand elle existe. Les doublons sont regroupés par cause racine : le même plugin
sur deux ports reste **une** faiblesse.

Limites assumées : seuls **Nessus v2** et **OpenVAS/GVM** sont pris en charge.
Un export d'un autre scanner est refusé avec un message explicite plutôt que
mal interprété (`ValueError` nommant les racines acceptées). Un constat importé
reste `confidence: scanner` : le fichier affirme, le bot n'a pas vérifié.

### Parallélisme borné du scan

La reconnaissance scanne plusieurs hôtes **en parallèle**, dans une limite
configurable (`RTO_MAX_PARALLEL_HOSTS`, défaut 4) :

```bash
RTO_MAX_PARALLEL_HOSTS=2 python main.py --scope scope.yaml --targets 10.0.0.1 10.0.0.2 10.0.0.3
```

Trois choix expliquent la forme du code :

| Décision | Raison |
|---|---|
| Collecte **pure**, application **mono-thread** | Le contexte (listes, journal) n'est pas conçu pour l'écriture concurrente : les nmap tournent en parallèle, mais un seul fil le remplit. |
| Résultats appliqués dans l'**ordre des hôtes** | Deux missions identiques produisent le même rapport, quel que soit l'ordre d'arrivée des scans. |
| Profil `ghost` toujours **séquentiel** | Paralléliser multiplierait la visibilité de la mission, ce qui contredirait la raison d'être du profil. |

Un hôte en échec (timeout, nmap qui plante, XML illisible) est isolé : il coûte
un hôte, pas la mission, et son échec reste journalisé. Mesuré par les tests :
quatre hôtes à 0,12 s s'écoulent en ~0,12 s au lieu de ~0,48 s.

---

## Le rapport

Le rapport s'ouvre sur le **score de risque par cible**, puis un **résumé
exécutif**, puis les constats triés par gravité, les chemins d'attaque déduits,
le raisonnement du bot et le plan de remédiation. Il se termine par les **règles
de détection** : ce qu'un SOC devrait voir si l'attaque recommençait.

Les quatre formats (Markdown, JSON, HTML, PDF) partagent les mêmes fonctions de
présentation : un chiffre ne peut pas diverger d'un format à l'autre. Le PDF ne
reconstruit rien à partir du Markdown, il est rendu depuis les mêmes vues — et un
test relit le PDF produit (`pypdf`) pour vérifier qu'aucune section ne manque,
car c'est le document remis au client.

Le raisonneur ne se contente pas de **proposer** un plan : `core/adaptive.py`
l'exécute. Les vérifications dont une probe en lecture seule existe sont jouées,
leur verdict devient une preuve signée, puis le moteur re-raisonne et reclasse —
jusqu'à ce que plus rien ne bouge. La table de correspondance entre une
hypothèse et la probe qui peut la trancher est explicite : une vérification
d'en-têtes ne dit rien d'un listing de répertoire, et une preuve attribuée à la
mauvaise hypothèse est pire que pas de preuve. Ce que la boucle ne peut pas
tester est listé comme non vérifiable, et un service qui ne répond pas est
abandonné au lieu d'être martelé.

Les neuf probes livrées sont toutes en **lecture seule** : en-têtes de sécurité,
divulgation de version, attributs de cookie, surface d'administration, secrets
exposés, listing de répertoire, configuration TLS, accès FTP anonyme et Telnet
en clair. Les quatre dernières ont été validées contre de vrais serveurs locaux,
dans **les deux sens** : un serveur qui liste son répertoire est confirmé, un
serveur qui ne le liste pas écarte le constat ; un serveur limité à TLS 1.2+ est
déclaré conforme, un serveur qui accepte encore TLS 1.0 est signalé ; un serveur
FTP qui accepte `anonymous` est confirmé, un refus explicite `530` écarte
l'hypothèse ; un port qui négocie Telnet est confirmé, une bannière SSH sur le
port 23 est démentie. Le cas « le refus vient de ma bibliothèque TLS, pas de la
cible » est traité à part : il produit « non testé », jamais « conforme ».

Les probes FTP et Telnet ne devinent aucun secret : le seul compte essayé est
`anonymous`, la seule action sur Telnet est une **écoute** de bannière, et rien
n'est téléchargé ni écrit. Deux pièges ont été mesurés, pas supposés. D'abord,
`FTP_TLS.login()` envoie `AUTH TLS` *avant* `USER` : sur un serveur FTP en
clair, ce `AUTH` reçoit un 500 et le refus était attribué à l'anonymat — donc un
faux démenti sur tous les serveurs FTP classiques. La conversation est donc
menée commande par commande. Ensuite, un serveur FTPS explicite refuse
l'authentification en clair pour raison de **transport**, pas d'anonymat : ce
cas, comme une négociation TLS impossible, rend « non testé ».

Chaque probe est en outre liée au **service exact** de l'hypothèse, pas au
premier service venu de l'hôte : sur une machine qui expose du HTTP en clair
sur 8081 et du TLS sur 8443, la preuve TLS est rapportée sur le 8443 et aucune
hypothèse TLS n'est créée pour le service en clair. Sans ce lien, la preuve
restait vraie mais son port était faux — donc irreproductible pour le lecteur.

Le rapport contient aussi une **calibration** : la probabilité annoncée avant
tout test est confrontée à ce que la mission a réellement conclu, bande par
bande. Un outil qui annonce 90 % et se confirme une fois sur deux doit le dire
noir sur blanc — et sous huit hypothèses tranchées, le module refuse de conclure
plutôt que d'afficher un chiffre flatteur.

À côté de ces quatre fichiers, chaque mission écrit un `-detection.yml` : des
règles **Sigma** prêtes à déposer dans un SIEM, une par famille de constat,
chacune avec sa technique ATT&CK, ses contre-mesures MITRE D3FEND, ses faux
positifs attendus et son **angle mort**. Le rapport les résume ; l'identifiant
de chaque règle est déterministe (UUID v5), donc un même constat redonne le même
identifiant d'un audit à l'autre et le versionnement côté SIEM reste lisible.

```markdown
## Score de risque par cible

**Score global de la mission : 72/100 — ÉLEVÉ.**

| Cible | Score | Niveau | Potentiel | Constats (crit./élevés) | CVSS max (est.) |
|---|---:|---|---:|---|---:|
| `10.10.10.10` | 72 | ÉLEVÉ | 88 | 4 (1/2) | 9.8 |

## Résumé exécutif

Cette mission a analysé 1 cible(s) et 5 service(s) joignable(s). Elle a produit
4 constat(s), dont 1 critique(s) et 2 de gravité élevée.
Le niveau de risque global est ÉLEVÉ (72/100). La cible la plus exposée est
10.10.10.10 avec 72/100 (ÉLEVÉ), 4 constat(s) dont 1 critique(s)…

### P1 — immédiat (sous 72 h)
| Action | Gravité | Cibles | Effort | Référentiels | Vérification |
|---|---|---|---|---|---|
| **Identifiants par défaut sur l'interface d'administration** | CRITIQUE | `10.10.10.10` | faible | CIS Control 5, ANSSI Hygiène 11 | Connexion refusée avec le couple de test |
```

> Extrait illustratif : les valeurs dépendent de la cible testée.

---

## Configuration

Ordre de précédence : **défauts → `rto.yaml` → variables `RTO_*` → options CLI**.

```yaml
# rto.yaml — aucun secret ici (le fichier est versionnable)
mode: audit
stealth: quiet
http_timeout: 10
http_retries: 1
report_dir: reports
max_plan_actions: 12
max_attack_paths: 8
nvd_max_results: 20
```

```bash
# Le secret ne vit que dans l'environnement
export RTO_NVD_API_KEY="..."
```

`Settings.redacted_dict()` permet de journaliser la configuration effective sans
jamais exposer la clé. La clé NVD n'est plus acceptée par défaut en argument de
ligne de commande (visible dans `ps` et l'historique du shell).

---

## Qualité & tests

```bash
python -m pytest -q                     # 773 tests, aucun accès réseau
python -m pytest --cov=core --cov-report=term-missing
python -m ruff check .
```

- **773 tests** passent en moins de 19 secondes ; Nmap, le NVD et `smbclient` sont simulés.
- **Couverture : 93 % sur `core/`, 89 % sur `core/` + `modules/`** (mesurée, non estimée) ;
  la CI échoue sous 80 %.
- **ruff** : zéro avertissement (configuration dans `pyproject.toml`).
- CI GitHub Actions : lint + tests sur Python 3.11, 3.12 et 3.13.

---

## Limites connues

Un outil de pentest qui cache ses angles morts produit de faux négatifs. Cette
section documente ce que celui-ci **ne peut pas** conclure sur le lab fourni.

### Le rapport déclare ses propres angles morts

Une collecte incomplète n'est pas une cible saine. Quand un module n'a pas pu
mener un test à son terme (outil absent, script muet, protocole rompu par un
proxy), il le **déclare** via `ctx.add_limitation()` plutôt que de rester silencieux.
Le rapport publie ces déclarations dans une section **« Limites de la collecte »**,
placée avant les chemins d'attaque, dans les quatre formats (Markdown, HTML, PDF)
et sous la clé `collection_limitations` en JSON.

La distinction est stricte : un refus d'accès (`NT_STATUS_ACCESS_DENIED`) prouve
un durcissement et ne déclenche **aucune** limite ; une absence de réponse ne
prouve rien et en déclenche une. Les limites d'un même hôte sont agrégées en une
seule ligne (les ports concernés y sont nommés), pour ne pas donner l'impression
d'un incident multiple.

Les situations suivantes sont déclarées aujourd'hui :

| Situation | Ce que le rapport dit |
|---|---|
| `nmap` absent | aucune découverte de ports ; les phases suivantes n'ont aucune surface |
| `smb-enum-users` muet ou en échec | la liste des comptes n'est pas obtenue (et non « aucun compte ») |
| NVD joignable mais clé refusée (403) | versions non confrontées aux CVE connues |
| NVD en échec répété (coupe-circuit) | matching interrompu, services restants non vérifiés |

Le pendant compte autant : une réponse explicite ne déclenche rien. Un `404` du
NVD (« aucune CVE pour ce produit ») est une information, pas un angle mort.

### `127.0.0.1:445` est le SMB de Windows, pas celui du lab

Le lab publie SMB sur des ports hauts (`4445` et `4139`) précisément parce que le
système hôte occupe déjà `445` et `139` (cf. `docker-compose.yml`). Sur une machine
Windows, une cible `127.0.0.1` désigne la machine elle-même : le port `445` y est
tenu par le serveur SMB du système, pas par Samba. Mesures relevées sur le poste :

| Observation | Valeur relevée |
|---|---|
| état du port (nmap 7.991) | `open` |
| identification du service | `name="microsoft-ds" method="table"` — aucune bannière, donc aucune version |
| scripts SMB avec `--script-args=smbport=445` | aucune sortie de script |
| propriétaire de l'écoute | PID **4** (`System`), relevé par `netstat -ano` puis `tasklist` |

Conséquence pratique : une mission sur `127.0.0.1` ne teste pas Metasploitable, et
l'absence de partages SMB sur ce port ne dit rien du lab. Le module ne devine donc
plus la cause : il déclare trois situations distinctes, selon ce que nmap a
réellement vu —

- **port vu `closed`** : la donnée amont est périmée (`déjà fermé depuis le scan
  importé`), ce qui désigne la source et non la cible ;
- **port ouvert, identifié par son seul numéro** (`method="table"`) : la nature de
  l'écoute n'est pas établie, et le rapport cite `netstat -ano` / `tasklist` pour
  que le lecteur tranche lui-même ;
- **service identifié** (ex. `Samba smbd 3.0.20`) : le service répond, donc l'échec
  est côté scripts nmap, et le rapport conseille `--script-trace`.

### Docker Desktop : le proxy de port publié bloque l'énumération de comptes SMB

Le lab publie SMB sur des ports hauts (`127.0.0.1:4445` → Samba `445`). Entre
l'hôte et le conteneur, Docker Desktop insère un proxy en espace utilisateur. Or
certaines transactions SMB/MSRPC le traversent mal.

Mesures réalisées à **arguments strictement identiques** — même cible Samba, même
numéro de port `4445`, même `--script-args=smbport=4445`, même nmap 7.991 :

| Chemin réseau | `smb-enum-users` | `smb-enum-shares` |
|---|---|---|
| conteneur → relais `socat 4445` → Samba `445` | comptes réels : `backup` (RID 1068), `bin` (1004), `bind` (1210), `daemon` (1002), `dhcp` (1202)… | 5 partages, `tmp` en `READ/WRITE` |
| hôte → `127.0.0.1:4445` (proxy Docker Desktop) | **aucune sortie de script** | **5 partages, `tmp` en `READ/WRITE`** |

Le numéro de port, le dialecte SMB1, le serveur et la commande sont donc hors de
cause : seul le **chemin** change. Le même Samba derrière un relais `socat` rend
ses comptes. Deux scripts se comportent différemment :

- **`smb-enum-shares` n'est pas affecté** : les droits anonymes par partage sont
  obtenus normalement à travers le proxy. C'est la source des constats SMB du
  rapport, et ils sont donc réels.
- **`smb-enum-users` est bloqué** : soit un *fault* MSRPC explicite sur SAMR et
  LSA, soit aucune sortie du tout. La liste des comptes n'est jamais obtenue par
  ce chemin.

Deux autres échecs, eux, **ne viennent pas du proxy** — vérifié en les
reproduisant en direct, sans lui :

- `smb-os-discovery` rend `ERROR: Script execution failed` des deux côtés (ce
  nmap face à Samba 3.0.20) ;
- `rpcclient` rend `NT_STATUS_CONNECTION_DISCONNECTED` des deux côtés : c'est une
  limite du client, pas du réseau. Il n'est donc pas utilisé comme voie de secours.

**Interprétation** — hypothèse, non prouvée au niveau paquet : l'énumération SAMR
enchaîne de nombreuses transactions MSRPC sur canal nommé, et le proxy de Docker
Desktop les rompt. Le relais `socat`, qui relaie le même flux en TCP simple,
fonctionne, ce qui écarte le serveur. Cette piste ne vaut **que** pour un port
publié par un conteneur (`4445`, `4139`) : elle ne s'applique jamais à `445`, qui
appartient au système. Le rapport la présente donc comme une piste à vérifier, pas
comme une cause établie.

**Conséquence à retenir** : sur un lab joint par port publié, une **absence** de
comptes SMB ne vaut pas absence d'exposition. Le module ne transforme jamais un
échec de script en constat : il l'écrit dans le journal
(`[smb-enum] smb-os-discovery sur 127.0.0.1:4445 : ERROR: …`). C'est délibéré —
un script muet n'est pas un serveur durci.

**Pour obtenir les comptes**, trois voies :

1. lancer la mission **depuis le réseau Docker** (conteneur outillé sur
   `rto-lab_default`, cible `rto-metasploitable`) : chemin direct, comptes rendus ;
2. héberger le lab sur un hôte Linux où `445` est natif, sans proxy de port ;
3. à défaut, s'en tenir à `smbclient`, qui fonctionne à travers le proxy et
   fournit partages et version du serveur.

### Autres limites

- `smbclient` n'existe pas sous Windows : le module le remplace par un conteneur
  Docker. Sans Docker ni binaire natif, il le signale et se limite à la
  négociation protocolaire.
- Les images du lab ne sont pas pré-téléchargées : le premier lancement paie le
  téléchargement, d'où le délai de 240 s accordé à la première exécution
  conteneurisée.
- Le plafond `CVSS max (est.)` du tableau de risque est une **estimation**
  (milieu de la bande de gravité) quand la cible n'expose aucun score NVD ; la
  colonne est étiquetée comme telle plutôt que présentée comme une mesure.
- Les preuves citent toujours le port réellement interrogé : un même serveur peut
  se comporter différemment selon le port d'écoute.

---

## Modèle de confiance

| Niveau | Signification | Exemple |
|---|---|---|
| `confirmed` | Test reproductible, effet observé | Identifiants par défaut acceptés (HTTP 200 après login) |
| `firm` | Observation directe, sans exploitation | En-tête `Server: Apache/2.4.49` |
| `tentative` | Indice à vérifier manuellement | Chemin répondant 200 sans signature attendue |
| `scanner` | Signalement externe non vérifié | CVE matchée par mot-clé sur une version |

Le rapport distingue explicitement les constats confirmés des constats à vérifier,
et rappelle qu'un scan sans résultat ne prouve pas l'absence de faille.

---

## Usage éthique et légal

- **Autorisation écrite obligatoire** : n'utilisez cet outil que sur des systèmes
  dont vous êtes propriétaire ou pour lesquels vous disposez d'un mandat signé
  (périmètre, fenêtre de test, contacts d'urgence).
- Le **scope gate est actif par défaut** et ne peut pas être désactivé : hors
  périmètre, aucune requête n'est émise. Les redirections sont contrôlées et les
  cibles internes (loopback, link-local, metadata cloud) sont refusées.
- Les **tests destructifs** (déni de service, arrêt de service, exfiltration de
  données) ne sont pas exécutés par défaut. En mode `exploit`, les modules de
  post-exploitation se contentent de constater, sans action destructive.
- Les identifiants découverts sont **masqués** dans tous les formats de rapport.
- Le lab `docker-compose.yml` contient des applications vulnérables : ne les
  exposez jamais au-delà de `127.0.0.1`.
- En France, l'accès ou le maintien frauduleux dans un système de traitement
  automatisé de données est réprimé par les articles 323-1 et suivants du Code
  pénal. Un test non autorisé est un délit, pas un audit.

---

## Roadmap

- [x] Scope gate durci (hôte + port + protocole, DNS, redirections)
- [x] Scoring CVSS 3.1 local et risque par cible
- [x] Raisonnement bayésien, chemins d'attaque, plan de vérification
- [x] Plan de remédiation Blue Team (P1–P4, CIS/ANSSI)
- [x] Rapport Markdown / JSON / HTML / PDF + résumé exécutif
- [x] Parité PDF/Markdown vérifiée par un test qui relit le PDF produit (`pypdf`)
- [x] Masquage des secrets dans les livrables
- [x] CI GitHub Actions + ruff + couverture ≥ 80 %
- [x] Dédoublonnage des findings par cause racine (fusion + provenance)
- [x] Injections prouvées : SQLi (erreur/UNION/aveugle), XSS réfléchie, RCE
- [x] Session réutilisée après authentification pour tester derrière le login
- [x] Détection SMB par négociation de protocole (ports non standard)
- [x] Énumération SMB réelle (partages, session nulle) avec repli conteneurisé
- [x] Scripts nmap SMB sur port non standard (`smbport`), droits anonymes par partage
- [x] Healthcheck Docker fiable (test applicatif réel, sans binaire absent)
- [x] Limites connues documentées et mesurées (proxy Docker Desktop, rpcclient)
- [x] Angles morts de collecte déclarés par le rapport (section « Limites de la collecte »)
- [x] Provenance des ports importés : jamais présentés comme « vus par cet outil »
- [x] Exigence de preuve effective en CLI (elle était inatteignable dans le câblage)
- [x] Rapport non forgeable : texte contrôlé par la cible aplati, métacaractères Markdown neutralisés
- [x] Lab docker-compose (DVWA, Juice Shop, Metasploitable optionnel)
- [x] Connecteur **Nessus v2** (import de résultats, périmètre appliqué)
- [x] Connecteur **OpenVAS/GVM** (format `get_reports_response`, `--import-scan`)
- [x] Exécution parallèle bornée multi-cibles (ordre d'application stable, `ghost` séquentiel)
- [x] Règles de détection Sigma exportées avec technique ATT&CK, contre-mesures MITRE D3FEND, faux positifs et angle mort
- [x] Boucle adaptative : le plan de vérification est réellement exécuté (lecture seule) et les probabilités sont révisées par les preuves recueillies
- [x] Provenance des preuves : chaque probe vise le service exact de l'hypothèse — aucune preuve TLS n'est plus attribuée à un port en clair
- [x] Probes de service non-HTTP : accès FTP anonyme et Telnet en clair, validés par sockets réels avec les cas de refus
- [x] Calibration des probabilités annoncées (Brier, ECE, intervalle de Wilson, refus de conclure sur petit échantillon)
- [ ] Tableau de bord web (FastAPI + HTMX)
