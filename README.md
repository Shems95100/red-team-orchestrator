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
| « Exploit réussi » sans preuve | `--require-evidence` + `exploit_evidence_state()` : sans preuve, aucun finding critique n'est émis. |
| Rapport illisible pour un décideur | Résumé exécutif non technique + tableau de risque en page 1. |
| Aucune aide à la correction | Plan P1→P4 avec SLA, référentiels CIS / ANSSI et procédure de vérification. |
| Scope « à peu près » respecté | Scope gate fail-closed : hôte **et** port **et** protocole, DNS vérifié, redirections contrôlées. |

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
        V[vuln<br/>AiPlanner · NVD · Investigation]
        X[exploit<br/>creds par défaut · injections<br/>SSH · Web]
        P[post<br/>constats non destructifs]
        REP[report<br/>MD · JSON · HTML · PDF]
    end

    ENGINE --> R --> E --> V --> X --> P --> REP

    V --> BRAIN[core/reasoning.py<br/>hypothèses bayésiennes<br/>chemins d'attaque<br/>plan de vérification]
    X --> SESS[core/session.py<br/>session réutilisable<br/>après authentification]
    SESS --> E
    REP --> DEDUP[core/dedup.py<br/>fusion par cause racine]
    REP --> SCORE[core/scoring.py<br/>risque par cible]
    REP --> REM[core/remediation.py<br/>P1-P4 · CIS/ANSSI]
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
| recon | `OsintRecon` | OSINT passif (dorks, secrets exposés) sans trafic vers la cible | Source publique citée |
| enum | `HttpEnum` | Pages, technologies, en-têtes de sécurité | Réponse HTTP capturée |
| enum | `WebProbe` | Preuves web réelles, captures conservées sur disque | Corps + en-têtes |
| enum | `SmbEnum` | Négociation SMB réelle (SMB1/SMB2) sur tout port, puis énumération des partages par `smbclient` (natif ou conteneurisé) | Trame acceptée ou listing `-N` réel |
| enum | `AdEnum`, `WinRmEnum`, `IdentityEnum` | AD/LDAP/Kerberos, WinRM/RDP, surfaces d'identité | Réponse du service |
| vuln | `AiPlanner` | Hypothèses, chemins d'attaque et plan de vérification déduits de l'observé | Rien d'inventé : tout part d'un fait |
| vuln | `CveLookup` | Matching CVE réel via l'API NVD (clé en variable d'environnement) | Produit + version observés |
| vuln | `InvestigationModule` | Confirme ou **réfute** un finding (anti-faux-positif) | Nouvelle requête dédiée |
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

Limite mesurée sur le lab : à travers le port publié par Docker Desktop,
`smb-enum-shares` et `smb-security-mode` répondent, mais SAMR et LSA renvoient un
« fault » MSRPC — donc `smb-enum-users` n'énumère rien par ce chemin, alors que
les mêmes scripts réussissent quand la cible est jointe directement sur le même
numéro de port. Le module **journalise** cet échec au lieu d'en faire un constat.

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
```

Sorties générées à côté du rapport : `.md`, `.json`, `.html`, `.pdf`, plus les
preuves HTTP capturées dans `reports/evidence/`.

### Options utiles

| Option | Effet |
|---|---|
| `--config rto.yaml` | Charge une configuration explicite (sinon `rto.yaml` à la racine s'il existe). |
| `--stealth ghost\|quiet\|normal` | Profil de discrétion (pacing + jitter). |
| `--mode audit\|validate\|exploit` | Niveau d'agressivité ; `audit` par défaut. |
| `--require-evidence` | Refuse d'exploiter un constat sans preuve. |
| `--exploit-min-severity` | Seuil de gravité minimal avant PoC. |
| `--dry-run` | Vérifie les préconditions sans lancer les PoC. |
| `--report-dir` | Dossier des exports et des preuves. |

---

## Le rapport

Le rapport s'ouvre sur le **score de risque par cible**, puis un **résumé
exécutif**, puis les constats triés par gravité, les chemins d'attaque déduits,
le raisonnement du bot et le plan de remédiation.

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
python -m pytest -q                     # 400 tests, aucun accès réseau
python -m pytest --cov=core --cov-report=term-missing
python -m ruff check .
```

- **400 tests** passent en moins de 10 secondes ; Nmap, le NVD et `smbclient` sont simulés.
- **Couverture : 92 % sur `core/`, 84 % sur `core/` + `modules/`** (mesurée, non estimée) ;
  la CI échoue sous 80 %.
- **ruff** : zéro avertissement (configuration dans `pyproject.toml`).
- CI GitHub Actions : lint + tests sur Python 3.11, 3.12 et 3.13.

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
- [x] Masquage des secrets dans les livrables
- [x] CI GitHub Actions + ruff + couverture ≥ 80 %
- [x] Dédoublonnage des findings par cause racine (fusion + provenance)
- [x] Injections prouvées : SQLi (erreur/UNION/aveugle), XSS réfléchie, RCE
- [x] Session réutilisée après authentification pour tester derrière le login
- [x] Détection SMB par négociation de protocole (ports non standard)
- [x] Énumération SMB réelle (partages, session nulle) avec repli conteneurisé
- [x] Scripts nmap SMB sur port non standard (`smbport`), droits anonymes par partage
- [x] Healthcheck Docker fiable (test applicatif réel, sans binaire absent)
- [x] Lab docker-compose (DVWA, Juice Shop, Metasploitable optionnel)
- [ ] Connecteur Nessus/OpenVAS (import de résultats)
- [ ] Exécution parallèle bornée multi-cibles
- [ ] Tableau de bord web (FastAPI + HTMX)
- [ ] Signatures de détection (mapping MITRE D3FEND côté Blue Team)
