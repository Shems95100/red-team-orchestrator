"""detection.py — volet détection : transformer un constat en règle exploitable.

Un rapport qui s'arrête au plan de remédiation laisse le SOC sans réponse à la
seule question qui compte le lendemain de la livraison : « comment verrait-on
quelqu'un refaire la même chose ? ». Ce module y répond en associant chaque
constat à :

* une **technique MITRE ATT&CK** — ce que ferait l'attaquant ;
* des **contre-mesures MITRE D3FEND** — ce que la défense peut opposer, avec
  les identifiants du référentiel (``D3-NTA``, ``D3-AL``, ``D3-SPP``…) ;
* une **règle Sigma** au format YAML, exportée à côté du rapport pour être
  déposée dans un SIEM.

Trois limites sont écrites dans chaque règle, parce qu'un SOC qui déploie une
règle sans les connaître se croit couvert :

* la règle est un **point de départ** : elle n'a pas été confrontée à la
  télémétrie du client, seuls les champs et la logique sont fournis ;
* Sigma décrit un **événement**, pas une corrélation temporelle : les règles qui
  en ont besoin l'indiquent et donnent l'agrégation à porter côté SIEM ;
* chaque règle déclare ses **faux positifs** attendus et son **angle mort**.

Les identifiants D3FEND cités existent dans le référentiel. Les identifiants
Sigma, eux, sont **générés** de façon déterministe par cet outil (UUID v5) pour
rester stables d'un rapport à l'autre : ce ne sont pas des identifiants
officiels de la communauté Sigma.

Le champ ``level`` d'une règle est celui de Sigma : la **gravité de l'alerte**
qu'elle produira, pas la confiance dans le constat — celle-ci reste portée par
``Finding.confidence`` et par le niveau de preuve du rapport.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import yaml

from core.context import Context, Finding
from core.remediation import PUBLIC_METADATA_PATHS

#: Espace de nommage des UUID de règles : changer cette valeur changerait tous
#: les identifiants déjà distribués à un client, donc elle est figée.
SIGMA_NAMESPACE = uuid.UUID("6f1d3c2a-9a4e-4c1b-9d2f-6b7a5c8e0f31")

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: Catégorie de détection → mots-clés qui la déclenchent. L'ordre compte : les
#: classes les plus spécifiques (injection, XSS, exécution) passent avant les
#: catégories génériques, sinon « injection SQL » tomberait dans « misconfig ».
KEYWORD_CATEGORY: tuple[tuple[tuple[str, ...], str], ...] = (
    (("injection sql", "sqli", "sql injection", "union select", "sql"), "injection"),
    (("xss", "cross-site", "cross site scripting", "script", "injection html"), "xss"),
    (("exécution de commande", "command injection", "remote code execution", "rce",
      "traversée", "path traversal", "directory traversal", "lfi", "rfi",
      "inclusion de fichier", "arbitrary file"), "rce"),
    (("smb", "netbios", "signing"), "smb"),
    (("ssl", "tls", "certificat", "certificate", "cipher", "chiffrement faible",
      "hsts"), "tls"),
    (("défaut", "default credential", "default password", "default account",
      "weak password", "mot de passe", "password", "credential",
      "identifiant", "brute", "spray"), "weak_auth"),
    (("telnet", "ftp", "clair", "cleartext", "plaintext", "snmp"), "cleartext"),
    (("listing", "répertoire", "repertoire", "divulg", "disclosure", "fuite",
      "fichier exposé", "sensitive file", "session nulle", "anonyme", "backup"), "info_leak"),
    (("port ouvert", "open port", "service exposé", "port exposé", "internet-facing",
      "surface", "écoute", "exposed", "exposé sur internet"), "exposed_service"),
    (("obsolète", "obsolete", "outdated", "fin de vie", "end of life", "eol",
      "unsupported", "vulnerable version", "cve-", "patch"), "outdated"),
)


@dataclass
class DetectionRule:
    """Gabarit de règle, indépendant des cibles d'une mission donnée."""

    key: str
    category: str
    title: str
    techniques: tuple[str, ...]
    d3fend: tuple[str, ...]
    level: str
    signal: str
    sources: tuple[str, ...]
    false_positives: str
    blind_spot: str
    logsource: dict[str, Any] = field(default_factory=dict)
    selections: dict[str, Any] = field(default_factory=dict)
    condition: str = "selection"


#: Une règle par catégorie de constat. Le libellé, le niveau Sigma et les faux
#: positifs sont rédigés pour être relus par un analyste SOC, pas seulement
#: exécutés par un parseur.
RULES: dict[str, DetectionRule] = {
    "xss": DetectionRule(
        key="web_xss_reflected",
        category="xss",
        title="Reflet d'une charge XSS dans une réponse HTTP",
        techniques=("T1190",),
        d3fend=("D3-NTA", "D3-CF"),
        level="medium",
        signal=(
            "La requête contient un motif de script (<script, onerror=, javascript:) "
            "et le corps de la réponse renvoie ce motif sans échappement."
        ),
        sources=("journal du reverse proxy ou du WAF (URI, paramètres, corps de réponse)",),
        false_positives=(
            "Applications qui affichent volontairement du code (bac à sable, documentation, "
            "éditeur en ligne) ; paramètres déjà encodés par le client."
        ),
        blind_spot=(
            "Une XSS stockée ne figure pas dans la requête qui la déclenche : sans analyse "
            "du corps de réponse à la consultation, la règle ne voit que le réfléchi."
        ),
        logsource={"category": "webserver"},
        selections={
            "keywords": [
                "<script",
                "onerror=",
                "javascript:",
                "%3Cscript",
                "document.cookie",
            ]
        },
        condition="keywords",
    ),
    "injection": DetectionRule(
        key="web_sql_injection_pattern",
        category="injection",
        title="Motif d'injection SQL dans une requête HTTP",
        techniques=("T1190",),
        d3fend=("D3-NTA", "D3-CF"),
        level="high",
        signal=(
            "Une requête porte une syntaxe SQL dans un paramètre (union select, "
            "information_schema, commentaire suivi d'une condition toujours vraie) "
            "ou provoque une erreur de base de données en réponse."
        ),
        sources=("journal du reverse proxy ou du WAF (URI et paramètres)",),
        false_positives=(
            "Outils d'administration ou de test automatisés ; apostrophes et mots SQL "
            "dans un champ de saisie libre."
        ),
        blind_spot=(
            "L'injection aveugle à base de temporisation très espacée peut passer sous le "
            "seuil de la règle ; les charges encodées (base64, double URL-encodage) ne sont "
            "pas couvertes par les motifs littéraux."
        ),
        logsource={"category": "webserver"},
        selections={
            "keywords": [
                "union select",
                "' or '1'='1",
                "sleep(",
                "benchmark(",
                "information_schema",
                "waitfor delay",
            ]
        },
        condition="keywords",
    ),
    "rce": DetectionRule(
        key="web_command_injection",
        category="rce",
        title="Tentative d'exécution de commande ou de traversée de répertoire",
        techniques=("T1190", "T1059"),
        d3fend=("D3-NTA", "D3-CF"),
        level="high",
        signal=(
            "Un paramètre contient un séparateur de commande suivi d'un binaire "
            "(;id, |whoami, $(id)) ou une remontée de répertoire vers un fichier "
            "système (../../etc/passwd)."
        ),
        sources=("journal du reverse proxy ou du WAF ; journal applicatif",),
        false_positives=(
            "Paramètres légitimes contenant des chemins relatifs ; outils de sauvegarde "
            "ou de déploiement qui pilotent des commandes par API."
        ),
        blind_spot=(
            "Une exécution obtenue par désérialisation ou par un binaire détourné ne "
            "contient aucun motif shell : la règle couvre l'injection de chaîne, pas "
            "l'exploitation d'une primitive applicative."
        ),
        logsource={"category": "webserver"},
        selections={
            "keywords": [
                ";id",
                "|whoami",
                "$(id)",
                "../../",
                "/etc/passwd",
                "cmd.exe",
                "/bin/sh",
            ]
        },
        condition="keywords",
    ),
    "weak_auth": DetectionRule(
        key="auth_failures_then_success",
        category="weak_auth",
        title="Authentification réussie après une série d'échecs",
        techniques=("T1078.001", "T1110.001"),
        d3fend=("D3-AL", "D3-SPP", "D3-CDP"),
        level="high",
        signal=(
            "Plus de cinq échecs d'authentification pour un même compte ou une même "
            "source, suivis d'un succès dans la fenêtre de la règle."
        ),
        sources=(
            "journaux d'authentification : SSH, VPN, application, Active Directory "
            "(4625 puis 4624)",
        ),
        false_positives=(
            "Comptes de service mal configurés, utilisateurs qui ressaisissent leur mot "
            "de passe, tests de disponibilité."
        ),
        blind_spot=(
            "Sigma décrit un événement : la corrélation échecs → succès doit être portée "
            "par la fenêtre du SIEM. Un attaquant qui reste sous le seuil, ou qui répartit "
            "sur plusieurs comptes (password spraying lent), n'est pas vu."
        ),
        logsource={"category": "authentication"},
        selections={"selection": {"event.outcome": "failure"}},
        condition="selection | count() by source.ip > 5",
    ),
    "info_leak": DetectionRule(
        key="web_sensitive_path_access",
        category="info_leak",
        title="Accès réussi à un fichier ou répertoire sensible",
        techniques=("T1083", "T1592"),
        d3fend=("D3-NTA",),
        level="medium",
        signal=(
            "Une requête obtient un 200 sur un chemin d'administration, de sauvegarde ou "
            "de métadonnées : .git, .env, .svn, backup, phpinfo, server-status, "
            "listing de répertoire."
        ),
        sources=("journal du serveur web ou du reverse proxy (URI et code de retour)",),
        false_positives=(
            "Sites publiant volontairement documentation, robots.txt ou sitemap ; "
            "environnements de développement."
        ),
        blind_spot=(
            "Un listing de répertoire ne produit pas d'erreur : sans ligne de base du "
            "site, la règle signale surtout le bruit des robots d'indexation."
        ),
        logsource={"category": "webserver"},
        selections={
            "selection": {
                "sc-status": 200,
                "cs-uri-stem|contains": [
                    "/.git/",
                    "/.env",
                    "/.svn/",
                    "/backup",
                    "/phpinfo",
                    "/server-status",
                    "/.DS_Store",
                ],
            }
        },
        condition="selection",
    ),
    "exposed_service": DetectionRule(
        key="network_admin_port_accepted",
        category="exposed_service",
        title="Connexion entrante acceptée sur un port d'administration",
        techniques=("T1021", "T1046"),
        d3fend=("D3-NTF", "D3-ITF", "D3-NI", "D3-DRA"),
        level="medium",
        signal=(
            "Une connexion entrante est acceptée depuis un réseau non administratif vers "
            "un port de gestion : 22, 23, 445, 3389, 5900, 5985, 8080."
        ),
        sources=("journaux du pare-feu, du VPN et des flux réseau (NetFlow, VPC flow logs)",),
        false_positives=(
            "Bastions et rebonds légitimes, scanners d'inventaire autorisés, réseaux "
            "d'administration non déclarés dans la règle."
        ),
        blind_spot=(
            "Un filtrage en amont (équilibreur, groupe de sécurité cloud) peut accepter "
            "puis rejeter la connexion : sans les journaux de cet équipement, la règle "
            "ne voit rien."
        ),
        logsource={"category": "firewall"},
        selections={"selection": {"dst_port": [22, 23, 445, 3389, 5900, 5985, 8080]}},
        condition="selection",
    ),
    "cleartext": DetectionRule(
        key="protocol_cleartext_credentials",
        category="cleartext",
        title="Identification en clair sur le réseau",
        techniques=("T1040",),
        d3fend=("D3-NTA", "D3-NTF"),
        level="medium",
        signal=(
            "Une session vers un service en clair (FTP 21, Telnet 23, SNMP 161 en v1/v2c, "
            "HTTP authentifié) transporte un identifiant réutilisable."
        ),
        sources=("capture réseau, sonde IDS/NDR, journaux de proxy",),
        false_positives=(
            "Services volontairement en clair sur un segment isolé (lab, console de secours)."
        ),
        blind_spot=(
            "Sur un réseau commuté, sans sonde ni miroir de port, rien n'est visible : la "
            "règle ne remplace pas une cartographie des flux."
        ),
        logsource={"category": "network_connection"},
        selections={"selection": {"dst_port": [21, 23, 161]}},
        condition="selection",
    ),
    "outdated": DetectionRule(
        key="component_vulnerable_version",
        category="outdated",
        title="Composant logiciel dont la version est touchée par une CVE connue",
        techniques=("T1190",),
        d3fend=("D3-SU", "D3-SWI"),
        level="high",
        signal=(
            "Le flux du scanner de vulnérabilités, ou l'inventaire logiciel, associe un "
            "composant à une version touchée par une CVE connue."
        ),
        sources=(
            "flux du scanner de vulnérabilités (Nessus, OpenVAS), inventaire logiciel "
            "(EDR, GLPI, WSUS)",
        ),
        false_positives=(
            "Versions rétro-portées par l'éditeur : le numéro de version reste vulnérable "
            "en apparence alors que le correctif est appliqué."
        ),
        blind_spot=(
            "Un correctif rétro-porté n'apparaît pas dans le numéro de version : la règle "
            "doit être croisée avec le bulletin de l'éditeur avant escalade."
        ),
        selections={"selection": {"event.type": "vulnerability"}},
        condition="selection",
    ),
    "tls": DetectionRule(
        key="tls_certificate_or_parameters",
        category="tls",
        title="Certificat ou paramétrage TLS défaillant",
        techniques=("T1557",),
        d3fend=("D3-NTA",),
        level="medium",
        signal=(
            "Une négociation TLS échoue sur un certificat expiré, auto-signé ou hors nom "
            "d'hôte (alerte 42, 43 ou 45), ou une version de protocole obsolète est acceptée."
        ),
        sources=(
            "journaux TLS du reverse proxy ou de l'équilibreur ; supervision des "
            "certificats",
        ),
        false_positives=(
            "Certificats internes auto-signés sur un réseau d'administration ; "
            "renouvellement en cours ; environnements de recette."
        ),
        blind_spot=(
            "Un client qui accepte l'avertissement établit une session valide et ne produit "
            "plus d'alerte : la règle voit le refus, pas le contournement. Elle ne remplace "
            "pas une supervision d'expiration."
        ),
        logsource={"category": "network_connection"},
        selections={"selection": {"event.type": "tls_handshake_failure"}},
        condition="selection",
    ),
    "smb": DetectionRule(
        key="smb_signing_not_required",
        category="smb",
        title="Authentification SMB acceptée sans signature obligatoire",
        techniques=("T1557.001",),
        d3fend=("D3-NTA", "D3-NTF"),
        level="high",
        signal=(
            "Une ouverture de session réseau SMB aboutit sur un hôte dont la signature "
            "n'est pas obligatoire : un attaquant en position d'intermédiaire peut relayer "
            "l'authentification vers un autre serveur."
        ),
        sources=(
            "journal de sécurité Windows (4624 type 3), journaux SMB, revue de "
            "configuration (GPO)",
        ),
        false_positives=(
            "Serveurs applicatifs dont l'éditeur n'exige pas la signature ; réseaux "
            "segmentés sans second hôte joignable pour le relais."
        ),
        blind_spot=(
            "La règle ne voit que les sessions observées : un relais vers un hôte non "
            "instrumenté reste invisible. L'état de la signature vient d'une revue de "
            "configuration, pas du journal ; la règle doit être restreinte aux hôtes "
            "signalés par l'audit."
        ),
        logsource={"product": "windows", "service": "security"},
        selections={"selection": {"EventID": 4624, "LogonType": 3}},
        condition="selection",
    ),
    "misconfig": DetectionRule(
        key="defensive_configuration_drift",
        category="misconfig",
        title="Écart de configuration défensive (en-têtes, TLS, permissions)",
        techniques=(),
        d3fend=(),
        level="low",
        signal=(
            "Le contrôle rejoue la configuration observée (en-tête de sécurité absent, "
            "version TLS acceptée, permission anonyme) et la compare à la ligne de base."
        ),
        sources=(
            "rapports CSP, scan de conformité (CIS-CAT), policy as code, revue de "
            "configuration",
        ),
        false_positives=(
            "Choix assumé et documenté (site public sans session, terminaison TLS chez un "
            "prestataire) ; environnement de recette."
        ),
        blind_spot=(
            "Une configuration conforme au moment du test peut dériver ensuite : seule une "
            "vérification continue maintient le résultat. Aucune technique ATT&CK ne décrit "
            "directement l'absence d'un en-tête, d'où l'absence de mappage offensif."
        ),
        selections={"selection": {"event.type": "configuration_drift"}},
        condition="selection",
    ),
}


@dataclass
class DetectionEntry:
    """Une règle retenue pour la mission, avec ses cibles et ses constats."""

    rule: DetectionRule
    severity: str
    targets: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return self.rule.key

    @property
    def sigma_id(self) -> str:
        return sigma_id(self.rule.key)

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.rule.key,
            "sigma_id": self.sigma_id,
            "title": self.rule.title,
            "category": self.rule.category,
            "severity": self.severity,
            "level": self.rule.level,
            "techniques": list(self.rule.techniques),
            "d3fend": list(self.rule.d3fend),
            "sources": list(self.rule.sources),
            "signal": self.rule.signal,
            "false_positives": self.rule.false_positives,
            "blind_spot": self.rule.blind_spot,
            "targets": sorted(set(self.targets)),
            "findings": list(dict.fromkeys(self.findings)),
        }


@dataclass
class DetectionPlan:
    """Ensemble des règles retenues pour une mission."""

    entries: list[DetectionEntry] = field(default_factory=list)
    executive: list[str] = field(default_factory=list)

    @property
    def stats(self) -> dict[str, int]:
        return {
            "rules": len(self.entries),
            "findings": sum(len(e.findings) for e in self.entries),
            "targets": len({t for e in self.entries for t in e.targets}),
        }

    @property
    def sources(self) -> list[str]:
        """Télémétrie à collecter pour que ces règles voient quelque chose."""
        seen: list[str] = []
        for entry in self.entries:
            for source in entry.rule.sources:
                if source not in seen:
                    seen.append(source)
        return seen

    def as_dict(self) -> dict[str, Any]:
        return {
            "executive": list(self.executive),
            "stats": self.stats,
            "sources": self.sources,
            "rules": [e.as_dict() for e in self.entries],
        }


def sigma_id(rule_key: str) -> str:
    """Identifiant UUID v5 stable pour une règle (propre à cet outil, pas officiel)."""
    return str(uuid.uuid5(SIGMA_NAMESPACE, f"red-team-orchestrator/detection/{rule_key}"))


def category_for(finding: Finding) -> str:
    """Catégorie de détection d'un constat, par mots-clés de son libellé."""
    blob = f"{finding.title} {finding.detail} {finding.evidence}".lower()
    for keywords, category in KEYWORD_CATEGORY:
        if any(keyword in blob for keyword in keywords):
            return category
    return "misconfig"


def _is_public_metadata(finding: Finding) -> bool:
    """Vrai pour un fichier public standard : sa découverte n'est pas un signal."""
    if finding.source_module != "http-enum":
        return False
    blob = f"{finding.title} {finding.evidence}".lower()
    return any(path in blob for path in PUBLIC_METADATA_PATHS)


def _worst(a: str, b: str) -> str:
    return a if _SEV_RANK.get(a, 0) >= _SEV_RANK.get(b, 0) else b


def build(ctx: Context) -> DetectionPlan:
    """Construit les règles de détection à partir des constats consolidés.

    Un constat écarté par un test négatif, un constat de sévérité ``info`` ou la
    découverte d'un fichier public (``robots.txt``) ne génèrent pas de règle :
    une règle qui tire sur du bruit est désactivée par le SOC au bout d'une
    semaine, ce qui revient à ne pas en avoir.
    """
    entries: dict[str, DetectionEntry] = {}
    for finding in ctx.findings:
        if finding.confidence == "refuted":
            continue
        severity = (finding.severity or "info").lower()
        if severity == "info" or _is_public_metadata(finding):
            continue
        rule = RULES.get(category_for(finding), RULES["misconfig"])
        entry = entries.get(rule.key)
        if entry is None:
            entry = DetectionEntry(rule=rule, severity=severity)
            entries[rule.key] = entry
        else:
            entry.severity = _worst(entry.severity, severity)
        entry.targets.append(finding.host)
        entry.findings.append(finding.title)

    ordered = sorted(
        entries.values(),
        key=lambda e: (-_SEV_RANK.get(e.severity, 0), e.rule.title),
    )
    return DetectionPlan(entries=ordered, executive=_executive(ctx, ordered))


def _executive(ctx: Context, entries: list[DetectionEntry]) -> list[str]:
    """Résumé de la couverture de détection, sans promesse non tenue."""
    if not entries:
        return [
            "Aucun constat de gravité suffisante pour justifier une règle de détection : "
            "les seuls éléments relevés sont informatifs ou écartés par un test négatif.",
        ]
    targets = len({t for e in entries for t in e.targets})
    findings = sum(len(e.findings) for e in entries)
    lines = [
        f"Les {findings} constat(s) retenus sur {targets} cible(s) sont couverts par "
        f"{len(entries)} règle(s) de détection exportée(s) au format Sigma à côté de ce rapport.",
        "Ces règles sont des points de départ : elles n'ont pas été confrontées à votre "
        "télémétrie et doivent être testées en mode « observation » avant d'alerter.",
    ]
    if any(e.rule.sources for e in entries):
        lines.append(
            "Elles ne voient que ce qui est journalisé : la télémétrie nécessaire figure "
            "règle par règle dans le tableau ci-dessous, et une règle privée de sa source "
            "reste muette sans que cela signale une absence d'attaque."
        )
    return lines


def sigma_document(entry: DetectionEntry, *, date: str | None = None) -> dict[str, Any]:
    """Document Sigma (dict sérialisable) pour une règle retenue."""
    rule = entry.rule
    references = [
        f"https://attack.mitre.org/techniques/{tech.split('.')[0]}/"
        for tech in rule.techniques
    ]
    references.append("https://d3fend.mitre.org/")
    doc: dict[str, Any] = {
        "title": rule.title,
        "id": entry.sigma_id,
        "status": "experimental",
        "description": (
            f"{rule.signal} Règle générée à partir d'un constat de catégorie "
            f"« {rule.category} » ; gravité d'alerte visée : {rule.level}."
        ),
        "references": references,
        "author": "Red Team Orchestrator",
        "date": date or datetime.now(UTC).strftime("%Y/%m/%d"),
        "tags": [f"attack.{tech.lower()}" for tech in rule.techniques]
        + [f"d3fend.{d.lower()}" for d in rule.d3fend],
        "logsource": dict(rule.logsource),
        "detection": {**rule.selections, "condition": rule.condition},
        "falsepositives": [rule.false_positives],
        "level": rule.level,
        # Champs d'extension : ignorés par les convertisseurs Sigma, ils portent
        # les limites que l'analyste doit lire avant de déployer la règle.
        "x_d3fend": list(rule.d3fend),
        "x_blind_spot": rule.blind_spot,
        "x_sources": list(rule.sources),
        "x_targets": sorted(set(entry.targets)),
        "x_findings": len(set(entry.findings)),
    }
    return doc


def sigma_yaml(plan: DetectionPlan, *, date: str | None = None) -> str:
    """Sérialise le plan en un fichier YAML multi-documents prêt à déposer."""
    header = (
        "# Règles de détection générées par Red Team Orchestrator.\n"
        "#\n"
        "# Chaque document est un squelette Sigma : la logique et les champs sont\n"
        "# fournis, le seuil et la fenêtre sont à calibrer sur votre SIEM. Les clés\n"
        "# x_* sont des extensions propres à cet outil (angle mort, sources, cibles) ;\n"
        "# les convertisseurs Sigma les ignorent.\n"
    )
    if not plan.entries:
        return header + "# Aucune règle : aucun constat de gravité suffisante.\n"
    documents = [
        yaml.safe_dump(
            sigma_document(entry, date=date),
            sort_keys=False,
            allow_unicode=True,
            width=100,
        )
        for entry in plan.entries
    ]
    return header + "---\n" + "---\n".join(documents)


__all__ = [
    "RULES",
    "DetectionEntry",
    "DetectionPlan",
    "DetectionRule",
    "build",
    "category_for",
    "sigma_document",
    "sigma_id",
    "sigma_yaml",
]
