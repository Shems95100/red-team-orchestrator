"""
context.py — L'état partagé de la mission.

Toutes les phases écrivent et lisent dans le même Context : la recon ajoute des
hôtes et des services, le matching CVE ajoute des findings, l'exploitation marque
ce qui a réussi. C'est ce qui permet au moteur de DÉCIDER la suite en fonction de
ce qui a déjà été découvert (au lieu de tirer à l'aveugle).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from core.session import WebSession, session_key

# Logger du framework. Sans configuration (usage en bibliothèque / tests), les
# messages INFO restent silencieux ; main.py le configure pour la CLI.
_log = logging.getLogger("rto")


@dataclass
class Service:
    host: str
    port: int
    proto: str = "tcp"
    name: str = ""          # ex: "http", "ssh", "ftp"
    product: str = ""       # ex: "Apache httpd"
    version: str = ""       # ex: "2.4.49"
    #: Comment le service a été identifié (attribut ``method`` de nmap) :
    #: ``"probed"`` = réponse réelle du service, ``"table"`` = simple
    #: correspondance de numéro de port. Un service ``table`` n'est qu'une
    #: hypothèse : on doit le confirmer avant de le traiter comme un fait.
    method: str = ""
    banner: str = ""
    criticality: str = "medium"  # low | medium | high | critical

    def key(self) -> str:
        return f"{self.host}:{self.port}/{self.proto}"

    def importance_score(self) -> int:
        weights = {"low": 2, "medium": 5, "high": 12, "critical": 24}
        return weights.get(self.criticality.lower(), 5)


@dataclass
class Finding:
    host: str
    title: str
    severity: str = "info"   # info | low | medium | high | critical
    detail: str = ""
    evidence: str = ""
    source_module: str = ""
    cve: str = ""
    # Techniques MITRE ATT&CK associées (IDs du registre core.attack)
    attack_refs: list[str] = field(default_factory=list)
    # Reco de remédiation spécifique à ce finding (pour le rapport pro)
    remediation: str = ""
    # Niveau de confiance de la détection : "confirmed" | "firm" | "tentative" | "scanner"
    # (item 7 : chaque finding doit porter son niveau de confiance)
    confidence: str = "tentative"
    # Étapes de reproduction (item 7 : un finding sérieux est reproductible)
    steps: list[str] = field(default_factory=list)
    # Score CVSS 3.1 réel (vecteur d'éditeur, NVD ou calcul local). ``None`` =
    # inconnu : le scoring retombera alors sur une estimation par intervalle de
    # sévérité, explicitement marquée comme telle dans le rapport.
    cvss: float | None = None
    #: Clé de cause racine déclarée par le module (``"security-headers"``).
    #: Deux findings de même clé sur le même hôte sont fusionnés par core.dedup ;
    #: c'est plus fiable qu'une heuristique sur le titre.
    dedup_key: str = ""
    #: Modules **différents** dont le constat a été absorbé lors d'une fusion.
    #: Un module n'est jamais cité lui-même : voir ``merged_count``.
    merged_from: list[str] = field(default_factory=list)
    #: Nombre d'occurrences absorbées, tous modules confondus. Distinct de
    #: ``merged_from`` : deux constats du **même** module sur deux ports sont
    #: bien deux observations fusionnées, sans qu'un autre module soit en cause.
    merged_count: int = 0
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass
class Host:
    address: str
    hostname: str = ""
    os_guess: str = ""
    services: list[Service] = field(default_factory=list)


@dataclass
class Context:
    """État global transmis à toutes les phases.

    Les attributs ``reasoning``, ``risk``, ``remediation``, ``detection``,
    ``calibration`` et ``investigation`` sont des objets produits en aval
    (raisonneur, scoring, plan Blue Team, règles de détection, fiabilité des
    probabilités). Ils sont typés ``Any`` pour éviter un import circulaire entre
    ``core.context`` et les modules qui les construisent : le contexte est un
    *porteur d'état*, pas le propriétaire de la logique.
    """

    hosts: dict[str, Host] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    # Journal horodaté de toute la kill chain — c'est ton futur rapport.
    timeline: list[dict] = field(default_factory=list)
    #: Résultat du raisonneur (hypothèses, chemins, plan) — voir core.reasoning.
    reasoning: Any = None
    #: Évaluation de risque par cible — voir core.scoring.
    risk: Any = None
    #: Plan de remédiation — voir core.remediation.
    remediation: Any = None
    #: Règles de détection (Sigma / ATT&CK / D3FEND) — voir core.detection.
    detection: Any = None
    #: Calibration des probabilités annoncées — voir core.calibration.
    calibration: Any = None
    #: Bilan de la boucle adaptative (plan exécuté, probabilités révisées) —
    #: voir core.adaptive. ``None`` si la boucle n'a pas tourné : le rapport
    #: n'invente alors aucune vérification.
    adaptive: Any = None
    #: Rapport d'investigation (compatibilité historique).
    investigation: Any = None
    #: Sessions web authentifiées obtenues pendant la mission, indexées par
    #: ``hôte:port`` (voir :class:`core.session.WebSession`). Les modules web y
    #: accèdent pour tester l'application *derrière* la page de connexion.
    sessions: dict[str, WebSession] = field(default_factory=dict)
    #: Angles morts de la collecte, déclarés par les modules (outil absent, script
    #: en échec, chemin réseau qui rompt un protocole…). Ce ne sont **pas** des
    #: findings : un test qui n'a pas pu être mené n'est pas un test réussi, et
    #: sans cette liste le rapport laisserait croire que tout a été vérifié.
    limitations: list[str] = field(default_factory=list)

    def add_host(self, address: str, **kw) -> Host:
        host = self.hosts.get(address)
        if host is None:
            host = Host(address=address, **kw)
            self.hosts[address] = host
        return host

    def add_finding(self, finding: Finding) -> None:
        # On n'ajoute jamais un finding sans module source : c'est ce qui permet
        # de tracer, puis de fusionner, les doublons entre modules.
        self.findings.append(finding)
        self.log(finding.source_module, f"[{finding.severity.upper()}] {finding.title} sur {finding.host}")

    def add_limitation(self, module: str, message: str) -> None:
        """Déclare un angle mort de la collecte, repris dans le rapport.

        À distinguer d'un finding : un échec de collecte ne démontre aucune
        vulnérabilité, mais il ne démontre pas non plus que la cible est saine.
        Le rapport doit dire lequel des deux, sans quoi une absence de résultat
        se lirait comme une absence de risque.
        """
        if message in self.limitations:
            return
        self.limitations.append(message)
        self.log(module, f"[LIMITE] {message}")

    def remember_session(self, session: WebSession) -> None:
        """Mémorise une session authentifiée pour les modules suivants."""
        self.sessions[session_key(session.host, session.port)] = session

    def session_for(self, host: str, port: int) -> WebSession | None:
        """Retourne la session connue pour ce service, si elle existe."""
        return self.sessions.get(session_key(host, port))

    def log(self, module: str, message: str) -> None:
        entry = {
            "ts": datetime.now(UTC).isoformat(),
            "module": module,
            "message": message,
        }
        self.timeline.append(entry)
        # Passe par logging : même rendu à l'écran, mais niveau/format/fichier
        # configurables, et capturable dans les tests.
        _log.info("  [%s] %s", module, message)

    def all_services(self) -> list[Service]:
        return [svc for host in self.hosts.values() for svc in host.services]

    def host_priority(self, host: str) -> int:
        """Score de priorité de la cible pour l'ordre d'exécution.

        Plus le score est élevé, plus la cible mérite une attention immédiate.
        Le calcul tient compte de la gravité du finding, de la confiance, du
        niveau de criticité des services exposés et du risque métier.
        """
        severity_weights = {"info": 5, "low": 12, "medium": 25, "high": 55, "critical": 95}
        confidence_weights = {"tentative": 1, "scanner": 2, "firm": 3, "confirmed": 5}
        score = 0

        for finding in self.findings:
            if finding.host != host:
                continue
            score += severity_weights.get(finding.severity.lower(), 0)
            score += confidence_weights.get((finding.confidence or "tentative").lower(), 1) * 8
            if finding.cve:
                score += 12
            if "database" in (finding.title + " " + finding.detail + " " + finding.evidence).lower():
                score += 20

        host_obj = self.hosts.get(host)
        if host_obj:
            score += sum(service.importance_score() for service in host_obj.services)
            score += min(len(host_obj.services) * 6, 24)
        return score

    def prioritized_hosts(self) -> list[str]:
        """Trie les hôtes par priorité décroissante."""
        return sorted(self.hosts.keys(), key=lambda h: self.host_priority(h), reverse=True)
