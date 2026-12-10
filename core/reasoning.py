"""reasoning.py — Le moteur de décision (« cerveau ») du framework.

Ce module ne touche pas au réseau. Il **raisonne** sur l'état de la mission :
ce qui a été observé, ce qui reste incertain, et ce qu'il est le plus rentable
de vérifier ensuite. C'est la différence entre « lancer tous les modules dans
l'ordre » et « décider quoi faire », qui est exactement le discours à tenir en
entretien.

Trois briques, chacune auditable :

1. **Hypothèses bayésiennes.** Chaque service observé instancie des hypothèses
   issues de :mod:`core.knowledge`. Une hypothèse porte une probabilité a priori
   ``p0``. Chaque preuve observée (bannière, finding, réponse HTTP) met à jour
   la croyance en **log-odds** ::

       logit(p) = logit(p0) + Σ ±force_i

   avec ``p = σ(logit)``. C'est un naïve Bayes : simple, explicable, et
   révisable. Une hypothèse n'est *jamais* un finding : elle devient « appuyée »
   puis « confirmée » seulement si les preuves s'accumulent.

2. **Graphe d'attaque.** Les hypothèses suffisamment appuyées donnent à
   l'attaquant des *capacités* (accès distant, exécution, accès aux données,
   mouvement latéral). On compose ensuite ces capacités en **chemins d'attaque**
   (entrée → exécution →élévation → latéralisation → données), avec une
   probabilité de succès multiplicative et un impact. C'est ce que la littérature
   appelle l'*attack path analysis*.

3. **Planification par valeur attendue.** Pour chaque hypothèse encore ouverte,
   on estime la valeur d'information d'une vérification ::

       EV = p·(1-p) · impact · exposition / coût

   ``p(1-p)`` est maximal quand on ne sait pas : on vérifie donc d'abord ce qui
   est à la fois incertain et grave. Le budget d'actions est borné
   (``max_plan_actions``) : le bot ne part pas en scan massif.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from core.context import Context, Finding, Service
from core.cvss import base_score
from core.knowledge import (
    HypothesisTemplate,
    hypotheses_for,
    known_cves,
)
from core.scope import Scope

HypothesisStatus = Literal["open", "supported", "refuted", "confirmed"]

#: Échelle des preuves en log-odds (une preuve « forte » vaut ±2.2, soit un
#: rapport de vraisemblance d'environ 9:1).
EVIDENCE_SCALE = 2.2

#: Seuils de bascule d'état d'une hypothèse.
CONFIRMED_AT = 0.90
SUPPORTED_AT = 0.65
REFUTED_AT = 0.15

#: Seuil de composition des chemins d'attaque. Plus bas que ``SUPPORTED_AT`` :
#: un maillon de chaîne est par nature incertain. La probabilité du chemin est
#: le produit de ses maillons, donc un scénario spéculatif reste en bas du
#: classement au lieu d'être censuré (ou pire, affiché comme acquis).
PATH_CHAIN_AT = 0.20

#: Capacités qui ouvrent un chemin d'attaque (point d'entrée).
#: ``configuration_weakness`` en fait partie : une mauvaise configuration
#: exploitable donne la main sans qu'une CVE soit prouvée. ``data_access`` aussi :
#: une base joignable sans authentification n'a besoin d'aucune étape préalable
#: pour livrer ses données — c'est déjà l'impact.
ENTRY_CAPABILITIES = ("remote_access", "exploitation", "configuration_weakness", "data_access")

#: Coût relatif des vérifications (utilisé par le planificateur).
PROBE_COST = {"fingerprint": 1.0, "http": 1.5, "auth": 2.0, "protocol": 2.5, "exploit": 4.0}

#: Capacités offensives dérivées des catégories d'hypothèses.
CATEGORY_CAPABILITY = {
    "exposed_service": "remote_access",
    "misconfig": "configuration_weakness",
    "weak_auth": "credential_access",
    "outdated": "exploitation",
    "info_leak": "reconnaissance",
    "cleartext": "credential_capture",
}

#: Tactiques MITRE ATT&CK associées à chaque capacité (pour le graphe).
CAPABILITY_TACTIC = {
    "reconnaissance": ("Reconnaissance", "T1592"),
    "credential_capture": ("Credential Access", "T1040"),
    "credential_access": ("Credential Access", "T1078"),
    "remote_access": ("Initial Access", "T1133"),
    "exploitation": ("Initial Access", "T1190"),
    # Une mauvaise configuration exploitable sur un service exposé sert d'abord
    # à *entrer* (T1190, exploitation d'une application exposée). L'étiqueter
    # « Privilege Escalation » (T1068) était trompeur : une absence d'en-têtes
    # de sécurité n'élève aucun privilège.
    "configuration_weakness": ("Initial Access", "T1190"),
    #: Durcissement incomplet : n'ouvre aucun chemin à lui seul.
    "hardening": ("Defense Evasion", "T1562"),
    "execution": ("Execution", "T1059"),
    "lateral_movement": ("Lateral Movement", "T1021"),
    "data_access": ("Collection", "T1005"),
    "exfiltration": ("Exfiltration", "T1041"),
}


# --------------------------------------------------------------------------- #
# Probabilités
# --------------------------------------------------------------------------- #
def _clamp(value: float, low: float = 0.001, high: float = 0.999) -> float:
    return max(low, min(high, value))


def logit(probability: float) -> float:
    p = _clamp(probability)
    return math.log(p / (1 - p))


def sigmoid(value: float) -> float:
    return 1 / (1 + math.exp(-value))


def posterior(prior: float, evidence: Sequence[float]) -> float:
    """Probabilité a posteriori après un lot de preuves signées.

    >>> round(posterior(0.5, [2.2]), 3)
    0.9
    >>> round(posterior(0.5, [-2.2]), 3)
    0.1
    """
    return sigmoid(logit(prior) + sum(evidence))


def status_for(probability: float) -> HypothesisStatus:
    """Traduit une probabilité en état lisible (et donc en action possible)."""
    if probability >= CONFIRMED_AT:
        return "confirmed"
    if probability >= SUPPORTED_AT:
        return "supported"
    if probability <= REFUTED_AT:
        return "refuted"
    return "open"


# --------------------------------------------------------------------------- #
# Modèle
# --------------------------------------------------------------------------- #
@dataclass
class Evidence:
    """Élément observé qui appuie ou contredit une hypothèse."""

    description: str
    strength: float                      # 0..1, converti en ±EVIDENCE_SCALE
    supports: bool = True
    origin: str = "observation"

    def weight(self) -> float:
        magnitude = EVIDENCE_SCALE * max(0.0, min(1.0, self.strength))
        return magnitude if self.supports else -magnitude


@dataclass
class Hypothesis:
    """Hypothèse d'attaque instanciée sur un service précis."""

    id: str
    host: str
    service_key: str
    template: HypothesisTemplate
    prior: float = 0.5
    evidence: list[Evidence] = field(default_factory=list)
    cvss_vector: str = ""
    cve: str = ""

    # ------------------------------------------------------------------ #
    @property
    def key(self) -> str:
        return self.template.key

    @property
    def title(self) -> str:
        return self.template.title

    @property
    def probability(self) -> float:
        return posterior(self.prior, [e.weight() for e in self.evidence])

    @property
    def status(self) -> HypothesisStatus:
        return status_for(self.probability)

    @property
    def cvss(self) -> float:
        try:
            return base_score(self.cvss_vector or self.template.vector)
        except Exception:
            return 0.0

    @property
    def capability(self) -> str:
        """Capacité offensive offerte par l'hypothèse.

        Un template peut l'imposer (``data_access`` pour une base joignable) ;
        sinon elle se déduit de la catégorie.
        """
        return self.template.capability or CATEGORY_CAPABILITY.get(
            self.template.category, "reconnaissance"
        )

    def add_evidence(self, description: str, strength: float, *, supports: bool = True, origin: str = "observation") -> Hypothesis:
        """Ajoute une preuve et retourne l'hypothèse (chaînable)."""
        self.evidence.append(Evidence(description, strength, supports, origin))
        return self

    def expected_risk(self, exposure: float = 1.0) -> float:
        """Risque attendu 0..10 : probabilité × impact CVSS × exposition."""
        return round(min(10.0, self.probability * self.cvss * _clamp(exposure, 0.1, 1.0)), 2)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "host": self.host,
            "service": self.service_key,
            "key": self.key,
            "title": self.title,
            "category": self.template.category,
            "status": self.status,
            "probability": round(self.probability, 3),
            "prior": round(self.prior, 3),
            "cvss": self.cvss,
            "cve": self.cve,
            "mitre": list(self.template.mitre),
            "evidence": [f"{'+' if e.supports else '-'}{e.description}" for e in self.evidence],
            "check": self.template.check,
            "remediation": self.template.remediation,
            "controls": list(self.template.controls),
            "rationale": self.template.rationale,
        }


@dataclass
class AttackStep:
    """Une étape du graphe d'attaque (tactique + technique + cible)."""

    tactic: str
    technique: str
    description: str
    host: str


@dataclass
class AttackPath:
    """Chaîne d'attaque complète, avec probabilité et impact agrégés."""

    name: str
    steps: list[AttackStep]
    probability: float
    impact: float
    hypotheses: list[str] = field(default_factory=list)

    @property
    def score(self) -> float:
        """Criticité du chemin : probabilité × impact (0..10)."""
        return round(min(10.0, self.probability * self.impact), 2)

    @property
    def steps_summary(self) -> str:
        return " → ".join(step.description for step in self.steps)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "score": self.score,
            "probability": round(self.probability, 3),
            "impact": round(self.impact, 2),
            "steps": [
                {"tactic": s.tactic, "technique": s.technique, "description": s.description, "host": s.host}
                for s in self.steps
            ],
            "hypotheses": self.hypotheses,
        }


@dataclass
class PlannedAction:
    """Action recommandée par le planificateur, avec sa justification."""

    order: int
    phase: str
    host: str
    action: str
    hypothesis_id: str
    expected_value: float
    reason: str
    #: Service visé (``"10.0.0.5:8443/tcp"``). Le plan raisonne par service :
    #: sans cette clé, deux actions sur le même hôte mais des ports différents
    #: s'affichaient comme deux lignes identiques dans le rapport.
    service_key: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "order": self.order,
            "phase": self.phase,
            "host": self.host,
            "service": self.service_key,
            "action": self.action,
            "hypothesis": self.hypothesis_id,
            "expected_value": round(self.expected_value, 2),
            "reason": self.reason,
        }


@dataclass
class ReasoningResult:
    """Sortie complète du raisonneur : hypothèses, chemins, plan, récit."""

    hypotheses: list[Hypothesis] = field(default_factory=list)
    paths: list[AttackPath] = field(default_factory=list)
    plan: list[PlannedAction] = field(default_factory=list)
    narrative: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "hypotheses": [h.as_dict() for h in self.hypotheses],
            "attack_paths": [p.as_dict() for p in self.paths],
            "plan": [a.as_dict() for a in self.plan],
            "narrative": list(self.narrative),
            "stats": dict(self.stats),
        }

    def by_status(self, status: HypothesisStatus) -> list[Hypothesis]:
        return [h for h in self.hypotheses if h.status == status]


# --------------------------------------------------------------------------- #
# Construction des hypothèses
# --------------------------------------------------------------------------- #
def _finding_supports(finding: Finding) -> bool:
    return finding.severity in {"critical", "high", "medium"} and finding.confidence in {"confirmed", "firm"}


def _evidence_from_findings(template: HypothesisTemplate, host_findings: Iterable[Finding]) -> list[Evidence]:
    """Transforme les findings existants en preuves pour une hypothèse.

    Le rapprochement est **textuel et explicite** : on ne devine pas. Si un
    finding mentionne un mot-clé de l'hypothèse (smb, ldap, tls, redis…), on
    l'utilise comme indice ; la force dépend de la confiance du finding.
    """
    keywords = {
        "smb-signing-disabled": ("smb", "signature", "signing", "ntlm"),
        "smb-v1-enabled": ("smbv1", "smb1", "smb v1"),
        "smb-null-session": ("session nulle", "null session", "anonyme"),
        "rdp-nla-disabled": ("rdp", "nla"),
        "ldap-anonymous-bind": ("ldap", "annuaire", "bind"),
        "ldap-cleartext": ("ldap", "389"),
        "winrm-exposed": ("winrm", "5985", "5986"),
        "telnet-cleartext": ("telnet",),
        "ftp-anonymous": ("ftp", "anonymous"),
        "ssh-password-auth": ("ssh", "mot de passe", "password"),
        "http-missing-headers": ("header", "csp", "hsts", "en-tête"),
        "http-directory-listing": ("index of", "listing", "répertoire"),
        "http-admin-panel": ("admin", "manager", "console"),
        "http-version-disclosure": ("server:", "version", "fingerprint"),
        "tls-weak-config": ("tls", "ssl", "cipher", "https"),
        "db-exposed": ("mysql", "postgres", "mssql", "oracle", "base de données"),
        "redis-noauth": ("redis", "6379"),
        "mongodb-noauth": ("mongo", "27017"),
        "elasticsearch-open": ("elastic", "9200"),
        "vnc-noauth": ("vnc", "5900"),
        "default-credentials": ("défaut", "default", "faible", "weak password"),
    }.get(template.key, ())

    evidence: list[Evidence] = []
    for finding in host_findings:
        blob = f"{finding.title} {finding.detail} {finding.evidence}".lower()
        if not any(keyword in blob for keyword in keywords):
            continue
        if not _finding_supports(finding):
            continue
        strength = 0.9 if finding.confidence == "confirmed" else 0.6
        evidence.append(Evidence(
            f"finding « {finding.title} » ({finding.confidence}, {finding.severity})",
            strength,
            origin=finding.source_module or "finding",
        ))
    return evidence


def _service_evidence(service: Service, template: HypothesisTemplate) -> list[Evidence]:
    """Preuves « faibles » déduites du seul fingerprint (bannière, version)."""
    evidence: list[Evidence] = []
    if service.version and template.category == "outdated":
        evidence.append(Evidence(f"version exposée : {service.version}", 0.25))
    if service.product and template.key in {"http-version-disclosure", "http-missing-headers"}:
        evidence.append(Evidence(f"produit identifié : {service.product}", 0.2))
    return evidence


def build_hypotheses(ctx: Context) -> list[Hypothesis]:
    """Instancie les hypothèses pour tous les services observés.

    Le résultat est déterministe : même contexte ⇒ mêmes hypothèses, ce qui rend
    le raisonnement testable et reproductible (argument fort en audit).
    """
    hypotheses: list[Hypothesis] = []
    for host_address in sorted(ctx.hosts):
        host = ctx.hosts[host_address]
        host_findings = [f for f in ctx.findings if f.host == host_address]
        for service in host.services:
            for template in hypotheses_for(service):
                hyp = Hypothesis(
                    id=f"{host_address}:{service.port}:{template.key}",
                    host=host_address,
                    service_key=service.key(),
                    template=template,
                    prior=template.prior,
                )
                for ev in _service_evidence(service, template):
                    hyp.add_evidence(ev.description, ev.strength, origin="fingerprint")
                for ev in _evidence_from_findings(template, host_findings):
                    hyp.add_evidence(ev.description, ev.strength, origin=ev.origin)
                for cve, fix, vector in known_cves(service):
                    hyp.cve = cve
                    hyp.cvss_vector = vector
                    hyp.add_evidence(f"fingerprint compatible avec {cve}", 0.75, origin="cve")
                    hyp.template = _with_remediation(hyp.template, fix)
                hypotheses.append(hyp)
    return hypotheses


def _with_remediation(template: HypothesisTemplate, remediation: str) -> HypothesisTemplate:
    """Retourne une copie du template avec un correctif spécifique (CVE connue)."""
    from dataclasses import replace

    if remediation in template.remediation:
        return template
    return replace(template, remediation=f"{template.remediation} Correctif : {remediation}")


# --------------------------------------------------------------------------- #
# Exposition et graphe d'attaque
# --------------------------------------------------------------------------- #
#: Ports dont l'exposition augmente mécaniquement la surface (administration).
ADMIN_PORTS = frozenset({22, 23, 3389, 5985, 5986, 139, 445, 389, 636})
#: Ports de données : compromission = impact métier direct.
DATA_PORTS = frozenset({1433, 1521, 3306, 5432, 6379, 27017, 9200, 11211})


def exposure_factor(host: str, services: Sequence[Service]) -> float:
    """Facteur d'exposition 0..1 d'un hôte (pour pondérer le risque).

    Heuristique volontairement simple et documentée : un hôte qui expose des
    services d'administration et/ou une IP publique est plus exposé qu'un hôte
    qui ne publie qu'un site vitrine.
    """
    if not services:
        return 0.2
    score = 0.45
    ports = {s.port for s in services}
    score += 0.08 * min(len(ports & ADMIN_PORTS), 3)
    score += 0.10 * min(len(ports & DATA_PORTS), 2)
    try:
        if ipaddress.ip_address(host).is_global:
            score += 0.15
    except ValueError:
        score += 0.05  # nom DNS : exposé par définition
    return round(min(1.0, score), 3)


def _capabilities(hypotheses: Iterable[Hypothesis], minimum: float = SUPPORTED_AT) -> dict[str, list[Hypothesis]]:
    caps: dict[str, list[Hypothesis]] = {}
    for hyp in hypotheses:
        if hyp.probability >= minimum:
            caps.setdefault(hyp.capability, []).append(hyp)
    return caps


def _shared_network(a: str, b: str) -> bool:
    """Deux hôtes sont-ils sur le même /24 (proxy simple d'un même segment) ?"""
    try:
        return ipaddress.ip_network(f"{a}/24", strict=False) == ipaddress.ip_network(f"{b}/24", strict=False)
    except ValueError:
        return a.split(".")[0] == b.split(".")[0]


def build_attack_paths(
    ctx: Context,
    hypotheses: Sequence[Hypothesis],
    *,
    max_paths: int = 8,
    max_depth: int = 4,
) -> list[AttackPath]:
    """Compose les capacités en chemins d'attaque classés par criticité.

    Règles de composition (explicites, donc auditables) :

    * un **point d'entrée** est une capacité qui donne la main sur l'hôte :
      ``remote_access`` (service d'accès), ``exploitation`` (faille
      exploitable) ou ``configuration_weakness`` (mauvaise configuration
      exploitable). Exiger un exploit *confirmé* rendait la section toujours
      vide : en audit, aucune faille n'est prouvée, et le rapport affichait
      « 0 chemin » alors que la surface, elle, était bien réelle ;
    * la **reconnaissance** observée (version divulguée, bannière) est placée
      en première étape quand elle existe : c'est ainsi qu'un attaquant
      choisit son exploit, et cela documente la source de la décision ;
    * ``data_access`` puis ``exfiltration`` prolongent le chemin vers l'impact
      métier (lecture de données, puis sortie) ;
    * ``credential_access`` / ``credential_capture`` → mouvement latéral vers
      un hôte du même segment qui expose SMB/LDAP/WinRM ;
    * au-delà de ``max_depth`` étapes, la chaîne est tronquée : pas de scénario
      romanesque.

    La probabilité d'un chemin est le **produit** des probabilités de ses
    maillons : un chemin long et spéculatif descend donc naturellement dans le
    classement, sans qu'il faille l'interdire. C'est ce qui permet d'afficher un
    scénario plausible sans lui donner le poids d'un fait.
    """
    paths: list[AttackPath] = []
    by_host: dict[str, list[Hypothesis]] = {}
    for hyp in hypotheses:
        by_host.setdefault(hyp.host, []).append(hyp)

    # Seuil bas volontaire : un maillon « ouvert » reste une hypothèse de chaîne.
    host_caps = {host: _capabilities(hyps, PATH_CHAIN_AT) for host, hyps in by_host.items()}

    # --- 1. Chemins d'entrée (un seul hôte) ------------------------------- #
    for host, caps in host_caps.items():
        for capability in ENTRY_CAPABILITIES:
            for hyp in caps.get(capability, [])[:2]:
                tactic, technique = CAPABILITY_TACTIC[capability]
                steps: list[AttackStep] = []
                probabilities = [hyp.probability]
                impacts = [hyp.cvss]
                used = [hyp.id]

                # 1a. Reconnaissance préalable, si elle a réellement été observée.
                recon = (caps.get("reconnaissance") or [None])[0]
                if recon is not None:
                    steps.append(AttackStep(
                        "Reconnaissance", "T1592", f"{recon.title} — choix de l'exploit", host,
                    ))
                    probabilities.append(recon.probability)
                    impacts.append(recon.cvss)
                    used.insert(0, recon.id)

                # 1b. Point d'entrée. Quand la capacité EST l'accès aux données
                # (base joignable), l'étape d'entrée est déjà la collection.
                steps.append(AttackStep(tactic, technique, f"{hyp.title} sur {host}", host))

                # 1c. Impact : accès aux données puis exfiltration.
                data_hyp = None if capability == "data_access" else (caps.get("data_access") or [None])[0]
                if capability == "data_access":
                    # Rayon d'action direct : sortie des données, sans étape inventée.
                    steps.append(AttackStep(
                        "Exfiltration", "T1041", f"sortie des données hors de {host}", host,
                    ))
                if data_hyp is not None:
                    steps.append(AttackStep(
                        "Collection", "T1005",
                        f"accès aux données via {data_hyp.service_key}", host,
                    ))
                    probabilities.append(data_hyp.probability)
                    impacts.append(data_hyp.cvss)
                    used.append(data_hyp.id)
                    exfil = (caps.get("exfiltration") or [None])[0]
                    steps.append(AttackStep(
                        "Exfiltration", "T1041",
                        f"sortie des données hors de {host}", host,
                    ))
                    if exfil is not None:
                        probabilities.append(exfil.probability)
                        used.append(exfil.id)

                probability = 1.0
                for value in probabilities:
                    probability *= value
                if capability == "data_access":
                    suffix = " — exposition directe des données"
                elif data_hyp is not None:
                    suffix = " puis collecte de données"
                else:
                    suffix = ""
                paths.append(AttackPath(
                    name=f"Compromission de {host}{suffix}",
                    steps=steps[:max_depth],
                    probability=round(probability, 4),
                    impact=max(impacts),
                    hypotheses=used,
                ))

    # --- 2. Mouvement latéral --------------------------------------------- #
    for source_host, caps in host_caps.items():
        pivot = caps.get("credential_access") or caps.get("credential_capture")
        if not pivot:
            continue
        pivot_hyp = pivot[0]
        for target_host, target_caps in host_caps.items():
            if target_host == source_host or not _shared_network(source_host, target_host):
                continue
            lateral = target_caps.get("remote_access")
            if not lateral:
                continue
            lateral_hyp = lateral[0]
            steps = [
                AttackStep("Credential Access", "T1078", f"identifiants obtenus sur {source_host} ({pivot_hyp.title})", source_host),
                AttackStep("Lateral Movement", "T1021", f"réutilisation vers {target_host} ({lateral_hyp.title})", target_host),
            ]
            impact = max(pivot_hyp.cvss, lateral_hyp.cvss)
            probability = pivot_hyp.probability * lateral_hyp.probability * 0.8
            if "data_access" in target_caps:
                data_hyp = target_caps["data_access"][0]
                steps.append(AttackStep("Exfiltration", "T1041", f"collecte de données sur {target_host}", target_host))
                impact = max(impact, data_hyp.cvss)
                probability *= data_hyp.probability
            paths.append(AttackPath(
                name=f"Latéralisation {source_host} → {target_host}",
                steps=steps[:max_depth],
                probability=probability,
                impact=impact,
                hypotheses=[pivot_hyp.id, lateral_hyp.id],
            ))

    # --- 3. Déduplication + classement ------------------------------------ #
    unique: dict[str, AttackPath] = {}
    for path in paths:
        unique.setdefault(path.steps_summary, path)
    ranked = sorted(unique.values(), key=lambda p: p.score, reverse=True)
    return ranked[:max_paths]


# --------------------------------------------------------------------------- #
# Planification
# --------------------------------------------------------------------------- #
#: Nature de vérification par catégorie d'hypothèse (utilisée pour le coût).
PROBE_KIND = {
    "info_leak": "fingerprint",
    "misconfig": "http",
    "weak_auth": "auth",
    "cleartext": "protocol",
    "exposed_service": "fingerprint",
    "outdated": "fingerprint",
}

PHASE_FOR_KIND = {
    "fingerprint": "enum",
    "http": "enum",
    "protocol": "enum",
    "auth": "validate",
    "exploit": "exploit",
}


def plan_actions(
    hypotheses: Sequence[Hypothesis],
    *,
    budget: int = 12,
    expose: dict[str, float] | None = None,
) -> list[PlannedAction]:
    """Sélectionne les vérifications les plus rentables (budget borné).

    Critère : ``EV = p(1-p) × impact × exposition / coût``. On vérifie donc en
    priorité ce qui est **incertain et grave**, pas ce qui est déjà prouvé (une
    hypothèse confirmée coûte de l'énergie sans rien apprendre) ni ce qui est
    déjà réfuté.
    """
    expose = expose or {}
    candidates: list[tuple[float, Hypothesis]] = []
    for hyp in hypotheses:
        if hyp.status in {"confirmed", "refuted"}:
            continue
        uncertainty = hyp.probability * (1 - hyp.probability)
        impact = hyp.cvss / 10.0
        cost = PROBE_COST.get(PROBE_KIND.get(hyp.template.category, "fingerprint"), 2.0)
        value = (uncertainty * impact * expose.get(hyp.host, 0.5)) / cost
        candidates.append((value, hyp))

    candidates.sort(key=lambda item: (-item[0], item[1].id))
    plan: list[PlannedAction] = []
    for order, (value, hyp) in enumerate(candidates[: max(0, budget)], start=1):
        kind = PROBE_KIND.get(hyp.template.category, "fingerprint")
        plan.append(PlannedAction(
            order=order,
            phase=PHASE_FOR_KIND.get(kind, "enum"),
            host=hyp.host,
            service_key=hyp.service_key,
            action=hyp.template.check,
            hypothesis_id=hyp.id,
            expected_value=value,
            reason=(
                f"« {hyp.title} » : probabilité {hyp.probability:.0%}, impact CVSS {hyp.cvss:.1f}. "
                f"Vérifier maintenant lève une incertitude à fort enjeu."
            ),
        ))
    return plan


# --------------------------------------------------------------------------- #
# Façade
# --------------------------------------------------------------------------- #
def _narrative(ctx: Context, hypotheses: Sequence[Hypothesis], paths: Sequence[AttackPath], plan: Sequence[PlannedAction]) -> list[str]:
    """Récit du raisonnement — c'est la section « comment le bot a décidé »."""
    lines: list[str] = []
    services = ctx.all_services()
    # Même exigence que le rapport : ce qui vient d'un fichier scanner n'a pas
    # été observé par cet outil, et ne doit donc pas être annoncé comme tel.
    imported = sum(
        1 for svc in services if (svc.method or "").lower() == "scanner"
    )
    origin = (
        f" dont {imported} issu(s) d'un import scanner, non recontacté(s)"
        if imported
        else ""
    )
    # « Observé » et « non recontacté » dans la même phrase se contrediraient :
    # quand une partie vient d'un fichier, on dit « relevé », qui reste vrai.
    verb = "relevé" if imported else "observé"
    lines.append(
        f"J'ai {verb} {len(ctx.hosts)} hôte(s) et {len(services)} service(s){origin}. "
        f"J'en déduis {len(hypotheses)} hypothèse(s) d'attaque, dont "
        f"{sum(1 for h in hypotheses if h.status == 'confirmed')} confirmée(s) et "
        f"{sum(1 for h in hypotheses if h.status == 'supported')} fortement appuyée(s)."
    )
    if not hypotheses:
        lines.append(
            "Aucun service ne correspond à une classe de risque connue de la base : "
            "je ne produis pas de conclusion faute de matière, plutôt que d'inventer un finding."
        )
        return lines

    # Les hypothèses sont instanciées **par service** : deux ports portant la
    # même faiblesse produisaient « X (85%), X (85%) », qui se lit comme un
    # doublon de calcul. On regroupe donc par titre et on dit combien de
    # services sont concernés.
    grouped: dict[str, list[Hypothesis]] = {}
    for hypothesis in hypotheses:
        grouped.setdefault(hypothesis.title, []).append(hypothesis)

    ranked = sorted(
        grouped.items(),
        key=lambda item: max(h.expected_risk() for h in item[1]),
        reverse=True,
    )[:3]

    def _describe(title: str, group: list[Hypothesis]) -> str:
        covered = {h.service_key for h in group}  # pas `services` : déjà pris plus haut
        probability = max(h.probability for h in group)
        suffix = f", sur {len(covered)} services" if len(covered) > 1 else ""
        return f"« {title} » ({probability:.0%}{suffix})"

    details = ", ".join(_describe(title, group) for title, group in ranked)
    # Le classement est fait par risque attendu (probabilité × impact), pas par
    # probabilité seule : un 55 % sur une faille grave passe avant un 75 % sur
    # une faille mineure. La phrase doit donc le dire, sinon le lecteur croit à
    # une erreur de tri.
    lines.append(
        "Les risques prioritaires, classés par probabilité × impact, sont : "
        f"{details}."
    )

    if paths:
        best = paths[0]
        # Les chemins sont classés par criticité (probabilité × impact), pas par
        # longueur : dire « le plus court » annonçait un critère de tri faux.
        start, end = best.steps[0].host, best.steps[-1].host
        # Sur une cible unique, « relie X à X » se lit comme une erreur : c'est
        # pourtant le cas normal d'une compromission latérale sur le même hôte.
        where = (
            f"tient en {len(best.steps)} étape(s) sur {start}"
            if start == end
            else f"relie {start} à {end} en {len(best.steps)} étape(s)"
        )
        lines.append(
            f"Le chemin d'attaque le plus critique (probabilité × impact) {where} "
            f"(probabilité {best.probability:.0%}, impact CVSS {best.impact:.1f}). "
            "Il n'est pas exploité automatiquement : il est proposé à l'opérateur."
        )
    else:
        lines.append(
            "Aucune chaîne complète n'est établie : les hypothèses restent isolées, "
            "ce qui signifie que la compromission demanderait une étape supplémentaire non observée."
        )

    if plan:
        first = plan[0]
        lines.append(
            f"Ma prochaine action la plus rentable est de vérifier « {first.action} » sur {first.host} "
            f"(valeur attendue {first.expected_value:.2f}). Je m'arrête à {len(plan)} action(s) "
            "pour respecter le budget et la furtivité."
        )
    return lines


def reason(ctx: Context, scope: Scope | None = None, *, budget: int = 12, max_paths: int = 8, max_depth: int = 4) -> ReasoningResult:
    """Point d'entrée : produit l'analyse complète à partir du contexte.

    Aucune entrée/sortie réseau : le résultat est reproductible et testable.
    """
    hypotheses = build_hypotheses(ctx)
    expose = {
        host: exposure_factor(host, ctx.hosts[host].services) for host in ctx.hosts
    }
    paths = build_attack_paths(ctx, hypotheses, max_paths=max_paths, max_depth=max_depth)
    plan = plan_actions(hypotheses, budget=budget, expose=expose)
    stats = {
        "hosts": len(ctx.hosts),
        "services": len(ctx.all_services()),
        "hypotheses": len(hypotheses),
        "confirmed": sum(1 for h in hypotheses if h.status == "confirmed"),
        "supported": sum(1 for h in hypotheses if h.status == "supported"),
        "open": sum(1 for h in hypotheses if h.status == "open"),
        "refuted": sum(1 for h in hypotheses if h.status == "refuted"),
        "paths": len(paths),
        "exposure": expose,
    }
    return ReasoningResult(
        hypotheses=hypotheses,
        paths=paths,
        plan=plan,
        narrative=_narrative(ctx, hypotheses, paths, plan),
        stats=stats,
    )


def attach_finding(ctx: Context, hypothesis: Hypothesis, *, severity: str | None = None) -> Finding:
    """Crée un finding **à partir d'une hypothèse confirmée**.

    Utilisé par les modules qui veulent publier un constat : la sévérité vient
    du CVSS calculé, la preuve est la liste des éléments observés, et le
    finding porte l'hypothèse d'origine pour la traçabilité.
    """
    from core.redact import redact_text

    observed = "; ".join(e.description for e in hypothesis.evidence if e.supports) or "observation directe"
    finding = Finding(
        host=hypothesis.host,
        title=hypothesis.title,
        severity=severity or _severity_from_cvss(hypothesis.cvss),
        detail=hypothesis.template.rationale,
        evidence=redact_text(f"{hypothesis.service_key} | {observed}"),
        source_module="ai-planner",
        cve=hypothesis.cve,
        cvss=hypothesis.cvss if hypothesis.cvss > 0 else None,
        attack_refs=list(hypothesis.template.mitre),
        remediation=hypothesis.template.remediation,
        confidence="confirmed" if hypothesis.status == "confirmed" else "firm",
        steps=[hypothesis.template.check] + [e.description for e in hypothesis.evidence[:3]],
    )
    ctx.add_finding(finding)
    return finding


def _severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


__all__ = [
    "AttackPath",
    "AttackStep",
    "Evidence",
    "Hypothesis",
    "PlannedAction",
    "ReasoningResult",
    "attach_finding",
    "build_attack_paths",
    "build_hypotheses",
    "exposure_factor",
    "logit",
    "plan_actions",
    "posterior",
    "reason",
    "sigmoid",
    "status_for",
]
