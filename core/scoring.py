"""scoring.py — Score de risque global **et par cible**, explicable.

Un « score de risque » qui additionne des sévérités est un mauvais score : il
sature à 100 dès trois findings et ne dit rien de la cible réellement critique.
Ici on modélise un risque **par hôte**, avec une agrégation saturante :

    risque(hôte) = 1 − Π (1 − r_i)

où chaque ``r_i`` est la contribution d'un finding, bornée à [0, 1]. Cette
formule a deux propriétés utiles :

* elle ne dépasse jamais 100 % (pas de saturation artificielle) ;
* elle traduit la redondance : dix findings « moyens » sur la même faille
  n'équivalent pas à dix risques indépendants.

Chaque contribution vaut ``CVSS/10 × confiance × exposition × criticité``.
On distingue volontairement :

* ``score``     — risque **démontré** (findings existants) ;
* ``potential`` — risque **potentiel** si les hypothèses appuyées se confirment.

Cette séparation est ce qui permet d'écrire un rapport honnête : « voici ce qui
est prouvé, voici ce qui reste à vérifier ».
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.context import Context
from core.reasoning import ReasoningResult, exposure_factor

#: Conversion sévérité → intervalle CVSS. Sert uniquement de **repli** quand le
#: finding ne porte pas de score CVSS réel : on prend alors le milieu de
#: l'intervalle de sévérité, ce que le rapport signale explicitement par « est. ».
SEVERITY_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.5}


def finding_cvss(finding: Any) -> tuple[float, bool]:
    """Score CVSS d'un finding et son origine.

    Renvoie ``(score, est_reel)``. ``est_reel`` vaut ``True`` quand le score
    provient d'un vecteur CVSS 3.1, de la NVD ou d'un bulletin éditeur ; il vaut
    ``False`` quand on a dû estimer le score depuis l'intervalle de sévérité.
    Cette distinction est la seule façon honnête d'afficher un CVSS : mélanger
    une valeur mesurée et une valeur estimée dans la même colonne serait trompeur.
    """
    raw = getattr(finding, "cvss", None)
    if isinstance(raw, (int, float)) and 0.0 < float(raw) <= 10.0:
        return float(raw), True
    severity = (getattr(finding, "severity", "") or "info").lower()
    return SEVERITY_CVSS.get(severity, 0.5), False


#: Fiabilité de la preuve : un finding « scanner » ne pèse pas comme un PoC.
#: Poids de la confiance dans le score. ``refuted`` = 0.0 : un constat démenti par
#: un test négatif ne doit plus peser dans le risque affiché.
CONFIDENCE_FACTOR = {"confirmed": 1.0, "firm": 0.8, "tentative": 0.45,
                     "scanner": 0.3, "refuted": 0.0}

#: Poids de la criticité métier du service concerné.
ASSET_FACTOR = {"critical": 1.15, "high": 1.05, "medium": 1.0, "low": 0.9}

LABEL_BANDS = ((80, "CRITIQUE"), (60, "ÉLEVÉ"), (35, "MODÉRÉ"), (15, "FAIBLE"), (0, "MINIME"))


@dataclass
class Contribution:
    """Détail d'un facteur de risque (pour l'annexe « pourquoi ce score »)."""

    label: str
    weight: float

    def as_dict(self) -> dict[str, Any]:
        return {"label": self.label, "weight": round(self.weight, 3)}


@dataclass
class HostRisk:
    """Risque d'une cible : score démontré, potentiel, et facteurs."""

    host: str
    score: float = 0.0
    potential: float = 0.0
    exposure: float = 0.5
    findings: int = 0
    critical: int = 0
    high: int = 0
    max_cvss: float = 0.0
    #: ``True`` si le CVSS max provient d'une source réelle (vecteur/NVD).
    max_cvss_real: bool = False
    contributions: list[Contribution] = field(default_factory=list)

    @property
    def label(self) -> str:
        return label_for(self.score)

    @property
    def potential_label(self) -> str:
        return label_for(self.potential)

    def as_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "score": round(self.score, 1),
            "label": self.label,
            "potential": round(self.potential, 1),
            "potential_label": self.potential_label,
            "exposure": round(self.exposure, 3),
            "findings": self.findings,
            "critical": self.critical,
            "high": self.high,
            "max_cvss": round(self.max_cvss, 1),
            "max_cvss_real": self.max_cvss_real,
            "contributions": [c.as_dict() for c in self.contributions],
        }


@dataclass
class RiskAssessment:
    """Résultat complet, sérialisable dans les quatre formats de rapport."""

    score: float
    label: str
    hosts: list[HostRisk] = field(default_factory=list)
    method: str = ""
    factors: dict[str, Any] = field(default_factory=dict)

    @property
    def top_host(self) -> HostRisk | None:
        return max(self.hosts, key=lambda h: h.score, default=None)

    @property
    def critical_hosts(self) -> list[HostRisk]:
        return [h for h in self.hosts if h.score >= 60]

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 1),
            "label": self.label,
            "method": self.method,
            "factors": self.factors,
            "hosts": [h.as_dict() for h in self.hosts],
        }


def label_for(score: float) -> str:
    for threshold, label in LABEL_BANDS:
        if score >= threshold:
            return label
    return "MINIME"


def _confidence(finding: Any) -> float:
    return CONFIDENCE_FACTOR.get((getattr(finding, "confidence", "") or "tentative").lower(), 0.45)


def _asset_factor(ctx: Context, host: str) -> float:
    from core.knowledge import criticality_for

    host_obj = ctx.hosts.get(host)
    if not host_obj or not host_obj.services:
        return 1.0
    values = [ASSET_FACTOR.get(criticality_for(svc), 1.0) for svc in host_obj.services]
    return max(values) if values else 1.0


def _max_cvss(findings: list[Any]) -> tuple[float, bool]:
    """CVSS le plus élevé d'un lot de findings, et l'origine de cette valeur."""
    best: tuple[float, bool] = (0.0, False)
    for finding in findings:
        score, real = finding_cvss(finding)
        # À score égal, une valeur réelle prime sur une estimation.
        if score > best[0] or (score == best[0] and real and not best[1]):
            best = (score, real)
    return best


def assess(ctx: Context, reasoning: ReasoningResult | None = None) -> RiskAssessment:
    """Calcule le risque par hôte puis le risque global.

    Le score global n'est pas une simple moyenne : il vaut
    ``0.65 × pire_hôte + 0.35 × moyenne``. Objectif : ne pas diluer une cible
    critique dans un parc de machines saines.
    """
    hosts = sorted(ctx.hosts) or sorted({f.host for f in ctx.findings})
    host_risks: list[HostRisk] = []

    for host in hosts:
        host_obj = ctx.hosts.get(host)
        services = host_obj.services if host_obj else []
        exposure = exposure_factor(host, services)
        asset = _asset_factor(ctx, host)
        findings = [f for f in ctx.findings if f.host == host]
        contributions: list[Contribution] = []
        survival = 1.0

        for finding in findings:
            severity = (finding.severity or "info").lower()
            cvss, real = finding_cvss(finding)
            risk = min(1.0, (cvss / 10.0) * _confidence(finding) * exposure * asset)
            survival *= (1 - risk)
            suffix = "" if real else " (CVSS est.)"
            contributions.append(Contribution(f"{severity} · {finding.title[:70]}{suffix}", risk))

        score = (1 - survival) * 100

        # Risque potentiel : on rejoue le calcul avec les hypothèses appuyées
        # non encore converties en finding, à demi-poids (incertitude résiduelle).
        potential_survival = survival
        if reasoning is not None:
            for hyp in reasoning.hypotheses:
                if hyp.host != host or hyp.status not in {"supported", "confirmed"}:
                    continue
                already_reported = any(hyp.title.lower() in f.title.lower() for f in findings)
                if already_reported:
                    continue
                risk = min(1.0, (hyp.cvss / 10.0) * hyp.probability * exposure * asset * 0.7)
                potential_survival *= (1 - risk)
                contributions.append(Contribution(f"hypothèse · {hyp.title[:70]}", risk))

        potential = (1 - potential_survival) * 100
        host_risks.append(HostRisk(
            host=host,
            score=min(100.0, score),
            potential=min(100.0, max(score, potential)),
            exposure=exposure,
            findings=len(findings),
            critical=sum(1 for f in findings if (f.severity or "").lower() == "critical"),
            high=sum(1 for f in findings if (f.severity or "").lower() == "high"),
            max_cvss=_max_cvss(findings)[0],
            max_cvss_real=_max_cvss(findings)[1],
            contributions=sorted(contributions, key=lambda c: c.weight, reverse=True)[:6],
        ))

    scored = [h.score for h in host_risks] or [0.0]
    global_score = min(100.0, 0.65 * max(scored) + 0.35 * (sum(scored) / len(scored)))

    return RiskAssessment(
        score=round(global_score, 1),
        label=label_for(global_score),
        hosts=sorted(host_risks, key=lambda h: h.score, reverse=True),
        method=(
            "Risque par hôte = 1 − Π(1 − CVSS/10 × confiance × exposition × criticité), "
            "score global = 0.65 × hôte le plus exposé + 0.35 × moyenne du parc."
        ),
        factors={
            "confidence": CONFIDENCE_FACTOR,
            "exposure": {h.host: h.exposure for h in host_risks},
            "severity_cvss": SEVERITY_CVSS,
            "cvss_source": {
                h.host: ("mesure" if h.max_cvss_real else "estime") for h in host_risks
            },
        },
    )


__all__ = [
    "ASSET_FACTOR",
    "CONFIDENCE_FACTOR",
    "SEVERITY_CVSS",
    "Contribution",
    "HostRisk",
    "RiskAssessment",
    "assess",
    "finding_cvss",
    "label_for",
]
