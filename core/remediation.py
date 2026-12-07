"""remediation.py — Module « Remédiation / Blue Team ».

Un rapport de pentest qui s'arrête aux findings est à moitié inutile : ce que
paie le client, c'est le **plan de correction**. Ce module transforme chaque
constat technique en action de durcissement concrète, avec :

* une **priorité** P1→P4 et un **délai cible** (SLA) dérivés de la sévérité ;
* l'**effort** estimé (configuration, patch, architecture) ;
* la **référence CIS / ANSSI** quand elle existe — on cite le nom du contrôle,
  qui est vérifiable, plutôt qu'un numéro de section qui change à chaque version ;
* une **procédure de vérification** : comment prouver que c'est corrigé ;
* un **résumé exécutif** compréhensible par un décideur non technique.

Le plan est **dédupliqué par cause racine** : corriger « signature SMB absente »
sur huit serveurs est une action, pas huit.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from core.context import Context, Finding
from core.knowledge import control_refs
from core.knowledge import template as knowledge_template
from core.reasoning import ReasoningResult
from core.redact import redact_text

#: Fichiers de métadonnées normalement publics : leur accessibilité n'est pas
#: une vulnérabilité, ils ne doivent donc générer aucune action corrective.
PUBLIC_METADATA_PATHS = ("robots.txt", "sitemap.xml", ".well-known/security.txt")

#: Sévérité → (priorité, délai cible en jours, libellé du délai).
PRIORITY_MAP = {
    "critical": ("P1", 3, "sous 72 h"),
    "high": ("P2", 30, "sous 30 jours"),
    "medium": ("P3", 90, "sous 90 jours"),
    "low": ("P4", 180, "sous 6 mois"),
    "info": ("P4", 180, "au prochain cycle de durcissement"),
}

#: Effort de mise en œuvre par catégorie d'hypothèse.
EFFORT_BY_CATEGORY = {
    "misconfig": "faible (paramétrage)",
    "weak_auth": "faible (politique d'authentification)",
    "info_leak": "faible (paramétrage serveur)",
    "exposed_service": "faible (règle de pare-feu / VPN)",
    "cleartext": "moyen (migration de protocole)",
    "outdated": "moyen (cycle de patch)",
}

#: Détection de catégorie pour les findings qui ne viennent pas du raisonneur.
KEYWORD_CATEGORY: tuple[tuple[tuple[str, ...], str], ...] = (
    (("header", "csp", "hsts", "x-content-type"), "misconfig"),
    (("tls", "ssl", "cipher", "certificat", "certificate"), "outdated"),
    (("défaut", "default", "mot de passe", "password", "credential", "identifiant"), "weak_auth"),
    (("session nulle", "null session", "anonyme", "anonymous", "listing", "divulg"), "info_leak"),
    (("telnet", "ftp", "clair", "cleartext"), "cleartext"),
    (("exposé", "exposed", "accessible", "ouvert"), "exposed_service"),
)


@dataclass
class RemediationItem:
    """Action de correction, éventuellement mutualisée sur plusieurs cibles."""

    key: str
    title: str
    severity: str
    action: str
    verification: str
    targets: list[str] = field(default_factory=list)
    controls: list[str] = field(default_factory=list)
    effort: str = "faible"
    cve: str = ""
    findings: list[str] = field(default_factory=list)

    @property
    def priority(self) -> str:
        return PRIORITY_MAP.get(self.severity, PRIORITY_MAP["info"])[0]

    @property
    def sla_days(self) -> int:
        return PRIORITY_MAP.get(self.severity, PRIORITY_MAP["info"])[1]

    @property
    def sla_label(self) -> str:
        return PRIORITY_MAP.get(self.severity, PRIORITY_MAP["info"])[2]

    @property
    def is_quick_win(self) -> bool:
        """Correctif rapide : fort impact, faible effort, cible ≤ 30 jours."""
        return self.effort.startswith("faible") and self.severity in {"critical", "high"}

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "title": self.title,
            "severity": self.severity,
            "priority": self.priority,
            "sla_days": self.sla_days,
            "sla_label": self.sla_label,
            "action": self.action,
            "verification": self.verification,
            "targets": sorted(set(self.targets)),
            "controls": list(self.controls),
            "effort": self.effort,
            "cve": self.cve,
            "findings": list(self.findings),
            "quick_win": self.is_quick_win,
        }


@dataclass
class RemediationPlan:
    """Plan complet, prêt à être rendu dans les quatre formats."""

    items: list[RemediationItem] = field(default_factory=list)
    executive: list[str] = field(default_factory=list)

    @property
    def quick_wins(self) -> list[RemediationItem]:
        return [i for i in self.items if i.is_quick_win]

    def by_priority(self, priority: str) -> list[RemediationItem]:
        return [i for i in self.items if i.priority == priority]

    @property
    def stats(self) -> dict[str, int]:
        stats = dict.fromkeys(("P1", "P2", "P3", "P4"), 0)
        for item in self.items:
            stats[item.priority] = stats.get(item.priority, 0) + 1
        stats["total"] = len(self.items)
        stats["quick_wins"] = len(self.quick_wins)
        stats["targets"] = len({t for item in self.items for t in item.targets})
        return stats

    def as_dict(self) -> dict[str, Any]:
        return {
            "executive": list(self.executive),
            "stats": self.stats,
            "items": [i.as_dict() for i in self.items],
        }


def _category_for(finding: Finding) -> str:
    blob = f"{finding.title} {finding.detail} {finding.evidence}".lower()
    for keywords, category in KEYWORD_CATEGORY:
        if any(keyword in blob for keyword in keywords):
            return category
    return "misconfig"


def _is_public_metadata(finding: Finding) -> bool:
    """Vrai pour un fichier public standard (pas une exposition à corriger)."""
    if finding.source_module != "http-enum":
        return False
    blob = f"{finding.title} {finding.evidence}".lower()
    return any(path in blob for path in PUBLIC_METADATA_PATHS)


def _generic_item(finding: Finding) -> RemediationItem:
    categoria = _category_for(finding)
    severity = (finding.severity or "info").lower()
    title = redact_text(finding.title.strip() or f"Correction de {severity}")
    key = f"finding:{title.lower()[:60]}"
    action = redact_text(finding.remediation.strip() or (
        "Appliquer le durcissement recommandé par l'éditeur et vérifier la configuration exposée."
    ))
    return RemediationItem(
        key=key,
        title=title,
        severity=severity,
        action=action,
        verification="Rejouer le contrôle d'origine et vérifier que le comportement observé a disparu.",
        targets=[finding.host],
        controls=control_refs([categoria]),
        effort=EFFORT_BY_CATEGORY.get(categoria, "moyen"),
        cve=getattr(finding, "cve", "") or "",
        findings=[title],
    )


def build(ctx: Context, reasoning: ReasoningResult | None = None) -> RemediationPlan:
    """Construit le plan de remédiation à partir du raisonnement et des findings."""
    items: dict[str, RemediationItem] = {}

    # 1) Hypothèses appuyées/confirmées → actions issues de la base de connaissances.
    if reasoning is not None:
        for hyp in reasoning.hypotheses:
            if hyp.status not in {"supported", "confirmed"}:
                continue
            tmpl = knowledge_template(hyp.key) or hyp.template
            key = f"template:{hyp.key}"
            severity = _severity_for_hypothesis(hyp)
            item = items.get(key)
            if item is None:
                item = RemediationItem(
                    key=key,
                    title=tmpl.title,
                    severity=severity,
                    action=tmpl.remediation,
                    verification=(
                        f"Rejouer le contrôle : {tmpl.check} "
                        "Le résultat doit désormais infirmer l'hypothèse."
                    ),
                    controls=list(tmpl.controls),
                    effort=EFFORT_BY_CATEGORY.get(tmpl.category, "moyen"),
                    cve=hyp.cve,
                )
                items[key] = item
            else:
                item.severity = _worst(item.severity, severity)
            item.targets.append(hyp.host)
            if hyp.title not in item.findings:
                item.findings.append(hyp.title)

    # 2) Findings sans hypothèse associée → action générique mais concrète.
    covered = {f for item in items.values() for f in item.findings}
    for finding in ctx.findings:
        if finding.title in covered or _is_public_metadata(finding):
            continue
        item = _generic_item(finding)
        existing = items.get(item.key)
        if existing is None:
            items[item.key] = item
        else:
            existing.severity = _worst(existing.severity, item.severity)
            existing.targets.extend(item.targets)

    ordered = sorted(
        items.values(),
        key=lambda i: (PRIORITY_MAP.get(i.severity, ("P9", 999, ""))[1], -len(i.targets), i.title),
    )
    return RemediationPlan(items=ordered, executive=_executive(ctx, ordered))


def _severity_for_hypothesis(hyp: Any) -> str:
    score = hyp.cvss
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _worst(a: str, b: str) -> str:
    return a if _SEV_RANK.get(a, 0) >= _SEV_RANK.get(b, 0) else b


def _executive(ctx: Context, items: Iterable[RemediationItem]) -> list[str]:
    """Résumé non technique : ce qui doit être décidé, pas comment patcher."""
    items = list(items)
    p1 = [i for i in items if i.priority == "P1"]
    quick = [i for i in items if i.is_quick_win]
    host_count = len(ctx.hosts)

    lines: list[str] = []
    if not items:
        lines.append(
            f"Aucune action corrective n'a été identifiée sur les {host_count} système(s) analysé(s). "
            "Le maintien du rythme de correctifs reste la mesure de sécurité la plus rentable."
        )
        return lines

    lines.append(
        f"L'analyse de {host_count} système(s) conduit à {len(items)} action(s) corrective(s), "
        f"dont {len(p1)} à traiter en urgence ({sum(1 for i in items if i.priority == 'P2')} priorité haute)."
    )
    if p1:
        top = p1[0]
        scope = f"{len(set(top.targets))} système(s)"
        lines.append(
            f"Le risque le plus immédiat concerne « {top.title} » ({top.action.split('.')[0].lower()}), "
            f"à corriger sur {scope} {top.sla_label}."
        )
    if quick:
        lines.append(
            f"{len(quick)} correction(s) sont des « gains rapides » : un paramétrage suffit, "
            "pour un effet immédiat sur la surface d'attaque."
        )
    lines.append(
        "La priorisation suit la sévérité CVSS et l'exposition réelle : traiter d'abord ce qui est "
        "joignable depuis le réseau, ensuite les défauts de configuration interne."
    )
    return lines


__all__ = [
    "EFFORT_BY_CATEGORY",
    "PRIORITY_MAP",
    "RemediationItem",
    "RemediationPlan",
    "build",
]
