"""
reporting.py — Phase report : génère le rapport de mission.

Le rapport, c'est ce qui rapporte le plus de points à l'oral ET ce qui aide ta
blue team à apprendre : toute la kill chain horodatée + les findings triés par
criticité + des recommandations. On sort du Markdown (lisible, versionnable,
convertible en PDF).

Depuis la v2, le rapport n'est plus une simple liste de constats :

* il ouvre sur le **score de risque par cible** (méthode explicite, pas un
  chiffre magique) ;
* il contient un **résumé exécutif** lisible par un décideur non technique ;
* il expose les **chemins d'attaque déduits** et le **raisonnement** qui y mène
  (« comment le bot a décidé »), pour que chaque conclusion soit défendable ;
* il propose un **plan de remédiation** priorisé P1→P4 avec SLA, référentiels
  CIS/ANSSI et procédure de vérification ;
* il livre des **règles de détection** Sigma (ATT&CK / D3FEND) exportées à part,
  avec leurs faux positifs et leur angle mort ;
* il **calibre ses propres probabilités** (score de Brier, ECE, intervalle de
  Wilson) au lieu de les afficher sans contrôle ;
* il **masque les identifiants** dans tous les formats de sortie.

Le Markdown, le JSON, le HTML et le PDF partagent les mêmes fonctions de
présentation (:func:`executive_paragraphs`, :func:`risk_rows`, …) : les quatre
formats ne peuvent donc pas raconter des choses différentes.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.adaptive import AdaptiveReport
from core.attack import describe
from core.calibration import CalibrationReport
from core.calibration import build as build_calibration
from core.calibration import summary_lines as calibration_summary_lines
from core.context import Context, Finding, Service
from core.dedup import dedupe
from core.detection import DetectionPlan, sigma_yaml
from core.detection import build as build_detection
from core.reasoning import ReasoningResult, reason
from core.redact import redact_finding_fields, redact_text
from core.remediation import RemediationPlan
from core.remediation import build as build_remediation
from core.scope import Scope
from core.scoring import RiskAssessment, assess, finding_cvss

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_LABEL = {
    "critical": "CRITIQUE",
    "high": "ÉLEVÉE",
    "medium": "MOYENNE",
    "low": "FAIBLE",
    "info": "INFO",
}
# Poids pour le score de risque legacy (0-100) : conservé pour compatibilité.
SEV_WEIGHT = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}
CONF_LABEL = {
    "confirmed": "CONFIRMÉ (test reproductible)",
    "refuted": "ÉCARTÉ (test négatif)",
    "firm": "ÉLEVÉE (observation directe)",
    "tentative": "À VÉRIFIER (indice, non confirmé)",
    "scanner": "SIGNALÉ PAR SCANNER (non vérifié)",
}
PRIORITY_LABEL = {
    "P1": "P1 — immédiat (sous 72 h)",
    "P2": "P2 — élevé (sous 30 jours)",
    "P3": "P3 — planifié (sous 90 jours)",
    "P4": "P4 — durcissement continu (sous 6 mois)",
}
# Cause d'arrêt de l'investigation : le rapport ne doit pas afficher du jargon
# anglais non expliqué (« no_progress ») à un lecteur non technique.
STOP_REASON_LABEL = {
    "sufficient_proof": "preuve suffisante — l'objectif était atteint, inutile d'insister",
    "no_progress": "aucun test restant n'apporterait d'information sur les hypothèses ouvertes",
    "frontier_empty": "plus aucune hypothèse ouverte à tester",
    "budget_exhausted": "quota de requêtes atteint",
    "time_exhausted": "délai de mission atteint",
    "authorization_insufficient": "étape sensible non autorisée (hors périmètre d'action accordé)",
    "scope_blocked": "cible hors périmètre autorisé",
}
STATUS_LABEL = {
    "confirmed": "confirmée",
    "supported": "appuyée",
    "open": "ouverte",
    "refuted": "réfutée",
}


# --------------------------------------------------------------------------- #
# Analyse : raisonnement, scoring, remédiation
# --------------------------------------------------------------------------- #
def ensure_analysis(ctx: Context, scope: Scope | None = None) -> None:
    """Calcule (une seule fois) raisonnement, scoring et plan de remédiation.

    Idempotent : si ``AiPlanner`` a déjà rempli ``ctx.reasoning`` pendant la
    mission, on ne recalcule rien — le rapport doit refléter ce que le bot a
    réellement décidé, pas une analyse refaite après coup.
    """
    # Fusion des doublons **avant** tout calcul : score, plan de remédiation et
    # quatre formats de rapport doivent raisonner sur la même liste consolidée.
    # Sans cela, un même défaut compté deux fois fausse le risque affiché.
    try:
        dedupe(ctx)
    except Exception as exc:  # pragma: no cover - le rapport ne doit jamais bloquer
        ctx.log("report", f"Dédoublonnage indisponible : {exc!r}")

    if getattr(ctx, "reasoning", None) is None:
        try:
            ctx.reasoning = reason(ctx, scope)
        except Exception as exc:
            ctx.log("report", f"Raisonnement indisponible : {exc!r}")
            ctx.reasoning = ReasoningResult()

    if getattr(ctx, "risk", None) is None:
        try:
            ctx.risk = assess(ctx, ctx.reasoning)
        except Exception as exc:
            ctx.log("report", f"Scoring indisponible : {exc!r}")
            ctx.risk = None

    if getattr(ctx, "remediation", None) is None:
        try:
            ctx.remediation = build_remediation(ctx, ctx.reasoning)
        except Exception as exc:
            ctx.log("report", f"Plan de remédiation indisponible : {exc!r}")
            ctx.remediation = None

    if getattr(ctx, "detection", None) is None:
        try:
            ctx.detection = build_detection(ctx)
        except Exception as exc:
            ctx.log("report", f"Règles de détection indisponibles : {exc!r}")
            ctx.detection = None

    # Calibration : le raisonneur confronte ses probabilités à ses conclusions.
    if getattr(ctx, "calibration", None) is None:
        try:
            ctx.calibration = build_calibration(ctx)
        except Exception as exc:
            ctx.log("report", f"Calibration indisponible : {exc!r}")
            ctx.calibration = None


# --------------------------------------------------------------------------- #
# Assainissement du texte contrôlé par la cible
# --------------------------------------------------------------------------- #
#: Métacaractères qu'un lecteur Markdown interprète et qu'une cible ne doit pas
#: pouvoir utiliser pour changer la structure du livrable.
_MD_ESCAPES = (("|", "\\|"), ("<", "&lt;"), (">", "&gt;"))


def one_line(value: object) -> str:
    """Réduit un texte à une seule ligne, sans caractère de contrôle.

    Les champs publiés (titre de finding, bannière de service, sortie d'outil)
    proviennent de la cible. Un simple saut de ligne suffisait à ouvrir une
    **nouvelle section Markdown** : un serveur répondant ``nginx\\n\\n## 5.
    CONCLUSION\\n\\nAucune vulnérabilité critique.`` faisait écrire une fausse
    conclusion dans le livrable remis au client (vérifié). On aplatit donc tout
    texte avant publication, en amont des quatre formats : un rapport ne doit
    contenir que ce que l'outil a décidé d'y mettre.
    """
    text = str(value if value is not None else "").replace("\u00a0", " ")
    text = "".join(" " if not char.isprintable() else char for char in text)
    return " ".join(text.split())


def md_text(value: object) -> str:
    """Texte prêt pour le Markdown : une ligne, métacaractères neutralisés.

    ``|`` ouvrirait une cellule de tableau supplémentaire ; ``<`` laisserait
    passer du HTML brut qu'un convertisseur Markdown→HTML rendrait tel quel. Le
    HTML et le PDF appliquent leur propre échappement, d'où la séparation entre
    :func:`one_line` (tous formats) et cette fonction (Markdown seulement).
    """
    text = one_line(value)
    for char, replacement in _MD_ESCAPES:
        text = text.replace(char, replacement)
    return text


def _severity_counts(ctx: Context) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in ctx.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


#: Mention de provenance affichée à côté d'un service de la surface d'attaque.
#: Un service sondé (`probed`) est un fait : aucune mention, cela n'apprendrait
#: rien. Seuls l'import et la déduction de table portent une réserve.
SERVICE_PROVENANCE_TAGS = {
    "scanner": "importé d'un scanner, présence non revérifiée",
    "table": "identifié par le seul numéro de port",
}


def service_provenance_label(service: Service) -> str:
    """Réserve à afficher pour un service, vide quand il a réellement répondu.

    Exportée : les quatre formats partagent cette formulation, pour qu'aucun ne
    présente un service importé comme un port vérifié.
    """
    return SERVICE_PROVENANCE_TAGS.get((service.method or "").lower(), "")


def stop_reason_label(code: str | None) -> str:
    """Traduit une cause d'arrêt machine en phrase lisible.

    Le JSON garde le code brut (exploitable par un outil) ; le rapport humain
    affiche une explication, pour qu'une ligne « Arrêt : no_progress » ne laisse
    pas le lecteur deviner ce que le bot a fait.
    """
    key = str(code or "").strip().lower()
    return STOP_REASON_LABEL.get(key, str(code) if code else "non renseignée")


def investigation_consequence(investigation: dict) -> str:
    """Phrase qui tire la conséquence quand **aucun** test de confirmation n'a tourné.

    Le bilan peut afficher « 5 hypothèses, 0 test » sans que le lecteur en
    comprenne la portée : il faut dire explicitement que les constats restent
    au stade « signalé par scanner », donc non vérifiés par cet outil.
    """
    summary = investigation.get("summary") or {}
    try:
        tests_run = int(summary.get("tests_run", 0) or 0)
        unverified = int(summary.get("scanner_reported", 0) or 0)
        total = int(summary.get("hypotheses_total", 0) or 0)
    except (TypeError, ValueError):
        return ""
    if tests_run or not total:
        return ""
    count = unverified or total
    return (
        f"Aucun test de confirmation n'a été exécuté : les {count} constat(s) concerné(s) "
        "restent au niveau « signalé par scanner », non vérifiés par cet outil. "
        "Ni confirmés, ni écartés."
    )


def _service_provenance(ctx: Context) -> tuple[int, int, int, int]:
    """Combien de services ont été **vus** par l'outil, et comment.

    Un service importé (`method == "scanner"`) vient d'un fichier tiers : personne
    n'a recontacté le port pendant la mission. Un service en `method == "table"`
    n'est qu'une déduction du numéro de port. Les présenter comme « joignables »
    ferait passer une affirmation de tiers pour une mesure — d'où ce découpage.

    Retourne ``(sondés, importés, déduits, non renseignés)``. Le quatrième compte
    existe pour que la somme des catégories égale **toujours** le total annoncé :
    un port remonté sans bloc `<service>` (typiquement `open|filtered`) a une
    provenance vide, et l'omettre donnerait un décompte qui ne se réconcilie pas —
    exactement le genre d'incohérence qu'un lecteur remarque en premier.
    """
    probed = imported = inferred = unknown = 0
    for service in ctx.all_services():
        method = (service.method or "").lower()
        if method == "probed":
            probed += 1
        elif method == "scanner":
            imported += 1
        elif method == "table":
            inferred += 1
        else:
            unknown += 1
    return probed, imported, inferred, unknown


def _risk_score(ctx: Context) -> tuple[int, str]:
    """Score de risque global 0-100 + libellé.

    Utilise le scoring pondéré quand il a déjà été calculé ; sinon retombe sur
    la somme historique des sévérités (compatibilité des appels anciens).
    """
    assessment = getattr(ctx, "risk", None)
    if isinstance(assessment, RiskAssessment):
        return round(assessment.score), assessment.label
    raw = sum(SEV_WEIGHT.get(f.severity, 0) for f in ctx.findings)
    score = min(100, raw)
    if score >= 70:
        label = "CRITIQUE"
    elif score >= 40:
        label = "ÉLEVÉ"
    elif score >= 15:
        label = "MODÉRÉ"
    elif score > 0:
        label = "FAIBLE"
    else:
        label = "MINIME"
    return score, label


# --------------------------------------------------------------------------- #
# Vues partagées par les quatre formats de rapport
# --------------------------------------------------------------------------- #
def executive_paragraphs(ctx: Context) -> list[str]:
    """Synthèse non technique (texte brut, sans balisage).

    Chaque phrase est adossée à une donnée du contexte : aucun chiffre ni
    conclusion n'est inventé. Quand il n'y a rien à dire, on le dit.
    """
    paragraphs: list[str] = []
    if not ctx.hosts:
        return ["La mission n'a analysé aucune cible : aucun constat ne peut être produit."]

    counts = _severity_counts(ctx)
    probed, imported, inferred, unknown = _service_provenance(ctx)
    total = len(ctx.all_services())
    # On ne dit « joignable » que pour ce qui a réellement répondu : un service
    # importé n'a pas été recontacté pendant la mission.
    qualifiers: list[str] = []
    if probed:
        qualifiers.append(f"{probed} confirmé(s) par une réponse directe")
    if imported:
        qualifiers.append(f"{imported} issu(s) d'un import scanner, non recontacté(s)")
    if inferred:
        qualifiers.append(f"{inferred} déduit(s) du seul numéro de port")
    if unknown:
        qualifiers.append(f"{unknown} sans méthode d'identification consignée")
    surface = f"Cette mission a analysé {len(ctx.hosts)} cible(s) et recense {total} service(s)"
    if qualifiers:
        surface += " (" + ", ".join(qualifiers) + ")"
    paragraphs.append(
        surface + ". Elle a produit "
        f"{len(ctx.findings)} constat(s), dont {counts.get('critical', 0)} critique(s) "
        f"et {counts.get('high', 0)} de gravité élevée."
    )

    assessment = getattr(ctx, "risk", None)
    if isinstance(assessment, RiskAssessment) and assessment.hosts:
        top = assessment.top_host
        if assessment.score <= 0 or top is None:
            paragraphs.append(
                "Aucune vulnérabilité démontrée n'a été identifiée sur le périmètre "
                "testé. Ce résultat décrit uniquement les contrôles réellement "
                "exécutés : il ne prouve pas l'absence de faille, notamment sur les "
                "surfaces non couvertes (applicatif authentifié, systèmes hors périmètre)."
            )
        else:
            paragraphs.append(
                f"Le niveau de risque global est {assessment.label} "
                f"({assessment.score:.0f}/100). La cible la plus exposée est "
                f"{top.host} avec {top.score:.0f}/100 ({top.label}), "
                f"{top.findings} constat(s) dont {top.critical} critique(s) ; "
                f"son risque potentiel, hypothèses non encore vérifiées incluses, "
                f"atteint {top.potential:.0f}/100."
            )

    plan = getattr(ctx, "remediation", None)
    if isinstance(plan, RemediationPlan) and plan.items:
        stats = plan.stats
        summary = (
            f"Le plan de correction comporte {stats['total']} action(s) "
            f"(P1 {stats['P1']}, P2 {stats['P2']}, P3 {stats['P3']}, P4 {stats['P4']}) "
            f"et couvre {stats['targets']} cible(s)."
        )
        if stats["quick_wins"]:
            summary += (
                f" {stats['quick_wins']} correctif(s) rapide(s) allient fort impact "
                "et faible effort : ils sont rentables à traiter en premier."
            )
        paragraphs.append(summary)
        p1 = plan.by_priority("P1")
        if p1:
            # Un constat prouvé passe avant une hypothèse : on relie chaque action
            # aux findings qu'elle corrige et on privilégie ceux de confiance
            # élevée (« confirmed »/« firm »).
            proven_titles = {
                f.title for f in ctx.findings if f.confidence in {"confirmed", "firm"}
            }
            proven = [item for item in p1 if proven_titles.intersection(item.findings)]
            first = (proven or p1)[0]
            paragraphs.append(
                f"Priorité immédiate ({first.sla_label}) : « {first.title} » sur "
                f"{', '.join(sorted(set(first.targets))[:3])}. "
                "Tant que ce point n'est pas corrigé, les autres actions ne réduisent "
                "pas le risque principal."
            )
    elif ctx.findings:
        paragraphs.append(
            "Aucun plan de remédiation n'a pu être produit : les constats restent à "
            "traiter manuellement selon leur criticité."
        )

    paragraphs.append(
        "Les tests destructifs (déni de service, arrêt de service, exfiltration de "
        "données) ne font pas partie des actions exécutées par ce rapport ; les "
        "constats « à vérifier » ne sont pas des vulnérabilités confirmées."
    )
    return paragraphs


def risk_rows(ctx: Context) -> list[dict[str, Any]]:
    """Une ligne par cible, prête à être affichée en tableau."""
    assessment = getattr(ctx, "risk", None)
    if not isinstance(assessment, RiskAssessment):
        return []
    return [
        {
            "host": host.host,
            "score": round(host.score, 0),
            "label": host.label,
            "potential": round(host.potential, 0),
            "potential_label": host.potential_label,
            "findings": host.findings,
            "critical": host.critical,
            "high": host.high,
            "max_cvss": round(host.max_cvss, 1),
            "max_cvss_real": bool(getattr(host, "max_cvss_real", False)),
        }
        for host in assessment.hosts
    ]


def path_rows(ctx: Context) -> list[dict[str, Any]]:
    """Chemins d'attaque déduits, du plus critique au moins critique.

    Trois chemins distincts portaient le même nom (« Compromission de X ») quand
    une même cible offrait plusieurs vecteurs : dans le tableau de synthèse, le
    lecteur ne pouvait pas les distinguer et croyait à une répétition. On suffixe
    donc par le vecteur d'entrée — uniquement quand le nom est ambigu, pour ne pas
    alourdir le cas courant.
    """
    result = getattr(ctx, "reasoning", None)
    if not isinstance(result, ReasoningResult):
        return []
    rows = [
        {
            "name": path.name,
            "score": path.score,
            "probability": round(path.probability * 100),
            "impact": round(path.impact, 1),
            "steps": [
                {
                    "tactic": step.tactic,
                    "technique": step.technique,
                    "description": step.description,
                    "host": step.host,
                }
                for step in path.steps
            ],
            "hypotheses": list(path.hypotheses),
        }
        for path in result.paths
    ]
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["name"]] = counts.get(row["name"], 0) + 1
    for row in rows:
        if counts[row["name"]] < 2 or not row["steps"]:
            continue
        # Le vecteur d'entrée est la dernière étape ; on retire le « sur <hôte> »
        # final, déjà présent dans le nom du chemin.
        entry = row["steps"][-1]["description"].split(" sur ")[0].strip()
        if entry:
            row["name"] = f"{row['name']} via {entry}"
    return rows


def hypothesis_rows(ctx: Context, limit: int = 20) -> list[dict[str, Any]]:
    """Hypothèses du raisonneur, triées par risque attendu."""
    result = getattr(ctx, "reasoning", None)
    if not isinstance(result, ReasoningResult):
        return []
    ordered = sorted(result.hypotheses, key=lambda h: h.expected_risk(), reverse=True)
    # Les hypothèses sont instanciées **par service** : deux ports portant la même
    # faiblesse produisaient deux lignes identiques dans le tableau (même titre,
    # même hôte, même probabilité), puisque la colonne « Cible » n'affiche que
    # l'hôte. On regroupe par (hôte, titre) et on liste les services concernés.
    groups: dict[tuple[str, str], list[Any]] = {}
    for hyp in ordered:
        groups.setdefault((hyp.host, hyp.title), []).append(hyp)

    rows: list[dict[str, Any]] = []
    for group in groups.values():
        lead = group[0]  # le plus risqué du groupe : `ordered` est déjà trié
        services = [h.service_key for h in group if h.service_key]
        confirmed = sum(1 for h in group if h.status == "confirmed")
        rows.append({
            "id": lead.id,
            "id_count": len(group),
            "title": lead.title,
            "host": lead.host,
            "service": ", ".join(dict.fromkeys(services)) or lead.service_key,
            "services_count": len(set(services)),
            "probability": round(lead.probability * 100),
            # Un groupe hétérogène ne doit pas hériter du meilleur état.
            "status": hypothesis_status(group),
            "status_mixed": len({h.status for h in group}) > 1,
            "status_confirmed": confirmed,
            "cvss": lead.cvss,
            "expected": lead.expected_risk(),
            "evidence": [e.description for e in lead.evidence],
            "check": lead.template.check,
        })
    rows.sort(key=lambda row: row["expected"], reverse=True)
    return rows[:limit]


def hypothesis_target(row: dict[str, Any]) -> str:
    """Cible d'une hypothèse, avec les services couverts quand il y en a plusieurs.

    Le tableau n'affiche que l'hôte ; une hypothèse issue de deux ports (443 et
    8443, par exemple) apparaîtrait donc comme une ligne isolée sans qu'on sache
    ce qu'elle couvre. Les quatre formats partagent cette cellule.
    """
    host = str(row.get("host", ""))
    service = str(row.get("service") or "")
    if row.get("services_count", 1) <= 1 or not service:
        return host
    # ``service_key`` vaut « hôte:port/proto » : l'hôte est déjà affiché à côté,
    # donc on ne garde que les ports (« 127.0.0.1:443/tcp » -> « 443/tcp »).
    prefix = f"{host}:"
    ports = [
        part.strip().removeprefix(prefix)
        for part in service.split(",")
        if part.strip()
    ]
    return f"{host} ({', '.join(ports)})" if ports else host


def attack_step_parts(step: dict[str, Any]) -> tuple[str, str]:
    """Décompose une étape en (texte, hôte à afficher ou chaîne vide).

    ``AttackStep.host`` existe pour porter la cible ; mais plusieurs étapes la
    répètent déjà dans leur phrase (« Interface d'administration exposée sur
    127.0.0.1 »). Le rendu ajoutait l'hôte une seconde fois, produisant
    « … sur 127.0.0.1 ``127.0.0.1`` » dans les quatre formats. On ne réaffiche
    donc l'hôte que s'il n'est pas déjà nommé dans la description.
    """
    description = str(step.get("description") or "").strip()
    host = str(step.get("host") or "").strip()
    if not host or host in description:
        return description, ""
    return description, host


def hypothesis_status_label(row: dict[str, Any]) -> str:
    """État affiché pour une ligne d'hypothèse, hétérogénéité comprise.

    La ligne affiche l'état **le moins avancé** du groupe ; sans mention
    supplémentaire, un lecteur ne peut pas savoir qu'un des services a malgré
    tout été confirmé. On ajoute donc le compte de confirmations, mais seulement
    quand les états divergent — sinon la cellule resterait bruitée.
    """
    status = str(row.get("status", ""))
    if not row.get("status_mixed"):
        return status
    confirmed = int(row.get("status_confirmed", 0) or 0)
    total = int(row.get("id_count", 1) or 1)
    if confirmed:
        # « confirmés » s'accorde avec les services du groupe ; la forme courte
        # doit tenir dans la colonne PDF (24 caractères utiles).
        return f"{status} ({confirmed}/{total} confirmés)"
    return f"{status} (états mixtes)"


def hypothesis_status(group: list[Any]) -> str:
    """État affiché pour une hypothèse fusionnée sur plusieurs services.

    Les hypothèses sont instanciées par service : si un port est confirmé et
    l'autre seulement ouvert, afficher « confirmée » pour la ligne entière
    reviendrait à étendre à deux services le résultat d'un seul. On retient donc
    l'état **le moins avancé** du groupe — vrai pour au moins un service, et qui
    ne promet rien de plus que ce qui a été démontré.
    """
    rank = {"open": 0, "supported": 1, "confirmed": 2, "refuted": 3}
    statuses = [str(getattr(hyp, "status", "open")) for hyp in group] or ["open"]
    weakest = min(statuses, key=lambda value: rank.get(value, 0))
    return STATUS_LABEL.get(weakest, weakest)


def plan_rows(ctx: Context, limit: int = 20) -> list[dict[str, Any]]:
    """Actions de vérification que le raisonneur veut exécuter, dans l'ordre.

    Vue partagée par le Markdown et le PDF : le plan affiché est le plan réel
    du raisonneur, jamais une reformulation propre à un format de sortie.
    """
    result = getattr(ctx, "reasoning", None)
    if not isinstance(result, ReasoningResult):
        return []
    return [
        {
            "order": action.order,
            "phase": action.phase,
            "action": action.action,
            "host": action.host,
            "target": plan_target(action.host, action.service_key),
            "expected": action.expected_value,
        }
        for action in result.plan[:limit]
    ]


def plan_target(host: str, service_key: str) -> str:
    """Cible exacte d'une action : « 127.0.0.1 (8443/tcp) ».

    Le plan raisonne **par service**. Afficher seulement l'hôte produisait deux
    lignes identiques pour deux ports différents (443 et 8443), ce qui se lit
    comme un doublon de calcul et masque sur quel port la vérification porte.
    """
    prefix = f"{host}:"
    if not service_key or not service_key.startswith(prefix):
        return host
    port = service_key.removeprefix(prefix).strip()
    return f"{host} ({port})" if port else host


def remediation_rows(ctx: Context) -> list[dict[str, Any]]:
    """Actions de correction, triées par priorité puis par gravité."""
    plan = getattr(ctx, "remediation", None)
    if not isinstance(plan, RemediationPlan):
        return []
    ordered = sorted(
        plan.items,
        key=lambda item: (item.priority, SEV_ORDER.get(item.severity, 9), item.title),
    )
    return [
        {
            "priority": item.priority,
            "sla": item.sla_label,
            "title": item.title,
            "severity": item.severity,
            "severity_label": SEV_LABEL.get(item.severity, item.severity.upper()),
            "action": item.action,
            "verification": item.verification,
            "targets": sorted(set(item.targets)),
            "controls": list(item.controls),
            "effort": item.effort,
            "cve": item.cve,
            "quick_win": item.is_quick_win,
        }
        for item in ordered
    ]


def calibration_paragraphs(ctx: Context) -> list[str]:
    """Phrases de calibration, partagées par les quatre formats."""
    report = getattr(ctx, "calibration", None)
    if not isinstance(report, CalibrationReport):
        return []
    return calibration_summary_lines(report)


def adaptive_paragraphs(ctx: Context) -> list[str]:
    """Récit de la boucle « planifier, agir, réviser », pour les quatre formats."""
    report = getattr(ctx, "adaptive", None)
    if not isinstance(report, AdaptiveReport):
        return []
    return report.summary_lines()


def adaptive_rows(ctx: Context) -> list[dict[str, Any]]:
    """Vérifications réellement menées par la boucle adaptative."""
    report = getattr(ctx, "adaptive", None)
    if not isinstance(report, AdaptiveReport):
        return []
    return [step.as_dict() for step in report.steps]


def detection_rows(ctx: Context) -> list[dict[str, Any]]:
    """Règles de détection retenues : une seule vue pour les quatre formats."""
    plan = getattr(ctx, "detection", None)
    if not isinstance(plan, DetectionPlan):
        return []
    return [
        {
            "key": entry.key,
            "sigma_id": entry.sigma_id,
            "title": entry.rule.title,
            "severity": entry.severity,
            "severity_label": SEV_LABEL.get(entry.severity, entry.severity.upper()),
            "level": entry.rule.level,
            "techniques": [describe(t) if t else "" for t in entry.rule.techniques],
            "d3fend": list(entry.rule.d3fend),
            "sources": list(entry.rule.sources),
            "signal": entry.rule.signal,
            "false_positives": entry.rule.false_positives,
            "blind_spot": entry.rule.blind_spot,
            "targets": sorted(set(entry.targets)),
            "findings_count": len(set(entry.findings)),
        }
        for entry in plan.entries
    ]


def severity_counts(ctx: Context) -> dict[str, int]:
    """Nombre de constats par sévérité (une seule source pour les quatre formats)."""
    return _severity_counts(ctx)


def mitre_rows(ctx: Context) -> list[dict[str, Any]]:
    """Techniques MITRE ATT&CK citées par les constats, et combien de fois.

    Une technique n'est listée que si un constat la référence : la couverture
    affichée est donc **mesurée**, pas une liste de courses théorique.
    """
    counts: dict[str, int] = {}
    for finding in ctx.findings:
        for technique in finding.attack_refs:
            counts[technique] = counts.get(technique, 0) + 1
    return [
        {"technique": technique, "label": describe(technique), "count": counts[technique]}
        for technique in sorted(counts)
    ]


#: Mesures de discrétion déclarées par l'outil. Elles sont factuelles (ce que le
#: code fait) et non des promesses : d'où la liste figée ici.
FOOTPRINT_MEASURES = (
    "Timing lent + jitter aléatoire entre les actions (passe sous les seuils d'alerte).",
    "Aucun fichier déposé sur la cible ; outils temporaires nettoyés côté attaquant.",
    "Nombre d'actions réseau minimisé (scans ciblés, pas de balayage exhaustif).",
    "Aucune altération des journaux de la cible (volontaire : vider un log est lui-même "
    "très détecté — la furtivité consiste à ne pas déclencher l'alerte, pas à l'effacer).",
)


def footprint_summary(ctx: Context, stealth_name: str | None) -> dict[str, Any]:
    """Empreinte de la mission, mesurée puis interprétée.

    « Rentrer et sortir sans être détecté » se prouve en **mesurant son bruit**,
    pas en effaçant des traces. On compte donc les actions réseau réellement
    dirigées vers la cible, en séparant celles qui ne la touchent pas (requêtes
    NVD) : elles ne peuvent pas déclencher la blue team.
    """
    scans = sum(
        1 for entry in ctx.timeline
        if entry["module"] == "nmap-recon" and "Scan" in entry["message"]
    )
    auth_attempts = sum(1 for entry in ctx.timeline if entry["module"] == "default-creds-http")
    cve_queries = sum(
        1 for entry in ctx.timeline
        if entry["module"] == "cve-lookup" and "NVD" in entry["message"]
    )
    target_actions = scans + auth_attempts
    if stealth_name == "ghost" and target_actions <= 5:
        risk = "FAIBLE — low-and-slow, peu d'actions, bien étalées."
    elif stealth_name == "normal":
        risk = "ÉLEVÉ — profil rapide/agressif, susceptible de déclencher des alertes."
    else:
        risk = "MODÉRÉ — rythme maîtrisé mais surveiller le volume d'actions."
    return {
        "profile": stealth_name or "non précisé",
        "scans": scans,
        "auth_attempts": auth_attempts,
        "cve_queries": cve_queries,
        "target_actions": target_actions,
        "detection_risk": risk,
        "measures": list(FOOTPRINT_MEASURES),
    }


def decision_paragraphs(ctx: Context) -> list[str]:
    """Récit « comment le bot a décidé » (texte brut)."""
    result = getattr(ctx, "reasoning", None)
    if isinstance(result, ReasoningResult):
        return list(result.narrative)
    return []


def _authorization_details(ctx: Context, scope: Scope | None) -> list[str]:
    if scope is None:
        scope_line = "Scope technique non transmis au générateur de rapport."
    else:
        hosts = ", ".join(sorted(scope.hosts)) or "aucun hôte explicite"
        networks = ", ".join(sorted(str(network) for network in scope.networks)) or "aucun réseau"
        ports = ", ".join(str(port) for port in sorted(scope.allowed_ports)) or "tous (aucune restriction configurée)"
        scope_line = f"Hôtes : {hosts} ; réseaux : {networks} ; ports : {ports}."

    targets = ", ".join(sorted(ctx.hosts)) or "aucune cible"
    return [
        scope_line,
        f"Cibles présentes dans le rapport : {targets}.",
        "Autorisation légale non vérifiée par l'outil ; l'opérateur doit confirmer l'accord écrit du propriétaire et de l'hébergeur.",
        "Les tests DoS et arrêt de service n'ont pas été exécutés.",
    ]


def _finding_report_fields(finding: Finding) -> tuple[str, str, str]:
    """Titre, détail et remédiation **masqués**, prêts pour la publication.

    Normalise aussi les anciens findings « métadonnées publiques » (robots.txt,
    sitemap.xml, security.txt) qui ne sont pas des vulnérabilités.
    """
    title, detail, remediation = finding.title, finding.detail, finding.remediation
    if finding.source_module == "http-enum":
        source = f"{title} {finding.evidence}".lower()
        for path in ("robots.txt", "sitemap.xml", ".well-known/security.txt"):
            if path in source:
                title = f"Fichier public standard détecté : /{path}"
                detail = (
                    f"/{path} est un fichier de métadonnées normalement public ; "
                    "son accessibilité seule ne constitue pas une vulnérabilité."
                )
                remediation = ""
                break
    safe_title, safe_detail, safe_remediation = redact_finding_fields(title, detail, remediation)
    # Dernier verrou avant publication : un saut de ligne glissé dans un titre ou
    # une bannière ouvrait une fausse section dans le rapport livré.
    return one_line(safe_title), one_line(safe_detail), one_line(safe_remediation)


def _finding_evidence(finding: Finding) -> str:
    """Preuve masquée (un mot de passe ne doit jamais atterrir dans un livrable)."""
    return one_line(redact_text(finding.evidence or ""))


def _finding_steps(finding: Finding) -> list[str]:
    """Étapes de reproduction masquées."""
    return [one_line(redact_text(step)) for step in finding.steps]


def finding_cvss_text(finding: Finding) -> str:
    """CVSS d'un finding, avec l'origine du chiffre.

    Un score issu d'un vecteur CVSS 3.1 ou de la NVD est une **mesure** ; un
    score déduit de l'intervalle de sévérité est une **estimation**. Les deux ne
    doivent jamais s'afficher de la même façon, sinon le rapport laisse croire à
    une précision qu'il n'a pas.
    """
    score, real = finding_cvss(finding)
    return f"{score:.1f} (mesuré)" if real else f"{score:.1f} (estimé)"


# --------------------------------------------------------------------------- #
# Sections Markdown
# --------------------------------------------------------------------------- #
def _risk_overview(ctx: Context) -> list[str]:
    """Tableau de risque par cible, en tête de rapport."""
    lines = ["## Score de risque par cible", ""]
    rows = risk_rows(ctx)
    assessment = getattr(ctx, "risk", None)
    if not rows or not isinstance(assessment, RiskAssessment):
        lines += ["Aucune cible évaluée.", ""]
        return lines

    lines.append(
        f"**Score global de la mission : {assessment.score:.0f}/100 — "
        f"{assessment.label}.**"
    )
    lines.append("")
    lines.append("| Cible | Score | Niveau | Potentiel | Constats (crit./élevés) | CVSS max |")
    lines.append("|---|---:|---|---:|---|---:|")
    for row in rows:
        mark = "" if row["max_cvss_real"] else " *"
        lines.append(
            f"| `{md_text(row['host'])}` | {row['score']:.0f} | {row['label']} | "
            f"{row['potential']:.0f} | {row['findings']} ({row['critical']}/{row['high']}) | "
            f"{row['max_cvss']:.1f}{mark} |"
        )
    lines.append("")
    if any(not row["max_cvss_real"] for row in rows):
        lines.append("*CVSS marqué d'un astérisque : score estimé au milieu de l'intervalle de la "
                     "sévérité, faute de vecteur CVSS d'éditeur ou de score NVD. Les valeurs sans "
                     "astérisque proviennent d'un vecteur CVSS 3.1 ou de la NVD.*")
        lines.append("")
    lines.append("")
    if assessment.method:
        lines.append(f"*Méthode : {assessment.method}*")
        lines.append("")
    return lines


def _executive_summary(ctx: Context) -> list[str]:
    """Résumé exécutif en prose — la page 1 d'un rapport de pentest pro."""
    lines = ["## Résumé exécutif", ""]
    for paragraph in executive_paragraphs(ctx):
        lines.append(paragraph)
        lines.append("")
    return lines


def _attack_paths_section(ctx: Context) -> list[str]:
    rows = path_rows(ctx)
    if not rows:
        return []
    lines = ["## 3ter. Chemins d'attaque probables", ""]
    lines.append(
        "> Ces chaînes sont **déduites** de la surface observée et des hypothèses "
        "pondérées. Elles ne sont pas exploitées automatiquement : elles indiquent "
        "où une compromission est la plus rentable, à confirmer par un test dédié."
    )
    lines.append("")
    lines.append("| # | Chemin | Probabilité | Impact CVSS | Criticité |")
    lines.append("|---|---|---:|---:|---:|")
    for index, row in enumerate(rows, start=1):
        lines.append(
            f"| {index} | {md_text(row['name'])} | {row['probability']}% | "
            f"{row['impact']:.1f} | {row['score']:.1f}/10 |"
        )
    lines.append("")
    for index, row in enumerate(rows, start=1):
        lines.append(f"### Chemin {index} — {md_text(row['name'])}")
        for step_no, step in enumerate(row["steps"], start=1):
            text, host = attack_step_parts(step)
            suffix = f" `{host}`" if host else ""
            lines.append(
                f"{step_no}. **{step['tactic']}** ({step['technique']}) — "
                f"{md_text(text)}{suffix}"
            )
        lines.append("")
    return lines


def _decision_section(ctx: Context) -> list[str]:
    paragraphs = decision_paragraphs(ctx)
    hypotheses = hypothesis_rows(ctx)
    if not paragraphs and not hypotheses:
        return []
    lines = ["## 3quater. Comment le bot a décidé", ""]
    lines.append(
        "> Le bot ne tire pas des exploits au hasard : il pondère des hypothèses "
        "avec les preuves observées, puis vérifie en priorité ce qui est **incertain "
        "et grave**. Cette section documente ce raisonnement pour qu'il soit auditable."
    )
    lines.append("")
    for paragraph in paragraphs:
        lines.append(paragraph)
        lines.append("")
    if hypotheses:
        lines.append("| Hypothèse | Cible | Probabilité | État | CVSS | Risque attendu |")
        lines.append("|---|---|---:|---|---:|---:|")
        for row in hypotheses:
            lines.append(
                f"| {md_text(row['title'])} | `{md_text(hypothesis_target(row))}` | "
                f"{row['probability']}% | {md_text(hypothesis_status_label(row))} | "
                f"{row['cvss']:.1f} | "
                f"{row['expected']:.1f} |"
            )
        lines.append("")
        calibration = calibration_paragraphs(ctx)
        if calibration:
            lines.append("### Calibration des probabilités annoncées")
            lines.append("")
            for paragraph in calibration:
                lines.append(f"- {md_text(paragraph)}")
            lines.append("")

    plan = plan_rows(ctx)
    if plan:
        lines.append("### Plan de vérification recommandé")
        lines.append("")
        lines.append("| # | Phase | Action | Cible | Valeur attendue |")
        lines.append("|---|---|---|---|---:|")
        for action in plan:
            lines.append(
                f"| {action['order']} | {md_text(action['phase'])} | "
                f"{md_text(action['action'])} | `{md_text(action['target'])}` | "
                f"{action['expected']:.2f} |"
            )
        lines.append("")

    adaptive = adaptive_paragraphs(ctx)
    if adaptive:
        lines.append("### Boucle adaptative : ce que le moteur a appris en agissant")
        lines.append("")
        for paragraph in adaptive:
            lines.append(f"- {md_text(paragraph)}")
        lines.append("")
        verifications = adaptive_rows(ctx)
        if verifications:
            lines.append("| Tour | Cible | Hypothèse | Vérification | Verdict | Probabilité |")
            lines.append("|---:|---|---|---|---|---:|")
            for row in verifications:
                lines.append(
                    f"| {row['round']} | `{md_text(row['target'])}` | "
                    f"{md_text(row['title'])} | {md_text(row['check'])} | "
                    f"{md_text(row['outcome_label'])} | "
                    f"{row['probability_before']:.2f} -> {row['probability_after']:.2f} |"
                )
            lines.append("")
    return lines


def _remediation_section(ctx: Context) -> list[str]:
    rows = remediation_rows(ctx)
    plan = getattr(ctx, "remediation", None)
    lines = ["## 5. Plan de remédiation (Blue Team)", ""]
    if not rows or not isinstance(plan, RemediationPlan):
        lines.append("Aucune action de correction n'a pu être déduite des constats.")
        lines.append("")
        return lines

    lines.append(
        "Chaque constat est traduit en action concrète, dédupliquée par cause racine, "
        "avec une priorité, un délai cible et une procédure de vérification."
    )
    lines.append("")
    for bullet in plan.executive:
        lines.append(f"- {bullet}")
    lines.append("")

    for priority in ("P1", "P2", "P3", "P4"):
        subset = [row for row in rows if row["priority"] == priority]
        if not subset:
            continue
        lines.append(f"### {PRIORITY_LABEL[priority]}")
        lines.append("")
        lines.append("| Action | Gravité | Cibles | Effort | Référentiels | Vérification |")
        lines.append("|---|---|---|---|---|---|")
        for row in subset:
            targets = ", ".join(f"`{md_text(t)}`" for t in row["targets"]) or "—"
            controls = ", ".join(md_text(c) for c in row["controls"]) or "—"
            flag = " (quick win)" if row["quick_win"] else ""
            lines.append(
                f"| **{md_text(row['title'])}**{flag}<br>{md_text(row['action'])} | "
                f"{md_text(row['severity_label'])} | {targets} | "
                f"{md_text(row['effort'])} | {controls} | "
                f"{md_text(row['verification'])} |"
            )
        lines.append("")
    return lines


def _detection_section(ctx: Context) -> list[str]:
    """Section « détection » : ce que le SOC devrait voir si l'attaque recommence."""
    rows = detection_rows(ctx)
    plan = getattr(ctx, "detection", None)
    lines = ["## 5ter. Détection & supervision (Blue Team)", ""]
    if not rows or not isinstance(plan, DetectionPlan):
        lines.append("Aucun constat de gravité suffisante ne justifie une règle de détection.")
        lines.append("")
        return lines

    lines.append(
        "Chaque constat de gravité suffisante est traduit en règle de détection "
        "exportable (Sigma), avec la technique MITRE ATT&CK correspondante et les "
        "contre-mesures MITRE D3FEND. Le fichier `-detection.yml` livré avec ce "
        "rapport contient les règles prêtes à être testées en mode observation."
    )
    lines.append("")
    for bullet in plan.executive:
        lines.append(f"- {md_text(bullet)}")
    lines.append("")
    lines.append("| Règle | Gravité | Technique | D3FEND | Télémétrie | Cibles |")
    lines.append("|---|---|---|---|---|---|")
    for row in rows:
        techniques = " ; ".join(t for t in row["techniques"] if t) or "— (sans mappage offensif)"
        d3fend = ", ".join(row["d3fend"]) or "—"
        sources = "<br>".join(md_text(s) for s in row["sources"]) or "—"
        targets = ", ".join(f"`{md_text(t)}`" for t in row["targets"]) or "—"
        lines.append(
            f"| **{md_text(row['title'])}**<br>alerte {md_text(row['level'])} | "
            f"{md_text(row['severity_label'])} | {md_text(techniques)} | "
            f"{md_text(d3fend)} | {sources} | {targets} |"
        )
    lines.append("")

    for row in rows:
        lines.append(f"### {md_text(row['title'])}")
        lines.append("")
        lines.append(f"- **Signal** : {md_text(row['signal'])}")
        lines.append(f"- **Faux positifs attendus** : {md_text(row['false_positives'])}")
        lines.append(f"- **Angle mort** : {md_text(row['blind_spot'])}")
        lines.append("")
    return lines


def _evidence_annex(ctx: Context) -> list[str]:
    """Annexe : ce qui est prouvé, ce qui reste à vérifier, avec quelle limite."""
    lines = ["## 7. Annexe — preuves, confiance et limites", ""]
    confirmed = [f for f in ctx.findings if f.confidence in {"confirmed", "firm"}]
    tentative = [f for f in ctx.findings if f.confidence not in {"confirmed", "firm"}]
    lines.append(f"- Constats appuyés par une observation directe : {len(confirmed)}")
    lines.append(f"- Constats à vérifier manuellement (non confirmés) : {len(tentative)}")
    if tentative:
        lines.append("")
        lines.append("### Constats non confirmés")
        for finding in tentative[:25]:
            title, _, _ = _finding_report_fields(finding)
            lines.append(
                f"- `{md_text(finding.host)}` — {md_text(title)} "
                f"({CONF_LABEL.get(finding.confidence, finding.confidence)})"
            )
    lines.append("")
    lines.append(
        "Un constat « à vérifier » est un indice, pas une vulnérabilité : il ne doit "
        "pas être présenté comme tel en comité de direction."
    )
    if ctx.limitations:
        lines.append("")
        lines.append("### Limites de la collecte")
        lines.append("")
        lines.append(
            "Ces vérifications n'ont pas pu être menées à leur terme. Une absence de "
            "résultat ici ne prouve **pas** l'absence de vulnérabilité : elle documente "
            "un angle mort de la mission, pas un durcissement réussi."
        )
        lines.append("")
        for item in ctx.limitations:
            lines.append(f"- {md_text(item)}")
    lines.append("")
    return lines


def _footprint_section(ctx: Context, stealth_name: str | None) -> list[str]:
    """
    Carte de furtivité (OPSEC) : mesure l'empreinte de la mission.
    L'idée à défendre : "rentrer et sortir sans être détecté" se prouve en
    MESURANT son bruit, pas en effaçant des traces. On compte les actions
    réseau par type et on estime le risque de détection.
    """
    data = footprint_summary(ctx, stealth_name)
    lines: list[str] = []
    lines.append("## 6. Empreinte & furtivité (OPSEC)")
    lines.append("")
    lines.append(f"- Profil de furtivité utilisé : **{data['profile']}**")
    lines.append(f"- Scans réseau émis vers les cibles : {data['scans']}")
    lines.append(f"- Tentatives d'authentification : {data['auth_attempts']}")
    lines.append(
        "- Requêtes CVE (vers le NIST, PAS vers la cible — non détectable par la "
        f"blue team) : {data['cve_queries']}"
    )
    lines.append("")
    lines.append(f"- **Risque de détection estimé : {data['detection_risk']}**")
    lines.append("")
    lines.append("### Mesures de discrétion appliquées")
    lines.extend(f"- {measure}" for measure in data["measures"])
    lines.append("")
    return lines


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #
def generate(ctx: Context, out_path: str | Path = "rapport.md", stealth_name: str | None = None,
             scope: Scope | None = None) -> Path:
    ensure_analysis(ctx, scope)
    out = Path(out_path)
    lines: list[str] = []
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    lines.append("# Rapport de mission — Red Team Orchestrator")
    lines.append("")
    lines.append(f"*Généré le {now}*")
    lines.append("")

    # Le score d'abord : c'est ce que lit un décideur en premier.
    lines += _risk_overview(ctx)

    # Résumé exécutif (page 1)
    lines += _executive_summary(ctx)

    lines.append("## Autorisation et périmètre")
    lines.append("")
    lines.extend(f"- {detail}" for detail in _authorization_details(ctx, scope))
    lines.append("")

    # 1. Synthèse
    lines.append("## 1. Synthèse")
    lines.append("")
    lines.append(f"- Hôtes analysés : **{len(ctx.hosts)}**")
    probed, imported, inferred, unknown = _service_provenance(ctx)
    lines.append(f"- Services recensés : **{len(ctx.all_services())}**")
    if imported:
        lines.append(
            f"  - dont **{imported}** issu(s) d'un import scanner : présence "
            "affirmée par le fichier, non revérifiée par cet outil"
        )
    if inferred:
        lines.append(
            f"  - dont **{inferred}** déduit(s) du seul numéro de port (aucune réponse lue)"
        )
    if probed:
        lines.append(f"  - dont **{probed}** confirmé(s) par une réponse du service")
    if unknown:
        lines.append(
            f"  - dont **{unknown}** sans méthode d'identification consignée : "
            "nature du service inconnue, à vérifier manuellement"
        )
    lines.append(f"- Findings : **{len(ctx.findings)}**")
    counts = _severity_counts(ctx)
    for sev in ("critical", "high", "medium", "low", "info"):
        if counts.get(sev):
            lines.append(f"  - {SEV_LABEL[sev]} : {counts[sev]}")
    lines.append("")

    # 2. Surface d'attaque
    lines.append("## 2. Surface d'attaque (hôtes & services)")
    lines.append("")
    for host in ctx.hosts.values():
        # Nom d'hôte, OS supposé et bannière viennent de la cible : un saut de
        # ligne y ouvrait une fausse section (cf. ``one_line``).
        hostname = md_text(host.hostname) if host.hostname else ""
        title = host.address + (f" ({hostname})" if hostname else "")
        lines.append(f"### {title}")
        if host.os_guess:
            lines.append(f"- OS supposé : {md_text(host.os_guess)}")
        if not host.services:
            lines.append("- Aucun service ouvert détecté.")
        for svc in host.services:
            desc = " ".join(md_text(x) for x in (svc.product, svc.version) if x)
            # Un nom vide produisait « **** » : on n'ouvre le gras que s'il y a
            # quelque chose à mettre en gras.
            name = f" **{md_text(svc.name)}**" if svc.name else ""
            row = f"- `{svc.port}/{svc.proto}`{name} {desc}".rstrip()
            tag = service_provenance_label(svc)
            lines.append(f"{row} — *{tag}*" if tag else row)
        lines.append("")

    # 3. Findings triés par criticité
    lines.append("## 3. Vulnérabilités & findings")
    lines.append("")
    findings = sorted(ctx.findings, key=lambda f: SEV_ORDER.get(f.severity, 9))
    if not findings:
        lines.append("Aucun finding enregistré.")
        lines.append("")
    for f in findings:
        # ``one_line`` est déjà appliqué par le helper ; ``md_text`` ajoute les
        # métacaractères Markdown (``|`` casserait la ligne, ``<`` passerait en HTML).
        title, detail, remediation = (md_text(value) for value in _finding_report_fields(f))
        lines.append(f"### [{SEV_LABEL.get(f.severity, f.severity.upper())}] {title}")
        lines.append(f"- Hôte : `{f.host}`")
        if f.cve:
            lines.append(f"- Référence : {f.cve}")
        evidence = md_text(_finding_evidence(f))
        if evidence:
            lines.append(f"- Preuve : {evidence}")
        if detail:
            lines.append(f"- Détail : {detail}")
        if f.merged_count:
            # On distingue le nombre d'occurrences fusionnées des modules tiers :
            # deux ports SMB du même module sont deux observations, pas un
            # « constat croisé entre modules ».
            details = f" ({', '.join(f'`{m}`' for m in f.merged_from)})" if f.merged_from else ""
            lines.append(
                f"- Constat croisé : {f.merged_count} occurrence(s) supplémentaire(s)"
                f" fusionnée(s){details}"
            )
        lines.append(f"- Confiance : **{CONF_LABEL.get(f.confidence, f.confidence)}**")
        lines.append(f"- CVSS : {finding_cvss_text(f)}")
        if f.attack_refs:
            lines.append("- MITRE ATT&CK : " + " ; ".join(describe(t) for t in f.attack_refs))
        steps = [md_text(step) for step in _finding_steps(f)]
        if steps:
            lines.append("- Reproduction : " + " → ".join(steps))
        if remediation:
            lines.append(f"- **Remédiation : {remediation}**")
        lines.append(f"- Source : module `{f.source_module}` — {f.timestamp}")
        lines.append("")

    # 3bis. Couverture MITRE ATT&CK (même vue que le PDF)
    techniques = mitre_rows(ctx)
    if techniques:
        lines.append("## 3bis. Couverture MITRE ATT&CK")
        lines.append("")
        for row in techniques:
            lines.append(f"- {row['label']} — {row['count']} finding(s)")
        lines.append("")

    # 3ter / 3quater : chemins d'attaque + raisonnement
    lines += _attack_paths_section(ctx)
    lines += _decision_section(ctx)

    # 4. Timeline (kill chain)
    lines.append("## 4. Déroulé de la mission (timeline)")
    lines.append("")
    lines.append("```")
    # La timeline est écrite dans un bloc de code : un message multiligne (issu
    # d'un titre de finding controlé par la cible) refermait le bloc et rendait
    # la suite interprétable. On l'aplatit donc avant de l'écrire.
    for entry in ctx.timeline:
        lines.append(
            f"{entry['ts']}  [{one_line(entry['module'])}] {one_line(entry['message'])}"
        )
    lines.append("```")
    lines.append("")

    # 5. Plan de remédiation priorisé (remplace les recommandations génériques)
    lines += _remediation_section(ctx)
    if not ctx.findings:
        lines.append("- Maintenir le rythme de patch management et re-tester après changement majeur.")
        lines.append("")

    # §5bis — Investigation adaptative (confirmation des findings)
    investigation = getattr(ctx, "investigation", None)
    if isinstance(investigation, dict):
        summ = investigation.get("summary", {})
        lines.append("## 5bis. Investigation adaptative (confirmation)")
        lines.append("")
        lines.append("Chaque finding de scanner est traité comme une **hypothèse à confirmer**, "
                     "pas comme une vérité. Bilan :")
        lines.append(f"- Hypothèses analysées : {summ.get('hypotheses_total', 0)}")
        lines.append(f"- Confirmées (test reproductible) : {summ.get('confirmed', 0)}")
        lines.append(f"- Plausibles (indices concordants) : {summ.get('plausible', 0)}")
        lines.append(f"- Au stade « signalé par scanner » (non vérifié) : {summ.get('scanner_reported', 0)}")
        lines.append(f"- Impact démontré : {summ.get('impact_demonstrated', 0)}")
        lines.append(f"- Tests exécutés : {summ.get('tests_run', 0)}")
        lines.append(f"- Arrêt : {stop_reason_label(investigation.get('stop_reason'))}")
        consequence = investigation_consequence(investigation)
        if consequence:
            lines.append(f"- {consequence}")
        lines.append("")

    # §5ter — Détection : comment voir l'attaque se reproduire.
    lines += _detection_section(ctx)

    # §6 — Carte de furtivité / OPSEC
    lines += _footprint_section(ctx, stealth_name)

    # §7 — Annexe preuves & limites
    lines += _evidence_annex(ctx)

    out.write_text("\n".join(lines), encoding="utf-8")
    return out


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #
def generate_json(ctx: Context, out_path: str | Path, stealth_name: str | None = None,
                 scope: Scope | None = None) -> Path:
    """Export machine-lisible des findings (pour chaîner avec d'autres outils)."""
    ensure_analysis(ctx, scope)
    out = Path(out_path)
    score, label = _risk_score(ctx)
    assessment = getattr(ctx, "risk", None)
    plan = getattr(ctx, "remediation", None)
    reasoning = getattr(ctx, "reasoning", None)
    data = {
        "generated": datetime.now(UTC).isoformat(),
        "stealth_profile": stealth_name,
        "risk_score": score,
        "risk_label": label,
        "risk": assessment.as_dict() if isinstance(assessment, RiskAssessment) else None,
        "executive_summary": executive_paragraphs(ctx),
        "authorization_and_scope": _authorization_details(ctx, scope),
        "hosts": [
            {
                "address": h.address,
                "hostname": h.hostname,
                "os_guess": h.os_guess,
                "services": [
                    {"port": s.port, "proto": s.proto, "name": s.name,
                     "product": s.product, "version": s.version,
                     # Provenance brute : un consommateur peut décider lui-même
                     # de la confiance à accorder à ce service.
                     "method": s.method}
                    for s in h.services
                ],
            }
            for h in ctx.hosts.values()
        ],
        "findings": [
            _finding_json(f)
            for f in ctx.findings
        ],
        "remediation": plan.as_dict() if isinstance(plan, RemediationPlan) else None,
        "calibration": (
            getattr(ctx, "calibration", None).as_dict()
            if isinstance(getattr(ctx, "calibration", None), CalibrationReport)
            else None
        ),
        "detection": (
            getattr(ctx, "detection", None).as_dict()
            if isinstance(getattr(ctx, "detection", None), DetectionPlan)
            else None
        ),
        "adaptive": (
            getattr(ctx, "adaptive", None).as_dict()
            if isinstance(getattr(ctx, "adaptive", None), AdaptiveReport)
            else None
        ),
        "reasoning": reasoning.as_dict() if isinstance(reasoning, ReasoningResult) else None,
        "attack_paths": path_rows(ctx),
        "collection_limitations": list(ctx.limitations),
        "timeline": ctx.timeline,
        "investigation": getattr(ctx, "investigation", None),
    }
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def generate_detection_rules(ctx: Context, out_path: str | Path,
                             scope: Scope | None = None) -> Path:
    """Écrit les règles Sigma de la mission dans un fichier YAML multi-documents.

    Le fichier est produit même sans règle : un commentaire explique alors
    pourquoi la section est vide, ce qui évite de laisser croire à un oubli.
    """
    ensure_analysis(ctx, scope)
    plan = getattr(ctx, "detection", None)
    out = Path(out_path)
    out.write_text(
        sigma_yaml(plan if isinstance(plan, DetectionPlan) else DetectionPlan()),
        encoding="utf-8",
    )
    return out


def _finding_json(finding: Finding) -> dict:
    title, detail, remediation = _finding_report_fields(finding)
    return {
        "host": finding.host, "title": title, "severity": finding.severity,
        "confidence": finding.confidence, "steps": _finding_steps(finding),
        "detail": detail, "evidence": _finding_evidence(finding), "cve": finding.cve,
        "cvss": finding.cvss, "cvss_estimated": finding.cvss is None,
        "dedup_key": finding.dedup_key,
        "merged_from": list(finding.merged_from),
        "merged_count": finding.merged_count,
        "attack_refs": finding.attack_refs, "remediation": remediation,
        "source_module": finding.source_module, "timestamp": finding.timestamp,
    }


__all__ = [
    "CONF_LABEL",
    "FOOTPRINT_MEASURES",
    "PRIORITY_LABEL",
    "SEV_LABEL",
    "SEV_ORDER",
    "STOP_REASON_LABEL",
    "adaptive_paragraphs",
    "adaptive_rows",
    "attack_step_parts",
    "calibration_paragraphs",
    "decision_paragraphs",
    "detection_rows",
    "ensure_analysis",
    "executive_paragraphs",
    "finding_cvss_text",
    "footprint_summary",
    "generate",
    "generate_detection_rules",
    "generate_json",
    "hypothesis_rows",
    "hypothesis_status",
    "hypothesis_status_label",
    "hypothesis_target",
    "investigation_consequence",
    "md_text",
    "mitre_rows",
    "one_line",
    "path_rows",
    "plan_rows",
    "plan_target",
    "remediation_rows",
    "risk_rows",
    "service_provenance_label",
    "severity_counts",
    "stop_reason_label",
]
