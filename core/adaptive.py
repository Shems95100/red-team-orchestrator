"""adaptive.py — La boucle « planifier, agir, réviser ».

Le raisonneur (:mod:`core.reasoning`) produit un plan classé par gain
d'information attendu, et le moteur d'investigation (:mod:`core.investigation`)
sait exécuter des probes en lecture seule. Les deux vivaient côte à côte : le
plan était **affiché** dans le rapport mais ne déclenchait aucune action, donc
les probabilités ne bougeaient qu'avec les constats des modules, jamais avec une
vérification ciblée.

Ce module ferme la boucle :

1. ``reason()`` classe les hypothèses incertaines par ``p(1-p) × impact / coût`` ;
2. la meilleure vérification dont une probe réelle existe est exécutée ;
3. le verdict devient une :class:`~core.reasoning.Evidence` signée (+ si
   l'indice est observé, − s'il est démenti) ;
4. on re-raisonne et on recommence, jusqu'à ce que plus rien ne bouge.

Trois garde-fous structurent l'ensemble :

* **lecture seule** : seules les probes ``Risk.SAFE`` sont retenues, donc aucune
  écriture, aucun payload d'exploitation, aucune action irréversible ;
* **périmètre** : ``guard()`` est appelé avant chaque probe, en plus du contrôle
  déjà fait par les probes elles-mêmes ;
* **honnêteté** : une vérification sans conclusion ne modifie pas la probabilité,
  et une probabilité qui monte ne crée **pas** de constat. Seule une preuve
  observée fait foi ; le reste est une estimation, et le rapport le dit.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from core.context import Context
from core.investigation import (
    Authorization,
    Confidence,
    Probe,
    ProbeOutcome,
    ProbeResult,
    Risk,
)
from core.investigation import (
    Hypothesis as ProbeTarget,
)
from core.reasoning import Hypothesis, ReasoningResult, reason
from core.scope import Scope, ScopeViolation, guard

#: Poids de preuve (0..1, multiplié par ``EVIDENCE_SCALE`` côté raisonneur).
#: Une probe qui observe l'indice et le prouve vaut presque un renversement
#: complet ; une probe qui le démentit pèse un peu moins fort, parce qu'une
#: absence d'indice peut aussi venir d'un test mal adapté à la cible.
STRENGTH_SUPPORTED = 0.85
STRENGTH_REFUTED = 0.80

#: Type de vulnérabilité présenté aux probes. Les probes web filtrent ensuite
#: par mots-clés du titre : c'est ce filtre qui évite de « vérifier » des
#: en-têtes sur une hypothèse qui parle de cookies.
PROBE_VULN_TYPE = "web-probe"

#: Quelle probe peut réellement trancher quelle hypothèse, par clé de template.
#:
#: Cette table est volontairement **explicite** plutôt que devinée par mots-clés :
#: une vérification des en-têtes ne dit rien d'un listing de répertoire, et une
#: preuve appliquée à la mauvaise hypothèse est pire qu'aucune preuve. Une
#: hypothèse absente de cette table reste une hypothèse — le rapport liste
#: d'ailleurs celles qui n'ont aucun test associé. ``run_adaptive`` accepte une
#: table personnalisée pour brancher tes propres probes.
PROBE_FOR_HYPOTHESIS: dict[str, str] = {
    "http-missing-headers": "verify-security-headers",
    "http-version-disclosure": "verify-version-disclosure",
    "http-admin-panel": "verify-admin-surface",
    "http-directory-listing": "verify-directory-listing",
    "tls-weak-config": "verify-tls-config",
    # Services non-HTTP : la probe parle le protocole lui-même, en lecture seule.
    "ftp-anonymous": "verify-anonymous-ftp",
    "telnet-cleartext": "verify-telnet-cleartext",
}

#: Libellés français des verdicts, pour le rapport.
OUTCOME_LABEL = {
    "supports": "indice observé",
    "refutes": "hypothèse démentie",
    "inconclusive": "sans conclusion",
    "blocked": "test bloqué",
    "denied": "non autorisé",
    "scope": "hors périmètre",
    "error": "erreur de test",
}

#: Libellés français des raisons d'arrêt de la boucle.
STOP_LABEL = {
    "converged": "plus aucune preuve nouvelle à recueillir",
    "rounds": "plafond de tours atteint",
    "budget": "budget de vérifications épuisé",
    "time": "durée maximale de la boucle atteinte",
    "no_probe": "aucune probe ne couvre les hypothèses en attente",
    "blocked": "toutes les actions ont été bloquées (périmètre, autorisation, erreur ou cible muette)",
    "idle": "aucune hypothèse incertaine à vérifier",
}


def stop_label(code: str) -> str:
    """Traduit un code d'arrêt interne en phrase lisible."""
    return STOP_LABEL.get(code, code)


@dataclass
class AdaptiveStep:
    """Une vérification tentée, avec ce qu'elle a changé (ou non)."""

    round: int
    hypothesis_id: str
    host: str
    title: str
    check: str
    probe: str
    outcome: str
    probability_before: float
    probability_after: float
    #: Service visé (``hôte:port/proto``). Sans lui, deux hypothèses identiques
    #: sur deux ports produisent deux lignes indistinguables dans le rapport.
    target: str = ""
    evidence: str = ""

    @property
    def revised(self) -> bool:
        """Vrai si la preuve a réellement déplacé la probabilité."""
        return abs(self.probability_after - self.probability_before) > 1e-6

    @property
    def outcome_label(self) -> str:
        return OUTCOME_LABEL.get(self.outcome, self.outcome)

    def as_dict(self) -> dict[str, Any]:
        return {
            "round": self.round,
            "hypothesis_id": self.hypothesis_id,
            "host": self.host,
            "target": self.target,
            "title": self.title,
            "check": self.check,
            "probe": self.probe,
            "outcome": self.outcome,
            "outcome_label": self.outcome_label,
            "probability_before": round(self.probability_before, 3),
            "probability_after": round(self.probability_after, 3),
            "revised": self.revised,
            "evidence": self.evidence,
        }


@dataclass
class AdaptiveReport:
    """Bilan de la boucle : ce qui a été testé, appris, et pourquoi on s'arrête."""

    steps: list[AdaptiveStep] = field(default_factory=list)
    rounds: int = 0
    stop_reason: str = "idle"
    executed: int = 0
    max_rounds: int = 0
    max_checks: int = 0
    #: Hypothèses du plan qu'aucune probe en lecture seule ne sait trancher.
    #: Les taire laisserait croire que tout a été vérifié.
    unverifiable: list[str] = field(default_factory=list)
    #: Services (``hôte:port/proto``) qui n'ont pas répondu au test réseau : on
    #: arrête de les solliciter. Un service muet n'est pas un service sain, et le
    #: marteler ne prouve rien — mais bloquer tout l'hôte serait faux : un autre
    #: port peut très bien répondre.
    unreachable: list[str] = field(default_factory=list)

    @property
    def revisions(self) -> list[AdaptiveStep]:
        """Vérifications qui ont réellement changé une probabilité."""
        return [step for step in self.steps if step.revised]

    @property
    def raised(self) -> int:
        """Hypothèses dont la probabilité a monté après une vérification."""
        return sum(1 for step in self.revisions if step.probability_after > step.probability_before)

    @property
    def lowered(self) -> int:
        """Hypothèses affaiblies par une vérification.

        « Affaiblie » et non « écartée » : une baisse de probabilité ne franchit
        pas forcément le seuil de réfutation, et le rapport ne doit pas
        revendiquer plus que ce que la mesure établit.
        """
        return sum(1 for step in self.revisions if step.probability_after < step.probability_before)

    @property
    def inconclusive(self) -> int:
        return sum(1 for step in self.steps if not step.revised and step.outcome in {"inconclusive", "blocked"})

    @property
    def refused(self) -> int:
        return sum(1 for step in self.steps if step.outcome in {"denied", "scope", "error"})

    def _unverifiable_line(self) -> str | None:
        """Phrase listant les hypothèses qu'aucune probe ne peut trancher."""
        if not self.unverifiable:
            return None
        listed = " », « ".join(self.unverifiable[:4])
        return (
            f"{len(self.unverifiable)} hypothèse(s) du plan restent sans test en lecture seule : "
            f"« {listed} ». Elles ne sont pas confirmées pour autant — simplement non "
            "vérifiables sans action offensive."
        )

    def summary_lines(self) -> list[str]:
        """Phrases prêtes pour le rapport, dans l'ordre du récit."""
        if not self.steps:
            lines = [
                f"Boucle adaptative : aucune vérification exécutée ({stop_label(self.stop_reason)}). "
                "Le plan affiché plus haut reste donc une intention, pas un test mené."
            ]
            # Ne rien avoir testé ne veut pas dire que tout était sain : les
            # hypothèses sans probe doivent rester visibles dans ce cas aussi.
            unverifiable = self._unverifiable_line()
            if unverifiable:
                lines.append(unverifiable)
            return lines

        lines = [
            f"Le moteur a exécuté {self.executed} vérification(s) en {self.rounds} tour(s), "
            f"puis s'est arrêté : {stop_label(self.stop_reason)}."
        ]
        if self.revisions:
            lines.append(
                f"{len(self.revisions)} hypothèse(s) ont été révisées par une preuve observée "
                f"({self.raised} renforcée(s), {self.lowered} affaiblie(s)) : les probabilités "
                "affichées tiennent compte de ces tests, pas seulement des constats des modules."
            )
        else:
            lines.append(
                "Aucune vérification n'a déplacé une probabilité : les hypothèses restent "
                "au niveau que leur donnaient les indices de départ."
            )
        if self.inconclusive:
            lines.append(
                f"{self.inconclusive} vérification(s) sont restées sans conclusion : elles comptent "
                "comme des tests menés, jamais comme des preuves — une absence d'indice ne prouve "
                "pas l'absence du défaut."
            )
        if self.refused:
            lines.append(
                f"{self.refused} action(s) n'ont pas été exécutées (périmètre, autorisation ou erreur "
                "de test) : elles sont listées comme telles plutôt que passées sous silence."
            )
        if self.unreachable:
            lines.append(
                f"Service(s) injoignable(s) : {', '.join(self.unreachable)}. Les autres "
                "vérifications prévues sur ces services ont été annulées — un service muet "
                "reste non testé, il ne devient pas sain."
            )
        unverifiable = self._unverifiable_line()
        if unverifiable:
            lines.append(unverifiable)
        lines.append(
            "Une probabilité qui monte ne crée pas de constat à elle seule : le rapport ne publie "
            "que ce qui a été observé, et garde le reste au rang d'hypothèse."
        )
        return lines

    def as_dict(self) -> dict[str, Any]:
        return {
            "rounds": self.rounds,
            "stop_reason": self.stop_reason,
            "stop_label": stop_label(self.stop_reason),
            "executed": self.executed,
            "budget": self.max_checks,
            "max_rounds": self.max_rounds,
            "revisions": len(self.revisions),
            "raised": self.raised,
            "lowered": self.lowered,
            "inconclusive": self.inconclusive,
            "refused": self.refused,
            "unverifiable": list(self.unverifiable),
            "unreachable": list(self.unreachable),
            "steps": [step.as_dict() for step in self.steps],
        }


def _index(hypotheses: Iterable[Hypothesis]) -> dict[str, Hypothesis]:
    return {hyp.id: hyp for hyp in hypotheses}


def _probe_target(hyp: Hypothesis) -> ProbeTarget:
    """Vue minimale d'une hypothèse probabiliste pour les probes existantes.

    Les probes de :mod:`modules.verification_probes` raisonnent sur un modèle
    plus simple (cible + type + titre). Plutôt que de dupliquer leur logique,
    on leur présente cette vue : une seule implémentation de test, deux modèles
    de raisonnement.
    """
    return ProbeTarget(
        target=hyp.host,
        vuln_type=PROBE_VULN_TYPE,
        title=hyp.title,
        confidence=Confidence.SCANNER_REPORTED,
        # Provenance : la probe doit tester le service que le rapport nomme.
        # Sans cette clé, la probe TLS d'un hôte 8081/8443 négociait sur le 8443
        # et le rapport affichait la preuve sous le service HTTP en clair.
        service=hyp.service_key,
    )


def _matches(probe: Probe, hyp: Hypothesis, ctx: Context) -> bool:
    """La probe sait-elle réellement tester cette hypothèse, sur cette cible ?"""
    target = _probe_target(hyp)
    try:
        return probe.applies_to(target) and probe.preconditions_met(target, ctx)
    except Exception:  # une probe qui casse à l'évaluation ne doit pas arrêter la boucle
        return False


def _select(
    probes: Sequence[Probe],
    hyp: Hypothesis,
    ctx: Context,
    attempted: set[tuple[str, str]],
    mapping: Mapping[str, str],
) -> Probe | None:
    """Probe déclarée pour cette hypothèse, si elle est jouable et pas déjà jouée.

    Aucune recherche « au plus proche » : sans correspondance déclarée, on ne
    teste rien plutôt que de fabriquer une preuve hors sujet.
    """
    wanted = mapping.get(hyp.template.key)
    if not wanted:
        return None
    for probe in probes:
        if probe.name != wanted:
            continue
        if (hyp.id, probe.name) in attempted:
            continue
        if _matches(probe, hyp, ctx):
            return probe
    return None


def _evidence(outcome: ProbeResult) -> tuple[str, float, bool] | None:
    """Traduit un verdict de probe en preuve signée, ou ``None`` si rien n'est prouvé.

    Seuls ``SUPPORTS`` et ``REFUTES`` portent une information : un test bloqué
    ou sans conclusion ne dit rien de l'hypothèse, et le transformer en preuve
    reviendrait à fabriquer un résultat.
    """
    if outcome.outcome is ProbeOutcome.SUPPORTS:
        strength = STRENGTH_SUPPORTED if outcome.new_confidence == Confidence.CONFIRMED else 0.55
        return (outcome.evidence or outcome.note or "indice observé", strength, True)
    if outcome.outcome is ProbeOutcome.REFUTES:
        return (outcome.evidence or outcome.note or "hypothèse démentie", STRENGTH_REFUTED, False)
    return None


def _replay(hypotheses: Iterable[Hypothesis], learned: Iterable[tuple[str, str, float, bool]]) -> None:
    """Réapplique les preuves apprises sur des hypothèses reconstruites.

    ``reason()`` reconstruit ses hypothèses à chaque appel (résultat
    déterministe), donc les preuves recueillies vivraient sur des objets
    jetables. On les rejoue sur les objets neufs, par identifiant stable
    ``hôte:port:template``.
    """
    index = _index(hypotheses)
    for hyp_id, description, strength, supports in learned:
        hyp = index.get(hyp_id)
        if hyp is not None:
            hyp.add_evidence(description, strength, supports=supports, origin="probe")


def run_adaptive(
    ctx: Context,
    scope: Scope,
    probes: Sequence[Probe] = (),
    *,
    max_rounds: int = 2,
    budget: int = 6,
    authorization: Authorization | None = None,
    max_seconds: float = 90.0,
    mapping: Mapping[str, str] | None = None,
) -> AdaptiveReport:
    """Exécute le plan du raisonneur et révise les probabilités.

    Le budget compte des **vérifications**, pas des requêtes : une probe web peut
    interroger plusieurs chemins, mais elle reste une décision du moteur.

    Retourne un :class:`AdaptiveReport` et laisse ``ctx.reasoning`` à jour, de
    sorte que le rapport reflète les probabilités révisées.
    """
    safe_probes = [probe for probe in probes if probe.risk is Risk.SAFE]
    available = {probe.name for probe in safe_probes}
    authz = authorization or Authorization()
    bindings = PROBE_FOR_HYPOTHESIS if mapping is None else dict(mapping)
    report = AdaptiveReport(max_rounds=max(0, max_rounds), max_checks=max(0, budget))

    if not safe_probes:
        report.stop_reason = "no_probe"
        return report
    if max_rounds <= 0 or budget <= 0:
        # Boucle désactivée par configuration : on le dit, on ne simule rien.
        report.stop_reason = "rounds" if max_rounds <= 0 else "budget"
        return report

    result: ReasoningResult = reason(ctx, scope)
    started = time.monotonic()
    learned: list[tuple[str, str, float, bool]] = []
    attempted: set[tuple[str, str]] = set()
    silent_services: set[str] = set()
    spent = 0

    for round_number in range(1, max(0, max_rounds) + 1):
        if time.monotonic() - started > max_seconds:
            report.stop_reason = "time"
            break
        report.rounds = round_number
        progress = False

        if not result.plan:
            report.stop_reason = "idle"
            break

        for action in result.plan:
            if spent >= budget:
                report.stop_reason = "budget"
                break
            if time.monotonic() - started > max_seconds:
                report.stop_reason = "time"
                break

            hyp = _index(result.hypotheses).get(action.hypothesis_id)
            if hyp is None or hyp.status in {"confirmed", "refuted"}:
                continue
            if hyp.service_key in silent_services:
                # Ce service n'a pas répondu au test précédent : on ne relance pas
                # un timeout par hypothèse dessus.
                continue
            probe = _select(safe_probes, hyp, ctx, attempted, bindings)
            if probe is None:
                # Une hypothèse sans probe déclarée, ou dont la probe n'est pas
                # disponible ici, n'est pas « saine » : elle est non vérifiable.
                bound = bindings.get(hyp.template.key)
                if (bound is None or bound not in available) and hyp.title not in report.unverifiable:
                    report.unverifiable.append(hyp.title)
                continue

            attempted.add((hyp.id, probe.name))
            before = hyp.probability
            step = AdaptiveStep(
                round=round_number,
                hypothesis_id=hyp.id,
                host=hyp.host,
                target=hyp.service_key,
                title=hyp.title,
                check=action.action or hyp.template.check,
                probe=probe.name,
                outcome="error",
                probability_before=before,
                probability_after=before,
            )

            target = _probe_target(hyp)
            if not authz.permits(probe, target):
                step.outcome = "denied"
                step.evidence = "Action non autorisée par la politique d'exploitation."
                report.steps.append(step)
                continue
            try:
                guard(scope, hyp.host)
            except ScopeViolation as exc:
                step.outcome = "scope"
                step.evidence = f"Hors périmètre : {exc}"
                report.steps.append(step)
                continue

            try:
                outcome = probe.run(target, ctx, scope)
            except ScopeViolation as exc:
                step.outcome = "scope"
                step.evidence = f"Hors périmètre : {exc}"
                report.steps.append(step)
                continue
            except Exception as exc:  # probe défaillante : jamais convertie en conclusion
                step.outcome = "error"
                step.evidence = f"Test en échec : {type(exc).__name__}"
                report.steps.append(step)
                continue

            spent += 1
            report.executed += 1
            step.outcome = outcome.outcome.value
            step.evidence = outcome.evidence or outcome.note
            if outcome.outcome is ProbeOutcome.BLOCKED and hyp.service_key not in report.unreachable:
                report.unreachable.append(hyp.service_key)
                silent_services.add(hyp.service_key)

            proof = _evidence(outcome)
            if proof is not None:
                description, strength, supports = proof
                learned.append((hyp.id, description, strength, supports))
                hyp.add_evidence(description, strength, supports=supports, origin="probe")
                progress = True

            step.probability_after = hyp.probability
            report.steps.append(step)

        if report.stop_reason in {"budget", "time"}:
            break
        if not progress:
            # Aucun déplacement de probabilité. Deux cas très différents : les
            # tests ont tourné et n'ont rien prouvé (convergence), ou ils ont
            # tous été refusés/bloqués (rien n'a été évalué).
            informative = any(
                step.outcome in {"supports", "refutes", "inconclusive"} for step in report.steps
            )
            report.stop_reason = (
                "converged" if informative else ("blocked" if report.steps else "no_probe")
            )
            break
        # Les probabilités ont bougé : le plan n'est plus le bon, on re-raisonne.
        result = reason(ctx, scope)
        _replay(result.hypotheses, learned)
    else:
        report.stop_reason = "rounds"

    ctx.reasoning = result
    return report


__all__ = [
    "PROBE_FOR_HYPOTHESIS",
    "STOP_LABEL",
    "AdaptiveReport",
    "AdaptiveStep",
    "run_adaptive",
    "stop_label",
]
