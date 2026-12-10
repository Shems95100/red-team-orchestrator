"""Tests de la boucle adaptative : planifier, agir, réviser.

Toutes les probes utilisées ici sont des doublures : aucun test ne doit toucher
le réseau. Ce qui est vérifié est le **raisonnement** — une preuve déplace-t-elle
la probabilité, une absence de preuve la laisse-t-elle intacte, et une action
refusée est-elle bien rapportée au lieu d'être silencieusement ignorée.
"""

from __future__ import annotations

import json
from ipaddress import ip_network

import pytest

from core.adaptive import (
    PROBE_FOR_HYPOTHESIS,
    AdaptiveReport,
    AdaptiveStep,
    run_adaptive,
    stop_label,
)
from core.context import Context, Service
from core.investigation import (
    Authorization,
    Confidence,
    Probe,
    ProbeOutcome,
    ProbeResult,
    Risk,
)
from core.reasoning import reason
from core.scope import Scope
from modules.verification_probes import default_verification_probes

HOST = "10.0.0.5"
SCOPE = Scope(networks=[ip_network("10.0.0.0/24")])
HEADERS = "http-missing-headers"


# --------------------------------------------------------------------------- #
# Doublures
# --------------------------------------------------------------------------- #
class StubProbe(Probe):
    """Probe sans réseau : le verdict est fixé par le test."""

    name = "verify-security-headers"
    risk = Risk.SAFE
    vuln_types = {"web-probe"}

    def __init__(
        self,
        outcome: ProbeOutcome,
        *,
        confidence: Confidence = Confidence.CONFIRMED,
        evidence: str = "GET http://10.0.0.5/ -> HTTP 200",
    ) -> None:
        self.outcome = outcome
        self.confidence = confidence
        self.evidence = evidence
        self.calls = 0

    def run(self, hyp, ctx, scope):
        self.calls += 1
        return ProbeResult(self.outcome, new_confidence=self.confidence, evidence=self.evidence)


class ExplodingProbe(StubProbe):
    """Probe qui casse : elle ne doit jamais devenir une conclusion."""

    def run(self, hyp, ctx, scope):
        self.calls += 1
        raise RuntimeError("connexion réinitialisée")


def build_context(*hosts: str) -> Context:
    """Contexte minimal : un service web par hôte, rien d'autre."""
    ctx = Context()
    for host in hosts or (HOST,):
        node = ctx.add_host(host)
        node.services.append(Service(host=host, port=80, name="http", product="nginx"))
    return ctx


def headers_probability(ctx: Context) -> float:
    """Probabilité de l'hypothèse « en-têtes manquants » avant toute probe."""
    for hyp in reason(ctx, SCOPE).hypotheses:
        if hyp.template.key == HEADERS:
            return hyp.probability
    raise AssertionError("hypothèse « en-têtes manquants » absente du raisonnement")


def probe_evidence(ctx: Context) -> list[str]:
    """Preuves d'origine « probe » conservées dans le raisonnement final."""
    collected: list[str] = []
    for hyp in getattr(ctx.reasoning, "hypotheses", []):
        collected.extend(e.description for e in hyp.evidence if e.origin == "probe")
    return collected


# --------------------------------------------------------------------------- #
# Révision des probabilités
# --------------------------------------------------------------------------- #
def test_support_raises_probability_and_keeps_evidence():
    ctx = build_context()
    before = headers_probability(ctx)
    probe = StubProbe(ProbeOutcome.SUPPORTS, evidence="GET / -> 3 en-têtes absents")

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=2, budget=4)

    assert probe.calls == 1
    assert report.executed == 1
    assert len(report.revisions) == 1
    assert report.raised == 1 and report.lowered == 0
    step = report.steps[0]
    assert step.revised is True
    assert step.target == f"{HOST}:80/tcp"  # deux lignes identiques = deux ports
    assert step.probability_after > before
    assert any("3 en-têtes absents" in item for item in probe_evidence(ctx))


def test_refutation_lowers_probability_without_claiming_it_is_gone():
    ctx = build_context()
    before = headers_probability(ctx)
    probe = StubProbe(ProbeOutcome.REFUTES, evidence="GET / -> CSP et HSTS présents")

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=1, budget=2)

    assert report.lowered == 1 and report.raised == 0
    assert report.steps[0].probability_after < before
    # Une baisse n'est pas une disparition : le libellé parle d'affaiblissement.
    assert "affaiblie" in " ".join(report.summary_lines())


def test_inconclusive_verdict_does_not_move_anything():
    ctx = build_context()
    before = headers_probability(ctx)
    probe = StubProbe(ProbeOutcome.INCONCLUSIVE, evidence="")

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=2, budget=2)

    assert report.executed == 1
    assert report.revisions == []
    assert report.inconclusive == 1
    assert report.steps[0].revised is False
    assert report.steps[0].probability_after == pytest.approx(before)
    assert probe_evidence(ctx) == []
    assert "jamais comme des preuves" in " ".join(report.summary_lines())


def test_evidence_survives_a_new_reasoning_round():
    """La preuve doit être rejouée sur les hypothèses reconstruites au tour 2."""
    ctx = build_context()
    probe = StubProbe(ProbeOutcome.SUPPORTS, confidence=Confidence.PLAUSIBLE)

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=3, budget=4)

    assert report.rounds == 2  # un tour qui apprend, un tour qui vérifie
    assert probe.calls == 1  # jamais rejouée sur la même hypothèse
    assert len(probe_evidence(ctx)) == 1


# --------------------------------------------------------------------------- #
# Garde-fous
# --------------------------------------------------------------------------- #
def test_scope_refusal_blocks_the_probe():
    ctx = build_context()
    probe = StubProbe(ProbeOutcome.SUPPORTS)
    outside = Scope(networks=[ip_network("192.168.0.0/24")])

    report = run_adaptive(ctx, outside, probes=[probe], max_rounds=1, budget=2)

    assert probe.calls == 0
    assert report.executed == 0
    assert report.steps[0].outcome == "scope"
    assert report.steps[0].revised is False
    assert report.stop_reason == "blocked"


def test_authorization_refusal_is_reported_not_ignored():
    ctx = build_context()
    probe = StubProbe(ProbeOutcome.SUPPORTS)
    denied = Authorization(allowed=set())

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=1, budget=2, authorization=denied)

    assert probe.calls == 0
    assert report.steps[0].outcome == "denied"
    assert report.refused == 1


def test_probe_crash_is_not_converted_into_a_finding():
    ctx = build_context()
    probe = ExplodingProbe(ProbeOutcome.SUPPORTS)

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=1, budget=2)

    assert probe.calls == 1
    assert report.steps[0].outcome == "error"
    assert report.revisions == []
    assert probe_evidence(ctx) == []


def test_budget_bounds_the_number_of_checks():
    ctx = build_context("10.0.0.5", "10.0.0.6")
    probe = StubProbe(ProbeOutcome.SUPPORTS)

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=3, budget=1)

    assert report.executed == 1
    assert probe.calls == 1
    assert report.stop_reason == "budget"


def test_a_silent_host_is_not_hammered():
    """Un service qui ne répond pas ne doit pas coûter un timeout par hypothèse."""

    class VersionProbe(StubProbe):
        name = "verify-version-disclosure"

    ctx = build_context()
    headers = StubProbe(ProbeOutcome.BLOCKED, evidence="connexion refusée")
    version = VersionProbe(ProbeOutcome.BLOCKED, evidence="connexion refusée")

    report = run_adaptive(ctx, SCOPE, probes=[headers, version], max_rounds=1, budget=6)

    assert headers.calls + version.calls == 1  # la 2e hypothèse est abandonnée
    assert report.unreachable == [f"{HOST}:80/tcp"]
    assert report.stop_reason == "blocked"
    assert "injoignable" in " ".join(report.summary_lines())


def test_sensitive_probe_is_never_executed():
    class SensitiveProbe(StubProbe):
        risk = Risk.SENSITIVE

    ctx = build_context()
    probe = SensitiveProbe(ProbeOutcome.SUPPORTS)

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=1, budget=2)

    assert probe.calls == 0
    assert report.executed == 0


# --------------------------------------------------------------------------- #
# Honnêteté du rapport
# --------------------------------------------------------------------------- #
def test_unmapped_hypotheses_are_declared_unverifiable():
    ctx = build_context()
    probe = StubProbe(ProbeOutcome.SUPPORTS)

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=1, budget=2, mapping={})

    assert report.executed == 0
    assert any("En-têtes" in title for title in report.unverifiable)
    assert "sans test en lecture seule" in " ".join(report.summary_lines())


def test_missing_probe_is_declared_unverifiable():
    ctx = build_context()
    unrelated = StubProbe(ProbeOutcome.SUPPORTS)
    unrelated.name = "verify-something-else"

    report = run_adaptive(ctx, SCOPE, probes=[unrelated], max_rounds=1, budget=2)

    assert unrelated.calls == 0
    assert report.unverifiable


def test_no_probe_at_all_stops_without_inventing_anything():
    ctx = build_context()

    report = run_adaptive(ctx, SCOPE, probes=[], max_rounds=2, budget=2)

    assert report.stop_reason == "no_probe"
    assert report.steps == []
    assert report.executed == 0
    assert "aucune vérification exécutée" in report.summary_lines()[0]


def test_report_is_json_serialisable():
    ctx = build_context()
    probe = StubProbe(ProbeOutcome.SUPPORTS)

    report = run_adaptive(ctx, SCOPE, probes=[probe], max_rounds=1, budget=2)
    payload = report.as_dict()

    assert payload["executed"] == 1
    assert payload["stop_label"] == stop_label(payload["stop_reason"])
    assert payload["steps"][0]["probability_after"] >= payload["steps"][0]["probability_before"]
    assert json.loads(json.dumps(payload))["revisions"] == payload["revisions"]


def test_empty_report_is_explicit_rather_than_empty():
    report = AdaptiveReport(stop_reason="idle")

    assert report.summary_lines()
    assert "intention, pas un test mené" in report.summary_lines()[0]
    assert report.as_dict()["steps"] == []


def test_stop_label_falls_back_to_the_raw_code():
    assert stop_label("converged").startswith("plus aucune preuve")
    assert stop_label("inconnu") == "inconnu"


# --------------------------------------------------------------------------- #
# Cohérence de la table de correspondance
# --------------------------------------------------------------------------- #
def test_every_declared_binding_points_to_a_real_probe():
    names = {probe.name for probe in default_verification_probes()}

    orphans = {key: name for key, name in PROBE_FOR_HYPOTHESIS.items() if name not in names}

    assert orphans == {}, f"probes déclarées mais inexistantes : {orphans}"


def test_every_declared_binding_matches_a_known_template():
    import core.knowledge as knowledge  # import local : évite un cycle à l'import

    known = {
        value.key
        for value in vars(knowledge).values()
        if isinstance(value, knowledge.HypothesisTemplate)
    }
    unknown = sorted(set(PROBE_FOR_HYPOTHESIS) - known)

    assert unknown == [], f"templates inconnus dans la table : {unknown}"


def test_step_dict_exposes_both_probabilities():
    step = AdaptiveStep(
        round=1,
        hypothesis_id="10.0.0.5:80:http-missing-headers",
        host=HOST,
        title="En-têtes de sécurité HTTP manquants",
        check="Absence de CSP",
        probe="verify-security-headers",
        outcome="supports",
        probability_before=0.82,
        probability_after=0.97,
    )

    payload = step.as_dict()

    assert payload["revised"] is True
    assert payload["target"] == ""
    assert payload["outcome_label"] == "indice observé"
    assert payload["probability_before"] == 0.82
