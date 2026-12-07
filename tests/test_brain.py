"""Tests du « cerveau » : raisonnement bayésien, scoring de risque, remédiation.

Ces tests ne font AUCUN appel réseau : le raisonneur est une fonction pure du
contexte, ce qui garantit que le rapport reste reproductible.
"""

from __future__ import annotations

import json

from core.context import Context, Finding, Service
from core.reasoning import (
    build_hypotheses,
    exposure_factor,
    plan_actions,
    posterior,
    reason,
)
from core.remediation import build as build_remediation
from core.reporting import generate, generate_json, risk_rows
from core.scope import Scope
from core.scoring import assess


def make_context(*findings: Finding) -> Context:
    ctx = Context()
    ctx.add_host("lab.local", hostname="lab.local")
    host = ctx.hosts["lab.local"]
    host.services.append(
        Service(host="lab.local", port=80, name="http", product="Apache httpd", version="2.4.49")
    )
    host.services.append(
        Service(host="lab.local", port=22, name="ssh", product="OpenSSH", version="8.2p1")
    )
    for finding in findings:
        ctx.findings.append(finding)
    return ctx


def critical_finding(**kw) -> Finding:
    base = {
        "host": "lab.local",
        "title": "Identifiants par défaut sur le panneau d'administration",
        "severity": "critical",
        "detail": "Le compte admin:admin donne accès à la console.",
        "evidence": "POST /login admin:admin -> 200",
        "source_module": "default-creds-http",
        "confidence": "confirmed",
        "remediation": "Changer le mot de passe et imposer le MFA.",
        "steps": ["curl -d 'user=admin&pass=admin' http://lab.local/login"],
    }
    base.update(kw)
    return Finding(**base)


class TestBayes:
    def test_posterior_rises_with_supporting_evidence(self):
        assert posterior(0.5, [2.2]) > 0.5

    def test_posterior_falls_with_contradicting_evidence(self):
        assert posterior(0.5, [-3.0]) < 0.5

    def test_evidence_can_refute_an_hypothesis(self):
        ctx = make_context()
        hypothesis = build_hypotheses(ctx)[0]
        before = hypothesis.probability
        hypothesis.add_evidence("preuve contraire", 3.0, supports=False)
        assert hypothesis.probability < before


class TestHypotheses:
    def test_hypotheses_are_built_per_service(self):
        hypotheses = build_hypotheses(make_context())
        assert hypotheses
        assert all(":80/" in h.service_key or ":22/" in h.service_key for h in hypotheses)

    def test_hypotheses_are_deterministic(self):
        first = [h.id for h in build_hypotheses(make_context())]
        second = [h.id for h in build_hypotheses(make_context())]
        assert first == second

    def test_finding_evidence_raises_probability(self):
        ctx = make_context(critical_finding(
            title="En-têtes de sécurité HTTP manquants",
            severity="medium",
            source_module="web-probe",
        ))
        hypotheses = build_hypotheses(ctx)
        with_finding = [h for h in hypotheses if h.evidence]
        assert with_finding, "un finding lié doit produire une preuve"
        assert with_finding[0].probability > with_finding[0].prior

    def test_unknown_service_produces_no_hypothesis(self):
        ctx = Context()
        ctx.add_host("lab.local")
        ctx.hosts["lab.local"].services.append(Service(host="lab.local", port=9999, name="custom"))
        assert build_hypotheses(ctx) == []


class TestExposureAndPlan:
    def test_exposure_is_bounded(self):
        ctx = make_context()
        factor = exposure_factor("lab.local", ctx.hosts["lab.local"].services)
        assert 0.0 <= factor <= 1.0

    def test_plan_is_bounded_and_sorted(self):
        ctx = make_context()
        hypotheses = build_hypotheses(ctx)
        plan = plan_actions(hypotheses, budget=3, expose={"lab.local": 0.8})
        assert len(plan) <= 3
        values = [action.expected_value for action in plan]
        assert values == sorted(values, reverse=True)

    def test_plan_has_unique_orders(self):
        ctx = make_context()
        plan = plan_actions(build_hypotheses(ctx), budget=5, expose={"lab.local": 0.8})
        assert [a.order for a in plan] == list(range(1, len(plan) + 1))

    def test_reason_returns_a_narrative_and_stats(self):
        ctx = make_context(critical_finding())
        result = reason(ctx)
        assert result.hypotheses
        assert result.stats["services"] == 2
        assert result.narrative
        assert sum(result.stats[key] for key in ("confirmed", "supported", "open", "refuted")) == len(result.hypotheses)


class TestScoring:
    def test_no_finding_means_no_risk(self):
        assessment = assess(make_context())
        assert assessment.score == 0.0
        assert assessment.label == "MINIME"

    def test_critical_confirmed_finding_raises_the_score(self):
        ctx = make_context(critical_finding())
        assessment = assess(ctx, reason(ctx))
        assert assessment.score > 40
        top = assessment.top_host
        assert top is not None
        assert top.host == "lab.local"
        assert top.critical == 1
        assert assessment.label in {"CRITIQUE", "ÉLEVÉ", "MODÉRÉ", "FAIBLE"}

    def test_tentative_finding_weighs_less_than_confirmed(self):
        confirmed = assess(make_context(critical_finding()))
        tentative = assess(make_context(critical_finding(confidence="tentative")))
        assert tentative.score < confirmed.score

    def test_potential_is_at_least_demonstrated(self):
        ctx = make_context(critical_finding())
        assessment = assess(ctx, reason(ctx))
        for host in assessment.hosts:
            assert host.potential >= host.score

    def test_assessment_is_serialisable(self):
        ctx = make_context(critical_finding())
        data = assess(ctx, reason(ctx)).as_dict()
        assert "hosts" in data and "score" in data
        json.dumps(data)


class TestRemediation:
    def test_critical_finding_yields_p1_action(self):
        ctx = make_context(critical_finding())
        plan = build_remediation(ctx, reason(ctx))
        assert plan.items
        assert any(item.priority == "P1" for item in plan.items)
        assert plan.stats["total"] == len(plan.items)

    def test_identifiers_are_masked_in_the_plan(self):
        ctx = make_context(critical_finding())
        plan = build_remediation(ctx, reason(ctx))
        blob = " ".join(f"{i.title} {i.action}" for i in plan.items)
        assert "admin:admin" not in blob

    def test_same_root_cause_is_deduplicated_across_hosts(self):
        ctx = make_context(critical_finding())
        ctx.add_host("lab2.local", hostname="lab2.local")
        ctx.findings.append(critical_finding(host="lab2.local"))
        plan = build_remediation(ctx, None)
        matching = [i for i in plan.items if "Identifiants par défaut" in i.title]
        assert len(matching) == 1
        assert {"lab.local", "lab2.local"} <= set(matching[0].targets)

    def test_public_metadata_is_not_a_remediation(self):
        ctx = make_context(Finding(
            host="lab.local",
            title="robots.txt exposé",
            severity="info",
            evidence="GET http://lab.local/robots.txt -> 200",
            source_module="http-enum",
            confidence="firm",
            remediation="Restreindre l'accès à /robots.txt",
        ))
        plan = build_remediation(ctx, None)
        assert not any("robots.txt" in item.title for item in plan.items)

    def test_controls_reference_frameworks(self):
        ctx = make_context(critical_finding())
        plan = build_remediation(ctx, reason(ctx))
        controls = " ".join(c for item in plan.items for c in item.controls)
        assert "CIS" in controls or "ANSSI" in controls


class TestReportingIntegration:
    def test_markdown_starts_with_risk_and_contains_every_section(self, tmp_path):
        ctx = make_context(critical_finding())
        out = generate(ctx, tmp_path / "rapport.md", stealth_name="quiet", scope=Scope(hosts={"lab.local"}))
        text = out.read_text(encoding="utf-8")
        assert text.index("Score de risque par cible") < text.index("Résumé exécutif")
        for heading in ("Résumé exécutif", "Autorisation et périmètre", "Plan de remédiation", "Annexe"):
            assert heading in text
        assert "lab.local" in text

    def test_credentials_never_reach_the_report(self, tmp_path):
        ctx = make_context(critical_finding())
        out = generate(ctx, tmp_path / "rapport.md")
        text = out.read_text(encoding="utf-8")
        assert "admin:admin" not in text
        assert "ad***" in text

    def test_json_export_contains_analysis(self, tmp_path):
        ctx = make_context(critical_finding())
        out = generate_json(ctx, tmp_path / "rapport.json", scope=Scope(hosts={"lab.local"}))
        data = json.loads(out.read_text(encoding="utf-8"))
        for key in ("risk", "remediation", "reasoning", "attack_paths", "executive_summary"):
            assert data[key] is not None
        assert data["risk_score"] > 0
        assert isinstance(data["executive_summary"], list)

    def test_risk_rows_are_renderable(self):
        ctx = make_context(critical_finding())
        ctx.risk = assess(ctx, reason(ctx))
        rows = risk_rows(ctx)
        assert rows and {"host", "score", "label"} <= set(rows[0])

    def test_empty_context_still_produces_a_report(self, tmp_path):
        ctx = Context()
        out = generate(ctx, tmp_path / "vide.md")
        text = out.read_text(encoding="utf-8")
        assert "aucune cible" in text.lower()
