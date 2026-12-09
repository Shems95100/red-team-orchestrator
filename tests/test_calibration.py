"""Tests de la calibration : le raisonneur mesure-t-il ses propres probabilités ?

Les tests portent sur la mathématique (Brier, gain, intervalle) et surtout sur ce
que le module refuse de conclure : sous huit hypothèses tranchées, il doit dire
« trop peu » plutôt que d'afficher un chiffre flatteur.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from core import reporting
from core.calibration import (
    MIN_SAMPLE,
    Prediction,
    build,
    calibrate,
    summary_lines,
)
from core.context import Context, Finding


def _pairs(*items: tuple[float, int]) -> list[Prediction]:
    return [
        Prediction(title=f"hypothèse {i}", host="10.10.10.10", forecast=p, outcome=o)
        for i, (p, o) in enumerate(items)
    ]


# --------------------------------------------------------------------------- #
# Cas limite : rien à calibrer
# --------------------------------------------------------------------------- #
def test_no_prediction_means_no_verdict() -> None:
    report = calibrate([])

    assert report.n == 0
    assert report.brier is None
    assert "rien à calibrer" in report.verdict
    assert len(summary_lines(report)) == 1


# --------------------------------------------------------------------------- #
# Mathématique
# --------------------------------------------------------------------------- #
def test_brier_and_skill_on_a_confident_pair() -> None:
    report = calibrate(_pairs((0.9, 1), (0.1, 0)))

    assert report.brier == pytest.approx(0.01)
    assert report.baseline == pytest.approx(0.25)
    assert report.skill == pytest.approx(0.96)
    assert report.log_loss == pytest.approx(0.105, abs=0.001)


def test_constant_forecast_has_no_skill_over_baseline() -> None:
    # Toutes les prévisions valent 0,6 : le modèle ne fait pas mieux qu'une
    # constante, donc le gain doit être nul (et non « excellent »).
    report = calibrate(_pairs(*[(0.6, o) for o in [1, 1, 0, 0, 1, 0, 1, 0]]))

    assert report.skill == pytest.approx(0.0, abs=1e-9)


def test_extreme_forecasts_are_clipped_not_infinite() -> None:
    report = calibrate(_pairs((0.0, 1), (1.0, 0)))

    assert report.log_loss is not None
    assert report.log_loss < 100  # sans bornage, ln(0) donnerait l'infini


def test_wilson_interval_stays_inside_probability_range() -> None:
    report = calibrate(_pairs(*[(0.5, 1) for _ in range(10)]))

    low, high = report.observed_interval
    assert 0.0 <= low < 1.0 == high


def test_buckets_group_predictions_by_decile() -> None:
    report = calibrate(_pairs((0.55, 1), (0.58, 0), (0.91, 1)))

    assert [bucket["n"] for bucket in report.buckets] == [2, 1]
    assert report.buckets[0]["range"] == "50–59 %"
    assert report.buckets[0]["observed"] == pytest.approx(0.5)


# --------------------------------------------------------------------------- #
# Verdicts : dire le biais, et refuser de conclure trop tôt
# --------------------------------------------------------------------------- #
def test_small_sample_refuses_to_conclude() -> None:
    report = calibrate(_pairs(*[(0.95, o) for o in [1, 1, 1, 0, 0]]))

    assert report.n == 5 < MIN_SAMPLE
    assert "trop peu pour conclure" in report.verdict
    assert "aucune conclusion" in report.caveat


def test_optimistic_forecasts_are_named() -> None:
    report = calibrate(_pairs(*[(0.9, o) for o in [1, 0, 1, 0, 1, 0, 0, 0]]))

    assert "optimistes" in report.verdict
    assert report.ece is not None and report.ece > 0.3


def test_pessimistic_forecasts_are_named() -> None:
    report = calibrate(_pairs(*[(0.2, o) for o in [1, 1, 0, 1, 1, 0, 1, 1]]))

    assert "pessimistes" in report.verdict


def test_calibrated_forecasts_are_reported_as_coherent() -> None:
    report = calibrate(_pairs(*[(0.5, o) for o in [1, 1, 1, 1, 0, 0, 0, 0]]))

    assert "cohérentes" in report.verdict
    assert report.ece == pytest.approx(0.0, abs=1e-9)


# --------------------------------------------------------------------------- #
# Adaptation depuis le raisonnement
# --------------------------------------------------------------------------- #
def _hypothesis(prior: float, status: str) -> SimpleNamespace:
    return SimpleNamespace(title=f"h{prior}", host="10.10.10.10", prior=prior, status=status)


def test_build_uses_the_prior_not_the_posterior() -> None:
    # On mesure une prévision : la probabilité annoncée AVANT les preuves. La
    # comparer à une probabilité déjà mise à jour ne mesurerait rien.
    ctx = Context()
    ctx.reasoning = SimpleNamespace(hypotheses=[
        _hypothesis(0.7, "confirmed"),
        _hypothesis(0.4, "refuted"),
        _hypothesis(0.5, "supported"),   # non tranchée : ignorée
        _hypothesis(0.6, "open"),        # non tranchée : ignorée
    ])

    report = build(ctx)

    assert report.n == 2
    assert [p.forecast for p in report.predictions] == [0.7, 0.4]
    assert [p.outcome for p in report.predictions] == [1, 0]


def test_build_without_reasoning_is_empty_but_safe() -> None:
    report = build(Context())

    assert report.n == 0
    assert report.enough_data is False


# --------------------------------------------------------------------------- #
# Intégration aux rapports
# --------------------------------------------------------------------------- #
def _ctx_with_calibration() -> Context:
    ctx = Context()
    ctx.add_finding(Finding(host="10.10.10.10", title="Injection SQL", severity="high",
                            confidence="firm", source_module="test"))
    report = calibrate(_pairs(*[(0.9, o) for o in [1, 0, 1, 0, 1, 0, 0, 0]]))
    ctx.calibration = report
    return ctx


def test_calibration_view_carries_the_verdict_and_its_caveat() -> None:
    ctx = _ctx_with_calibration()

    lines = reporting.calibration_paragraphs(ctx)

    assert any("optimistes" in line for line in lines)
    assert any("cohérence interne" in line for line in lines)


def test_decision_section_renders_calibration_after_the_table(monkeypatch) -> None:
    # On isole le rendu : les hypothèses sont remplacées par une ligne factice
    # pour ne pas dépendre de la bibliothèque de modèles.
    ctx = _ctx_with_calibration()
    row = {"title": "T", "probability": 50, "cvss": 5.0, "expected": 2.0}
    monkeypatch.setattr(reporting, "decision_paragraphs", lambda c: [])
    monkeypatch.setattr(reporting, "hypothesis_rows", lambda c: [row])
    monkeypatch.setattr(reporting, "hypothesis_target", lambda r: "10.0.0.1")
    monkeypatch.setattr(reporting, "hypothesis_status_label", lambda r: "ouverte")
    monkeypatch.setattr(reporting, "plan_rows", lambda c: [])

    section = "\n".join(reporting._decision_section(ctx))

    assert "### Calibration des probabilités annoncées" in section
    assert section.index("Calibration") > section.index("| Hypothèse |")


def test_json_exposes_the_calibration(tmp_path) -> None:
    ctx = _ctx_with_calibration()
    data = json.loads(reporting.generate_json(ctx, tmp_path / "r.json").read_text(encoding="utf-8"))

    calibration = data["calibration"]
    assert calibration["n"] == 8
    assert calibration["enough_data"] is True
    assert calibration["buckets"]
    assert calibration["observed_interval"][1] <= 1.0


def test_calibration_view_is_empty_without_report() -> None:
    assert reporting.calibration_paragraphs(Context()) == []


def test_report_serialisation_is_json_safe() -> None:
    report = calibrate(_pairs((0.55, 1), (0.42, 0)))
    payload = report.as_dict()

    assert json.loads(json.dumps(payload))["n"] == 2
    assert payload["predictions"][0]["host"] == "10.10.10.10"


def test_report_is_bounded_for_large_missions() -> None:
    report = calibrate(_pairs(*[(0.5, i % 2) for i in range(80)]))

    assert report.n == 80
    assert len(report.as_dict()["predictions"]) == 50
