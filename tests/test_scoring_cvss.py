"""Tests du champ CVSS réel et de sa distinction avec l'estimation.

Ce que ces tests protègent : un score CVSS mesuré (vecteur 3.1, NVD, bulletin
éditeur) doit primer sur l'estimation par intervalle de sévérité, et le rapport
doit dire lequel des deux il affiche. Sans cette distinction, un rapport peut
laisser croire à une précision qu'il n'a pas — exactement le défaut corrigé ici.
"""

from __future__ import annotations

import pytest

from core.context import Context, Finding
from core.reporting import finding_cvss_text, generate, risk_rows
from core.scoring import SEVERITY_CVSS, assess, finding_cvss


def _ctx(*findings: Finding) -> Context:
    """Contexte minimé avec son évaluation de risque calculée."""
    ctx = Context()
    for finding in findings:
        ctx.add_finding(finding)
    ctx.risk = assess(ctx)
    return ctx


# --------------------------------------------------------------------------- #
# Résolution du score
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("value", [0.1, 4.4, 7.5, 9.8, 10.0])
def test_explicit_cvss_is_used_verbatim(value: float) -> None:
    score, real = finding_cvss(Finding(host="10.10.10.10", title="t", severity="low", cvss=value))
    assert (score, real) == (value, True)


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ("critical", SEVERITY_CVSS["critical"]),
        ("high", SEVERITY_CVSS["high"]),
        ("medium", SEVERITY_CVSS["medium"]),
        ("low", SEVERITY_CVSS["low"]),
        ("info", SEVERITY_CVSS["info"]),
    ],
)
def test_missing_cvss_falls_back_to_severity_band(severity: str, expected: float) -> None:
    score, real = finding_cvss(Finding(host="10.10.10.10", title="t", severity=severity))
    assert (score, real) == (expected, False)


@pytest.mark.parametrize("bad", [0.0, -1.0, 11.0, float("nan")])
def test_out_of_range_cvss_is_rejected(bad: float) -> None:
    """Une valeur aberrante ne doit pas polluer le score : on retombe sur l'estimation."""
    score, real = finding_cvss(Finding(host="10.10.10.10", title="t", severity="high", cvss=bad))
    assert real is False
    assert score == SEVERITY_CVSS["high"]


def test_explicit_cvss_drives_the_risk_score() -> None:
    """Un « high » mesuré à 2.0 doit peser moins qu'un « medium » mesuré à 9.8."""
    low_but_high_label = _ctx(
        Finding(host="10.10.10.10", title="a", severity="high", confidence="confirmed", cvss=2.0)
    )
    high_but_medium_label = _ctx(
        Finding(host="10.10.10.10", title="b", severity="medium", confidence="confirmed", cvss=9.8)
    )
    assert low_but_high_label.risk.score < high_but_medium_label.risk.score


def test_max_cvss_reports_its_origin() -> None:
    measured = _ctx(
        Finding(host="10.10.10.10", title="a", severity="low", cvss=9.8),
        Finding(host="10.10.10.10", title="b", severity="critical"),
    )
    row = risk_rows(measured)[0]
    assert row["max_cvss"] == pytest.approx(9.8)
    assert row["max_cvss_real"] is True

    estimated = _ctx(Finding(host="10.10.10.11", title="c", severity="critical"))
    row = risk_rows(estimated)[0]
    assert row["max_cvss_real"] is False


def test_real_value_wins_a_tie() -> None:
    """À score égal, l'origine mesurée doit être conservée (elle est plus fiable)."""
    ctx = _ctx(
        Finding(host="10.10.10.10", title="estimé", severity="high"),
        Finding(host="10.10.10.10", title="mesuré", severity="high", cvss=SEVERITY_CVSS["high"]),
    )
    assert risk_rows(ctx)[0]["max_cvss_real"] is True


# --------------------------------------------------------------------------- #
# Rendu
# --------------------------------------------------------------------------- #
def test_report_labels_measured_and_estimated_scores(tmp_path) -> None:
    measured = Finding(host="10.10.10.10", title="Mesuré", severity="high", cvss=7.5)
    estimated = Finding(host="10.10.10.11", title="Estimé", severity="high")
    assert finding_cvss_text(measured) == "7.5 (mesuré)"
    assert finding_cvss_text(estimated) == "8.0 (estimé)"

    ctx = _ctx(measured, estimated)
    report = generate(ctx, tmp_path / "rapport.md").read_text(encoding="utf-8")
    assert "7.5 (mesuré)" in report
    assert "8.0 (estimé)" in report
    # L'astérisque ne doit apparaître que pour la cible estimée.
    lines = [line for line in report.splitlines() if line.startswith("| `10.10.10.")]
    assert any(line.endswith("| 7.5 |") for line in lines)
    assert any(line.endswith("| 8.0 * |") for line in lines)
