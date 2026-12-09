"""calibration.py — le raisonneur mesure-t-il ses propres probabilités ?

Le raisonneur annonce des probabilités (« cette piste a 58 % de chances d'être
vraie »). Une probabilité non vérifiée est une opinion : ce module la confronte
à ce que la mission a réellement conclu.

Le principe est celui des prévisions météo. Si l'outil dit « 60 % » sur vingt
hypothèses et que dix se confirment, il surestime ; s'il en dit 40 % et que huit
se confirment, il sous-estime. On calcule donc, par bande de probabilité :

* l'écart entre la probabilité **annoncée avant tout test** (``prior``) et le
  taux de confirmation observé ;
* l'**erreur quadratique moyenne** (score de Brier) et son équivalent pour une
  prédiction constante, ce qui donne le gain réel du modèle ;
* l'**écart de calibration attendu** (ECE), moyenne des écarts pondérée par le
  nombre d'hypothèses de chaque bande.

Trois limites sont écrites dans le rapport, parce qu'un chiffre de calibration
présenté seul trompe :

* l'échantillon d'une mission est petit : l'intervalle de la fréquence observée
  est large, et sous huit hypothèses tranchées aucun chiffre n'est publié ;
* la mesure porte sur la **bibliothèque d'hypothèses** (ses probabilités a
  priori), pas sur la qualité des preuves collectées ;
* une hypothèse « écartée » l'a été par le raisonneur lui-même : il s'agit d'une
  cohérence interne, pas d'une vérité terrain indépendante.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

#: En dessous de ce nombre d'hypothèses tranchées, aucun verdict n'est rendu.
MIN_SAMPLE = 8

#: Écart (en points de probabilité) au-delà duquel on parle de biais.
BIAS_THRESHOLD = 0.10

_EPS = 1e-6


@dataclass(frozen=True)
class Prediction:
    """Une hypothèse tranchée : la probabilité annoncée et ce qui en est advenu."""

    title: str
    host: str
    forecast: float
    outcome: int  # 1 = confirmée, 0 = écartée


@dataclass
class CalibrationReport:
    """Résultat de la calibration, avec son verdict et ses réserves."""

    predictions: list[Prediction] = field(default_factory=list)
    buckets: list[dict[str, Any]] = field(default_factory=list)
    brier: float | None = None
    baseline: float | None = None
    skill: float | None = None
    log_loss: float | None = None
    ece: float | None = None
    mean_forecast: float | None = None
    observed_rate: float | None = None
    observed_interval: tuple[float, float] | None = None
    verdict: str = ""
    caveat: str = ""

    @property
    def n(self) -> int:
        return len(self.predictions)

    @property
    def enough_data(self) -> bool:
        return self.n >= MIN_SAMPLE

    def as_dict(self) -> dict[str, Any]:
        return {
            "n": self.n,
            "enough_data": self.enough_data,
            "brier": self.brier,
            "baseline": self.baseline,
            "skill": self.skill,
            "log_loss": self.log_loss,
            "ece": self.ece,
            "mean_forecast": self.mean_forecast,
            "observed_rate": self.observed_rate,
            "observed_interval": list(self.observed_interval or ()),
            "buckets": self.buckets,
            "verdict": self.verdict,
            "caveat": self.caveat,
            # Borné : un rapport JSON n'a pas à contenir mille lignes de preuve.
            "predictions": [
                {
                    "title": p.title,
                    "host": p.host,
                    "forecast": round(p.forecast, 3),
                    "outcome": p.outcome,
                }
                for p in self.predictions[:50]
            ],
        }


def _clip(probability: float) -> float:
    return min(max(probability, _EPS), 1 - _EPS)


def _wilson(rate: float, n: int, z: float = 1.96) -> tuple[float, float]:
    """Intervalle de confiance de Wilson, valable même pour de petits effectifs.

    L'approximation normale donne des bornes négatives dès que le taux est proche
    de 0 ou 1, ce qui arrive souvent sur une mission de quelques hypothèses.
    """
    if n == 0:
        return (0.0, 1.0)
    denominator = 1 + z * z / n
    centre = (rate + z * z / (2 * n)) / denominator
    half = z * math.sqrt(rate * (1 - rate) / n + z * z / (4 * n * n)) / denominator
    return (max(0.0, centre - half), min(1.0, centre + half))


def calibrate(predictions: Iterable[Prediction]) -> CalibrationReport:
    """Calcule les indicateurs de calibration d'un ensemble de prévisions."""
    predictions = list(predictions)
    report = CalibrationReport(predictions=predictions)
    if not predictions:
        report.verdict = "Aucune hypothèse tranchée : rien à calibrer pour cette mission."
        report.caveat = (
            "La calibration se mesure sur des hypothèses confirmées ou écartées ; "
            "une mission sans test n'en produit aucune."
        )
        return report

    n = len(predictions)
    forecasts = [_clip(p.forecast) for p in predictions]
    outcomes = [p.outcome for p in predictions]
    mean_forecast = sum(forecasts) / n
    observed = sum(outcomes) / n

    report.brier = sum((f - o) ** 2 for f, o in zip(forecasts, outcomes, strict=True)) / n
    report.baseline = sum((mean_forecast - o) ** 2 for o in outcomes) / n
    if report.baseline > 0:
        report.skill = 1 - report.brier / report.baseline
    report.log_loss = -sum(
        o * math.log(f) + (1 - o) * math.log(1 - f)
        for f, o in zip(forecasts, outcomes, strict=True)
    ) / n
    report.mean_forecast = mean_forecast
    report.observed_rate = observed
    report.observed_interval = _wilson(observed, n)

    buckets: dict[int, list[tuple[float, int]]] = {}
    for forecast, outcome in zip(forecasts, outcomes, strict=True):
        index = min(int(forecast * 10), 9)
        buckets.setdefault(index, []).append((forecast, outcome))
    ece = 0.0
    for index in sorted(buckets):
        items = buckets[index]
        bucket_mean = sum(f for f, _ in items) / len(items)
        bucket_rate = sum(o for _, o in items) / len(items)
        ece += len(items) / n * abs(bucket_mean - bucket_rate)
        report.buckets.append({
            "range": f"{index * 10}–{index * 10 + 9} %",
            "n": len(items),
            "forecast": round(bucket_mean, 3),
            "observed": round(bucket_rate, 3),
        })
    report.ece = ece

    report.verdict, report.caveat = _verdict(report)
    return report


def _verdict(report: CalibrationReport) -> tuple[str, str]:
    """Verdict prudent : l'absence de biais mesurable n'est pas une preuve."""
    n = report.n
    observed = report.observed_rate or 0.0
    forecast = report.mean_forecast or 0.0
    gap = forecast - observed

    if not report.enough_data:
        return (
            f"Seules {n} hypothèse(s) ont été tranchées : trop peu pour conclure, "
            "le chiffre est un indicateur et non un résultat.",
            "Avec moins de huit hypothèses tranchées, l'intervalle de confiance est "
            "plus large que l'écart mesuré : aucune conclusion n'est tirée.",
        )

    if abs(gap) <= BIAS_THRESHOLD:
        verdict = (
            f"Probabilités a priori cohérentes avec les conclusions : annoncées "
            f"{forecast:.0%} en moyenne, confirmées {observed:.0%}."
        )
    elif gap > 0:
        verdict = (
            f"Probabilités a priori optimistes : annoncées {forecast:.0%} en moyenne, "
            f"confirmées {observed:.0%} ({abs(gap) * 100:.0f} points d'écart)."
        )
    else:
        verdict = (
            f"Probabilités a priori pessimistes : annoncées {forecast:.0%} en moyenne, "
            f"confirmées {observed:.0%} ({abs(gap) * 100:.0f} points d'écart)."
        )
    caveat = (
        "La mesure porte sur la bibliothèque d'hypothèses (ses probabilités de départ), "
        "pas sur la qualité des preuves ; et une hypothèse « écartée » l'a été par le "
        "raisonneur lui-même, donc il s'agit d'une cohérence interne, pas d'une vérité "
        "terrain. Les conclusions confirmées, elles, reposent sur un test reproductible."
    )
    return verdict, caveat


def build(ctx: Any) -> CalibrationReport:
    """Construit la calibration d'une mission à partir du raisonnement produit.

    On utilise ``prior`` — la probabilité annoncée **avant** les observations — et
    non la probabilité finale : comparer une probabilité déjà mise à jour par les
    preuves à sa propre conclusion ne mesurerait rien.
    """
    result = getattr(ctx, "reasoning", None)
    hypotheses = getattr(result, "hypotheses", None) or []
    predictions = [
        Prediction(
            title=getattr(h, "title", ""),
            host=getattr(h, "host", ""),
            forecast=float(getattr(h, "prior", 0.5)),
            outcome=1 if getattr(h, "status", "") == "confirmed" else 0,
        )
        for h in hypotheses
        if getattr(h, "status", "") in {"confirmed", "refuted"}
    ]
    return calibrate(predictions)


def summary_lines(report: CalibrationReport) -> list[str]:
    """Deux phrases prêtes à insérer dans le rapport, quel que soit le format."""
    if report.n == 0:
        return [report.verdict]
    lines = [report.verdict]
    if report.n:
        low, high = report.observed_interval or (0.0, 1.0)
        details = (
            f"Erreur quadratique moyenne {report.brier:.2f} contre "
            f"{report.baseline:.2f} pour une prédiction constante ; "
            f"fréquence observée encadrée entre {low:.0%} et {high:.0%} (n={report.n})."
        )
        lines.append(details)
    if report.caveat:
        lines.append(report.caveat)
    return lines


__all__ = [
    "BIAS_THRESHOLD",
    "MIN_SAMPLE",
    "CalibrationReport",
    "Prediction",
    "build",
    "calibrate",
    "summary_lines",
]
