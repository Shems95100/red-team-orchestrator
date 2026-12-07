"""cvss.py — Calcul du score de base CVSS v3.1 (implémentation locale).

Pourquoi le calculer soi-même plutôt que lire un champ « score » fourni par un
scanner : un finding doit porter une sévérité **justifiée par des métriques**,
pas par une étiquette. On peut ainsi démontrer en entretien que la sévérité
n'est pas décorative, et recalculer un score quand une métrique change
(ex. : port exposé sur Internet ⇒ ``AV:N``).

Référence : FIRST, *CVSS v3.1 Specification Document* (section 7.1, equations
des sous-scores Base). Aucune dépendance externe.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

#: Table des poids CVSS 3.1 (identique à la spécification FIRST).
WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0.0, "C": 1.0},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}

#: Poids « privileges required » spécifiques au changement de périmètre.
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}

SEVERITY_BANDS = (
    (9.0, "critical"),
    (7.0, "high"),
    (4.0, "medium"),
    (0.1, "low"),
    (0.0, "info"),
)


class CvssError(ValueError):
    """Vecteur CVSS invalide."""


def _roundup(value: float) -> float:
    """Arrondi CVSS 3.1 : au dixième supérieur (jamais vers le bas)."""
    return math.ceil(round(value, 6) * 10) / 10


def parse_vector(vector: str) -> dict[str, str]:
    """Transforme ``CVSS:3.1/AV:N/AC:L/...`` en dictionnaire de métriques.

    >>> parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["C"]
    'H'
    """
    if not vector or not vector.startswith("CVSS:3"):
        raise CvssError(f"vecteur non CVSS v3 : {vector!r}")
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            raise CvssError(f"métrique invalide : {part!r}")
        key, value = part.split(":", 1)
        if key not in WEIGHTS:
            raise CvssError(f"métrique inconnue : {key}")
        value = value.upper()
        allowed = WEIGHTS[key] if key != "PR" else {"N", "L", "H"}
        if value not in allowed:
            raise CvssError(f"valeur invalide pour {key} : {value}")
        metrics[key] = value
    missing = [k for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A") if k not in metrics]
    if missing:
        raise CvssError(f"métriques manquantes : {', '.join(missing)}")
    return metrics


def impacts_subscore(metrics: dict[str, str]) -> float:
    """``ISS`` puis « Impact » (equation 7.1 de la spécification)."""
    iss = 1 - (
        (1 - WEIGHTS["C"][metrics["C"]])
        * (1 - WEIGHTS["I"][metrics["I"]])
        * (1 - WEIGHTS["A"][metrics["A"]])
    )
    if metrics["S"] == "U":
        return 6.42 * iss
    return 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)


def exploitability_subscore(metrics: dict[str, str]) -> float:
    """Sous-score d'exploitabilité (equation 7.2)."""
    pr_table = PR_CHANGED if metrics["S"] == "C" else WEIGHTS["PR"]
    return 8.22 * (
        WEIGHTS["AV"][metrics["AV"]]
        * WEIGHTS["AC"][metrics["AC"]]
        * pr_table[metrics["PR"]]
        * WEIGHTS["UI"][metrics["UI"]]
    )


def base_score(vector: str) -> float:
    """Score de base CVSS 3.1 (0.0 à 10.0).

    >>> base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    9.8
    >>> base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N")
    3.7
    """
    metrics = parse_vector(vector)
    impact = impacts_subscore(metrics)
    if impact <= 0:
        return 0.0
    exploitability = exploitability_subscore(metrics)
    # Scope « Changed » majore l'impact de 8 % (spécification CVSS 3.1).
    raw = (
        min(impact + exploitability, 10)
        if metrics["S"] == "U"
        else min(1.08 * (impact + exploitability), 10)
    )
    return _roundup(raw)


def severity_from_score(score: float) -> str:
    """Convertit un score CVSS en étiquette interne (critical/high/…)."""
    for threshold, label in SEVERITY_BANDS:
        if score >= threshold:
            return label
    return "info"


@dataclass(frozen=True)
class Cvss:
    """Vecteur + score calculé, immuable et sérialisable dans le rapport."""

    vector: str

    @property
    def score(self) -> float:
        return base_score(self.vector)

    @property
    def severity(self) -> str:
        return severity_from_score(self.score)

    def __str__(self) -> str:
        return f"{self.score:.1f} ({self.vector})"


def describe_vector(vector: str) -> str:
    """Traduction courte des métriques, pour le rapport (lisible par un humain)."""
    labels = {
        "AV": {"N": "réseau", "A": "adjacent", "L": "local", "P": "physique"},
        "AC": {"L": "faible complexité", "H": "complexité élevée"},
        "PR": {"N": "aucun privilège", "L": "privilèges faibles", "H": "privilèges élevés"},
        "UI": {"N": "aucune interaction", "R": "interaction utilisateur requise"},
        "S": {"U": "périmètre inchangé", "C": "périmètre modifié"},
        "C": {"H": "confidentialité élevée", "L": "confidentialité limitée", "N": "confidentialité nulle"},
        "I": {"H": "intégrité élevée", "L": "intégrité limitée", "N": "intégrité nulle"},
        "A": {"H": "disponibilité élevée", "L": "disponibilité limitée", "N": "disponibilité nulle"},
    }
    try:
        metrics = parse_vector(vector)
    except CvssError:
        return vector
    return ", ".join(labels[key][value] for key, value in metrics.items() if key in labels)


__all__ = [
    "Cvss",
    "CvssError",
    "base_score",
    "describe_vector",
    "exploitability_subscore",
    "impacts_subscore",
    "parse_vector",
    "severity_from_score",
]
