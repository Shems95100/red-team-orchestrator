"""Tests de la composition des chemins d'attaque.

Défaut relevé en lab (DVWA) : le rapport affichait **0 chemin d'attaque** et
« les hypothèses restent isolées » alors que la surface web était bien réelle.

Cause : la composition n'acceptait comme point d'entrée que ``remote_access`` et
``exploitation`` **au-dessus du seuil de confirmation** (0,65). En audit, aucune
faille n'est prouvée, donc aucun chemin ne pouvait exister — la section était
structurellement vide. Deux corrections sont figées ici :

1. ``configuration_weakness`` ouvre aussi un chemin (une mauvaise configuration
   exploitable donne la main sans CVE prouvée) ;
2. le seuil de composition est plus bas, et la probabilité du chemin est le
   **produit** de ses maillons : un scénario spéculatif descend dans le
   classement au lieu d'être censuré ou présenté comme acquis.
"""

from __future__ import annotations

from core.knowledge import (
    DB_EXPOSED,
    HTTP_ADMIN_PANEL,
    HTTP_APP_CHECK,
    HTTP_HEADERS,
    HTTP_TLS_WEAK,
    HTTP_VERSION,
    REDIS_NOAUTH,
)
from core.reasoning import (
    ENTRY_CAPABILITIES,
    PATH_CHAIN_AT,
    Hypothesis,
    build_attack_paths,
)

HOST = "10.10.10.10"
OTHER = "10.10.10.11"


def hyp(template, *, prior: float, host: str = HOST) -> Hypothesis:
    """Hypothèse minimale avec une probabilité maîtrisée (sans preuve additionnelle)."""
    return Hypothesis(
        id=f"{host}:{template.key}",
        host=host,
        service_key=f"{template.key}:80/tcp",
        template=template,
        prior=prior,
    )


class TestEntryPoints:
    def test_configuration_weakness_is_an_entry_point(self):
        """Régression : une misconfig exploitable n'ouvrait aucun chemin."""
        paths = build_attack_paths(None, [hyp(HTTP_APP_CHECK, prior=0.97)])
        assert paths, "une mauvaise configuration appuyée doit produire un chemin"
        assert paths[0].steps[-1].tactic == "Initial Access"

    def test_missing_headers_alone_is_not_a_compromise(self):
        """Une absence d'en-têtes n'ouvre aucun accès : elle ne doit créer aucun chemin.

        Défaut observé : ce constat produisait seul un chemin « Compromission de
        l'hôte » à 96 %, étiqueté « Privilege Escalation ». Faux sur les deux plans.
        """
        paths = build_attack_paths(None, [hyp(HTTP_HEADERS, prior=0.99)])
        assert paths == []
        assert hyp(HTTP_HEADERS, prior=0.99).capability == "hardening"

    def test_exploitation_is_an_entry_point(self):
        paths = build_attack_paths(None, [hyp(HTTP_TLS_WEAK, prior=0.95)])
        assert paths
        assert any(step.tactic == "Initial Access" for step in paths[0].steps)

    def test_data_store_is_a_direct_entry(self):
        """Une base joignable livre ses données sans étape préalable."""
        paths = build_attack_paths(None, [hyp(DB_EXPOSED, prior=0.9)])
        assert paths
        assert any(step.tactic == "Collection" for step in paths[0].steps)

    def test_all_declared_entry_capabilities_are_present(self):
        assert set(ENTRY_CAPABILITIES) == {
            "remote_access", "exploitation", "configuration_weakness", "data_access"
        }

    def test_weak_hypothesis_does_not_create_a_path(self):
        """Sous le seuil de composition, pas de scénario inventé."""
        paths = build_attack_paths(None, [hyp(HTTP_APP_CHECK, prior=PATH_CHAIN_AT / 2)])
        assert paths == []


class TestChain:
    def test_reconnaissance_precedes_the_entry_step(self):
        """La découverte (version) explique le choix de l'exploit : elle est tracée."""
        paths = build_attack_paths(
            None,
            [hyp(HTTP_VERSION, prior=0.95), hyp(HTTP_APP_CHECK, prior=0.95)],
        )
        assert paths
        best = paths[0]
        assert best.steps[0].tactic == "Reconnaissance"
        assert len(best.steps) >= 2
        assert best.steps[0].host == HOST

    def test_data_store_adds_collection_and_exfiltration(self):
        """Base joignable + exploitation → collecte puis exfiltration."""
        paths = build_attack_paths(
            None,
            [hyp(HTTP_VERSION, prior=0.95), hyp(DB_EXPOSED, prior=0.9)],
        )
        tactics = [step.tactic for path in paths for step in path.steps]
        assert "Collection" in tactics
        assert "Exfiltration" in tactics

    def test_probability_is_the_product_of_links(self):
        """Un chemin de deux maillons à 0,9 ne vaut pas 0,9 mais 0,81."""
        paths = build_attack_paths(
            None,
            [hyp(HTTP_VERSION, prior=0.9), hyp(HTTP_APP_CHECK, prior=0.9)],
        )
        assert paths
        best = paths[0]
        assert best.probability < 0.9, "le chemin ne doit pas hériter de la meilleure probabilité"
        assert best.probability > 0.5

    def test_impact_is_the_maximum_of_the_chain(self):
        paths = build_attack_paths(None, [hyp(HTTP_APP_CHECK, prior=0.95)])
        assert paths[0].impact > 0


class TestRanking:
    def test_confirmed_path_outranks_speculative_one(self):
        strong = build_attack_paths(None, [hyp(HTTP_APP_CHECK, prior=0.98)])
        weak = build_attack_paths(None, [hyp(HTTP_APP_CHECK, prior=0.25)])
        assert strong[0].score > weak[0].score

    def test_max_depth_truncates_the_chain(self):
        paths = build_attack_paths(
            None,
            [hyp(HTTP_VERSION, prior=0.95), hyp(DB_EXPOSED, prior=0.95)],
            max_depth=2,
        )
        assert all(len(path.steps) <= 2 for path in paths)

    def test_paths_are_unique_and_bounded(self):
        hypotheses = [
            hyp(HTTP_TLS_WEAK, prior=0.95),
            hyp(HTTP_APP_CHECK, prior=0.95),
            hyp(HTTP_ADMIN_PANEL, prior=0.95),
        ]
        paths = build_attack_paths(None, hypotheses, max_paths=2)
        assert len(paths) <= 2
        summaries = [path.steps_summary for path in paths]
        assert len(summaries) == len(set(summaries))


class TestCapabilityOverride:
    def test_data_store_declares_data_access(self):
        """La capacité ne se déduit pas toujours de la catégorie."""
        assert hyp(DB_EXPOSED, prior=0.8).capability == "data_access"
        assert hyp(REDIS_NOAUTH, prior=0.8).capability == "data_access"

    def test_category_deduction_still_applies_by_default(self):
        assert hyp(HTTP_APP_CHECK, prior=0.8).capability == "configuration_weakness"
