"""ai_planner.py — Branche le raisonneur dans la chaîne d'orchestration.

Ce module ne produit **aucun finding** : son rôle est de décider, pas de
constater. Il remplit ``ctx.reasoning`` (hypothèses pondérées, chemins
d'attaque, plan d'action justifié) que les modules suivants et le rapport
consomment.

Séparer « décider » de « constater » est ce qui évite le défaut classique des
outils automatisés : transformer une hypothèse en vulnérabilité pour remplir un
rapport. Ici, une hypothèse reste une hypothèse tant qu'une preuve ne l'a pas
fait basculer.
"""

from __future__ import annotations

from core.context import Context
from core.reasoning import reason
from core.scope import Scope
from modules.base import Module


class AiPlanner(Module):
    """Planificateur : transforme l'état de la mission en plan hiérarchisé."""

    name = "ai-planner"
    phase = "vuln"
    attack_refs = ["T1592", "T1590"]  # Gather Victim Host Information

    def __init__(self, budget: int = 12, max_paths: int = 8, max_depth: int = 4):
        self.budget = budget
        self.max_paths = max_paths
        self.max_depth = max_depth

    def should_run(self, ctx: Context) -> bool:
        # Il y a matière à raisonner dès qu'un service a été observé.
        return bool(ctx.all_services()) or bool(ctx.findings)

    def run(self, ctx: Context, scope: Scope) -> None:
        result = reason(
            ctx,
            scope,
            budget=self.budget,
            max_paths=self.max_paths,
            max_depth=self.max_depth,
        )
        ctx.reasoning = result

        stats = result.stats
        ctx.log(
            self.name,
            f"{stats['hypotheses']} hypothèse(s) : {stats['confirmed']} confirmée(s), "
            f"{stats['supported']} appuyée(s), {stats['open']} ouverte(s) — "
            f"{stats['paths']} chemin(s) d'attaque.",
        )
        for line in result.narrative:
            ctx.log(self.name, line)
        for action in result.plan[:5]:
            ctx.log(self.name, f"Priorité {action.order} ({action.phase}) : {action.action} sur {action.host}")

    def is_active(self) -> bool:
        # Le raisonnement est passif (aucune action réseau) : toujours utile.
        return True
