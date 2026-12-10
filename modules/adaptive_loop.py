"""adaptive_loop.py — Branche la boucle « planifier, agir, réviser ».

Phase ``vuln`` : une fois que la recon, le matching CVE et l'investigation ont
produit des hypothèses, le raisonneur savait dire *quoi* tester en priorité —
mais personne n'exécutait ce plan. Ce module le fait, en **lecture seule**, puis
laisse le raisonneur réviser ses probabilités avec ce qui a réellement été
observé.

Ce qu'il ne fait pas, volontairement :

* aucun constat n'est créé ici : la boucle déplace des probabilités, elle ne
  transforme pas une estimation en vulnérabilité ;
* aucune probe ``Risk.SENSITIVE`` n'est jouée, même si elle est enregistrée ;
* sans probe disponible, il le consigne au lieu de laisser croire que le plan a
  été appliqué.
"""

from __future__ import annotations

from collections.abc import Iterable

from core.adaptive import AdaptiveReport, run_adaptive
from core.context import Context
from core.investigation import Authorization, Probe
from core.scope import Scope
from modules.base import Module
from modules.verification_probes import default_verification_probes


class AdaptiveLoop(Module):
    """Exécute les vérifications prioritaires du plan et révise les probabilités."""

    name = "adaptive-loop"
    phase = "vuln"
    attack_refs = ["T1595"]  # Active Scanning

    def __init__(
        self,
        *,
        max_rounds: int = 2,
        budget: int = 6,
        probes: Iterable[Probe] | None = None,
        authorization: Authorization | None = None,
        max_seconds: float = 90.0,
    ) -> None:
        self.max_rounds = max_rounds
        self.budget = budget
        # Comme l'investigation, on utilise les probes standard en lecture seule.
        # ``probes=[]`` reste possible pour désactiver explicitement la boucle.
        self.probes = default_verification_probes() if probes is None else list(probes)
        self.authorization = authorization
        self.max_seconds = max_seconds
        self.report: AdaptiveReport | None = None

    def should_run(self, ctx: Context) -> bool:
        """Rien à vérifier tant qu'aucun service n'a été identifié."""
        return bool(ctx.all_services())

    def run(self, ctx: Context, scope: Scope) -> None:
        if not self.probes:
            ctx.log(self.name, "Aucune probe enregistrée : le plan reste non appliqué.")
        report = run_adaptive(
            ctx,
            scope,
            self.probes,
            max_rounds=self.max_rounds,
            budget=self.budget,
            authorization=self.authorization,
            max_seconds=self.max_seconds,
        )
        self.report = report
        ctx.adaptive = report
        for line in report.summary_lines():
            ctx.log(self.name, line)
