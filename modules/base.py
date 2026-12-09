"""
base.py — L'interface commune à tous les modules.

Chaque capacité du bot (recon, énum web, matching CVE, module d'exploit...) est
une sous-classe de Module. Le moteur demande à chaque module `should_run()` en
fonction de l'état courant, puis appelle `run()`. C'est ce design qui rend le bot
"adaptatif" : un module web ne se déclenche que si un service web a été trouvé.

Pour ajouter une capacité au bot, tu crées un nouveau fichier dans modules/,
tu hérites de Module, et tu l'enregistres dans main.py. C'est tout.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from core.context import Context
from core.exploit_policy import ExploitPolicy
from core.scope import Scope


@dataclass(frozen=True)
class PortVerdict:
    """Ce qu'on peut honnêtement affirmer sur une poignée de ports.

    ``confidence`` suit le vocabulaire du rapport (``firm``, ``scanner``,
    ``tentative``) ; ``evidence`` est la phrase prête à citer, qui dit **comment**
    ces ports ont été connus — et non seulement qu'ils existent.
    """

    confidence: str
    evidence: str


def port_verdict(
    ctx: Context, host: str, ports: Iterable[int], subject: str
) -> PortVerdict:
    """Qualifie des ports selon la provenance réelle du service qui les porte.

    Les modules d'énumération AD / Windows déduisent leurs constats de la seule
    présence de ports : ils ne contactent rien. La provenance de cette donnée
    décide donc de ce qu'on a le droit d'écrire :

    * ``probed`` — nmap a lu une réponse : « vus par cet outil », confiance ``firm`` ;
    * ``scanner`` — un fichier tiers l'affirme : confiance ``scanner``, jamais
      « vu », puisque personne n'a retouché le port ;
    * ``table`` — simple correspondance de numéro de port : ``tentative`` ;
    * mélange ou méthode non consignée : ``tentative``.

    Sans cette distinction, une mission démarrée par ``--import-scan`` produisait
    des constats ``firm`` (« le service RDP est visible ») sur des ports qu'aucun
    module n'avait observés : le rapport reprenait l'affirmation d'un tiers en la
    présentant comme une mesure.
    """
    wanted = {int(port) for port in ports}
    listed = ", ".join(str(port) for port in sorted(wanted))
    services = [
        svc for svc in ctx.all_services()
        if svc.host == host and svc.port in wanted
    ]
    if not services:
        return PortVerdict("tentative", f"{subject} absents du contexte : {listed}")

    methods = {(svc.method or "").lower() for svc in services}
    if methods == {"probed"}:
        return PortVerdict("firm", f"{subject} vus par cet outil : {listed}")
    if methods == {"scanner"}:
        return PortVerdict(
            "scanner",
            f"{subject} annoncés par un rapport scanner, non recontactés : {listed}",
        )
    if methods == {"table"}:
        return PortVerdict(
            "tentative", f"{subject} déduits du seul numéro de port : {listed}"
        )
    if "probed" in methods:
        return PortVerdict(
            "tentative",
            f"{subject} d'origine mixte (certains mesurés, d'autres importés) : {listed}",
        )
    return PortVerdict(
        "tentative", f"{subject} de provenance non consignée : {listed}"
    )


class Module:
    #: Nom court affiché dans les logs et le rapport
    name: str = "module"
    #: Phase : "recon" | "enum" | "vuln" | "exploit" | "post" | "report"
    phase: str = "recon"
    #: Techniques MITRE ATT&CK couvertes par ce module (IDs du registre core.attack)
    attack_refs: list[str] = []
    #: Autorisation explicite requise pour les modules riskés (ex. exploit).
    enabled: bool = True
    #: Mode validation seule : on ne déploie aucun PoC de façon active.
    dry_run: bool = False
    #: Seuil minimal de gravité pour déclencher un PoC d'exploitation autorisé.
    min_severity: str = "high"
    #: Politique explicite de validation avant exploitation.
    exploit_policy: ExploitPolicy | None = None

    def is_active(self) -> bool:
        """True si le module est autorisé à s'exécuter dans le cadre courant."""
        if not self.enabled:
            return False
        # Un module d'exploitation n'est jamais actif en dry-run.
        return not (self.phase == "exploit" and self.dry_run)

    def has_serious_finding(self, ctx: Context, keywords: list[str] | tuple[str, ...] | str | None = None) -> bool:
        """Vrai si le contexte contient une vulnérabilité sérieuse de type attendu."""
        if not ctx.findings:
            return False

        policy = self.exploit_policy or ExploitPolicy(min_severity=self.min_severity, require_evidence=True,
                                                     allow_exploit=True)
        return policy.can_exploit(ctx, keywords=keywords)

    def exploit_evidence_state(
        self,
        ctx: Context,
        service_names: list[str] | tuple[str, ...] = (),
        ports: list[int] | tuple[int, ...] = (),
        keywords: list[str] | tuple[str, ...] | str | None = None,
    ) -> str:
        """État de préparation d'un module offensif sur une surface donnée.

        Trois valeurs, et la distinction est essentielle :

        * ``"evidence"``    — un finding sérieux existe : on peut *vérifier*.
        * ``"surface_only"`` — le service est joignable mais **rien n'est prouvé** :
          le module peut investiguer, jamais conclure.
        * ``"none"``        — rien à faire.

        Cette séparation corrige le défaut de la version précédente, où
        ``should_run() == True`` suffisait à produire un finding « critique ».
        """
        wanted_names = {name.lower() for name in service_names}
        services = [
            svc for svc in ctx.all_services()
            if (svc.name.lower() in wanted_names or svc.port in ports)
        ]
        if not services:
            return "none"
        if self.has_serious_finding(ctx, keywords):
            return "evidence"
        # Mode actif : on autorise l'INVESTIGATION d'un service exposé, pas une
        # conclusion. Un score d'hôte n'est pas une preuve.
        if (
            self.exploit_policy
            and self.exploit_policy.allow_exploit
            and any(ctx.host_priority(svc.host) >= 6 for svc in services)
        ):
            return "surface_only"
        return "none"

    def has_service_ready_for_exploit(self, ctx: Context, service_names: list[str] | tuple[str, ...], ports: list[int] | tuple[int, ...],
                                     keywords: list[str] | tuple[str, ...] | str | None = None) -> bool:
        """Vrai si le module a quelque chose à vérifier sur cette surface.

        Attention : ``True`` ne signifie **pas** « vulnérabilité confirmée ».
        Utiliser :meth:`exploit_evidence_state` pour connaître la nature de la
        décision (preuve vs simple exposition).
        """
        return self.exploit_evidence_state(ctx, service_names, ports, keywords) != "none"

    def should_run(self, ctx: Context) -> bool:
        """
        Décide si ce module a quelque chose à faire vu l'état courant.
        Ex. un module HTTP renvoie True seulement si un service http existe.
        Par défaut : toujours.
        """
        return True

    def run(self, ctx: Context, scope: Scope) -> None:
        """
        Exécute le module. DOIT appeler core.scope.guard(scope, cible) avant
        toute action réseau contre une cible.
        """
        raise NotImplementedError


# Ordre canonique d'exécution des phases (logique PTES simplifiée).
PHASE_ORDER = ["recon", "enum", "vuln", "exploit", "post", "report"]
