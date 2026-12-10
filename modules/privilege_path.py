"""privilege_path.py — privilege-path planning for enterprise environments.

This is the next safe layer after identity discovery: it models the likely route
from exposed AD / SMB / WinRM services to privileged access. It never performs
credential theft, lateral movement, or service disruption; it only produces a
mission-grade recommendation and evidence trail in the authorized context.

Le constat est une **corrélation de ports**, pas une mesure d'exploitabilité :
il n'ouvre aucune connexion supplémentaire. La provenance des ports (mesurés
par nmap, importés d'un scanner, ou simples correspondances de numéro) est donc
citée dans la preuve, via :func:`modules.base.port_verdict`.
"""

from __future__ import annotations

from core.context import Context, Finding, Service
from core.scope import Scope, guard
from core.stealth import StealthProfile, get_profile
from modules.base import Module, port_verdict

#: Ports et noms qui portent l'authentification / l'annuaire.
DOMAIN_PORTS = frozenset({88, 389, 636, 3268, 3269})
DOMAIN_NAMES = frozenset({"kerberos", "kpasswd", "ldap", "ldaps"})

#: Ports et noms qui portent l'administration Windows à distance.
ADMIN_PORTS = frozenset({445, 5985, 5986, 3389})
ADMIN_NAMES = frozenset({"microsoft-ds", "wsman", "winrm", "rdp", "ms-wbt-server"})


def _is_domain(service: Service) -> bool:
    """Vrai si le service porte l'annuaire ou l'authentification du domaine."""
    return service.port in DOMAIN_PORTS or (service.name or "").lower() in DOMAIN_NAMES


def _is_admin(service: Service) -> bool:
    """Vrai si le service expose une administration Windows à distance."""
    return service.port in ADMIN_PORTS or (service.name or "").lower() in ADMIN_NAMES


class PrivilegePath(Module):
    """Map the likely privileged access pathway from exposed Windows surface."""

    name = "privilege-path"
    phase = "post"
    attack_refs = ["T1069", "T1087", "T1482", "T1021.002", "T1021.006", "T1078"]
    min_severity = "high"

    def __init__(self, stealth: StealthProfile | None = None):
        self.stealth = stealth or get_profile("quiet")

    def should_run(self, ctx: Context) -> bool:
        """Vrai si **un même hôte** expose l'annuaire ET l'administration.

        Prédicat pur : il ne modifie rien dans le contexte. La version
        précédente passait ``ctx.add_host(host)`` comme valeur par défaut d'un
        ``dict.get`` : l'appel avait un effet de bord potentiel évalué à chaque
        test, pour un résultat toujours écrasé par l'hôte déjà présent.
        """
        for host in ctx.hosts.values():
            services = host.services
            if any(_is_domain(svc) for svc in services) and any(_is_admin(svc) for svc in services):
                return True
        return False

    def run(self, ctx: Context, scope: Scope) -> None:
        for host in sorted(ctx.hosts):
            host_services = ctx.hosts[host].services
            # Le périmètre est vérifié port par port avant toute déduction.
            for port in sorted({svc.port for svc in host_services}):
                guard(scope, host, port=port)
            self.stealth.sleep()

            domain_ports = sorted({svc.port for svc in host_services if _is_domain(svc)})
            admin_ports = sorted({svc.port for svc in host_services if _is_admin(svc)})

            if not domain_ports or not admin_ports:
                continue

            domain_seen = port_verdict(ctx, host, domain_ports, "services d'annuaire")
            admin_seen = port_verdict(ctx, host, admin_ports, "surfaces d'administration Windows")

            ctx.add_finding(
                Finding(
                    host=host,
                    title="Chemin de privilège hypothétique : annuaire + administration exposés",
                    severity="medium",
                    confidence="tentative",  # hypothèse issue de la corrélation de ports
                    detail=(
                        f"{domain_seen.evidence} ; {admin_seen.evidence}. La corrélation de ces "
                        "services suggère un chemin réaliste vers un accès privilégié dans un "
                        "cadre AD ou Windows maîtrisé. Cette analyse est une aide à la décision : "
                        "aucun mouvement actif ni aucune tentative d'authentification n'a été "
                        "effectué."
                    ),
                    evidence=f"domain={domain_ports} ; admin={admin_ports}",
                    source_module=self.name,
                    attack_refs=self.attack_refs,
                    remediation=(
                        "Valider le rôle de la machine dans le domaine, limiter le flux "
                        "d'authentification vers la surface administrative, et restreindre "
                        "strictement tout accès de privilège à des comptes explicitement autorisés."
                    ),
                    steps=[
                        "Identifier le rôle de la machine et le niveau de confiance associé.",
                        "Vérifier si les comptes de service et les partages administratifs restent restreints.",
                        "Confirmer les chemins de délégation / privilèges avant toute action de mission.",
                        "Limiter toute opération de collecte ou d'escalade à l'autorisation écrite et au périmètre validé.",
                    ],
                )
            )

            if 445 in admin_ports or 5985 in admin_ports or 5986 in admin_ports:
                ctx.add_finding(
                    Finding(
                        host=host,
                        title="Voie d'escalade à qualifier via SMB / WinRM / administration distante",
                        severity="low",
                        confidence="tentative",
                        detail=(
                            "La présence simultanée de SMB et de services d'administration "
                            "Windows augmente la probabilité d'une route d'accès privilégié ou de "
                            "mouvement latéral une fois la preuve de mission et l'autorisation "
                            "vérifiées. Rien n'a été tenté : c'est une piste à instruire."
                        ),
                        evidence=admin_seen.evidence,
                        source_module=self.name,
                        attack_refs=["T1021.002", "T1021.006", "T1078"],
                        remediation="Limiter les interfaces de gestion, contrôler les comptes de service et verrouiller les exports SMB sensibles.",
                        steps=[
                            "Valider la politique d'accès réseau et les comptes liés.",
                            "Exiger une preuve explicite avant toute action d'escalade.",
                            "Rester dans le périmètre de mission et le cadre autorisé.",
                        ],
                    )
                )
