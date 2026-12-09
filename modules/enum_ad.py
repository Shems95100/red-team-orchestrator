"""enum_ad.py — Active Directory / LDAP discovery for enterprise targets.

This module models the next level of internal recon: DC indicators, Kerberos,
LDAP, SMB + AD port correlation. It remains strictly passive and scope-guarded,
providing high-value evidence without performing destructive actions.
"""

from __future__ import annotations

from core.context import Context, Finding
from core.scope import Scope, guard
from core.stealth import StealthProfile, get_profile
from modules.base import Module, port_verdict


class AdEnum(Module):
    name = "ad-enum"
    phase = "enum"
    attack_refs = ["T1018", "T1069", "T1482", "T1046"]

    def __init__(self, stealth: StealthProfile | None = None):
        self.stealth = stealth or get_profile("ghost")

    def should_run(self, ctx: Context) -> bool:
        # 8080 figurait ici mais n'est jamais traité par ``run()`` : un serveur
        # web déclenchait donc le module pour un passage à vide. On aligne le
        # déclencheur sur ce que le module sait réellement exploiter.
        candidates = {
            88, 389, 636, 3268, 3269, 445, 139, 464, 593
        }
        names = {"ldap", "ldaps", "kerberos", "kpasswd", "microsoft-ds", "smb", "netbios-ssn"}
        return any(
            svc.port in candidates or (svc.name or "").lower() in names
            for svc in ctx.all_services()
        )

    def run(self, ctx: Context, scope: Scope) -> None:
        hosts = {
            svc.host
            for svc in ctx.all_services()
            if svc.port in {88, 389, 636, 3268, 3269, 445, 139, 464, 593}
            or (svc.name or "").lower() in {"ldap", "ldaps", "kerberos", "kpasswd", "microsoft-ds", "smb", "netbios-ssn"}
        }

        for host in sorted(hosts):
            ports = sorted({svc.port for svc in ctx.all_services() if svc.host == host})
            for port in ports:
                guard(scope, host, port=port)
            self.stealth.sleep()

            ad_ports = [p for p in ports if p in {88, 389, 636, 3268, 3269, 464}]
            smb_ports = [p for p in ports if p in {445, 139}]
            # Le module ne contacte rien : la provenance des ports décide de ce
            # qu'on peut écrire. Un port importé n'a pas été « observé » ici.
            ad_verdict = port_verdict(ctx, host, ad_ports, "ports d'annuaire")
            smb_verdict = port_verdict(ctx, host, smb_ports, "ports SMB")

            if ad_ports:
                ctx.add_finding(
                    Finding(
                        host=host,
                        title="Indice de services d’annuaire Active Directory exposés",
                        severity="medium",
                        confidence="tentative",  # co-occurrence de ports ≠ preuve d'un AD
                        detail=(
                            "Des services LDAP / Kerberos / DC ou leurs équivalents sont visibles. "
                            "Cette combinaison est hautement indicative d’une présence AD."
                        ),
                        evidence=ad_verdict.evidence,
                        source_module=self.name,
                        attack_refs=self.attack_refs,
                        remediation=(
                            "Limiter l’exposition des ports LDAP/Kerberos, sécuriser les contrôleurs de domaine, "
                            "et restreindre l’accès aux services d’annuaire au strict nécessaire."
                        ),
                        steps=[
                            "Identifier le contrôleur de domaine exact.",
                            "Vérifier les services Kerberos/LDAP exposés.",
                            "Confirmer le périmètre autorisé avant toute exploitation ou authentification ciblée.",
                        ],
                    )
                )

            if smb_ports and ad_ports:
                ctx.add_finding(
                    Finding(
                        host=host,
                        title="Candidat contrôleur de domaine (à confirmer)",
                        severity="medium",
                        confidence="tentative",  # SMB + LDAP co-occurrents ≠ DC prouvé
                        detail=(
                            "Les services SMB et LDAP/Kerberos cohabitent sur la même cible — cela correspond à un "
                            "modèle typique de contrôleur de domaine ou de machine AD importante."
                        ),
                        evidence=f"{smb_verdict.evidence} ; {ad_verdict.evidence}",
                        source_module=self.name,
                        attack_refs=["T1018", "T1482"],
                        remediation=(
                            "Valider la présence exacte du DC, sécuriser les accès SMB/LDAP, et contrôler strictement "
                            "toute exploitation authentifiée ou d’élévation de privilèges."
                        ),
                        steps=[
                            "Confirmer l’authenticité du contrôleur de domaine.",
                            "Identifier les services exposés et les comptes associés.",
                            "Limiter toute extension de la chaîne à un périmètre explicitement autorisé.",
                        ],
                    )
                )
