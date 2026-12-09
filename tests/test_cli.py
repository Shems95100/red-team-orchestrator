"""La CLI est le point d'entrée réel : ses valeurs par défaut sont du code de sécurité.

Deux défauts corrigés ici, tous deux vérifiés avant correction :

1. ``--require-evidence`` avait ``default=False`` alors que le GUI exige une
   preuve par défaut : la même mission était plus permissive en ligne de commande
   qu'en interface graphique.
2. :func:`main.build_modules` calculait ``require_evidence and not resolved_allow``.
   Le contrôle était donc **inatteignable** : autoriser l'exploitation annulait
   l'exigence de preuve, et sans autorisation ``can_exploit`` sortait
   immédiatement. Mesure avant correction : les 7 modules recevaient
   ``require_evidence=False`` même en passant l'option à ``True``.
"""

import pytest

from core.context import Context, Finding
from core.exploit_policy import ExploitPolicy
from main import build_modules, build_parser


def _parse(*argv: str):
    return build_parser().parse_args(["--scope", "scope.yaml", *argv])


# --------------------------------------------------------------------------- #
# Valeurs par défaut de sécurité
# --------------------------------------------------------------------------- #

def test_evidence_is_required_by_default_like_the_gui() -> None:
    assert _parse().require_evidence is True


def test_exploitation_is_not_authorized_by_default() -> None:
    # Le scope gate protège la cible ; cette option protège l'usage des PoC.
    args = _parse()

    assert args.allow_exploit is False
    assert args.allow_data_access is False
    assert args.allow_service_stop is False
    assert args.allow_web_disable is False
    assert args.mode is None  # résolu en « audit » plus tard


def test_scope_is_mandatory() -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args([])


def test_evidence_can_be_explicitly_waived() -> None:
    assert _parse("--no-require-evidence").require_evidence is False


def test_report_path_is_not_forced_to_the_working_directory() -> None:
    # Un défaut « rapport.md » écrivait les 4 formats à la racine du dépôt.
    assert _parse().report is None


def test_nessus_alias_maps_to_import_scan() -> None:
    assert _parse("--import-nessus", "scan.nessus").import_scan == "scan.nessus"


def test_library_default_requires_evidence_too() -> None:
    """Un appelant qui omet l'argument ne doit pas désactiver le contrôle."""
    modules = build_modules(None, "rapport.md", "quiet", mode="exploit",
                            allow_exploit=True)
    policies = [m.exploit_policy for m in modules if getattr(m, "exploit_policy", None)]

    assert policies
    assert all(policy.require_evidence for policy in policies)


# --------------------------------------------------------------------------- #
# Le contrôle de preuve doit réellement s'appliquer
# --------------------------------------------------------------------------- #

def test_allow_exploit_does_not_waive_the_evidence_requirement() -> None:
    modules = build_modules(
        None, "rapport.md", "normal",
        allow_exploit=True, mode="exploit", require_evidence=True,
    )
    policies = [m.exploit_policy for m in modules if getattr(m, "exploit_policy", None)]

    assert policies, "des modules d'exploitation doivent exposer une politique"
    assert all(policy.require_evidence for policy in policies)


def test_evidence_requirement_is_kept_even_when_exploitation_is_off() -> None:
    modules = build_modules(
        None, "rapport.md", "normal",
        allow_exploit=False, mode="audit", require_evidence=True,
    )
    policies = [m.exploit_policy for m in modules if getattr(m, "exploit_policy", None)]

    assert policies
    assert all(policy.require_evidence for policy in policies)
    assert not any(policy.allow_exploit for policy in policies)


def test_a_finding_without_evidence_blocks_exploitation() -> None:
    """Le comportement que le bug rendait impossible à observer."""
    policy = ExploitPolicy(min_severity="low", require_evidence=True, allow_exploit=True)
    ctx = Context()
    ctx.add_finding(Finding(host="10.0.0.4", title="", severity="critical",
                            source_module="test"))

    assert policy.can_exploit(ctx) is False


def test_the_same_finding_with_evidence_allows_exploitation() -> None:
    policy = ExploitPolicy(min_severity="low", require_evidence=True, allow_exploit=True)
    ctx = Context()
    ctx.add_finding(Finding(host="10.0.0.4", title="Service exposé", severity="critical",
                            detail="bannière lue sur le port 443", source_module="test"))

    assert policy.can_exploit(ctx) is True
