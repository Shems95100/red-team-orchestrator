"""Provenance des ports : ne jamais présenter un import scanner comme une mesure.

Les modules AD / WinRM / identité déduisent leurs constats de la seule présence
de ports : ils ne contactent rien. Ce fichier vérifie la primitive partagée
``port_verdict`` et son effet réel sur les findings produits par ces modules.

Règle testée : « vu par cet outil » est réservé à ``method="probed"`` ; un port
importé reste un signalement de scanner, et une simple correspondance de numéro
de port reste une tentative.
"""

import ipaddress

from core import reporting
from core.context import Context, Finding, Service
from core.scope import Scope
from core.stealth import StealthProfile, get_profile
from modules.base import port_verdict
from modules.enum_ad import AdEnum
from modules.enum_identity import IdentityEnum
from modules.enum_winrm import WinRmEnum

HOST = "10.0.0.8"
# Profil sans délai : ces tests ne font aucun réseau et ne doivent pas attendre.
_FAST: StealthProfile = get_profile("normal")


def _ctx(*services: Service) -> Context:
    ctx = Context()
    ctx.add_host(HOST).services.extend(services)
    return ctx


def _svc(port: int, name: str, method: str) -> Service:
    return Service(host=HOST, port=port, name=name, method=method)


def _scope() -> Scope:
    return Scope(
        networks=[ipaddress.ip_network("10.0.0.0/24")],
        allowed_ports={135, 139, 389, 445, 3389, 5985, 5986},
    )


def _findings(ctx: Context, module: str) -> list[Finding]:
    return [f for f in ctx.findings if f.source_module == module]


# --------------------------------------------------------------------------- #
# La primitive partagée
# --------------------------------------------------------------------------- #

def test_probed_ports_are_the_only_ones_called_observed() -> None:
    verdict = port_verdict(_ctx(_svc(3389, "ms-wbt-server", "probed")), HOST, [3389], "ports RDP")

    assert verdict.confidence == "firm"
    assert "vus par cet outil" in verdict.evidence
    assert "3389" in verdict.evidence


def test_scanner_ports_are_never_described_as_observed() -> None:
    verdict = port_verdict(_ctx(_svc(3389, "ms-wbt-server", "scanner")), HOST, [3389], "ports RDP")

    assert verdict.confidence == "scanner"
    assert "annoncés par un rapport scanner" in verdict.evidence
    assert "non recontactés" in verdict.evidence
    # La formulation interdite : c'est exactement le mensonge corrigé.
    assert "vus par cet outil" not in verdict.evidence


def test_table_ports_are_only_a_deduction_from_the_port_number() -> None:
    verdict = port_verdict(_ctx(_svc(389, "ldap", "table")), HOST, [389], "ports d'annuaire")

    assert verdict.confidence == "tentative"
    assert "déduits du seul numéro de port" in verdict.evidence


def test_mixed_provenance_is_downgraded_to_tentative() -> None:
    ctx = _ctx(_svc(389, "ldap", "probed"), _svc(636, "ldaps", "scanner"))

    verdict = port_verdict(ctx, HOST, [389, 636], "ports d'annuaire")

    assert verdict.confidence == "tentative"
    assert "origine mixte" in verdict.evidence
    assert "389, 636" in verdict.evidence


def test_unrecorded_method_is_not_promoted_to_firm() -> None:
    verdict = port_verdict(_ctx(_svc(5985, "wsman", "")), HOST, [5985], "ports WinRM")

    assert verdict.confidence == "tentative"
    assert "provenance non consignée" in verdict.evidence


def test_ports_absent_from_context_are_announced_not_invented() -> None:
    verdict = port_verdict(_ctx(), HOST, [47001], "ports WinRM")

    assert verdict.confidence == "tentative"
    assert "absents du contexte" in verdict.evidence
    assert "47001" in verdict.evidence


def test_verdict_only_uses_the_reports_confidence_vocabulary() -> None:
    values = {
        port_verdict(_ctx(_svc(p, "x", method)), HOST, [p], "ports").confidence
        for p, method in [(1, "probed"), (2, "scanner"), (3, "table"), (4, "")]
    }

    assert values <= {"firm", "scanner", "tentative"}


# --------------------------------------------------------------------------- #
# Effet sur les modules qui ne contactent rien
# --------------------------------------------------------------------------- #

def test_winrm_module_does_not_present_an_imported_rdp_port_as_visible() -> None:
    ctx = _ctx(_svc(3389, "ms-wbt-server", "scanner"))

    WinRmEnum(stealth=_FAST).run(ctx, _scope())

    rdp = [f for f in _findings(ctx, "winrm-enum") if "RDP" in f.title]
    assert len(rdp) == 1
    assert rdp[0].confidence == "scanner"
    assert "non recontactés" in rdp[0].evidence
    assert "vus par cet outil" not in rdp[0].evidence


def test_winrm_module_keeps_firm_when_it_really_saw_the_port() -> None:
    ctx = _ctx(_svc(3389, "ms-wbt-server", "probed"))

    WinRmEnum(stealth=_FAST).run(ctx, _scope())

    rdp = [f for f in _findings(ctx, "winrm-enum") if "RDP" in f.title]
    assert rdp[0].confidence == "firm"
    assert "vus par cet outil" in rdp[0].evidence


def test_winrm_module_keeps_each_subject_on_its_own_provenance() -> None:
    ctx = _ctx(_svc(5985, "wsman", "scanner"), _svc(3389, "ms-wbt-server", "probed"))

    WinRmEnum(stealth=_FAST).run(ctx, _scope())

    by_title = {f.title: f for f in _findings(ctx, "winrm-enum")}
    winrm = next(f for title, f in by_title.items() if "Remote Management" in title)
    rdp = next(f for title, f in by_title.items() if "RDP" in title)
    assert winrm.confidence == "tentative"  # le finding WinRM reste prudent par nature
    assert "annoncés par un rapport scanner" in winrm.evidence
    assert rdp.confidence == "firm"
    assert "vus par cet outil" in rdp.evidence


def test_ad_module_does_not_trigger_on_a_plain_web_server() -> None:
    # 8080 était déclaré dans should_run sans être traité par run() : passage à vide.
    ctx = _ctx(_svc(8080, "http-proxy", "probed"))

    assert AdEnum().should_run(ctx) is False


def test_ad_module_attributes_imported_directory_ports_to_the_scanner() -> None:
    ctx = _ctx(_svc(389, "ldap", "scanner"), _svc(445, "microsoft-ds", "scanner"))

    AdEnum(stealth=_FAST).run(ctx, _scope())

    findings = _findings(ctx, "ad-enum")
    assert len(findings) == 2  # annuaire exposé + candidat DC
    for finding in findings:
        assert "annoncés par un rapport scanner" in finding.evidence
        assert "observés" not in finding.evidence
        assert "vus par cet outil" not in finding.evidence


def test_identity_module_reports_smb_evidence_in_the_report_language() -> None:
    ctx = _ctx(
        _svc(389, "ldap", "scanner"),
        _svc(445, "microsoft-ds", "scanner"),
        _svc(5985, "wsman", "scanner"),
    )

    IdentityEnum(stealth=_FAST).run(ctx, _scope())

    smb = [f for f in _findings(ctx, "identity-enum") if "SMB" in f.title]
    assert len(smb) == 1
    assert smb[0].evidence == (
        "ports SMB annoncés par un rapport scanner, non recontactés : 445"
    )
    # L'ancienne preuve était rédigée en anglais dans un rapport français.
    assert "SMB exposure" not in smb[0].evidence


# --------------------------------------------------------------------------- #
# Rendu final : la prudence doit survivre jusqu'au Markdown livré
# --------------------------------------------------------------------------- #

def test_rendered_markdown_repeats_the_scanner_caveat(tmp_path) -> None:
    ctx = _ctx(_svc(3389, "ms-wbt-server", "scanner"))
    WinRmEnum(stealth=_FAST).run(ctx, _scope())

    out = reporting.generate(ctx, tmp_path / "rapport.md", scope=_scope())
    text = out.read_text(encoding="utf-8")

    assert "annoncés par un rapport scanner, non recontactés : 3389" in text
    # Le rapport livré ne doit jamais reprendre la formulation d'une mesure.
    assert "vus par cet outil : 3389" not in text
