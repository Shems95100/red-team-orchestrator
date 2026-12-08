"""Tests du connecteur d'import scanner (export Nessus v2).

L'échantillon ci-dessous respecte la structure documentée par Tenable
(``NessusClientData_v2`` → ``Report`` → ``ReportHost`` → ``ReportItem`` avec
``severity`` 0–4, ``pluginID``, ``cve`` et ``cvss3_base_score``). Il est
**construit** pour les tests : il n'a pas été produit par un export Nessus réel,
et le module ne prétend donc valider que sa conformité à la structure publiée.

Ce que ces tests protègent :

* rien n'entre sans passer le **périmètre**, ni hôte ni port ;
* un constat importé reste ``scanner`` — jamais promu en preuve ;
* un fichier absent, illisible ou piégé (XXE) **déclare** une limite au lieu de
  laisser croire que la cible a été testée ;
* les doublons d'un même plugin sont regroupés par cause racine.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

from core.context import Context
from core.scope import Scope
from modules.scanner_import import ScannerImport

#: Export Nessus v2 minimal mais réaliste : un hôte vulnérable, un informatif,
#: un constat sans port et un hôte hors périmètre.
NESSUS = """<?xml version="1.0" ?>
<NessusClientData_v2>
<Policy><policyName>Audit interne</policyName></Policy>
<Report name="Audit interne">
<ReportHost name="10.10.10.10">
  <HostProperties>
    <tag name="host-ip">10.10.10.10</tag>
    <tag name="host-fqdn">web.lab.local</tag>
    <tag name="operating-system">Linux Kernel 4.15</tag>
  </HostProperties>
  <ReportItem port="443" svc_name="www" protocol="tcp" severity="3"
              pluginID="51192" pluginName="SSL Certificate Cannot Be Trusted"
              pluginFamily="General">
    <description>The server's certificate is self-signed.</description>
    <solution>Purchase a valid certificate.</solution>
    <risk_factor>High</risk_factor>
    <cve>CVE-2021-1234</cve>
    <cvss3_base_score>7.5</cvss3_base_score>
    <plugin_output>subject CN=web.lab.local</plugin_output>
  </ReportItem>
  <ReportItem port="8443" svc_name="www" protocol="tcp" severity="3"
              pluginID="51192" pluginName="SSL Certificate Cannot Be Trusted"
              pluginFamily="General">
    <description>The server's certificate is self-signed.</description>
    <risk_factor>High</risk_factor>
    <plugin_output>subject CN=web.lab.local</plugin_output>
  </ReportItem>
  <ReportItem port="445" svc_name="cifs" protocol="tcp" severity="2"
              pluginID="57608" pluginName="SMB Signing not required"
              pluginFamily="Windows">
    <description>Signing is not required on this SMB server.</description>
    <risk_factor>Medium</risk_factor>
    <plugin_output>Signing is not required</plugin_output>
  </ReportItem>
  <ReportItem port="0" svc_name="general" protocol="tcp" severity="0"
              pluginID="19506" pluginName="Nessus Scan Information"
              pluginFamily="Settings">
    <description>Informations sur le scan.</description>
  </ReportItem>
</ReportHost>
<ReportHost name="10.10.20.99">
  <HostProperties><tag name="host-ip">10.10.20.99</tag></HostProperties>
  <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="4"
              pluginID="99999" pluginName="Hors perimetre"
              pluginFamily="General">
    <description>Ne doit jamais apparaitre.</description>
  </ReportItem>
</ReportHost>
</Report>
</NessusClientData_v2>
"""

XXE = """<?xml version="1.0"?>
<!DOCTYPE NessusClientData_v2 [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<NessusClientData_v2><Report><ReportHost name="10.10.10.10">
<HostProperties><tag name="host-ip">&xxe;</tag></HostProperties>
</ReportHost></Report></NessusClientData_v2>
"""

WRONG_ROOT = """<?xml version="1.0"?>
<OpenVAS><results><result><name>x</name></result></results></OpenVAS>
"""


def _scope(*, ports: set[int] | None = None) -> Scope:
    return Scope(
        networks=[ipaddress.ip_network("10.10.10.0/24")],
        allowed_ports=ports or set(),
    )


def _import(tmp_path: Path, content: str = NESSUS, *,
            scope: Scope | None = None) -> tuple[Context, ScannerImport]:
    path = tmp_path / "audit.nessus"
    path.write_text(content, encoding="utf-8")
    ctx = Context()
    module = ScannerImport(path)
    module.run(ctx, scope or _scope())
    return ctx, module


class TestImportNominal:
    def test_services_are_imported_with_provenance(self, tmp_path):
        ctx, _ = _import(tmp_path)

        host = ctx.hosts["10.10.10.10"]
        ports = sorted(s.port for s in host.services)
        assert ports == [443, 445, 8443], "le constat informatif (port 0) n'est pas un service"
        assert host.hostname == "web.lab.local"
        assert host.os_guess == "Linux Kernel 4.15"
        # La provenance est explicite : ce n'est pas une identification du bot.
        assert all(s.method == "scanner" for s in host.services)

    def test_findings_keep_scanner_confidence(self, tmp_path):
        """Un fichier n'est pas une preuve : rien ne devient « confirmed »."""
        ctx, _ = _import(tmp_path)
        assert ctx.findings, "l'import doit produire des constats"
        assert {f.confidence for f in ctx.findings} == {"scanner"}

    def test_severity_cvss_and_cve_are_mapped(self, tmp_path):
        ctx, _ = _import(tmp_path)
        tls = next(f for f in ctx.findings if f.cve == "CVE-2021-1234")
        assert tls.severity == "high"
        assert tls.cvss == 7.5, "le score du scanner est une mesure, conservée telle quelle"
        assert "self-signed" in tls.detail

    def test_informational_plugins_are_counted_not_reported(self, tmp_path):
        """Sévérité 0 = information de scan, pas une vulnérabilité."""
        ctx, _ = _import(tmp_path)
        assert not [f for f in ctx.findings if "Scan Information" in f.title]
        assert any("1 informatif" in e["message"] for e in ctx.timeline)

    def test_solution_is_reused_as_remediation(self, tmp_path):
        ctx, _ = _import(tmp_path)
        tls = next(f for f in ctx.findings if f.cve == "CVE-2021-1234")
        assert tls.remediation == "Purchase a valid certificate."

    def test_finding_without_solution_gets_a_neutral_remediation(self, tmp_path):
        ctx, _ = _import(tmp_path)
        smb = next(f for f in ctx.findings if "SMB Signing" in f.title)
        assert "correction préconisée" in smb.remediation

    def test_evidence_cites_the_source_file_and_plugin(self, tmp_path):
        ctx, _ = _import(tmp_path)
        tls = next(f for f in ctx.findings if f.cve == "CVE-2021-1234")
        assert "audit.nessus" in tls.evidence
        assert "pluginID 51192" in tls.evidence
        assert "subject CN=web.lab.local" in tls.evidence

    def test_same_plugin_on_two_ports_shares_one_root_cause(self, tmp_path):
        """Le même plugin sur deux ports est une faiblesse, pas deux."""
        ctx, _ = _import(tmp_path)
        tls = [f for f in ctx.findings if f.dedup_key == "nessus-51192"]
        assert len(tls) == 2, "deux observations distinctes..."
        assert len({f.dedup_key for f in tls}) == 1, "...mais une seule cause racine"


class TestScopeIsEnforced:
    def test_host_out_of_scope_is_not_imported(self, tmp_path):
        """10.10.20.99 est hors du /24 autorisé : il ne doit pas exister ici."""
        ctx, _ = _import(tmp_path)
        assert "10.10.20.99" not in ctx.hosts
        assert not [f for f in ctx.findings if f.host == "10.10.20.99"]
        assert "10.10.10.10" in ctx.hosts

    def test_skipped_host_is_declared_as_a_limitation(self, tmp_path):
        """Un hôte ignoré doit être dit, sinon le rapport le croit couvert."""
        ctx, _ = _import(tmp_path)
        assert any("hors périmètre" in item for item in ctx.limitations)

    def test_port_outside_allowed_ports_is_rejected(self, tmp_path):
        ctx, _ = _import(tmp_path, scope=_scope(ports={443}))
        ports = {s.port for s in ctx.hosts["10.10.10.10"].services}
        assert 445 not in ports and 8443 not in ports
        assert not [f for f in ctx.findings if "SMB Signing" in f.title]

    def test_rejected_ports_are_declared(self, tmp_path):
        ctx, _ = _import(tmp_path, scope=_scope(ports={443}))
        assert any("ports non autorisés" in item for item in ctx.limitations)


class TestHostileInput:
    def test_entity_declaration_is_refused(self, tmp_path):
        ctx, _ = _import(tmp_path, XXE)
        assert ctx.findings == []
        assert any("XXE" in item for item in ctx.limitations)

    def test_unknown_root_is_refused(self, tmp_path):
        ctx, _ = _import(tmp_path, WRONG_ROOT)
        assert ctx.findings == []
        assert any("format non reconnu" in item for item in ctx.limitations)

    def test_missing_file_is_declared(self, tmp_path):
        ctx = Context()
        ScannerImport(tmp_path / "absent.nessus").run(ctx, _scope())
        assert ctx.findings == []
        assert any("introuvable" in item for item in ctx.limitations)

    def test_empty_file_is_declared(self, tmp_path):
        ctx, _ = _import(tmp_path, "   \n  ")
        assert ctx.findings == []
        assert any("vide" in item for item in ctx.limitations)

    def test_malformed_xml_is_declared(self, tmp_path):
        ctx, _ = _import(tmp_path, "<NessusClientData_v2><Report>")
        assert ctx.findings == []
        assert any("illisible" in item for item in ctx.limitations)

    def test_no_host_in_scope_is_declared(self, tmp_path):
        ctx, _ = _import(tmp_path, scope=Scope(networks=[ipaddress.ip_network("192.0.2.0/24")]))
        assert ctx.hosts == {}
        assert any("Aucun hôte exploitable" in item for item in ctx.limitations)


class TestActivation:
    def test_without_file_the_module_is_inactive(self):
        module = ScannerImport()
        assert module.is_active() is False
        assert module.should_run(Context()) is False

    def test_with_file_the_module_is_active(self):
        module = ScannerImport("audit.nessus")
        assert module.is_active() is True


class TestDownstreamCoherence:
    def test_imported_services_mark_recon_as_unnecessary(self, tmp_path):
        """Importer un scan doit éviter de rescanner : c'est tout l'intérêt."""
        from modules.recon_nmap import NmapRecon

        ctx, _ = _import(tmp_path)
        assert NmapRecon().should_run(ctx) is False

    def test_finding_is_accepted_by_the_scoring(self, tmp_path):
        """Le constat importé doit être exploitable par le scoring sans adaptation."""
        from core.scoring import assess

        ctx, _ = _import(tmp_path)
        risk = assess(ctx)
        assert risk.hosts, "le scoring doit voir l'hôte importé"
        assert risk.hosts[0].score > 0, "deux constats high doivent peser"
