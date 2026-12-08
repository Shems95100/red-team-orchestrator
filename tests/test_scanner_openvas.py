"""Tests du connecteur OpenVAS/GVM (sortie GMP ``get_reports``).

L'échantillon respecte la structure publiée par Greenbone dans la documentation
GMP (20.8 à 22.8) : ``get_reports_response`` → ``report`` → ``results`` →
``result`` avec ``host``, ``port`` au format ``"443/tcp"``, ``nvt`` (``oid``,
``cvss_base``, ``refs``/``ref type="cve"``, ``solution``), ``threat``,
``severity`` et ``qod``. Il est **construit** pour les tests : le module ne
prétend donc valider que la conformité à la structure documentée, pas un export
produit par une instance Greenbone réelle.

Le rapport contient volontairement des pièges présents dans les vrais exports :
un bloc ``<ports>`` de synthèse (qui n'est pas un constat), un ``<cve/>`` vide,
un résultat de type journal (``severity 0.0``, ``general/tcp``) et un hôte hors
périmètre.

Ce que ces tests protègent, dans l'ordre de gravité d'une erreur :

1. **le périmètre** — un hôte ou un port hors périmètre n'entre pas ;
2. **la confiance** — un constat importé reste ``scanner``, jamais « confirmé » ;
3. **l'honnêteté** — un journal n'est pas une vulnérabilité, et un échec est dit ;
4. **la traçabilité** — NVT, port, QoD et CVE sont cités, donc rejouables.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

from core.context import Context
from core.scope import Scope
from modules.scanner_import import ScannerImport

OPENVAS = """<?xml version="1.0"?>
<get_reports_response status="200" status_text="OK">
<report id="f0fdf522-276d-4893-9274-fb8699dc2270" extension="xml" content_type="text/xml">
<ports>
  <port>
    <host>10.10.10.10</host>
    <port>443/tcp</port>
    <severity>7.5</severity>
    <threat>High</threat>
    <nvt oid="1.3.6.1.4.1.25623.1.0.103955"/>
  </port>
</ports>
<results start="1" max="-1">
  <result id="a1">
    <host>10.10.10.10</host>
    <port>443/tcp</port>
    <nvt oid="1.3.6.1.4.1.25623.1.0.103955">
      <type>nvt</type>
      <name>SSL/TLS Certificate Expired</name>
      <family>SSL and TLS</family>
      <cvss_base>7.5</cvss_base>
      <refs><ref type="cve" id="CVE-2024-12345"/></refs>
      <solution>Renew the certificate.</solution>
      <cve/>
    </nvt>
    <threat>High</threat>
    <severity>7.5</severity>
    <qod><value>95</value><type>remote_banner</type></qod>
    <description>The TLS certificate has expired.</description>
  </result>
  <result id="a2">
    <host>10.10.10.10</host>
    <port>8443/tcp</port>
    <nvt oid="1.3.6.1.4.1.25623.1.0.103955">
      <name>SSL/TLS Certificate Expired</name>
      <family>SSL and TLS</family>
      <cvss_base>7.5</cvss_base>
    </nvt>
    <threat>High</threat>
    <severity>7.5</severity>
    <description>Same NVT, second TLS port.</description>
  </result>
  <result id="a3">
    <host>10.10.10.10</host>
    <port>445/tcp</port>
    <nvt oid="1.3.6.1.4.1.25623.1.0.105611">
      <name>SMB Signing Not Required</name>
      <family>Windows</family>
      <cvss_base>9.8</cvss_base>
      <cve>CVE-2019-9999</cve>
    </nvt>
    <threat>Critical</threat>
    <severity>9.8</severity>
    <description>SMB signing is not required.</description>
  </result>
  <result id="a4">
    <host>10.10.10.10</host>
    <port>general/tcp</port>
    <nvt oid="1.3.6.1.4.1.25623.1.0.12288">
      <name>NVT: Log Message</name>
    </nvt>
    <threat>Log</threat>
    <severity>0.0</severity>
    <description>Host is up.</description>
  </result>
</results>
</report>
</get_reports_response>
"""

#: gvm-cli peut rendre directement l'élément <report>.
BARE_REPORT = """<?xml version="1.0"?>
<report id="x"><results><result>
  <host>10.10.10.10</host><port>22/tcp</port>
  <nvt oid="1.3.6.1.4.1.25623.1.0.100001"><name>SSH faible</name></nvt>
  <threat>Medium</threat><severity>5.0</severity>
</result></results></report>
"""

#: Résultat sans score ni menace : donnée inexploitable.
NO_SEVERITY = """<?xml version="1.0"?>
<get_reports_response><report><results><result>
  <host>10.10.10.10</host><port>80/tcp</port>
  <nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>Sans gravité</name></nvt>
</result></results></report></get_reports_response>
"""


def _scope(*, ports: set[int] | None = None) -> Scope:
    return Scope(
        networks=[ipaddress.ip_network("10.10.10.0/24")],
        allowed_ports=ports or set(),
    )


def _import(tmp_path: Path, content: str = OPENVAS, *, scope: Scope | None = None) -> Context:
    path = tmp_path / "gvm-report.xml"
    path.write_text(content, encoding="utf-8")
    ctx = Context()
    ScannerImport(path).run(ctx, scope or _scope())
    return ctx


class TestDetection:
    def test_openvas_format_is_detected_from_the_root(self, tmp_path):
        ctx = _import(tmp_path)
        assert any("Format détecté : openvas" in e["message"] for e in ctx.timeline)

    def test_bare_report_root_is_also_accepted(self, tmp_path):
        """gvm-cli rend parfois l'élément <report> seul, sans enveloppe GMP."""
        ctx = _import(tmp_path, BARE_REPORT)
        assert ctx.findings, "un rapport sans enveloppe doit tout de même être lu"
        assert ctx.findings[0].title == "SSH faible"

    def test_unknown_root_lists_the_accepted_formats(self, tmp_path):
        ctx = _import(tmp_path, '<?xml version="1.0"?><scan><host>x</host></scan>')
        assert ctx.findings == []
        limitation = next(item for item in ctx.limitations if "format non reconnu" in item)
        assert "<nessusclientdata_v2>" in limitation
        assert "<get_reports_response>" in limitation


class TestServices:
    def test_port_and_protocol_are_parsed(self, tmp_path):
        ctx = _import(tmp_path)
        host = ctx.hosts["10.10.10.10"]
        assert sorted((s.port, s.proto) for s in host.services) == [
            (443, "tcp"),
            (445, "tcp"),
            (8443, "tcp"),
        ]

    def test_service_name_stays_empty_rather_than_guessed(self, tmp_path):
        """OpenVAS ne nomme pas le service : on n'invente pas « https » sur 443."""
        ctx = _import(tmp_path)
        assert all(s.name == "" for s in ctx.hosts["10.10.10.10"].services)

    def test_provenance_is_scanner(self, tmp_path):
        ctx = _import(tmp_path)
        assert all(s.method == "scanner" for s in ctx.hosts["10.10.10.10"].services)

    def test_summary_block_is_not_read_as_a_finding(self, tmp_path):
        """Le bloc <ports> de synthèse répète des constats : il ne doit rien ajouter."""
        ctx = _import(tmp_path)
        # 3 résultats exploitables, pas 4 (le <port> de synthèse n'est pas un result).
        assert len(ctx.findings) == 3, [f.title for f in ctx.findings]


class TestSeverityAndEvidence:
    def test_severity_comes_from_the_cvss_score(self, tmp_path):
        ctx = _import(tmp_path)
        smb = next(f for f in ctx.findings if f.cve == "CVE-2019-9999")
        assert smb.severity == "critical"  # 9.8
        assert smb.cvss == 9.8

    def test_medium_and_high_bands(self, tmp_path):
        ctx = _import(tmp_path, BARE_REPORT)
        assert ctx.findings[0].severity == "medium"  # 5.0
        assert ctx.findings[0].cvss == 5.0

    def test_cve_is_read_from_refs(self, tmp_path):
        ctx = _import(tmp_path)
        tls = next(f for f in ctx.findings if f.title == "SSL/TLS Certificate Expired")
        assert tls.cve == "CVE-2024-12345"

    def test_empty_cve_tag_is_ignored(self, tmp_path):
        """``<cve/>`` vide est fréquent dans les exports réels : il ne crée pas de CVE."""
        ctx = _import(tmp_path)
        tls = next(f for f in ctx.findings if f.title == "SSL/TLS Certificate Expired")
        assert tls.cve == "CVE-2024-12345"  # celui des <refs>, pas la balise vide

    def test_evidence_cites_nvt_port_and_qod(self, tmp_path):
        ctx = _import(tmp_path)
        tls = next(f for f in ctx.findings if f.title == "SSL/TLS Certificate Expired")
        assert "1.3.6.1.4.1.25623.1.0.103955" in tls.evidence
        assert "port 443" in tls.evidence
        assert "QoD 95%" in tls.evidence
        assert "gvm-report.xml" in tls.evidence

    def test_solution_becomes_remediation(self, tmp_path):
        ctx = _import(tmp_path)
        tls = next(f for f in ctx.findings if f.title == "SSL/TLS Certificate Expired")
        assert tls.remediation == "Renew the certificate."

    def test_missing_solution_gets_a_neutral_remediation(self, tmp_path):
        ctx = _import(tmp_path)
        smb = next(f for f in ctx.findings if f.cve == "CVE-2019-9999")
        assert "correction préconisée" in smb.remediation

    def test_family_is_mentioned_in_the_detail(self, tmp_path):
        ctx = _import(tmp_path)
        smb = next(f for f in ctx.findings if f.cve == "CVE-2019-9999")
        assert "Famille de test : Windows" in smb.detail

    def test_scanner_confidence_is_never_promoted(self, tmp_path):
        """Un fichier n'est pas une preuve, même avec une CVE et un score élevé."""
        ctx = _import(tmp_path)
        assert {f.confidence for f in ctx.findings} == {"scanner"}


class TestHonesty:
    def test_log_result_is_counted_not_reported(self, tmp_path):
        ctx = _import(tmp_path)
        assert not [f for f in ctx.findings if "Log Message" in f.title]
        assert any("1 informatif" in e["message"] for e in ctx.timeline)

    def test_result_without_severity_or_threat_is_skipped(self, tmp_path):
        ctx = _import(tmp_path, NO_SEVERITY)
        assert ctx.findings == []

    def test_summary_counts_reused_cvss_scores(self, tmp_path):
        ctx = _import(tmp_path)
        assert any("3 score(s) CVSS repris du scanner" in e["message"] for e in ctx.timeline)

    def test_same_nvt_on_two_ports_is_one_root_cause(self, tmp_path):
        ctx = _import(tmp_path)
        tls = [f for f in ctx.findings if f.title == "SSL/TLS Certificate Expired"]
        assert len(tls) == 2, "deux observations..."
        assert {f.dedup_key for f in tls} == {"openvas-1.3.6.1.4.1.25623.1.0.103955"}


class TestScope:
    def test_host_out_of_scope_is_not_imported(self, tmp_path):
        xml = OPENVAS.replace("10.10.10.10", "10.10.20.77")
        ctx = _import(tmp_path, xml)
        assert ctx.hosts == {}
        assert ctx.findings == []
        assert any("hors périmètre" in item for item in ctx.limitations)

    def test_port_outside_allowed_ports_is_rejected_and_declared(self, tmp_path):
        ctx = _import(tmp_path, scope=_scope(ports={443}))
        ports = {s.port for s in ctx.hosts["10.10.10.10"].services}
        assert ports == {443}
        assert any("ports non autorisés" in item for item in ctx.limitations)
