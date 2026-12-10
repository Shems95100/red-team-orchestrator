"""Tests des probes de vérification et de leur effet sur le rapport.

Contexte : le moteur d'investigation existait mais aucune probe n'était
enregistrée — la phase tournait pour rien et le rapport affichait « 0 test ».
Ces tests vérifient trois choses :

1. chaque probe rend un verdict correct (SUPPORTS / REFUTES) sur une observation ;
2. une hypothèse démentie **rétrograde** le finding d'origine au lieu de le
   laisser tel quel (sinon le rapport publie un constat que l'outil a démenti) ;
3. une hypothèse confirmée **ne duplique pas** le finding déjà présent.
"""

from __future__ import annotations

import ipaddress

import pytest

from core.context import Context, Finding, Service
from core.investigation import Confidence, Hypothesis, InvestigationEngine, ProbeOutcome, Risk
from core.net import HttpResponse
from core.scope import Scope
from modules import verification_probes as vp
from modules.verification_probes import (
    AdminSurfaceProbe,
    CookieFlagsProbe,
    DirectoryListingProbe,
    SecretExposureProbe,
    SecurityHeadersProbe,
    TlsConfigProbe,
    VersionDisclosureProbe,
    default_verification_probes,
)

HOST = "10.10.10.10"
BASE = f"http://{HOST}:8080"


def lab_scope() -> Scope:
    return Scope(
        networks=[ipaddress.ip_network("10.10.10.0/24")],
        allowed_ports={8080},
    )


def make_ctx(*findings: Finding) -> Context:
    ctx = Context()
    service = Service(host=HOST, port=8080, name="http")
    ctx.add_host(HOST).services.append(service)
    for finding in findings:
        ctx.add_finding(finding)
    return ctx


def response(url: str, *, status: int = 200, headers: dict | None = None,
             body: str = "") -> HttpResponse:
    headers = headers or {}
    return HttpResponse(url=url, status=status, headers=headers, body=body.encode(),
                        raw_headers=tuple(headers.items()))


def hypothesis(title: str, vuln_type: str = "web-probe") -> Hypothesis:
    return Hypothesis(target=HOST, vuln_type=vuln_type, title=title)


def install(monkeypatch, *, status: int = 200, headers: dict | None = None, body: str = ""):
    """Remplace le client réseau et renvoie la liste des URLs demandées."""
    calls: list[str] = []

    def fake_request(scope, url, **kwargs):
        calls.append(url)
        return response(url, status=status, headers=headers, body=body)

    monkeypatch.setattr(vp, "scoped_request", fake_request)
    return calls


# --------------------------------------------------------------------------- #
# Filtrage : une probe ne teste que ce qui la concerne
# --------------------------------------------------------------------------- #
class TestApplicability:
    def test_headers_probe_ignores_cookie_finding(self):
        probe = SecurityHeadersProbe()
        assert probe.applies_to(hypothesis("En-têtes de sécurité HTTP manquants")) is True
        assert probe.applies_to(hypothesis("Cookie sans attributs de sécurité")) is False

    def test_admin_probe_ignores_protected_path(self):
        """Un chemin « protégé » n'est pas une console exposée : ne pas le tester."""
        probe = AdminSurfaceProbe()
        assert probe.applies_to(hypothesis("Chemin sensible présent mais protégé (HTTP 403)")) is False
        assert probe.applies_to(hypothesis("Console d'administration exposée")) is True

    def test_probe_needs_a_web_service(self):
        empty = Context()
        empty.add_host(HOST)  # aucun service
        probe = SecurityHeadersProbe()
        assert probe.preconditions_met(hypothesis("En-têtes manquants"), empty) is False
        assert probe.preconditions_met(hypothesis("En-têtes manquants"), make_ctx()) is True

    def test_all_default_probes_are_read_only(self):
        probes = default_verification_probes()
        # Le compte exact n'est pas ce qui protège : ce sont l'unicité des noms et
        # le fait qu'aucune probe ne soit sensible. On vérifie donc les invariants,
        # et seulement ensuite que le registre n'est pas vide.
        assert probes, "le registre de probes ne peut pas être vide"
        assert len({p.name for p in probes}) == len(probes), "chaque probe doit avoir un nom unique"
        for probe in probes:
            assert probe.risk is Risk.SAFE, f"{probe.name} n'est pas en lecture seule"


# --------------------------------------------------------------------------- #
# Verdicts
# --------------------------------------------------------------------------- #
class TestDirectoryListing:
    def test_listing_signature_is_confirmed(self, monkeypatch):
        install(monkeypatch, body="<title>Index of /backup</title>")

        result = DirectoryListingProbe().run(hypothesis("Listing de répertoire activé"),
                                             make_ctx(), lab_scope())

        assert result.outcome is ProbeOutcome.SUPPORTS
        assert result.new_confidence is Confidence.CONFIRMED
        assert "index automatique" in result.evidence

    def test_python_style_listing_is_also_confirmed(self, monkeypatch):
        # Le serveur de test de Python écrit « Directory listing for / » : ne
        # reconnaître qu'« Index of / » aurait raté ce cas en validation réelle.
        install(monkeypatch, body="<title>Directory listing for /</title>")

        result = DirectoryListingProbe().run(hypothesis("Listing de répertoire activé"),
                                             make_ctx(), lab_scope())

        assert result.outcome is ProbeOutcome.SUPPORTS

    def test_iis_denial_page_is_not_a_listing(self, monkeypatch):
        # IIS répond « Directory Listing Denied » : le message ressemble à un
        # listing mais signifie exactement l'inverse.
        install(monkeypatch, body="<h1>Directory Listing Denied</h1>")

        result = DirectoryListingProbe().run(hypothesis("Listing de répertoire activé"),
                                             make_ctx(), lab_scope())

        assert result.outcome is ProbeOutcome.REFUTES

    def test_a_page_without_signature_refutes_the_finding(self, monkeypatch):
        # « des liens vers des fichiers » n'est pas un listing : c'est exactement
        # le faux positif que cette probe doit écarter.
        install(monkeypatch, body="<html><a href='/a.txt'>a</a></html>")

        result = DirectoryListingProbe().run(hypothesis("Listing de répertoire activé"),
                                             make_ctx(), lab_scope())

        assert result.outcome is ProbeOutcome.REFUTES
        assert "index automatique" in result.evidence

    def test_nothing_answering_is_inconclusive(self, monkeypatch):
        def boom(scope, url, **kwargs):
            raise vp.NetworkError("connexion refusée")

        monkeypatch.setattr(vp, "scoped_request", boom)

        result = DirectoryListingProbe().run(hypothesis("Listing de répertoire activé"),
                                             make_ctx(), lab_scope())

        assert result.outcome is ProbeOutcome.INCONCLUSIVE

    def test_it_ignores_an_unrelated_hypothesis(self):
        probe = DirectoryListingProbe()

        assert probe.applies_to(hypothesis("En-têtes de sécurité HTTP manquants")) is False
        assert probe.applies_to(hypothesis("Listing de répertoire activé")) is True


class TestTlsConfig:
    def _ctx_with_tls(self) -> Context:
        ctx = make_ctx()
        ctx.add_host(HOST).services.append(Service(host=HOST, port=8443, name="https"))
        return ctx

    def _scope(self) -> Scope:
        return Scope(networks=[ipaddress.ip_network("10.10.10.0/24")], allowed_ports={8080, 8443})

    def test_legacy_version_accepted_is_confirmed(self, monkeypatch):
        def fake(host, port, version=None):
            return ("TLSv1", "AES128-SHA") if version else ("TLSv1.3", "TLS_AES_256_GCM_SHA384")

        monkeypatch.setattr(TlsConfigProbe, "_handshake", lambda self, h, p, v=None: fake(h, p, v))

        result = TlsConfigProbe().run(hypothesis("Configuration TLS faible"),
                                      self._ctx_with_tls(), self._scope())

        assert result.outcome is ProbeOutcome.SUPPORTS
        assert "TLS 1.0" in result.evidence

    def test_server_refusal_refutes_the_finding(self, monkeypatch):
        import ssl as _ssl

        def fake(self, host, port, version=None):
            if version:
                raise _ssl.SSLError("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred")
            return "TLSv1.3", "TLS_AES_256_GCM_SHA384"

        monkeypatch.setattr(TlsConfigProbe, "_handshake", fake)

        result = TlsConfigProbe().run(hypothesis("Configuration TLS faible"),
                                      self._ctx_with_tls(), self._scope())

        assert result.outcome is ProbeOutcome.REFUTES
        assert "refusés par le serveur" in result.evidence

    def test_a_local_refusal_does_not_clear_the_server(self, monkeypatch):
        # Si c'est *notre* OpenSSL qui refuse TLS 1.0, la cible n'est pas testée :
        # la déclarer « conforme » serait une conclusion inventée.
        import ssl as _ssl

        def fake(self, host, port, version=None):
            if version:
                raise _ssl.SSLError("[SSL: NO_PROTOCOLS_AVAILABLE] no protocols available")
            return "TLSv1.3", "TLS_AES_256_GCM_SHA384"

        monkeypatch.setattr(TlsConfigProbe, "_handshake", fake)

        result = TlsConfigProbe().run(hypothesis("Configuration TLS faible"),
                                      self._ctx_with_tls(), self._scope())

        assert result.outcome is ProbeOutcome.INCONCLUSIVE
        assert "pas disculpé" in result.note

    def test_weak_cipher_alone_is_enough(self, monkeypatch):
        import ssl as _ssl

        def fake(self, host, port, version=None):
            if version:
                raise _ssl.SSLError("handshake failure")
            return "TLSv1.2", "DES-CBC3-SHA"

        monkeypatch.setattr(TlsConfigProbe, "_handshake", fake)

        result = TlsConfigProbe().run(hypothesis("Configuration TLS faible"),
                                      self._ctx_with_tls(), self._scope())

        assert result.outcome is ProbeOutcome.SUPPORTS
        assert "DES-CBC3" in result.evidence  # 3DES tel que nommé par OpenSSL

    def test_unreachable_service_is_blocked_not_conclusive(self, monkeypatch):
        def fake(self, host, port, version=None):
            raise ConnectionRefusedError("refusé")

        monkeypatch.setattr(TlsConfigProbe, "_handshake", fake)

        result = TlsConfigProbe().run(hypothesis("Configuration TLS faible"),
                                      self._ctx_with_tls(), self._scope())

        assert result.outcome is ProbeOutcome.BLOCKED

    def test_it_requires_a_tls_service(self):
        probe = TlsConfigProbe()

        # HTTP seul : la probe n'a rien à négocier et ne doit pas s'appliquer.
        assert probe.preconditions_met(hypothesis("Configuration TLS faible"), make_ctx()) is False
        assert probe.preconditions_met(
            hypothesis("Configuration TLS faible"), self._ctx_with_tls()
        ) is True

    def test_out_of_scope_port_is_refused(self, monkeypatch):
        from core.scope import ScopeViolation

        monkeypatch.setattr(
            TlsConfigProbe, "_handshake",
            lambda self, h, p, v=None: ("TLSv1.3", "TLS_AES_256_GCM_SHA384"),
        )

        with pytest.raises(ScopeViolation):
            TlsConfigProbe().run(
                hypothesis("Configuration TLS faible"),
                self._ctx_with_tls(),
                Scope(networks=[ipaddress.ip_network("10.10.10.0/24")], allowed_ports={8080}),
            )


class TestSecurityHeaders:
    def test_missing_headers_are_confirmed(self, monkeypatch):
        install(monkeypatch, headers={"Server": "Apache/2.4.25"})
        result = SecurityHeadersProbe().run(
            hypothesis("En-têtes de sécurité HTTP manquants"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.SUPPORTS
        assert result.new_confidence is Confidence.CONFIRMED
        assert "absent" in result.evidence

    def test_present_headers_refute_the_finding(self, monkeypatch):
        headers = {name: "x" for name, _label, _sev in vp.SECURITY_HEADERS}
        install(monkeypatch, headers=headers)
        result = SecurityHeadersProbe().run(
            hypothesis("En-têtes de sécurité HTTP manquants"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.REFUTES

    def test_hsts_not_expected_over_plain_http(self, monkeypatch):
        """HSTS sur HTTP n'a pas de sens : son absence ne doit pas être un défaut."""
        headers = {name: "x" for name, _label, _sev in vp.SECURITY_HEADERS
                   if name != "strict-transport-security"}
        install(monkeypatch, headers=headers)
        result = SecurityHeadersProbe().run(
            hypothesis("En-têtes de sécurité HTTP manquants"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.REFUTES


class TestVersionDisclosure:
    def test_version_in_server_header_is_confirmed(self, monkeypatch):
        install(monkeypatch, headers={"Server": "Apache/2.4.25 (Debian)"})
        result = VersionDisclosureProbe().run(
            hypothesis("Version du serveur divulguée"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.SUPPORTS
        assert "2.4.25" in result.evidence

    def test_absent_version_refutes(self, monkeypatch):
        install(monkeypatch, headers={"Server": "nginx"})
        result = VersionDisclosureProbe().run(
            hypothesis("Version du serveur divulguée"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.REFUTES


class TestCookieFlags:
    def test_cookie_without_flags_is_confirmed(self, monkeypatch):
        install(monkeypatch, headers={"Set-Cookie": "PHPSESSID=abc; path=/"})
        result = CookieFlagsProbe().run(
            hypothesis("Cookie sans attributs de sécurité"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.SUPPORTS
        assert "PHPSESSID" in result.evidence

    def test_hardened_cookie_refutes(self, monkeypatch):
        install(monkeypatch, headers={"Set-Cookie": "PHPSESSID=abc; HttpOnly; SameSite=Lax"})
        result = CookieFlagsProbe().run(
            hypothesis("Cookie sans attributs de sécurité"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.REFUTES

    def test_no_cookie_refutes(self, monkeypatch):
        install(monkeypatch)
        result = CookieFlagsProbe().run(
            hypothesis("Cookie sans attributs de sécurité"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.REFUTES


class TestAdminSurface:
    def test_accessible_console_is_confirmed(self, monkeypatch):
        install(monkeypatch, status=200)
        result = AdminSurfaceProbe().run(
            hypothesis("Console d'administration exposée"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.SUPPORTS
        assert "200" in result.evidence

    def test_protected_paths_refute_exposure(self, monkeypatch):
        install(monkeypatch, status=403)
        result = AdminSurfaceProbe().run(
            hypothesis("Console d'administration exposée"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.REFUTES
        assert "contrôle d'accès actif" in result.evidence
        assert "403" in result.evidence

    def test_nothing_answering_is_inconclusive(self, monkeypatch):
        install(monkeypatch, status=404)
        result = AdminSurfaceProbe().run(
            hypothesis("Console d'administration exposée"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.INCONCLUSIVE


class TestSecretExposure:
    def test_real_assignment_is_confirmed(self, monkeypatch):
        install(monkeypatch, body='const apiKey = "a1b2c3d4e5f6g7h8";')
        result = SecretExposureProbe().run(
            hypothesis("Secret potentiellement exposé"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.SUPPORTS
        assert "apiKey" in result.evidence
        assert "a1b2c3d4e5f6g7h8" not in result.evidence, "la valeur ne doit jamais fuiter"

    def test_login_label_refutes_the_hypothesis(self, monkeypatch):
        """Le faux positif historique : le mot « password » d'un libellé HTML."""
        install(monkeypatch, body='<label>Password</label><input type="password" name="password">')
        result = SecretExposureProbe().run(
            hypothesis("Secret potentiellement exposé"), make_ctx(), lab_scope()
        )
        assert result.outcome is ProbeOutcome.REFUTES


# --------------------------------------------------------------------------- #
# Effet sur le rapport
# --------------------------------------------------------------------------- #
class TestReportImpact:
    def test_refuted_finding_is_downgraded_not_deleted(self, monkeypatch):
        """Un faux positif écarté doit être marqué, jamais supprimé en silence."""
        finding = Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                          severity="medium", source_module="web-probe")
        ctx = make_ctx(finding)
        headers = {name: "x" for name, _label, _sev in vp.SECURITY_HEADERS}
        install(monkeypatch, headers=headers)

        engine = InvestigationEngine(scope=lab_scope(), probes=[SecurityHeadersProbe()])
        engine.investigate(ctx, engine.seed_from_findings(ctx))

        assert finding in ctx.findings, "la trace doit rester auditable"
        assert finding.severity == "info"
        assert finding.confidence == "refuted"
        assert finding.title.startswith("[écarté]")
        assert "Écarté par investigation" in finding.detail

    def test_confirmed_finding_is_not_duplicated(self, monkeypatch):
        finding = Finding(host=HOST, title="Version du serveur divulguée",
                          severity="low", source_module="web-probe", confidence="tentative")
        ctx = make_ctx(finding)
        install(monkeypatch, headers={"Server": "Apache/2.4.25 (Debian)"})

        engine = InvestigationEngine(scope=lab_scope(), probes=[VersionDisclosureProbe()])
        engine.investigate(ctx, engine.seed_from_findings(ctx))

        assert len(ctx.findings) == 1, "l'investigation ne doit pas dupliquer le constat"
        assert finding.confidence == "confirmed"

    def test_tests_are_actually_run(self, monkeypatch):
        """La régression de départ : « 0 test exécuté »."""
        ctx = make_ctx(Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                               severity="medium", source_module="web-probe"))
        install(monkeypatch, headers={"Server": "Apache/2.4.25"})

        engine = InvestigationEngine(scope=lab_scope(), probes=default_verification_probes())
        report = engine.investigate(ctx, engine.seed_from_findings(ctx))

        assert report.graph.summary()["tests_run"] >= 1
        assert ctx.investigation["summary"]["tests_run"] >= 1


def test_html_report_shows_investigation_section(monkeypatch, tmp_path) -> None:
    """Les quatre formats doivent dire la même chose : le HTML affichait 0 test."""
    ctx = make_ctx(Finding(host=HOST, title="En-têtes de sécurité HTTP manquants",
                           severity="medium", source_module="web-probe"))
    install(monkeypatch, headers={"Server": "Apache/2.4.25"})

    engine = InvestigationEngine(scope=lab_scope(), probes=default_verification_probes())
    engine.investigate(ctx, engine.seed_from_findings(ctx))

    from core.report_html import generate_html

    out = generate_html(ctx, tmp_path / "rapport.html")
    html = out.read_text(encoding="utf-8")
    assert "Investigation adaptative" in html
    assert "Tests exécutés" in html


def test_out_of_scope_service_is_blocked() -> None:
    """Une probe ne doit jamais sortir du périmètre, même pour vérifier un constat."""
    ctx = Context()
    ctx.add_host("192.168.99.99").services.append(Service(host="192.168.99.99", port=80, name="http"))
    hyp = Hypothesis(target="192.168.99.99", vuln_type="web-probe",
                     title="En-têtes de sécurité HTTP manquants")

    from core.scope import ScopeViolation

    with pytest.raises(ScopeViolation):
        SecurityHeadersProbe().run(hyp, ctx, lab_scope())
