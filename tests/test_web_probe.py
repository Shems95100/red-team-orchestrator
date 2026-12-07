"""Tests du module WebProbe (preuves web réelles, sans réseau).

Le module doit produire des constats **à partir de la réponse observée** et
laisser une trace exploitable dans le dossier de preuves.
"""

from __future__ import annotations

import ipaddress

from core.context import Context, Service
from core.net import HttpResponse
from core.scope import Scope
from core.stealth import get_profile
from modules import web_probe
from modules.web_probe import WebProbe

#: Cible de test sans DNS : IP privée dans un réseau explicitement autorisé.
HOST = "10.10.10.10"
BASE = f"http://{HOST}:80/"


def lab_scope() -> Scope:
    return Scope(networks=[ipaddress.ip_network("10.10.10.0/24")], allowed_ports={80, 443})


def make_context() -> Context:
    ctx = Context()
    ctx.add_host(HOST, hostname="lab.local")
    ctx.hosts[HOST].services.append(
        Service(host=HOST, port=80, name="http", product="Apache httpd", version="2.4.49")
    )
    return ctx


def fake_response(url: str, headers: dict[str, str], body: bytes, status: int = 200) -> HttpResponse:
    return HttpResponse(
        url=url,
        status=status,
        headers=headers,
        body=body,
        elapsed_ms=12,
        raw_headers=tuple(headers.items()),
    )


def install_fake(monkeypatch) -> None:
    def fake_request(scope, url, **kwargs):
        if url.endswith("/.git/HEAD"):
            return fake_response(url, {"Content-Type": "text/plain"}, b"ref: refs/heads/main")
        return fake_response(
            url,
            {"Server": "Apache/2.4.49", "Set-Cookie": "PHPSESSID=abc123"},
            b"<html><body>Index of /</body></html>",
        )

    monkeypatch.setattr(web_probe, "scoped_request", fake_request)


class TestSelection:
    def test_web_service_is_detected(self):
        service = Service(host=HOST, port=8080, name="")
        assert WebProbe._is_web(service) is True

    def test_non_web_service_is_ignored(self):
        service = Service(host=HOST, port=22, name="ssh")
        assert WebProbe._is_web(service) is False

    def test_should_run_without_web_service_is_false(self):
        ctx = Context()
        ctx.add_host(HOST)
        assert WebProbe().should_run(ctx) is False


class TestFindings:
    def test_probe_reports_observed_weaknesses(self, monkeypatch, tmp_path):
        install_fake(monkeypatch)
        ctx = make_context()
        module = WebProbe(
            stealth=get_profile("normal"),
            capture_dir=tmp_path,
            max_paths=3,
        )
        module.run(ctx, lab_scope())

        titles = " | ".join(f.title for f in ctx.findings)
        assert "En-têtes de sécurité HTTP manquants" in titles
        assert "Version du serveur web divulguée" in titles
        assert "Listing de répertoire activé" in titles
        assert "Drapeaux de sécurité absents sur les cookies de session" in titles
        assert "Git" in titles

    def test_every_finding_is_confirmed_and_has_evidence(self, monkeypatch, tmp_path):
        install_fake(monkeypatch)
        ctx = make_context()
        WebProbe(stealth=get_profile("normal"), capture_dir=tmp_path, max_paths=2).run(
            ctx, lab_scope()
        )
        assert ctx.findings
        for finding in ctx.findings:
            assert finding.confidence == "confirmed"
            assert finding.source_module == "web-probe"
            assert f"GET {BASE}" in finding.evidence
            assert finding.steps

    def test_severity_comes_from_cvss(self, monkeypatch, tmp_path):
        install_fake(monkeypatch)
        ctx = make_context()
        WebProbe(stealth=get_profile("normal"), capture_dir=tmp_path, max_paths=1).run(
            ctx, lab_scope()
        )
        headers = next(f for f in ctx.findings if "En-têtes" in f.title)
        assert headers.severity in {"medium", "low"}
        assert "CVSS" in headers.detail

    def test_evidence_capture_is_written(self, monkeypatch, tmp_path):
        install_fake(monkeypatch)
        ctx = make_context()
        WebProbe(stealth=get_profile("normal"), capture_dir=tmp_path, max_paths=1).run(
            ctx, lab_scope()
        )
        captures = list(tmp_path.glob("web_*.log"))
        assert captures, "une trace de l'échange doit être conservée"
        content = captures[0].read_text(encoding="utf-8")
        assert f"### GET {BASE}" in content
        assert "HTTP 200" in content

    def test_out_of_scope_service_is_logged_and_skipped(self, monkeypatch, tmp_path):
        def forbidden(*args, **kwargs):  # pragma: no cover - ne doit pas être appelé
            raise AssertionError("aucune requête ne doit partir hors périmètre")

        monkeypatch.setattr(web_probe, "scoped_request", forbidden)
        ctx = make_context()
        module = WebProbe(stealth=get_profile("normal"), capture_dir=None, max_paths=1)
        module.run(ctx, Scope(networks=[ipaddress.ip_network("192.168.99.0/24")]))
        assert ctx.findings == []
        assert any("refusé par le périmètre" in entry["message"] for entry in ctx.timeline)


class TestProtectedAdminPath:
    """Un chemin protégé n'est pas une vulnérabilité critique.

    Défaut relevé en lab (DVWA) : ``/server-status`` répondait **403**, et le
    constat sortait en CRITIQUE avec un CVSS de 9.8, car le vecteur
    ``VECTOR_ADMIN`` (C:H/I:H/A:H) était appliqué quelle que soit la réponse
    observée. Or un 403 signifie que le contrôle d'accès fonctionne : aucun
    contenu n'est obtenu, donc aucun impact n'est démontré. Le score global de
    la mission était gonflé par ce faux positif.
    """

    @staticmethod
    def _run_admin_check(monkeypatch, tmp_path, status: int) -> list:
        def fake_request(scope, url, **kwargs):
            return fake_response(url, {"Server": "Apache/2.4.49"}, b"refused", status=status)

        monkeypatch.setattr(web_probe, "scoped_request", fake_request)
        module = WebProbe(stealth=get_profile("normal"), capture_dir=tmp_path,
                          max_paths=len(web_probe.ADMIN_PATHS))
        ctx = Context()
        service = Service(host=HOST, port=80, name="http")
        module._check_admin_paths(ctx, lab_scope(), service, tls=False)
        return ctx.findings

    def test_forbidden_path_is_informational(self, monkeypatch, tmp_path):
        findings = self._run_admin_check(monkeypatch, tmp_path, status=403)

        assert findings, "le chemin existe : il doit rester documenté"
        for finding in findings:
            assert finding.severity == "info"
            assert finding.cvss is None, "aucun score CVSS ne doit être inventé sur un 403"
            assert "protégé" in finding.title.lower()

    def test_forbidden_path_does_not_claim_internet_exposure(self, monkeypatch, tmp_path):
        """La phrase « exposé à Internet » était fausse sur une cible en loopback."""
        findings = self._run_admin_check(monkeypatch, tmp_path, status=403)

        joined = " | ".join(f"{f.title} {f.detail}" for f in findings)
        assert "Internet" not in joined
        assert "aucun impact démontré" in joined

    def test_accessible_path_keeps_the_admin_vector(self, monkeypatch, tmp_path):
        """Un 200 reste critique : la console répond sans authentification."""
        findings = self._run_admin_check(monkeypatch, tmp_path, status=200)

        assert findings
        for finding in findings:
            assert finding.cvss is not None and finding.cvss >= 9.0
            assert finding.severity == "critical"

    def test_protected_path_barely_moves_the_risk_score(self, monkeypatch, tmp_path):
        """Le score de risque ne doit pas être gonflé par un 403."""
        from core.scoring import assess

        ctx = Context()
        ctx.add_host(HOST)
        for finding in self._run_admin_check(monkeypatch, tmp_path, status=403):
            ctx.add_finding(finding)
        assert assess(ctx).score < 20.0
