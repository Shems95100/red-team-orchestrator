"""Tests de la détection d'identifiants par défaut (Basic et formulaire).

Défaut relevé en lab (DVWA) : le module ne testait que l'authentification HTTP
Basic et concluait « rien à tester » alors que ``admin/password`` ouvrait bel et
bien une session. Ces tests couvrent la découverte du formulaire et surtout la
**décision par différentiel** : un succès doit se distinguer d'un échec, sinon
on ne conclut pas.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import parse_qs

import pytest

from core.context import Context, Service
from core.net import HttpResponse
from core.scope import Scope
from modules import check_default_creds
from modules.check_default_creds import DefaultCredsHTTP, extract_login_form

HOST = "10.10.10.10"
BASE = f"http://{HOST}:8080"

#: Extrait réaliste d'une page de connexion (jeton CSRF inclus).
LOGIN_HTML = """
<html><body>
<form action="login.php" method="post">
  <label>Username</label> <input type="text" name="username">
  <label>Password</label> <input type="password" name="password" autocomplete="off">
  <input type="submit" value="Login" name="Login">
  <input type='hidden' name='user_token' value='abc123' />
</form>
</body></html>
"""


def lab_scope() -> Scope:
    return Scope(networks=[ipaddress.ip_network("10.10.10.0/24")], allowed_ports={8080})


def _response(url: str, *, status: int = 200, body: str = "", location: str = "") -> HttpResponse:
    headers = {"Location": location} if location else {}
    return HttpResponse(url=url, status=status, headers=headers, body=body.encode(),
                        raw_headers=tuple(headers.items()))


class TestFormParsing:
    def test_login_form_is_extracted(self):
        form = extract_login_form(LOGIN_HTML, f"{BASE}/login.php")

        assert form is not None
        assert form.action == f"{BASE}/login.php"
        assert form.user_field == "username"
        assert form.password_field == "password"
        assert form.hidden == {"user_token": "abc123"}
        assert form.submit == {"Login": "Login"}

    def test_form_without_password_field_is_ignored(self):
        html = '<form method="post"><input type="text" name="search"></form>'
        assert extract_login_form(html, BASE) is None

    def test_get_form_is_ignored(self):
        html = '<form method="get"><input type="password" name="p"></form>'
        assert extract_login_form(html, BASE) is None

    def test_relative_action_is_resolved(self):
        html = '<form action="/auth/check" method="post"><input type="text" name="u"><input type="password" name="p"></form>'
        form = extract_login_form(html, f"{BASE}/login")
        assert form is not None
        assert form.action == f"{BASE}/auth/check"


class TestDifferentialDecision:
    """Un 200 identique à l'échec ne prouve rien : c'est la règle centrale."""

    def test_redirect_to_login_is_a_failure(self):
        response = _response(BASE, status=302, location="login.php")
        assert DefaultCredsHTTP._is_failure(response) is True

    def test_redirect_elsewhere_is_a_success(self):
        control = _response(BASE, status=302, location="login.php")
        candidate = _response(BASE, status=302, location="index.php")
        assert DefaultCredsHTTP._is_success(candidate, "login.php", "index.php") is True
        assert DefaultCredsHTTP._is_success(control, "login.php", "login.php") is False

    def test_same_destination_as_control_is_not_a_success(self):
        candidate = _response(BASE, status=302, location="login.php")
        assert DefaultCredsHTTP._is_success(candidate, "login.php", "login.php") is False

    def test_rerendered_form_is_not_a_success(self):
        candidate = _response(BASE, status=200, body=LOGIN_HTML)
        assert DefaultCredsHTTP._is_success(candidate, "", "") is False

    def test_page_without_form_is_a_success(self):
        candidate = _response(BASE, status=200, body="<html><h1>Bienvenue</h1></html>")
        assert DefaultCredsHTTP._is_success(candidate, "", "") is True


class TestFormLoginRun:
    @staticmethod
    def _install(monkeypatch, *, good_pair: tuple[str, str] = ("admin", "password")):
        """Simule un serveur à formulaire : bon couple -> index, sinon -> login."""
        seen: list[tuple[str, str]] = []

        def fake_request(scope, url, *, method="GET", data=None, headers=None, **kwargs):
            if method == "GET":
                return HttpResponse(
                    url=url, status=200, headers={"Set-Cookie": "PHPSESSID=sess1"},
                    body=LOGIN_HTML.encode(),
                    raw_headers=(("Set-Cookie", "PHPSESSID=sess1"),),
                )
            payload = parse_qs((data or b"").decode())
            pair = (payload.get("username", [""])[0], payload.get("password", [""])[0])
            seen.append(pair)
            assert headers and "Cookie" in headers, "la session doit être conservée"
            assert payload.get("user_token") == ["abc123"], "le jeton CSRF doit être rejoué"
            if pair == good_pair:
                return _response(url, status=302, location="index.php")
            return _response(url, status=302, location="login.php")

        monkeypatch.setattr(check_default_creds, "scoped_request", fake_request)
        return seen

    def _ctx(self) -> Context:
        ctx = Context()
        ctx.add_host(HOST)
        ctx.hosts[HOST].services.append(Service(host=HOST, port=8080, name="http"))
        return ctx

    def test_default_credentials_are_reported(self, monkeypatch):
        self._install(monkeypatch)
        ctx = self._ctx()
        module = DefaultCredsHTTP(stealth=check_default_creds.get_profile("normal"), timeout=2)

        module._try_form_login(ctx, lab_scope(), ctx.hosts[HOST].services[0], BASE)

        assert len(ctx.findings) == 1
        finding = ctx.findings[0]
        assert finding.severity == "critical"
        assert finding.cvss is not None and finding.cvss >= 9.0, "un CVSS mesuré doit être attaché"
        assert finding.confidence == "confirmed"
        assert "username" not in finding.evidence or "identifiants" in finding.title

    def test_secret_never_appears_in_the_report(self, monkeypatch):
        self._install(monkeypatch)
        ctx = self._ctx()
        DefaultCredsHTTP(stealth=check_default_creds.get_profile("normal"), timeout=2)._try_form_login(
            ctx, lab_scope(), ctx.hosts[HOST].services[0], BASE
        )

        finding = ctx.findings[0]
        joined = f"{finding.title} {finding.detail} {finding.evidence}"
        assert "admin:password" not in joined
        assert "password" not in finding.evidence.lower()
        assert "***" in finding.evidence

    def test_negative_control_is_sent_first(self, monkeypatch):
        seen = self._install(monkeypatch)
        ctx = self._ctx()
        DefaultCredsHTTP(stealth=check_default_creds.get_profile("normal"), timeout=2)._try_form_login(
            ctx, lab_scope(), ctx.hosts[HOST].services[0], BASE
        )
        assert seen[0] == check_default_creds.CONTROL_PAIR

    def test_no_finding_when_every_attempt_fails(self, monkeypatch):
        self._install(monkeypatch, good_pair=("nobody", "nothing"))
        ctx = self._ctx()
        DefaultCredsHTTP(stealth=check_default_creds.get_profile("normal"), timeout=2)._try_form_login(
            ctx, lab_scope(), ctx.hosts[HOST].services[0], BASE
        )
        assert ctx.findings == []

    def test_indistinguishable_form_abandons_the_test(self, monkeypatch):
        """Si le couple invalide ne produit pas d'échec clair, on ne conclut rien."""
        def fake_request(scope, url, *, method="GET", data=None, headers=None, **kwargs):
            if method == "GET":
                return _response(url, status=200, body=LOGIN_HTML)
            return _response(url, status=200, body="<html>page neutre</html>")

        monkeypatch.setattr(check_default_creds, "scoped_request", fake_request)
        ctx = self._ctx()
        DefaultCredsHTTP(stealth=check_default_creds.get_profile("normal"), timeout=2)._try_form_login(
            ctx, lab_scope(), ctx.hosts[HOST].services[0], BASE
        )
        assert ctx.findings == []
        assert any("échec identifiable" in entry["message"] for entry in ctx.timeline)


def test_importable_symbols() -> None:
    """Garde-fou : l'API publique du module reste stable."""
    assert hasattr(check_default_creds, "VECTOR_AUTH_BYPASS")
    assert callable(extract_login_form)
    with pytest.raises(ValueError):
        # Un vecteur invalide doit être signalé par core.cvss, pas ignoré.
        from core.cvss import base_score
        base_score("CVSS:3.1/XX:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
