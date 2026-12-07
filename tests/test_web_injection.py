"""Tests du module WebInjection — preuves réelles, sans réseau.

Ce que l'on vérifie (c'est le contrat du module, pas un détail d'implémentation) :

1. une injection SQL n'est publiée que si les **contrôles** sont propres et que
   la signature d'erreur apparaît sur les charges ;
2. une lecture de données (UNION SELECT d'un marqueur) produit une sévérité et
   un CVSS plus élevés qu'une simple erreur ;
3. une injection aveugle est détectée par différentiel booléen reproductible ;
4. une réflexion **encodée** ne produit aucun finding (anti-faux-positif) ;
5. la session authentifiée est réutilisée (cookie envoyé) et fait passer le
   vecteur CVSS de PR:N à PR:L ;
6. le budget de requêtes et le scope gate sont respectés.
"""

from __future__ import annotations

import html
import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit

from core.context import Context, Service
from core.cvss import base_score
from core.net import HttpResponse
from core.scope import Scope
from core.session import WebSession
from core.stealth import get_profile
from modules import web_injection
from modules.web_injection import (
    VECTOR_SQLI_ERROR,
    VECTOR_SQLI_READ,
    VECTOR_XSS,
    WebInjection,
)

HOST = "10.10.10.10"
BASE = f"http://{HOST}:8080/"
SQL_ERROR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"


def lab_scope() -> Scope:
    return Scope(networks=[ipaddress.ip_network("10.10.10.0/24")], allowed_ports={8080})


def make_ctx(*, with_session: bool = False) -> Context:
    ctx = Context()
    ctx.add_host(HOST).services.append(Service(host=HOST, port=8080, name="http"))
    if with_session:
        ctx.remember_session(WebSession(
            host=HOST, port=8080, origin=BASE,
            cookies={"PHPSESSID": "session-cookie-value"},
            username="ad***", technique="formulaire de connexion",
        ))
    return ctx


def response(url: str, body: str, status: int = 200) -> HttpResponse:
    headers = {"Content-Type": "text/html; charset=utf-8"}
    return HttpResponse(
        url=url, status=status, headers=headers, body=body.encode(),
        elapsed_ms=5, raw_headers=tuple(headers.items()),
    )


def module(max_requests: int = 60) -> WebInjection:
    # Profil « normal » : aucun délai, sinon la suite de tests serait lente.
    return WebInjection(stealth=get_profile("normal"), enabled=True, max_requests=max_requests)


def install(monkeypatch, app) -> list:
    """Remplace le client HTTP du module par une fausse application."""
    calls: list[dict] = []

    def fake_request(scope, url, **kwargs):
        calls.append({"url": url, "method": kwargs.get("method", "GET"),
                      "headers": kwargs.get("headers") or {}, "data": kwargs.get("data") or b""})
        return app(url, kwargs)

    monkeypatch.setattr(web_injection, "scoped_request", fake_request)
    return calls


# --------------------------------------------------------------------------- #
# Fausses applications
# --------------------------------------------------------------------------- #
def error_based_app(url: str, kwargs: dict) -> HttpResponse:
    """Réplique le comportement d'une page vulnérable à l'injection par erreur."""
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if parts.path == "/":
        return response(url, "<html><a href='/sqli?id=1'>SQL</a></html>")
    if parts.path == "/sqli":
        value = query.get("id", "")
        if "'" in value or '"' in value:
            return response(url, f"<p>{SQL_ERROR}</p>")
        return response(url, "<p>User record 1</p>")
    return response(url, "ok")


def extractable_app(url: str, kwargs: dict) -> HttpResponse:
    """Réplique une page où UNION SELECT renvoie réellement des données."""
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if parts.path == "/":
        return response(url, "<html><a href='/sqli?id=1'>SQL</a></html>")
    if parts.path == "/sqli":
        value = query.get("id", "")
        marker = re.search(r"UNION SELECT '([^']+)'", value)
        if marker:
            return response(url, f"<p>First name: {marker.group(1)}</p>")
        if "'" in value or '"' in value:
            return response(url, f"<p>{SQL_ERROR}</p>")
        return response(url, "<p>User record 1</p>")
    return response(url, "ok")


def blind_app(url: str, kwargs: dict) -> HttpResponse:
    """Page d'injection aveugle : seule la logique booléenne change la réponse."""
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if parts.path == "/":
        return response(url, "<html><a href='/blind?id=1'>Blind</a></html>")
    if parts.path == "/blind":
        value = query.get("id", "")
        if "AND 1=2" in value or "AND 3=4" in value:
            return response(url, "<p>Missing: no record at all here.</p>")
        if "AND" in value:
            return response(url, "<p>User ID exists in the database.</p>")
        return response(url, "<p>Missing: no record at all here.</p>")
    return response(url, "ok")


def escaped_app(url: str, kwargs: dict) -> HttpResponse:
    """Application saine : la sortie est encodée, aucune erreur SQL."""
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if parts.path == "/":
        return response(url, "<html><a href='/search?q=x'>Search</a></html>")
    if parts.path == "/search":
        value = query.get("q", "")
        return response(url, f"<p>Résultat pour {html.escape(value)}</p>")
    return response(url, "ok")


# --------------------------------------------------------------------------- #
# SQLi
# --------------------------------------------------------------------------- #
class TestSqlInjection:
    def test_error_based_is_confirmed_with_measured_cvss(self, monkeypatch):
        install(monkeypatch, error_based_app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())

        findings = [f for f in ctx.findings if "Injection SQL" in f.title]
        assert len(findings) == 1
        finding = findings[0]
        assert finding.confidence == "confirmed"
        assert finding.source_module == "web-injection"
        assert finding.cvss == base_score(VECTOR_SQLI_ERROR.format(pr="N"))
        assert "erreur SQL" in finding.title
        assert "you have an error in your sql syntax" in finding.evidence.lower()
        assert finding.dedup_key == "sqli:/sqli:id"

    def test_generic_500_is_not_reported(self, monkeypatch):
        def app(url: str, kwargs: dict) -> HttpResponse:
            if url.endswith("/"):
                return response(url, "<html><a href='/sqli?id=1'>SQL</a></html>")
            query = dict(parse_qsl(urlsplit(url).query))
            if "'" in query.get("id", ""):
                return response(url, "Internal Server Error", status=500)
            return response(url, "<p>User record 1</p>")

        install(monkeypatch, app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())
        assert not [f for f in ctx.findings if "Injection SQL" in f.title]

    def test_union_extraction_proves_data_read(self, monkeypatch):
        install(monkeypatch, extractable_app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())

        findings = [f for f in ctx.findings if "Injection SQL" in f.title]
        assert len(findings) == 1
        finding = findings[0]
        assert "UNION SELECT" in finding.title
        assert finding.cvss == base_score(VECTOR_SQLI_READ.format(pr="N"))
        assert "marqueur" in finding.evidence

    def test_blind_injection_is_detected_by_boolean_differential(self, monkeypatch):
        install(monkeypatch, blind_app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())

        findings = [f for f in ctx.findings if "Injection SQL" in f.title]
        assert len(findings) == 1
        assert "aveugle" in findings[0].title
        assert "AND 1=1" in findings[0].evidence

    def test_blind_injection_detected_by_status_oracle(self, monkeypatch):
        """Une page identique mais un code HTTP différent reste un oracle exploitable."""
        page = "<html><body><p>Résultat de la recherche</p></body></html>"

        def app(url: str, kwargs: dict) -> HttpResponse:
            if url.endswith("/"):
                return response(url, "<html><a href='/blind?id=1'>Blind</a></html>")
            value = dict(parse_qsl(urlsplit(url).query)).get("id", "")
            if "AND 1=2" in value or "AND 3=4" in value:
                return response(url, page, status=404)
            return response(url, page)

        install(monkeypatch, app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())

        findings = [f for f in ctx.findings if "Injection SQL" in f.title]
        assert len(findings) == 1
        assert "aveugle" in findings[0].title
        assert "statut HTTP 200" in findings[0].evidence

    def test_random_page_variation_is_not_a_blind_injection(self, monkeypatch):
        counter = {"n": 0}

        def app(url: str, kwargs: dict) -> HttpResponse:
            if url.endswith("/"):
                return response(url, "<html><a href='/blind?id=1'>Blind</a></html>")
            counter["n"] += 1
            # Chaque réponse est différente : ce n'est pas un différentiel booléen.
            return response(url, f"<p>Page instable {counter['n']}</p>")

        install(monkeypatch, app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())
        assert not [f for f in ctx.findings if "Injection SQL" in f.title]

    def test_post_form_is_tested(self, monkeypatch):
        form_page = (
            "<html><form action='/comment' method='post'>"
            "<input type='hidden' name='csrf' value='jeton'>"
            "<input type='text' name='message'>"
            "</form></html>"
        )

        def app(url: str, kwargs: dict) -> HttpResponse:
            if urlsplit(url).path == "/":
                return response(url, form_page)
            # Le serveur décode le corps urlencodé : le faux serveur doit le faire
            # aussi, sinon il ne verrait jamais la charge (%27 au lieu de ').
            champs = dict(parse_qsl((kwargs.get("data") or b"").decode()))
            if "'" in champs.get("message", ""):
                return response(url, f"<p>{SQL_ERROR}</p>")
            return response(url, "<p>Commentaire enregistré</p>")

        calls = install(monkeypatch, app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())

        posts = [c for c in calls if c["method"] == "POST"]
        assert posts, "le formulaire POST doit être testé"
        assert "csrf=jeton" in posts[0]["data"].decode()
        assert [f for f in ctx.findings if "Injection SQL" in f.title]

    def test_password_form_is_never_injected(self, monkeypatch):
        login_page = (
            "<html><form action='/login' method='post'>"
            "<input type='text' name='username'>"
            "<input type='password' name='password'>"
            "</form></html>"
        )

        def app(url: str, kwargs: dict) -> HttpResponse:
            return response(url, login_page)

        calls = install(monkeypatch, app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())
        assert not [c for c in calls if c["method"] == "POST"]
        assert not ctx.findings


# --------------------------------------------------------------------------- #
# XSS
# --------------------------------------------------------------------------- #
class TestReflectedXss:
    def test_reflected_unencoded_tag_is_confirmed(self, monkeypatch):
        def app(url: str, kwargs: dict) -> HttpResponse:
            if url.endswith("/"):
                return response(url, "<html><a href='/search?q=x'>Search</a></html>")
            query = dict(parse_qsl(urlsplit(url).query))
            return response(url, f"<p>Résultat pour {query.get('q', '')}</p>")

        install(monkeypatch, app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())

        findings = [f for f in ctx.findings if "XSS" in f.title]
        assert len(findings) == 1
        finding = findings[0]
        assert finding.confidence == "confirmed"
        assert finding.cvss == base_score(VECTOR_XSS.format(pr="N"))
        assert finding.dedup_key == "xss:/search:q"

    def test_escaped_reflection_is_not_reported(self, monkeypatch):
        install(monkeypatch, escaped_app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())
        assert not ctx.findings


# --------------------------------------------------------------------------- #
# Session, budget, scope
# --------------------------------------------------------------------------- #
class TestOperationalGuards:
    def test_session_cookie_is_reused_and_cvss_uses_low_privileges(self, monkeypatch):
        install(monkeypatch, error_based_app)
        ctx = make_ctx(with_session=True)
        module().run(ctx, lab_scope())

        finding = next(f for f in ctx.findings if "Injection SQL" in f.title)
        assert finding.cvss == base_score(VECTOR_SQLI_ERROR.format(pr="L"))

    def test_authenticated_requests_carry_the_cookie(self, monkeypatch):
        calls = install(monkeypatch, error_based_app)
        ctx = make_ctx(with_session=True)
        module().run(ctx, lab_scope())
        assert calls
        assert all(c["headers"].get("Cookie") == "PHPSESSID=session-cookie-value" for c in calls)

    def test_request_budget_is_respected(self, monkeypatch):
        calls = install(monkeypatch, error_based_app)
        ctx = make_ctx()
        module(max_requests=4).run(ctx, lab_scope())
        assert len(calls) <= 4

    def test_out_of_scope_service_is_never_contacted(self, monkeypatch):
        calls = install(monkeypatch, error_based_app)
        ctx = make_ctx()
        ctx.hosts[HOST].services[0].port = 9999
        module().run(ctx, lab_scope())
        assert not calls

    def test_module_is_inactive_by_default(self):
        assert WebInjection().should_run(Context()) is False
        assert WebInjection(enabled=True, dry_run=True).should_run(make_ctx()) is False
        assert WebInjection(enabled=True).should_run(make_ctx()) is True
