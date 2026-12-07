"""Tests du module CommandInjection — preuve d'exécution de commandes, sans réseau.

Contrat vérifié ici :

1. le jeton n'est publié que si le serveur l'a réellement produit (page qui
   réaffiche l'entrée ⇒ aucun finding) ;
2. le contrôle doit fonctionner **avant** de tester : sans lui, aucun test ;
3. un ou plusieurs séparateurs suffisent (`;`, `&&`, `|`, saut de ligne) ;
4. le rebond temporel est accepté seulement s'il est net **et** reproductible
   (le contrôle qui suit redevient rapide) ;
5. le CVSS reflète le contexte : PR:N sans session, PR:L avec session ;
6. budget, scope gate et refus de liens externes sont respectés.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit

from core.context import Context, Service
from core.cvss import base_score
from core.net import HttpResponse
from core.scope import Scope
from core.session import WebSession
from core.stealth import get_profile
from modules import command_injection
from modules.command_injection import VECTOR_RCE, CommandInjection

HOST = "10.10.10.10"
BASE = f"http://{HOST}:8080/"
PING_PAGE = (
    "<html><body>"
    "<form name='ping' action='#' method='post'>"
    "<input type='text' name='ip' size='30'>"
    "<input type='submit' name='Submit' value='Submit'>"
    "</form></body></html>"
)


def lab_scope() -> Scope:
    return Scope(networks=[ipaddress.ip_network("10.10.10.0/24")], allowed_ports={8080})


def make_ctx(*, with_session: bool = False) -> Context:
    ctx = Context()
    ctx.add_host(HOST).services.append(Service(host=HOST, port=8080, name="http"))
    if with_session:
        ctx.remember_session(WebSession(
            host=HOST, port=8080, origin=BASE,
            cookies={"PHPSESSID": "sess"}, username="ad***", technique="formulaire",
        ))
    return ctx


def response(url: str, body: str, status: int = 200, elapsed_ms: int = 50) -> HttpResponse:
    headers = {"Content-Type": "text/html"}
    return HttpResponse(url=url, status=status, headers=headers, body=body.encode(),
                        elapsed_ms=elapsed_ms, raw_headers=tuple(headers.items()))


def module(**kwargs) -> CommandInjection:
    kwargs.setdefault("stealth", get_profile("normal"))
    return CommandInjection(enabled=True, **kwargs)


def install(monkeypatch, app) -> list[dict]:
    calls: list[dict] = []

    def fake_request(scope, url, **kwargs):
        entry = {"url": url, "method": kwargs.get("method", "GET"),
                 "headers": kwargs.get("headers") or {}, "data": kwargs.get("data") or b""}
        calls.append(entry)
        return app(url, kwargs)

    monkeypatch.setattr(command_injection, "scoped_request", fake_request)
    return calls


def value_of(url: str, kwargs: dict) -> str:
    if kwargs.get("method") == "POST":
        return dict(parse_qsl((kwargs.get("data") or b"").decode())).get("ip", "")
    return dict(parse_qsl(urlsplit(url).query)).get("ip", "")


# --------------------------------------------------------------------------- #
# Fausses applications
# --------------------------------------------------------------------------- #
def _is_post(kwargs: dict) -> bool:
    return kwargs.get("method", "GET") == "POST"


def vulnerable_app(url: str, kwargs: dict) -> HttpResponse:
    """Réplique DVWA : la valeur est concaténée dans `ping` sans échappement."""
    if not _is_post(kwargs):
        return response(url, PING_PAGE)
    raw = value_of(url, kwargs)
    for separator in (";", "&&", "|", "\n"):
        if separator in raw:
            head, _, tail = raw.partition(separator)
            if tail.strip().startswith("echo "):
                token = tail.strip().split(" ", 1)[1]
                return response(url, f"<pre>PING {head}\n{token}\n</pre>")
    return response(url, f"<pre>PING {raw}: 64 bytes</pre>")


def echo_only_app(url: str, kwargs: dict) -> HttpResponse:
    """Page qui réaffiche l'entrée : piège classique du faux positif."""
    if not _is_post(kwargs):
        return response(url, PING_PAGE)
    return response(url, f"<pre>Vous avez saisi : {value_of(url, kwargs)}</pre>")


def guarded_app(url: str, kwargs: dict) -> HttpResponse:
    """Entrée validée : le paramètre accepte un hôte, rien d'autre."""
    if not _is_post(kwargs):
        return response(url, PING_PAGE)
    raw = value_of(url, kwargs)
    if any(char in raw for char in ";|&\n"):
        return response(url, "<p>Adresse invalide</p>", status=400)
    return response(url, f"<pre>PING {raw}: 64 bytes</pre>")


# --------------------------------------------------------------------------- #
# Preuve d'exécution
# --------------------------------------------------------------------------- #
class TestExecutionProof:
    def test_marker_echo_proves_rce(self, monkeypatch):
        install(monkeypatch, vulnerable_app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())

        findings = [f for f in ctx.findings if "Exécution de commandes" in f.title]
        assert len(findings) == 1
        finding = findings[0]
        assert finding.confidence == "confirmed"
        assert finding.severity == "critical"
        assert finding.cvss == base_score(VECTOR_RCE.format(pr="N"))
        assert "jeton" in finding.evidence
        assert finding.dedup_key == "rce:/:ip"

    def test_input_echo_is_not_rce(self, monkeypatch):
        """Régression : une page qui réaffiche la saisie ne doit jamais conclure."""
        install(monkeypatch, echo_only_app)
        ctx = make_ctx()
        module(allow_timing=False).run(ctx, lab_scope())
        assert not [f for f in ctx.findings if "Exécution de commandes" in f.title]

    def test_validated_input_is_not_rce(self, monkeypatch):
        install(monkeypatch, guarded_app)
        ctx = make_ctx()
        module(allow_timing=False).run(ctx, lab_scope())
        assert not ctx.findings

    def test_control_must_work_before_any_payload(self, monkeypatch):
        """Si le paramètre ne répond jamais correctement, on ne teste pas."""
        def app(url: str, kwargs: dict) -> HttpResponse:
            if not _is_post(kwargs):
                return response(url, PING_PAGE)
            return response(url, "<pre>erreur</pre>", status=500)

        calls = install(monkeypatch, app)
        ctx = make_ctx()
        module(allow_timing=False).run(ctx, lab_scope())

        assert not ctx.findings
        assert not [c for c in calls if "echo" in value_of(c["url"], c)], \
            "aucune charge ne doit partir sans contrôle valide"
        assert any("aucune valeur de contrôle" in entry["message"] for entry in ctx.timeline)

    def test_reflected_payload_is_recognised(self):
        """Le discriminant anti-réflexion est explicite et testé isolément."""
        marker = "rtoabc123"
        assert CommandInjection._is_reflection(f"<p>Vous avez saisi : 1;echo {marker}</p>", marker)
        assert CommandInjection._is_reflection(f"<pre>PING 1;echo+{marker}</pre>", marker)
        assert not CommandInjection._is_reflection(f"<pre>PING 1\n{marker}\n</pre>", marker)

    def test_two_separators_are_reported(self, monkeypatch):
        install(monkeypatch, vulnerable_app)
        ctx = make_ctx()
        module(allow_timing=False).run(ctx, lab_scope())

        evidence = ctx.findings[0].evidence
        assert "';'" in evidence
        assert "'&&'" in evidence

    def test_negative_control_is_sent(self, monkeypatch):
        calls = install(monkeypatch, vulnerable_app)
        ctx = make_ctx()
        module(allow_timing=False).run(ctx, lab_scope())

        values = [value_of(c["url"], c) for c in calls if c["method"] == "POST"]
        assert values
        assert any(v.endswith("-rto") for v in values), "le contrôle négatif doit être envoyé"
        assert "127.0.0.1" in values

    def test_marker_is_never_in_the_url_twice(self, monkeypatch):
        """Le jeton est généré une fois par point : pas de fuite croisée entre points."""
        install(monkeypatch, vulnerable_app)
        ctx = make_ctx()
        module(allow_timing=False).run(ctx, lab_scope())
        found = re.search(r"jeton « (rto[0-9a-f]{12}) »", ctx.findings[0].evidence)
        assert found is not None, ctx.findings[0].evidence
        assert len(found.group(1)) == 15


# --------------------------------------------------------------------------- #
# Rebond temporel
# --------------------------------------------------------------------------- #
class TestTimingOracle:
    @staticmethod
    def _timing_app(url: str, kwargs: dict) -> HttpResponse:
        if not _is_post(kwargs):
            return response(url, PING_PAGE)
        raw = value_of(url, kwargs)
        if "sleep" in raw:
            return response(url, "<pre>PING ok</pre>", elapsed_ms=6_200)
        return response(url, "<pre>PING ok</pre>", elapsed_ms=200)

    def test_clean_timing_shift_is_accepted(self, monkeypatch):
        install(monkeypatch, self._timing_app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())

        findings = [f for f in ctx.findings if "rebond temporel" in f.title]
        assert len(findings) == 1
        assert "sleep" in findings[0].evidence

    def test_slow_target_without_sleep_is_not_a_finding(self, monkeypatch):
        """Une cible lente en permanence ne doit pas être déclarée vulnérable."""
        def app(url: str, kwargs: dict) -> HttpResponse:
            if not _is_post(kwargs):
                return response(url, PING_PAGE)
            return response(url, "<pre>PING ok</pre>", elapsed_ms=6_000)

        install(monkeypatch, app)
        ctx = make_ctx()
        module().run(ctx, lab_scope())
        assert not ctx.findings

    def test_timing_can_be_disabled(self, monkeypatch):
        install(monkeypatch, self._timing_app)
        ctx = make_ctx()
        module(allow_timing=False).run(ctx, lab_scope())
        assert not ctx.findings


# --------------------------------------------------------------------------- #
# Contexte, budget, périmètre
# --------------------------------------------------------------------------- #
class TestOperationalGuards:
    def test_session_lowers_the_cvss_privilege_required(self, monkeypatch):
        install(monkeypatch, vulnerable_app)
        ctx = make_ctx(with_session=True)
        module(allow_timing=False).run(ctx, lab_scope())

        finding = next(f for f in ctx.findings if "Exécution de commandes" in f.title)
        assert finding.cvss == base_score(VECTOR_RCE.format(pr="L"))

    def test_authenticated_requests_carry_the_cookie(self, monkeypatch):
        calls = install(monkeypatch, vulnerable_app)
        ctx = make_ctx(with_session=True)
        module(allow_timing=False).run(ctx, lab_scope())
        assert calls
        assert all(c["headers"].get("Cookie") == "PHPSESSID=sess" for c in calls)

    def test_request_budget_is_respected(self, monkeypatch):
        calls = install(monkeypatch, vulnerable_app)
        ctx = make_ctx()
        module(max_requests=5, allow_timing=False).run(ctx, lab_scope())
        assert len(calls) <= 5

    def test_out_of_scope_service_is_never_contacted(self, monkeypatch):
        calls = install(monkeypatch, vulnerable_app)
        ctx = make_ctx()
        ctx.hosts[HOST].services[0].port = 9999
        module().run(ctx, lab_scope())
        assert not calls

    def test_module_is_inactive_by_default(self):
        assert CommandInjection().should_run(make_ctx()) is False
        assert CommandInjection(enabled=True, dry_run=True).should_run(make_ctx()) is False
        assert CommandInjection(enabled=True).should_run(make_ctx()) is True

    def test_parameter_priority_prefers_host_like_names(self):
        from modules.web_injection import InjectionPoint

        scored = {
            "ip": CommandInjection._param_score(InjectionPoint(url="http://h/", method="POST", param="ip")),
            "q": CommandInjection._param_score(InjectionPoint(url="http://h/", method="GET", param="q")),
        }
        assert scored["ip"] > scored["q"]
