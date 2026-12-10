"""Tests comportementaux de l'énumération HTTP (`modules/enum_http.py`).

Trois défauts réels sont verrouillés ici :

1. les noms d'en-têtes étaient comparés à la casse près : un serveur qui envoie
   ``content-security-policy`` en minuscules passait pour dépourvu de l'en-tête
   et produisait un faux constat « en-têtes manquants » ;
2. ``Strict-Transport-Security`` était réclamé sur du HTTP en clair, alors que
   HSTS n'a de sens qu'en HTTPS (``web_probe`` appliquait déjà la règle) ;
3. un serveur qui refuse ``HEAD`` (405/501) faisait analyser sa page d'erreur,
   donc juger des en-têtes que l'application n'a jamais envoyés.
"""

from __future__ import annotations

import pytest

from core.context import Context
from core.ratelimit import RateLimiter
from core.scope import Scope
from core.stealth import get_profile
from modules.enum_http import HEAD_REFUSED, HttpEnum

HTTPS_BASE = "https://10.0.0.5:443/"
HTTP_BASE = "http://10.0.0.5:80/"

#: Les quatre en-têtes attendus, tous en minuscules comme certains serveurs.
GOOD_HEADERS = {
    "server": "nginx",
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=31536000",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
}


class _Unreachable:
    """Marqueur : la requête échoue au niveau transport (pas de réponse)."""


UNREACHABLE = _Unreachable()


class _FakeHttp(HttpEnum):
    """``HttpEnum`` dont le réseau est remplacé par une table de réponses.

    La clé ``(url, head)`` permet de simuler un serveur qui répond
    différemment à ``HEAD`` et à ``GET`` — exactement le cas à couvrir.
    """

    def __init__(self, responses: dict[object, tuple], **kwargs) -> None:
        super().__init__(stealth=get_profile("normal"), rate=RateLimiter(0), **kwargs)
        self.responses = responses
        self.calls: list[tuple[str, bool]] = []

    def _get(self, url: str, head: bool = False, scope: Scope | None = None):
        self.calls.append((url, head))
        answer = self.responses.get((url, head)) or self.responses.get(url)
        if answer is None:
            return 404, {}, ""
        if answer is UNREACHABLE:
            return None, None, ""
        return answer


def _titles(ctx: Context) -> list[str]:
    return [finding.title for finding in ctx.findings]


class TestSecurityHeaders:
    def test_headers_are_matched_case_insensitively(self):
        module = _FakeHttp({HTTPS_BASE: (200, GOOD_HEADERS, "")})
        ctx = Context()

        module._fingerprint(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        assert not any("manquants" in title for title in _titles(ctx))
        assert any("Fingerprint" in title for title in _titles(ctx))

    def test_capitalised_headers_still_work(self):
        headers = {
            "Server": "nginx",
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
        }
        module = _FakeHttp({HTTPS_BASE: (200, headers, "")})
        ctx = Context()

        module._fingerprint(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        assert not any("manquants" in title for title in _titles(ctx))

    def test_missing_headers_are_reported_without_hsts_on_plain_http(self):
        # HTTP en clair : HSTS absent est normal, les trois autres manquent.
        headers = {"server": "nginx"}
        module = _FakeHttp({HTTP_BASE: (200, headers, "")})
        ctx = Context()

        module._fingerprint(ctx, "10.0.0.5", HTTP_BASE, Scope())

        finding = next(f for f in ctx.findings if "manquants" in f.title)
        assert "Strict-Transport-Security" not in finding.detail
        assert "Content-Security-Policy" in finding.detail

    def test_hsts_is_expected_on_https(self):
        headers = {k: v for k, v in GOOD_HEADERS.items() if k != "strict-transport-security"}
        module = _FakeHttp({HTTPS_BASE: (200, headers, "")})
        ctx = Context()

        module._fingerprint(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        finding = next(f for f in ctx.findings if "manquants" in f.title)
        assert "Strict-Transport-Security" in finding.detail

    def test_no_finding_when_everything_is_present(self):
        module = _FakeHttp({HTTPS_BASE: (200, GOOD_HEADERS, "")})
        ctx = Context()

        module._fingerprint(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        assert "manquants" not in " ".join(_titles(ctx))


class TestHeadRefused:
    def test_head_refusal_falls_back_to_get(self):
        responses = {
            (HTTPS_BASE, True): (405, {"allow": "GET"}, ""),
            (HTTPS_BASE, False): (200, GOOD_HEADERS, ""),
        }
        module = _FakeHttp(responses)
        ctx = Context()

        module._fingerprint(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        # Les en-têtes viennent bien du GET, pas de la page d'erreur 405.
        assert module.calls == [(HTTPS_BASE, True), (HTTPS_BASE, False)]
        assert not any("manquants" in title for title in _titles(ctx))
        assert any("refuse HEAD" in entry["message"] for entry in ctx.timeline)

    def test_head_refusal_uses_real_headers_not_error_page(self):
        # La page 405 ne porte aucun en-tête de sécurité : elle ne doit pas
        # servir de base au constat, sinon on invente un défaut.
        responses = {
            (HTTPS_BASE, True): (501, {}, ""),
            (HTTPS_BASE, False): (200, GOOD_HEADERS, ""),
        }
        module = _FakeHttp(responses)
        ctx = Context()

        module._fingerprint(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        assert not any("manquants" in title for title in _titles(ctx))

    def test_head_refused_codes(self):
        assert 405 in HEAD_REFUSED
        assert 501 in HEAD_REFUSED

    def test_unreachable_target_is_logged_not_flagged(self):
        module = _FakeHttp({HTTPS_BASE: UNREACHABLE})
        ctx = Context()

        module._fingerprint(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        assert ctx.findings == []
        assert any("injoignable" in entry["message"] for entry in ctx.timeline)


class TestSensitivePaths:
    def test_protected_path_is_information_not_exposure(self):
        module = _FakeHttp({HTTPS_BASE + "robots.txt": (401, {}, "")})
        ctx = Context()

        module._check_paths(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        finding = next(f for f in ctx.findings if "robots.txt" in f.title)
        assert "protégé" in finding.title
        assert finding.severity == "info"
        assert "Exposition" not in finding.title

    def test_confirmed_exposure_requires_the_signature(self):
        module = _FakeHttp({HTTPS_BASE + ".git/HEAD": (200, {}, "ref: refs/heads/main\n")})
        ctx = Context()

        module._check_paths(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        finding = next(f for f in ctx.findings if ".git/HEAD" in f.title)
        assert finding.title.startswith("Exposition confirmée")
        assert finding.severity == "high"
        assert finding.confidence == "firm"

    def test_200_without_signature_stays_tentative(self):
        module = _FakeHttp({HTTPS_BASE + ".env": (200, {}, "<!doctype html><html>accueil</html>")})
        ctx = Context()

        module._check_paths(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        finding = next(f for f in ctx.findings if ".env" in f.title)
        assert "non concluant" in finding.title
        assert finding.severity == "info"
        assert finding.confidence == "tentative"

    def test_public_metadata_is_not_a_vulnerability(self):
        module = _FakeHttp({HTTPS_BASE + "robots.txt": (200, {}, "User-agent: *\nDisallow: /admin\n")})
        ctx = Context()

        module._check_paths(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        finding = next(f for f in ctx.findings if "robots.txt" in f.title)
        assert "ne constitue pas une vulnérabilité" in finding.detail
        assert finding.severity == "info"

    def test_missing_path_is_silent(self):
        module = _FakeHttp({})
        ctx = Context()

        module._check_paths(ctx, "10.0.0.5", HTTPS_BASE, Scope())

        assert ctx.findings == []


class TestScopeIsMandatory:
    def test_get_refuses_to_run_without_scope(self):
        with pytest.raises(ValueError, match="périmètre"):
            HttpEnum()._get(HTTPS_BASE)
