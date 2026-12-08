"""Tests : le matching CVE interrompu doit être **déclaré**, pas tu.

Le module interroge le NVD pour confronter les versions détectées aux CVE
connues. Trois situations l'empêchent d'aboutir — clé refusée, NVD injoignable,
coupe-circuit — et aucune ne démontre que la cible est saine. Sans déclaration,
une absence de CVE dans le rapport se lirait comme « rien à signaler », c'est-à-
dire exactement le faux négatif qu'un outil de pentest doit éviter.

Les tests fixent aussi la frontière inverse : un 404 est une **réponse** (aucune
CVE pour ce produit), pas un angle mort, et ne doit donc rien déclarer.
"""

from __future__ import annotations

import ipaddress
import json
import urllib.error

from core.config import Settings
from core.context import Context, Service
from core.scope import Scope
from modules import cve_lookup
from modules.cve_lookup import CveLookup

HOST = "10.10.10.10"


def _scope() -> Scope:
    return Scope(networks=[ipaddress.ip_network("10.10.10.0/24")])


def _settings() -> Settings:
    # Aucun nouvel essai et aucun délai : les tests ne doivent pas attendre.
    return Settings(http_retries=0)


def _ctx(*services: tuple[str, str]) -> Context:
    context = Context()
    host = context.add_host(HOST)
    for index, (product, version) in enumerate(services):
        host.services.append(
            Service(host=HOST, port=8000 + index, name="http",
                    product=product, version=version)
        )
    return context


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self, size: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


def test_refused_api_key_is_declared(monkeypatch):
    """403 = clé absente ou invalide : aucune version ne sera confrontée aux CVE."""
    def refuse(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", None, None)

    monkeypatch.setattr(cve_lookup.urllib.request, "urlopen", refuse)

    context = _ctx(("Apache httpd", "2.4.49"))
    CveLookup(settings=_settings(), delay=0.0).run(context, _scope())

    assert len(context.limitations) == 1
    assert "403" in context.limitations[0]
    assert "n'ont donc pas été confrontées aux CVE" in context.limitations[0]


def test_unreachable_nvd_opens_the_breaker_and_declares_it(monkeypatch):
    """Deux échecs consécutifs : on arrête et on dit ce qui n'a pas été vérifié."""
    def unreachable(req, timeout=None):
        raise urllib.error.URLError("réseau indisponible")

    monkeypatch.setattr(cve_lookup.urllib.request, "urlopen", unreachable)

    context = _ctx(("Apache httpd", "2.4.49"), ("OpenSSH", "7.2p2"))
    CveLookup(settings=_settings(), delay=0.0).run(context, _scope())

    assert len(context.limitations) == 1
    assert "échecs NVD consécutifs" in context.limitations[0]
    assert "absence de CVE ici ne vaut pas absence de faille connue" in context.limitations[0]
    assert not context.findings, "un échec réseau ne produit aucun constat"


def test_breaker_counts_the_services_left_unchecked(monkeypatch):
    """Le journal doit chiffrer ce qui reste non vérifié, pas seulement s'arrêter."""
    def unreachable(req, timeout=None):
        raise urllib.error.URLError("réseau indisponible")

    monkeypatch.setattr(cve_lookup.urllib.request, "urlopen", unreachable)

    context = _ctx(
        ("Apache httpd", "2.4.49"),
        ("OpenSSH", "7.2p2"),
        ("nginx", "1.18.0"),
    )
    CveLookup(settings=_settings(), delay=0.0).run(context, _scope())

    assert any("restent" in entry["message"] and "disjoncteur ouvert" in entry["message"]
               for entry in context.timeline), context.timeline


def test_no_cve_found_is_an_answer_not_a_limitation(monkeypatch):
    """404 : le NVD a répondu « aucune CVE ». Rien n'est cassé, rien à déclarer."""
    def not_found(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", None, None)

    monkeypatch.setattr(cve_lookup.urllib.request, "urlopen", not_found)

    context = _ctx(("Apache httpd", "2.4.49"))
    CveLookup(settings=_settings(), delay=0.0).run(context, _scope())

    assert context.limitations == []


def test_successful_lookup_declares_nothing(monkeypatch):
    """Le chemin nominal ne doit pas bruiter le rapport."""
    payload = {"vulnerabilities": []}
    monkeypatch.setattr(
        cve_lookup.urllib.request, "urlopen",
        lambda req, timeout=None: _FakeResponse(payload),
    )

    context = _ctx(("Apache httpd", "2.4.49"))
    CveLookup(settings=_settings(), delay=0.0).run(context, _scope())

    assert context.limitations == []
    assert context.findings == []


def test_a_recovered_failure_does_not_disable_the_module(monkeypatch):
    """Un aller-retour réussi remet le compteur à zéro : pas de fausse alerte."""
    state = {"calls": 0, "failures": 0}

    def flaky(req, timeout=None):
        state["calls"] += 1
        # Le premier service échoue, le second réussit.
        if state["failures"] == 0:
            state["failures"] = 1
            raise urllib.error.URLError("hoquet réseau")
        return _FakeResponse({"vulnerabilities": []})

    monkeypatch.setattr(cve_lookup.urllib.request, "urlopen", flaky)

    context = _ctx(("Apache httpd", "2.4.49"), ("OpenSSH", "7.2p2"))
    CveLookup(settings=_settings(), delay=0.0).run(context, _scope())

    assert state["calls"] == 2, "le second service doit bien être interrogé"
    assert context.limitations == []
