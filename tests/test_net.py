"""Tests du client HTTP durci (core.net).

Aucun test ne touche le réseau : on injecte un faux ``opener``. Ce qui compte
ici, c'est que le refus de périmètre arrive AVANT tout paquet et que les erreurs
transitoires (429/5xx, coupures) soient réessayées de façon bornée.
"""

from __future__ import annotations

import email.message
import io
import ipaddress
import urllib.error

import pytest

from core import net
from core.net import NetworkError, build_url, scoped_request
from core.scope import Scope, ScopeViolation

#: Cible de test sans DNS : une IP privée dans un réseau explicitement autorisé.
HOST = "10.10.10.10"
BASE = f"http://{HOST}:80/"


def lab_scope() -> Scope:
    return Scope(
        networks=[ipaddress.ip_network("10.10.10.0/24")],
        allowed_ports={80, 443},
    )


class FakeResponse:
    """Réponse minimale compatible avec ce que lit ``scoped_request``."""

    def __init__(self, body: bytes = b"ok", status: int = 200,
                 headers: email.message.Message | None = None,
                 url: str = BASE):
        self._body = body
        self.status = status
        self.headers = headers or email.message.Message()
        self._url = url

    def read(self, size: int = -1) -> bytes:
        return self._body[:size] if size is not None and size >= 0 else self._body

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc) -> bool:
        return False


class FakeOpener:
    """Rejoue une séquence de réponses ou d'exceptions."""

    def __init__(self, script: list):
        self.script = list(script)
        self.calls = 0

    def open(self, request, timeout=None):
        self.calls += 1
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def http_error(code: int, *, retry_after: str | None = None, body: bytes = b"") -> urllib.error.HTTPError:
    headers = email.message.Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError(BASE, code, "erreur", headers, io.BytesIO(body))


def _install(monkeypatch, opener: FakeOpener) -> None:
    monkeypatch.setattr(net, "_opener_for", lambda *args, **kwargs: opener)


class TestScopeFirst:
    def test_out_of_scope_url_is_refused_before_any_packet(self, monkeypatch):
        _install(monkeypatch, FakeOpener([]))
        with pytest.raises(ScopeViolation):
            scoped_request(Scope(hosts={"lab.local"}), "http://169.254.169.254/latest/meta-data/")

    def test_allowed_port_is_enforced(self, monkeypatch):
        opener = FakeOpener([])
        _install(monkeypatch, opener)
        scope = lab_scope()
        with pytest.raises(ScopeViolation):
            scoped_request(scope, f"http://{HOST}:8080/admin")
        assert opener.calls == 0


class TestResponses:
    def test_successful_response_is_normalised(self, monkeypatch):
        headers = email.message.Message()
        headers["Content-Type"] = "text/html"
        headers.add_header("Set-Cookie", "a=1")
        headers.add_header("Set-Cookie", "b=2")
        _install(monkeypatch, FakeOpener([FakeResponse(b"<html>ok</html>", headers=headers)]))
        response = scoped_request(lab_scope(), BASE)
        assert response.status == 200
        assert response.text == "<html>ok</html>"
        assert response.header("content-type") == "text/html"
        assert response.header_all("set-cookie") == ["a=1", "b=2"]
        assert response.ok is True

    def test_body_is_truncated_to_max_bytes(self, monkeypatch):
        _install(monkeypatch, FakeOpener([FakeResponse(b"x" * 5000)]))
        response = scoped_request(lab_scope(), BASE, max_bytes=64)
        assert len(response.body) == 64

    def test_client_error_is_a_response_not_an_exception(self, monkeypatch):
        _install(monkeypatch, FakeOpener([http_error(404)]))
        response = scoped_request(lab_scope(), BASE + "absent")
        assert response.status == 404
        assert response.ok is False


class TestRetries:
    def test_server_error_is_retried_then_succeeds(self, monkeypatch):
        opener = FakeOpener([http_error(503), FakeResponse(b"ok")])
        _install(monkeypatch, opener)
        sleeps: list[float] = []
        response = scoped_request(
            lab_scope(), BASE, retries=1, sleep=sleeps.append
        )
        assert response.status == 200
        assert opener.calls == 2
        assert len(sleeps) == 1

    def test_retry_after_is_respected(self, monkeypatch):
        opener = FakeOpener([http_error(503, retry_after="2"), FakeResponse()])
        _install(monkeypatch, opener)
        sleeps: list[float] = []
        scoped_request(lab_scope(), BASE, retries=1, sleep=sleeps.append)
        assert sleeps == [2.0]

    def test_retry_after_is_capped(self, monkeypatch):
        opener = FakeOpener([http_error(503, retry_after="9999"), FakeResponse()])
        _install(monkeypatch, opener)
        sleeps: list[float] = []
        scoped_request(lab_scope(), BASE, retries=1, sleep=sleeps.append)
        assert sleeps == [net.MAX_RETRY_AFTER]

    def test_exhausted_retries_raise_network_error(self, monkeypatch):
        opener = FakeOpener([urllib.error.URLError("boom"), urllib.error.URLError("boom")])
        _install(monkeypatch, opener)
        with pytest.raises(NetworkError) as excinfo:
            scoped_request(
                lab_scope(), BASE, retries=1, sleep=lambda _: None
            )
        assert excinfo.value.retryable is True
        assert opener.calls == 2


def test_build_url_never_doubles_the_scheme():
    assert build_url("lab.local", 443, tls=True) == "https://lab.local:443/"
    assert build_url("lab.local", 80, path="/admin") == "http://lab.local:80/admin"
