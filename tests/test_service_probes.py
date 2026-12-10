"""Tests des probes de service non-HTTP : FTP anonyme et Telnet.

Ces deux probes comblent un trou réel : les hypothèses ``ftp-anonymous`` et
``telnet-cleartext`` existaient dans la base de connaissances, mais aucune probe
ne pouvait les trancher — la boucle adaptative les classait donc « non
vérifiables ». Elles restent en lecture seule : le seul compte essayé est
``anonymous`` (convention FTP), et Telnet est uniquement écouté, jamais piloté.

Aucun test ne touche au réseau : le client FTP et la socket sont remplacés.
"""

from __future__ import annotations

import ipaddress
from ftplib import error_perm, error_temp

import pytest

from core.adaptive import PROBE_FOR_HYPOTHESIS, _probe_target
from core.context import Context, Service
from core.investigation import (
    Confidence,
    Hypothesis,
    ProbeOutcome,
)
from core.reasoning import reason
from core.scope import Scope, ScopeViolation
from modules import verification_probes as vp
from modules.verification_probes import (
    ANONYMOUS_FTP_EMAIL,
    AnonymousFtpProbe,
    TelnetExposureProbe,
    default_verification_probes,
)

HOST = "10.0.0.5"


def _scope(host: str = HOST) -> Scope:
    return Scope(networks=[ipaddress.ip_network(f"{host}/32")])


def _ctx(*services: Service) -> Context:
    ctx = Context()
    for service in services:
        ctx.add_host(service.host).services.append(service)
    return ctx


def _ftp(port: int = 21, name: str = "ftp") -> Service:
    return Service(host=HOST, port=port, name=name, method="probed")


def _hyp(title: str, service: str = "") -> Hypothesis:
    return Hypothesis(target=HOST, vuln_type="web-probe", title=title, service=service)


# --------------------------------------------------------------------------- #
# FTP
# --------------------------------------------------------------------------- #
class _FakeFtp:
    """Client FTP scriptable : ``login`` réussit, refuse, ou casse.

    Il imite ``ftplib.FTP_TLS`` de façon minimale : ``FEAT`` décide du support de
    ``AUTH TLS``, et ``auth()`` peut échouer indépendamment du login.
    """

    welcome = "220 (vsFTPd 3.0.5)"
    reply = "230 Anonymous access granted."
    features = "211-Features:\n SIZE\n211 End"
    login_error: Exception | None = None
    connect_error: Exception | None = None
    auth_error: Exception | None = None
    instances: list[_FakeFtp] = []

    def __init__(self, context=None) -> None:
        self.context = context
        self.credentials: tuple[str, str] | None = None
        self.quit_called = False
        self.connect_args: tuple | None = None
        self.authed = False
        self.user = ""
        _FakeFtp.instances.append(self)

    def connect(self, host, port, timeout=None):
        if self.connect_error:
            raise self.connect_error
        self.connect_args = (host, port, timeout)

    def getwelcome(self):
        return self.welcome

    def sendcmd(self, command):
        verb, _, argument = command.partition(" ")
        if verb.upper() == "FEAT":
            if self.features is None:
                raise error_perm("500 Unknown command")
            return self.features
        if verb.upper() == "USER":
            self.user = argument
            return "331 Password required"
        if verb.upper() == "PASS":
            self.credentials = (self.user, argument)
            if self.login_error:
                raise self.login_error
            return self.reply
        raise error_perm("500 Unknown command")

    def auth(self):
        if self.auth_error:
            raise self.auth_error
        self.authed = True
        return "234 AUTH TLS successful."

    def quit(self):
        self.quit_called = True
        return "221 Goodbye."


@pytest.fixture
def fake_ftp(monkeypatch):
    _FakeFtp.instances.clear()
    _FakeFtp.login_error = None
    _FakeFtp.connect_error = None
    _FakeFtp.auth_error = None
    _FakeFtp.features = "211-Features:\n SIZE\n211 End"
    monkeypatch.setattr(vp.ftplib, "FTP_TLS", _FakeFtp)
    return _FakeFtp


class TestAnonymousFtp:
    def test_anonymous_login_is_confirmed(self, fake_ftp):
        result = AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        assert result.outcome is ProbeOutcome.SUPPORTS
        assert result.new_confidence is Confidence.CONFIRMED
        assert "login anonyme accepté" in result.evidence
        assert f"{HOST}:21/tcp" in result.evidence

    def test_only_the_conventional_anonymous_account_is_tried(self, fake_ftp):
        AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        client = fake_ftp.instances[-1]
        assert client.credentials == ("anonymous", ANONYMOUS_FTP_EMAIL)
        assert client.quit_called is True

    def test_refusal_refutes_the_hypothesis(self, fake_ftp):
        fake_ftp.login_error = error_perm("530 Login incorrect.")

        result = AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        assert result.outcome is ProbeOutcome.REFUTES
        assert "530" in result.evidence
        assert fake_ftp.instances[-1].quit_called is True

    def test_transient_error_is_not_a_conclusion(self, fake_ftp):
        fake_ftp.login_error = error_temp("421 Too many connections.")

        result = AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        assert result.outcome is ProbeOutcome.INCONCLUSIVE
        assert "421" not in result.evidence  # aucune conclusion tirée du code d'erreur

    def test_unreachable_service_is_blocked(self, fake_ftp):
        fake_ftp.connect_error = ConnectionRefusedError()

        result = AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        assert result.outcome is ProbeOutcome.BLOCKED
        assert "ConnectionRefusedError" in result.note

    def test_no_ftp_service_means_no_precondition(self, fake_ftp):
        probe = AnonymousFtpProbe()
        assert probe.preconditions_met(_hyp("FTP anonyme accessible"), _ctx()) is False
        assert probe.preconditions_met(_hyp("FTP anonyme accessible"), _ctx(_ftp())) is True

    def test_other_service_key_does_not_fall_back(self, fake_ftp):
        probe = AnonymousFtpProbe()
        hypothesis = _hyp("FTP anonyme accessible", service=f"{HOST}:2121/tcp")

        assert probe.preconditions_met(hypothesis, _ctx(_ftp())) is False

    def test_exact_service_key_is_used(self, fake_ftp):
        probe = AnonymousFtpProbe()
        hypothesis = _hyp("FTP anonyme accessible", service=f"{HOST}:2121/tcp")
        ctx = _ctx(_ftp(), _ftp(port=2121))

        result = probe.run(hypothesis, ctx, _scope())

        assert result.outcome is ProbeOutcome.SUPPORTS
        assert f"{HOST}:2121/tcp" in result.evidence

    def test_out_of_scope_is_refused(self, fake_ftp):
        other = Scope(networks=[ipaddress.ip_network("192.0.2.0/24")])

        with pytest.raises(ScopeViolation):
            AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), other)


class TestAnonymousFtpOverTls:
    """Un refus de politique de transport n'est pas un refus d'anonymat."""

    def test_plain_server_is_not_upgraded(self, fake_ftp):
        AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        assert fake_ftp.instances[-1].authed is False

    def test_unsupported_feat_does_not_break_the_probe(self, fake_ftp):
        fake_ftp.features = None

        result = AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        assert result.outcome is ProbeOutcome.SUPPORTS
        assert "en clair" in result.evidence

    def test_auth_tls_is_negotiated_before_login(self, fake_ftp):
        fake_ftp.features = "211-Features:\n AUTH TLS\n PBSZ\n PROT\n211 End"

        result = AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        client = fake_ftp.instances[-1]
        assert client.authed is True
        assert result.outcome is ProbeOutcome.SUPPORTS
        assert "en TLS (AUTH TLS)" in result.evidence

    def test_tls_upgrade_failure_is_inconclusive(self, fake_ftp):
        fake_ftp.features = "211-Features:\n AUTH TLS\n211 End"
        fake_ftp.auth_error = error_perm("550 TLS unavailable")

        result = AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        assert result.outcome is ProbeOutcome.INCONCLUSIVE
        assert "n'a pas pu être évalué" in result.note

    def test_tls_policy_refusal_in_cleartext_is_not_a_refutation(self, fake_ftp):
        # Cas réel : vsftpd avec force_local_logins_ssl=YES répond 530 en clair.
        fake_ftp.login_error = error_perm("530 Non-anonymous sessions must use encryption.")

        result = AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        assert result.outcome is ProbeOutcome.INCONCLUSIVE
        assert "canal chiffré" in result.note

    def test_ordinary_refusal_still_refutes(self, fake_ftp):
        fake_ftp.login_error = error_perm("530 Permission denied.")

        result = AnonymousFtpProbe().run(_hyp("FTP anonyme accessible"), _ctx(_ftp()), _scope())

        assert result.outcome is ProbeOutcome.REFUTES


# --------------------------------------------------------------------------- #
# Telnet
# --------------------------------------------------------------------------- #
class _FakeSock:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    def settimeout(self, _value):
        return None

    def recv(self, _size: int) -> bytes:
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeSocketModule:
    """Remplace ``modules.verification_probes.socket`` (pas le module global)."""

    def __init__(self, payload) -> None:
        self.payload = payload
        self.calls: list[tuple] = []

    def create_connection(self, address, timeout=None):
        self.calls.append((address, timeout))
        if isinstance(self.payload, Exception):
            raise self.payload
        return _FakeSock(self.payload)


def _telnet(payload, monkeypatch) -> _FakeSocketModule:
    stub = _FakeSocketModule(payload)
    monkeypatch.setattr(vp, "socket", stub)
    return stub


class TestTelnetExposure:
    def test_iac_negotiation_confirms_telnet(self, monkeypatch):
        stub = _telnet(b"\xff\xfd\x18\xff\xfb\x1f", monkeypatch)

        result = TelnetExposureProbe().run(_hyp("Telnet exposé (protocole en clair)"), _ctx(
            Service(host=HOST, port=23, name="telnet", method="probed")), _scope())

        assert result.outcome is ProbeOutcome.SUPPORTS
        assert result.new_confidence is Confidence.CONFIRMED
        assert f"{HOST}:23/tcp" in result.evidence
        assert stub.calls == [((HOST, 23), 8.0)]

    def test_login_prompt_confirms_telnet(self, monkeypatch):
        _telnet(b"Ubuntu 22.04 LTS\r\nlogin: ", monkeypatch)

        result = TelnetExposureProbe().run(
            _hyp("Telnet exposé (protocole en clair)"), _ctx(_ftp(port=23, name="telnet")), _scope()
        )

        assert result.outcome is ProbeOutcome.SUPPORTS
        assert "login:" in result.evidence

    def test_ssh_banner_refutes_the_hypothesis(self, monkeypatch):
        _telnet(b"SSH-2.0-OpenSSH_9.6\r\n", monkeypatch)

        result = TelnetExposureProbe().run(
            _hyp("Telnet exposé (protocole en clair)"), _ctx(_ftp(port=23, name="telnet")), _scope()
        )

        assert result.outcome is ProbeOutcome.REFUTES
        assert "SSH" in result.note

    def test_silent_service_is_inconclusive(self, monkeypatch):
        _telnet(b"", monkeypatch)

        result = TelnetExposureProbe().run(
            _hyp("Telnet exposé (protocole en clair)"), _ctx(_ftp(port=23, name="telnet")), _scope()
        )

        assert result.outcome is ProbeOutcome.INCONCLUSIVE
        assert "n'annonce rien" in result.note

    def test_unknown_banner_is_inconclusive(self, monkeypatch):
        _telnet(b"HTTP/1.1 400 Bad Request\r\n", monkeypatch)

        result = TelnetExposureProbe().run(
            _hyp("Telnet exposé (protocole en clair)"), _ctx(_ftp(port=23, name="telnet")), _scope()
        )

        assert result.outcome is ProbeOutcome.INCONCLUSIVE

    def test_unreachable_service_is_blocked(self, monkeypatch):
        _telnet(ConnectionRefusedError(), monkeypatch)

        result = TelnetExposureProbe().run(
            _hyp("Telnet exposé (protocole en clair)"), _ctx(_ftp(port=23, name="telnet")), _scope()
        )

        assert result.outcome is ProbeOutcome.BLOCKED


# --------------------------------------------------------------------------- #
# Câblage : les deux hypothèses sont désormais réellement vérifiables
# --------------------------------------------------------------------------- #
class TestWiring:
    def test_both_hypotheses_are_bound_to_a_real_probe(self):
        assert PROBE_FOR_HYPOTHESIS["ftp-anonymous"] == "verify-anonymous-ftp"
        assert PROBE_FOR_HYPOTHESIS["telnet-cleartext"] == "verify-telnet-cleartext"

    def test_registry_contains_the_new_probes(self):
        names = {probe.name for probe in default_verification_probes()}
        assert {"verify-anonymous-ftp", "verify-telnet-cleartext"} <= names

    @pytest.mark.parametrize(("title", "probe_class"), [
        ("FTP anonyme accessible", AnonymousFtpProbe),
        ("Telnet exposé (protocole en clair)", TelnetExposureProbe),
    ])
    def test_probe_accepts_the_adaptive_view_of_the_hypothesis(self, title, probe_class):
        # La boucle adaptative présente un `ProbeTarget` (vuln_type="web-probe") :
        # le filtre par mots-clés doit malgré tout retenir ces probes.
        target = Hypothesis(target=HOST, vuln_type="web-probe", title=title)
        assert probe_class().applies_to(target) is True

    def test_keyword_filter_rejects_unrelated_hypotheses(self):
        assert AnonymousFtpProbe().applies_to(
            Hypothesis(target=HOST, vuln_type="web-probe", title="En-têtes manquants")
        ) is False


class TestEndToEndWiring:
    """Du service découvert jusqu'à la probe : la chaîne est réellement fermée.

    Sans ce test, les deux probes pouvaient exister, être mappées et être testées
    individuellement sans jamais pouvoir s'exécuter en mission — parce que le
    raisonneur ne produisait pas l'hypothèse, ou parce que la vue présentée par
    la boucle adaptative ne passait pas le filtre de la probe.
    """

    def test_reasoning_produces_verifiable_ftp_and_telnet_hypotheses(self):
        ctx = _ctx(
            Service(host=HOST, port=21, name="ftp", method="probed"),
            Service(host=HOST, port=23, name="telnet", method="probed"),
        )

        result = reason(ctx, _scope())
        keys = {hyp.template.key for hyp in result.hypotheses}
        assert {"ftp-anonymous", "telnet-cleartext"} <= keys

        probes = {probe.name: probe for probe in default_verification_probes()}
        checkable = 0
        for hyp in result.hypotheses:
            name = PROBE_FOR_HYPOTHESIS.get(hyp.template.key)
            if name is None:
                continue
            probe = probes[name]
            # Exactement la vue que `run_adaptive` construit pour ses probes.
            assert probe.applies_to(_probe_target(hyp)) is True
            assert probe.preconditions_met(_probe_target(hyp), ctx) is True
            checkable += 1

        assert checkable >= 2
