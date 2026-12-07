"""Tests de la sonde SMB protocolaire et de la sélection de ports (hors réseau).

Ce que l'on vérifie :

1. une réponse SMB1/SMB2 est reconnue, une réponse HTTP ne l'est pas ;
2. la trame envoyée est une vraie négociation SMB1 (en-tête NetBIOS + ``\\xffSMB``) ;
3. un service SMB déjà identifié est utilisé tel quel, sans sonde supplémentaire ;
4. un port non identifié n'est sondé que dans la limite prévue et le service est
   corrigé dans le contexte (nom + bannière) quand la négociation aboutit ;
5. le port hors périmètre n'est jamais contacté.
"""

from __future__ import annotations

import ipaddress
import socket
import threading

from core.context import Context, Service
from core.scope import Scope
from modules import enum_smb
from modules.enum_smb import SMB1_NEGOTIATE, SmbEnum, smb_negotiate

HOST = "127.0.0.1"

SMB1_REPLY = (
    b"\x00\x00\x00\x23\xffSMB\x72\x00\x00\x00\x00\x18\x53\xc8"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00"
)
SMB2_REPLY = b"\x00\x00\x00\x40\xfeSMB\x40\x00" + b"\x00" * 56
HTTP_REPLY = b"HTTP/1.0 400 Bad Request\r\n\r\n"


class _Server:
    """Serveur TCP éphémère qui répond un octet-flux fixe."""

    def __init__(self, reply: bytes) -> None:
        self.reply = reply
        self.received = b""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((HOST, 0))
        self._sock.listen(1)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        try:
            conn, _ = self._sock.accept()
        except OSError:  # pragma: no cover - fermeture avant connexion
            return
        with conn:
            self.received = conn.recv(1024)
            conn.sendall(self.reply)

    def close(self) -> None:
        self._sock.close()


def scope() -> Scope:
    # 4139 est inclus : sans lui, le scope gate refuse la sonde et le test
    # mesurerait le périmètre au lieu du comportement SMB.
    return Scope(
        networks=[ipaddress.ip_network("127.0.0.1/32")],
        allowed_ports={445, 4445, 4139},
    )


def ctx_with(*services: Service) -> Context:
    ctx = Context()
    host = ctx.add_host(HOST)
    host.services.extend(services)
    return ctx


class TestNegotiate:
    def test_smb1_is_recognised(self):
        server = _Server(SMB1_REPLY)
        try:
            assert smb_negotiate(HOST, server.port, timeout=3) == "SMB1"
        finally:
            server.close()

    def test_smb2_is_recognised(self):
        server = _Server(SMB2_REPLY)
        try:
            assert smb_negotiate(HOST, server.port, timeout=3) == "SMB2"
        finally:
            server.close()

    def test_http_is_not_smb(self):
        server = _Server(HTTP_REPLY)
        try:
            assert smb_negotiate(HOST, server.port, timeout=3) is None
        finally:
            server.close()

    def test_closed_port_is_not_smb(self):
        probe = socket.socket()
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
        probe.close()
        assert smb_negotiate(HOST, port, timeout=1) is None

    def test_frame_is_a_real_smb1_negotiate(self):
        server = _Server(SMB1_REPLY)
        try:
            smb_negotiate(HOST, server.port, timeout=3)
        finally:
            server.close()
        sent = server.received
        assert sent[0:1] == b"\x00", "en-tête de session NetBIOS attendu"
        assert int.from_bytes(sent[1:4], "big") == len(SMB1_NEGOTIATE) - 4
        assert sent[4:8] == b"\xffSMB"
        assert sent[8:9] == b"\x72", "SMB_COM_NEGOTIATE attendu"
        assert b"NT LM 0.12" in sent


class TestPortSelection:
    def test_known_smb_port_needs_no_probe(self, monkeypatch):
        def boom(*args, **kwargs):  # pragma: no cover - ne doit pas être appelé
            raise AssertionError("aucune sonde attendue sur un port SMB connu")

        monkeypatch.setattr(enum_smb, "smb_negotiate", boom)
        ctx = ctx_with(Service(host=HOST, port=445, name="microsoft-ds"))
        assert SmbEnum(stealth=enum_smb.get_profile("normal"))._smb_ports(ctx, scope(), HOST) == [445]

    def test_unidentified_port_is_probed_and_relabelled(self, monkeypatch):
        monkeypatch.setattr(enum_smb, "smb_negotiate", lambda host, port, timeout=3: "SMB1")
        ctx = ctx_with(Service(host=HOST, port=4445, name="upnotifyp?"))
        ports = SmbEnum(stealth=enum_smb.get_profile("normal"))._smb_ports(ctx, scope(), HOST)
        assert ports == [4445]
        service = ctx.hosts[HOST].services[0]
        assert "SMB" in service.banner
        assert any("port non standard" in f.title for f in ctx.findings)

    def test_table_guess_is_treated_as_unidentified(self, monkeypatch):
        """Cas réel du lab : nmap annonce « upnotifyp » sans avoir sondé le port.

        Le nom vient de sa table de ports, pas d'une réponse du service. Le
        traiter comme une identification rendait le module SMB muet alors que
        c'était bien Samba sur le port publié.
        """
        monkeypatch.setattr(enum_smb, "smb_negotiate", lambda host, port, timeout=3: "SMB1")
        ctx = ctx_with(Service(host=HOST, port=4445, name="upnotifyp", method="table"))
        ports = SmbEnum(stealth=enum_smb.get_profile("normal"))._smb_ports(ctx, scope(), HOST)
        assert ports == [4445]
        assert ctx.hosts[HOST].services[0].name == "microsoft-ds"

    def test_probed_service_is_trusted(self, monkeypatch):
        """Un service réellement sondé par nmap ne doit pas être requalifié."""
        probed: list[int] = []
        monkeypatch.setattr(
            enum_smb, "smb_negotiate",
            lambda host, port, timeout=3: (probed.append(port), "SMB1")[1],
        )
        ctx = ctx_with(Service(host=HOST, port=8022, name="http", method="probed"))
        assert SmbEnum(stealth=enum_smb.get_profile("normal"))._smb_ports(ctx, scope(), HOST) == []
        assert probed == []

    def test_smb1_acceptance_is_reported_once_per_host(self, monkeypatch):
        """Deux ports SMB1 sur le même hôte ne doivent pas doubler le constat."""
        monkeypatch.setattr(enum_smb, "smb_negotiate", lambda host, port, timeout=3: "SMB1")
        ctx = ctx_with(
            Service(host=HOST, port=4445, name="upnotifyp", method="table"),
            Service(host=HOST, port=4139, name="thrtx", method="table"),
        )
        enum = SmbEnum(stealth=enum_smb.get_profile("normal"))
        ports = enum._smb_ports(ctx, scope(), HOST)
        assert sorted(ports) == [4139, 4445]
        smb1 = [f for f in ctx.findings if f.dedup_key == "smb1-accepted"]
        assert len(smb1) == 2, "un constat par port découvert"
        # La fusion par cause racine doit ensuite n'en laisser qu'un.
        from core.dedup import dedupe

        dedupe(ctx)
        assert len([f for f in ctx.findings if f.dedup_key == "smb1-accepted"]) == 1

    def test_smb2_only_server_does_not_raise_smb1_finding(self, monkeypatch):
        monkeypatch.setattr(enum_smb, "smb_negotiate", lambda host, port, timeout=3: "SMB2")
        ctx = ctx_with(Service(host=HOST, port=4445, name="upnotifyp", method="table"))
        SmbEnum(stealth=enum_smb.get_profile("normal"))._smb_ports(ctx, scope(), HOST)
        assert not [f for f in ctx.findings if f.dedup_key == "smb1-accepted"]

    def test_negative_probe_leaves_context_untouched(self, monkeypatch):
        monkeypatch.setattr(enum_smb, "smb_negotiate", lambda host, port, timeout=3: None)
        ctx = ctx_with(Service(host=HOST, port=4445, name="upnotifyp?"))
        assert SmbEnum(stealth=enum_smb.get_profile("normal"))._smb_ports(ctx, scope(), HOST) == []
        assert not ctx.findings

    def test_out_of_scope_port_is_not_probed(self, monkeypatch):
        calls: list[int] = []

        def spy(host, port, timeout=3):
            calls.append(port)
            return "SMB1"

        monkeypatch.setattr(enum_smb, "smb_negotiate", spy)
        ctx = ctx_with(Service(host=HOST, port=9999, name="unknown"))
        assert SmbEnum(stealth=enum_smb.get_profile("normal"))._smb_ports(ctx, scope(), HOST) == []
        assert calls == []

    def test_probe_count_is_bounded(self, monkeypatch):
        monkeypatch.setattr(enum_smb, "smb_negotiate", lambda host, port, timeout=3: None)
        ctx = ctx_with(*[
            Service(host=HOST, port=4000 + i, name="unknown")
            for i in range(enum_smb.MAX_UNKNOWN_PROBES + 4)
        ])
        wide = Scope(networks=[ipaddress.ip_network("127.0.0.1/32")],
                     allowed_ports=set(range(4000, 4020)))
        # Espion : on compte les appels réellement effectués.
        probed: list[int] = []
        monkeypatch.setattr(
            enum_smb, "smb_negotiate",
            lambda host, port, timeout=3: (probed.append(port), None)[1],
        )
        SmbEnum(stealth=enum_smb.get_profile("normal"))._smb_ports(ctx, wide, HOST)
        assert len(probed) == enum_smb.MAX_UNKNOWN_PROBES
