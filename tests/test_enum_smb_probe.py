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
import subprocess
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


#: Sortie réelle de ``smbclient -L //127.0.0.1 -p 4445 -N -m NT1`` contre
#: Metasploitable 2 (Samba 3.0.20). Sert de référence aux tests de parsing.
REAL_OUTPUT = """Anonymous login successful

\tSharename       Type      Comment
\t---------       ----      -------
\tprint$          Disk      Printer Drivers
\ttmp             Disk      oh noes!
\topt             Disk
\tIPC$            IPC       IPC Service (34e80a382307 server (Samba 3.0.20-Debian))
\tADMIN$          IPC       IPC Service (34e80a382307 server (Samba 3.0.20-Debian))
Reconnecting with SMB1 for workgroup listing.
Anonymous login successful

\tServer               Comment
\t---------            -------

\tWorkgroup            Master
\t---------            -------
\tWORKGROUP            34E80A382307
"""

DENIED_OUTPUT = """session setup failed: NT_STATUS_LOGON_FAILURE
"""


class TestShareParsing:
    def test_real_output_is_parsed(self):
        facts = SmbEnum.parse_smbclient(REAL_OUTPUT)
        assert facts["anonymous"] is True
        names = [name for name, _, _ in facts["shares"]]
        assert names == ["print$", "tmp", "opt", "IPC$", "ADMIN$"]
        assert facts["server"] == "Samba 3.0.20-Debian"

    def test_share_types_are_preserved(self):
        facts = SmbEnum.parse_smbclient(REAL_OUTPUT)
        kinds = {name: kind for name, kind, _ in facts["shares"]}
        assert kinds["tmp"] == "Disk"
        assert kinds["IPC$"] == "IPC"

    def test_header_lines_are_not_shares(self):
        """« Sharename » et les tirets ne doivent pas devenir des partages."""
        names = [name for name, _, _ in SmbEnum.parse_smbclient(REAL_OUTPUT)["shares"]]
        assert "Sharename" not in names
        assert not any(set(name) == {"-"} for name in names)

    def test_denied_session_is_not_anonymous(self):
        facts = SmbEnum.parse_smbclient(DENIED_OUTPUT)
        assert facts["anonymous"] is False
        assert facts["denied"] is True
        assert facts["shares"] == []

    def test_empty_output_is_harmless(self):
        facts = SmbEnum.parse_smbclient("")
        assert facts == {"anonymous": False, "shares": [], "server": None, "denied": False}


class TestCommandBuild:
    def test_native_command_targets_host_and_port(self):
        cmd = SmbEnum.build_smbclient_command("10.10.10.10", 445, "native")
        assert cmd[0] == "smbclient"
        assert "//10.10.10.10" in cmd
        assert cmd[cmd.index("-p") + 1] == "445"
        assert "-N" in cmd, "session anonyme : aucun identifiant fourni"
        assert "-m" not in cmd, "le protocole ne doit pas être bridé par défaut"

    def test_docker_command_maps_loopback_to_host_gateway(self):
        """127.0.0.1 dans un conteneur désigne le conteneur, pas la cible."""
        for loopback in ("127.0.0.1", "localhost", "::1"):
            cmd = SmbEnum.build_smbclient_command(loopback, 4445, "docker")
            assert "//host.docker.internal" in cmd, cmd
            assert f"//{loopback}" not in cmd
            assert "--entrypoint" in cmd and "smbclient" in cmd

    def test_docker_command_keeps_real_ip(self):
        cmd = SmbEnum.build_smbclient_command("10.10.10.10", 445, "docker")
        assert "//10.10.10.10" in cmd
        assert "host.docker.internal" not in cmd

    def test_legacy_mode_sets_both_min_and_max(self):
        """Face à Samba 3.0, le client doit accepter SMB1 des deux côtés."""
        cmd = SmbEnum.build_smbclient_command("10.10.10.10", 445, "native", legacy=True)
        assert cmd[cmd.index("-m") + 1] == "NT1"
        assert "--option=client min protocol=NT1" in cmd

    def test_availability_detects_docker_fallback(self, monkeypatch):
        monkeypatch.setattr(enum_smb.shutil, "which", lambda name: None)
        assert SmbEnum.smbclient_availability() == "none"
        monkeypatch.setattr(
            enum_smb.shutil, "which",
            lambda name: "/usr/bin/docker" if name == "docker" else None,
        )
        assert SmbEnum.smbclient_availability() == "docker"


class TestShareEnumeration:
    """Comportement de bout en bout, sans réseau : ``subprocess`` est simulé."""

    @staticmethod
    def _recorder(outputs: list[str]):
        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            output = outputs[min(len(calls) - 1, len(outputs) - 1)]
            return subprocess.CompletedProcess(cmd, 0, output, "")

        return fake_run, calls

    def test_null_session_findings_are_published(self, monkeypatch):
        fake_run, calls = self._recorder([REAL_OUTPUT])
        monkeypatch.setattr(enum_smb.subprocess, "run", fake_run)
        monkeypatch.setattr(SmbEnum, "smbclient_availability", staticmethod(lambda: "native"))

        ctx = ctx_with(Service(host=HOST, port=4445, name="upnotifyp", method="table"))
        SmbEnum(stealth=enum_smb.get_profile("normal"))._smbclient_shares(ctx, HOST, 4445)

        titles = [f.title for f in ctx.findings]
        assert any("anonyme" in t for t in titles), titles
        assert any("non standards" in t for t in titles), titles
        assert any("version" in t.lower() for t in titles), titles
        null = next(f for f in ctx.findings if "anonyme" in f.title)
        assert null.severity == "high"
        assert null.confidence == "confirmed"
        assert "print$" in null.evidence and "ADMIN$" in null.evidence
        assert "-p 4445" in null.evidence, "la preuve doit nommer le port interrogé"
        assert len(calls) == 1, "une seule tentative quand le protocole est accepté"

    def test_unusual_shares_exclude_administrative_ones(self, monkeypatch):
        fake_run, _ = self._recorder([REAL_OUTPUT])
        monkeypatch.setattr(enum_smb.subprocess, "run", fake_run)
        monkeypatch.setattr(SmbEnum, "smbclient_availability", staticmethod(lambda: "native"))

        ctx = ctx_with(Service(host=HOST, port=4445))
        SmbEnum(stealth=enum_smb.get_profile("normal"))._smbclient_shares(ctx, HOST, 4445)
        unusual = next(f for f in ctx.findings if "non standards" in f.title)
        assert "tmp" in unusual.detail and "opt" in unusual.detail
        assert "ADMIN$" not in unusual.detail, "ADMIN$ est un partage administratif normal"

    def test_legacy_fallback_is_attempted_on_negotiation_failure(self, monkeypatch):
        failure = "lp_load_ex: Max protocol NT1 is less than min protocol SMB2.\n" \
                  "protocol negotiation failed: NT_STATUS_INVALID_PARAMETER_MIX\n"
        fake_run, calls = self._recorder([failure, REAL_OUTPUT])
        monkeypatch.setattr(enum_smb.subprocess, "run", fake_run)
        monkeypatch.setattr(SmbEnum, "smbclient_availability", staticmethod(lambda: "native"))

        ctx = ctx_with(Service(host=HOST, port=4445))
        SmbEnum(stealth=enum_smb.get_profile("normal"))._smbclient_shares(ctx, HOST, 4445)

        assert len(calls) == 2, "un échec de négociation doit déclencher un repli SMB1"
        assert "-m" not in calls[0], "première tentative en protocole négocié"
        assert calls[1][calls[1].index("-m") + 1] == "NT1"
        null = next(f for f in ctx.findings if "anonyme" in f.title)
        assert "SMB1" in null.evidence, "la preuve doit dire quel dialecte a servi"

    def test_auth_failure_is_not_retried_in_smb1(self, monkeypatch):
        """Un refus d'authentification n'est pas un échec de protocole."""
        fake_run, calls = self._recorder([DENIED_OUTPUT])
        monkeypatch.setattr(enum_smb.subprocess, "run", fake_run)
        monkeypatch.setattr(SmbEnum, "smbclient_availability", staticmethod(lambda: "native"))

        ctx = ctx_with(Service(host=HOST, port=4445))
        SmbEnum(stealth=enum_smb.get_profile("normal"))._smbclient_shares(ctx, HOST, 4445)

        assert len(calls) == 1
        assert not ctx.findings, "un refus n'est pas une vulnérabilité"

    def test_each_smb_port_is_enumerated_then_merged(self, monkeypatch):
        """Un serveur peut refuser l'anonyme sur un port et l'accepter sur l'autre.

        Se limiter au premier port découvert rendait le constat dépendant de
        l'ordre de la recon. Les deux ports sont ici interrogés, et la fusion par
        cause racine laisse **un** constat dont la preuve couvre les deux ports.
        """
        fake_run, calls = self._recorder([REAL_OUTPUT, REAL_OUTPUT])
        monkeypatch.setattr(enum_smb.subprocess, "run", fake_run)
        monkeypatch.setattr(SmbEnum, "smbclient_availability", staticmethod(lambda: "native"))

        ctx = ctx_with(
            Service(host=HOST, port=4139, name="thrtx", method="table"),
            Service(host=HOST, port=4445, name="upnotifyp", method="table"),
        )
        enum = SmbEnum(stealth=enum_smb.get_profile("normal"))
        for port in (4139, 4445):
            enum._smbclient_shares(ctx, HOST, port)

        assert len(calls) == 2, "chaque port SMB doit être interrogé"
        assert calls[0][calls[0].index("-p") + 1] == "4139"
        assert calls[1][calls[1].index("-p") + 1] == "4445"

        from core.dedup import dedupe

        dedupe(ctx)
        null = [f for f in ctx.findings if f.dedup_key == "smb-null-session"]
        assert len(null) == 1, "même cause racine sur deux ports = un seul constat"
        assert "-p 4139" in null[0].evidence and "-p 4445" in null[0].evidence, (
            "la preuve consolidée doit montrer les deux ports"
        )

    def test_missing_smbclient_is_reported_not_silently_skipped(self, monkeypatch):
        monkeypatch.setattr(SmbEnum, "smbclient_availability", staticmethod(lambda: "none"))
        ctx = ctx_with(Service(host=HOST, port=4445))
        SmbEnum(stealth=enum_smb.get_profile("normal"))._smbclient_shares(ctx, HOST, 4445)

        assert not ctx.findings
        assert any("smbclient absent" in e["message"] for e in ctx.timeline)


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
