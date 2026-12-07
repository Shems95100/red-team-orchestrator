"""Tests de portabilité des appels à des binaires externes.

Défaut observé en lab (Windows, Python 3.13) : ``subprocess.run(capture_output=True)``
échoue avec ``WinError 6 « Descripteur non valide »`` quand le processus parent
n'a pas de stdin valide (mission pipée, service, application GUI). nmap n'était
donc jamais lancé et la recon rapportait « 0 service » sans que le rapport ne
signale d'erreur. La correction est un ``stdin=subprocess.DEVNULL`` explicite :
ces tests garantissent qu'il n'est pas oublié à l'avenir.
"""

from __future__ import annotations

import ipaddress
import subprocess
from types import SimpleNamespace

import pytest

from core.context import Context
from core.scope import Scope
from modules.enum_smb import SmbEnum
from modules.recon_nmap import NmapRecon


class _Recorder:
    """Remplace ``subprocess.run`` et enregistre la commande et ses options."""

    def __init__(self, stdout: str = "", returncode: int = 0) -> None:
        self.calls: list[tuple[list[str], dict]] = []
        self.stdout = stdout
        self.returncode = returncode

    def __call__(self, cmd, **kwargs):
        self.calls.append((list(cmd), kwargs))
        return SimpleNamespace(stdout=self.stdout, stderr="", returncode=self.returncode)


@pytest.fixture()
def recorder(monkeypatch):
    rec = _Recorder()
    monkeypatch.setattr("modules.recon_nmap.subprocess.run", rec)
    monkeypatch.setattr("modules.enum_smb.subprocess.run", rec)
    monkeypatch.setattr("modules.enum_smb.shutil.which", lambda _name: "/usr/bin/smbclient")
    return rec


def _scope(*ports: int) -> Scope:
    return Scope(
        networks=[ipaddress.ip_network("10.10.10.0/24")],
        allowed_ports=set(ports),
    )


def _assert_devnull_stdin(rec: _Recorder) -> None:
    assert rec.calls, "aucun binaire externe n'a été lancé"
    for cmd, kwargs in rec.calls:
        assert kwargs.get("stdin") == subprocess.DEVNULL, (
            f"stdin=DEVNULL manquant pour {cmd[0]!r} : WinError 6 sur Windows "
            "quand le parent n'a pas de descripteur 0 valide"
        )
        assert kwargs.get("check") is False
        # Jamais de shell : une liste d'arguments seulement.
        assert "shell" not in kwargs


def test_nmap_scan_is_invoked_with_explicit_stdin(recorder) -> None:
    """Le scan nmap doit passer un stdin explicite, jamais hérité du parent."""
    ctx = Context()
    ctx.add_host("10.10.10.10")

    NmapRecon(timeout=5)._scan_host(ctx, "10.10.10.10", _scope(80, 443))

    _assert_devnull_stdin(recorder)
    cmd = recorder.calls[0][0]
    assert cmd[0] == "nmap"
    assert "-Pn" in cmd
    # Les ports scannés sont ceux du périmètre, rien d'autre.
    assert cmd[cmd.index("-p") + 1] == "80,443"


def test_smb_null_session_is_invoked_with_explicit_stdin(recorder, monkeypatch) -> None:
    """smbclient doit passer un stdin explicite lui aussi.

    Le mode est forcé à ``native`` : sur une machine sans ``smbclient`` mais
    avec Docker, le module bascule sur le conteneur, et le test mesurerait
    l'environnement au lieu du comportement à vérifier.
    """
    monkeypatch.setattr(SmbEnum, "smbclient_availability", staticmethod(lambda: "native"))
    ctx = Context()
    # Le port est explicite : smbclient doit interroger le port réellement
    # découvert, pas le 445 par défaut (lab Docker = port publié en haut).
    SmbEnum()._smbclient_shares(ctx, "10.10.10.10", 4445)

    _assert_devnull_stdin(recorder)
    assert recorder.calls[0][0][0] == "smbclient"
    assert "-p" in recorder.calls[0][0]
    assert recorder.calls[0][0][recorder.calls[0][0].index("-p") + 1] == "4445"
    assert "-N" in recorder.calls[0][0], "session nulle : aucun identifiant fourni"


def test_nmap_smb_scripts_are_invoked_with_explicit_stdin(recorder) -> None:
    """Les scripts SMB de nmap suivent la même règle."""
    ctx = Context()
    SmbEnum()._nmap_smb(ctx, "10.10.10.10", [4445])

    _assert_devnull_stdin(recorder)
    assert "--script=" in " ".join(recorder.calls[0][0])
