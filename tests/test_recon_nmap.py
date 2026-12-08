"""Tests du parseur XML nmap (régression + durcissement anti-XXE).

Régression historique : le module refusait toute DTD, or nmap écrit toujours
``<!DOCTYPE nmaprun>``. Résultat, chaque scan réel était rejeté et la recon
renvoyait « 0 service » — un faux négatif silencieux, le pire défaut possible
pour un outil de pentest. Ces tests figent les deux exigences :

1. un XML nmap réel est analysé et ses ports sont extraits ;
2. une charge XXE (déclaration d'entité) reste refusée.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from core.context import Context
from core.scope import Scope
from modules.recon_nmap import NmapRecon

#: Sortie réelle de nmap 7.x (tronquée), avec sa DOCTYPE légitime.
NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.99 scan initiated as: nmap -sV -Pn -p 8080 127.0.0.1 -->
<nmaprun scanner="nmap" args="nmap -sV -Pn -p 8080 127.0.0.1" version="7.99">
<host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="8080"><state state="open"/>
<service name="http" product="Apache httpd" version="2.4.25"><cpe>cpe:/a:apache:http_server:2.4.25</cpe></service>
</port>
<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
</ports>
</host>
</nmaprun>
"""

XXE_XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun [ <!ENTITY xxe SYSTEM "file:///windows/win.ini"> ]>
<nmaprun><host><address addr="&xxe;"/></host></nmaprun>
"""

FOREIGN_DOCTYPE_XML = """<?xml version="1.0"?>
<!DOCTYPE foo><foo><host><address addr="10.10.10.10"/></host></foo>
"""


def _scan(tmp_path: Path, payload: str) -> tuple[Context, str]:
    path = tmp_path / "scan.xml"
    path.write_text(payload, encoding="utf-8")
    ctx = Context()
    NmapRecon()._parse(ctx, "127.0.0.1", path)
    return ctx, " ".join(entry["message"] for entry in ctx.timeline)


def test_real_nmap_output_is_parsed(tmp_path: Path) -> None:
    """Régression : une sortie nmap authentique doit produire des services."""
    ctx, log = _scan(tmp_path, NMAP_XML)

    assert "refusé" not in log
    services = ctx.all_services()
    assert len(services) == 1, "seul le port ouvert doit être enregistré"
    service = services[0]
    assert (service.port, service.name) == (8080, "http")
    assert service.product == "Apache httpd"
    assert service.version == "2.4.25"


def test_entity_declaration_is_refused(tmp_path: Path) -> None:
    """Une DOCTYPE avec entité (XXE) ne doit jamais être analysée."""
    ctx, log = _scan(tmp_path, XXE_XML)

    assert "entité" in log
    assert ctx.all_services() == []


def test_foreign_doctype_is_refused(tmp_path: Path) -> None:
    ctx, log = _scan(tmp_path, FOREIGN_DOCTYPE_XML)

    assert "DOCTYPE inattendu" in log
    assert ctx.all_services() == []


def test_oversized_xml_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("modules.recon_nmap.MAX_XML_BYTES", 10)
    ctx, log = _scan(tmp_path, NMAP_XML)

    assert "trop volumineux" in log
    assert ctx.all_services() == []


def test_malformed_xml_does_not_raise(tmp_path: Path) -> None:
    """Un XML cassé est journalisé, pas propagé : les hôtes suivants survivent."""
    ctx, log = _scan(tmp_path, "<nmaprun><host>")

    assert "illisible" in log


def test_missing_nmap_is_declared_as_a_limitation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sans nmap, aucune cartographie : le rapport doit le dire au lieu de se taire.

    Un rapport sans constat se lit comme « cible saine ». Sur un poste où nmap
    manque, c'est faux : aucune surface n'a été examinée, ni ici ni dans les
    phases suivantes, qui n'ont rien à analyser. La limite rend la différence
    explicite pour le lecteur du rapport.
    """
    monkeypatch.setattr("modules.recon_nmap.shutil.which", lambda name: None)

    ctx = Context()
    ctx.add_host("10.10.10.10")
    NmapRecon().run(ctx, Scope(networks=[ipaddress.ip_network("10.10.10.0/24")]))

    assert len(ctx.limitations) == 1
    assert "nmap introuvable" in ctx.limitations[0]
    assert "aucune surface n'a été analysée" in ctx.limitations[0]
    assert ctx.all_services() == [], "un nmap absent ne doit produire aucun service inventé"
