"""Tests de l'exécution des scripts nmap SMB sur un port non standard.

Ce que l'on vérifie, avec des données **réellement capturées** sur le lab :

1. la commande nmap porte ``--script-args=smbport=N`` — sans cet argument, la
   pile ``smb.lua`` ne regarde que 445/139 et aucun script ne s'exécute ;
2. le XML nmap est lu sans se laisser arrêter par sa ``<!DOCTYPE>`` ;
3. les droits anonymes par partage sont extraits, et un partage IPC (canal
   nommé) n'est pas traité comme un partage de fichiers ;
4. une écriture anonyme produit un constat ``high`` confirmé, une simple
   lecture un ``medium`` ;
5. un échec de script (``ERROR:``) est journalisé, jamais transformé en faille.
"""

from __future__ import annotations

import ipaddress
import subprocess

from core.context import Context, Service
from core.scope import Scope
from modules import enum_smb
from modules.enum_smb import SmbEnum

HOST = "127.0.0.1"

#: Extrait réel de ``nmap -p 4445 --script smb-enum-shares,smb-os-discovery
#: --script-args=smbport=4445 -oX -`` contre Metasploitable 2 (Samba 3.0.20).
REAL_XML = r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///C:/Program Files (x86)/Nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="4445"><state state="open"/></port></ports>
<hostscript>
<script id="smb-os-discovery" output="ERROR: Script execution failed (use -d to debug)"/>
<script id="smb-enum-shares" output="account_used: &lt;blank&gt;">
<table key="\\127.0.0.1\IPC$">
<elem key="Type">STYPE_IPC</elem>
<elem key="Comment">IPC Service (34e80a382307 server (Samba 3.0.20-Debian))</elem>
<elem key="Anonymous access">READ/WRITE</elem>
</table>
<table key="\\127.0.0.1\tmp">
<elem key="Type">STYPE_DISKTREE</elem>
<elem key="Comment">oh noes!</elem>
<elem key="Anonymous access">READ/WRITE</elem>
</table>
<table key="\\127.0.0.1\opt">
<elem key="Type">STYPE_DISKTREE</elem>
<elem key="Comment"></elem>
<elem key="Anonymous access">&lt;none&gt;</elem>
</table>
</script>
</hostscript>
</host>
</nmaprun>
"""

#: Réponse réelle de ``smb-enum-users`` face à Samba 3.0.20 : les deux voies
#: (SAMR et LSA) rendent un « fault » MSRPC. Aucun compte n'est obtenu.
ERROR_XML = r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap"><host><status state="up"/>
<hostscript>
<script id="smb-enum-users" output="ERROR: Couldn't enumerate users&#xa;ERROR: SAMR returned MSRPC call returned a fault (packet type)&#xa;ERROR: LSA returned MSRPC call returned a fault (packet type)"/>
</hostscript></host></nmaprun>
"""

#: Forme compacte d'un serveur qui, lui, laisse énumérer les comptes.
USERS_XML = r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap"><host><status state="up"/>
<hostscript>
<script id="smb-enum-users" output="Domain: WORKGROUP; Users: msfadmin, root, service"/>
</hostscript></host></nmaprun>
"""

#: Sortie **verbatim** (mode -v) de ``smb-enum-users`` contre Metasploitable 2,
#: obtenue en atteignant Samba directement. Chaque compte y est suivi de son RID.
VERBOSE_USERS_XML = r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap"><host><status state="up"/>
<hostscript>
<script id="smb-enum-users" output="34E80A382307\backup (RID: 1068)&#xa;Full name:   backup&#xa;Flags:       Account disabled, Normal user account&#xa;34E80A382307\bin (RID: 1004)&#xa;Full name:   bin&#xa;Flags:       Account disabled, Normal user account&#xa;34E80A382307\user (RID: 3002)&#xa;Full name:   just a user,111,,&#xa;Flags:       Normal user account&#xa;34E80A382307\www-data (RID: 1066)&#xa;Flags:       Account disabled, Normal user account"/>
</hostscript></host></nmaprun>
"""


def ctx() -> Context:
    return Context()


class TestCommandBuild:
    def test_smbport_is_always_passed(self, monkeypatch):
        """Sans ``smbport``, les scripts hostrule ne voient jamais un port haut."""
        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, REAL_XML, "")

        monkeypatch.setattr(enum_smb.subprocess, "run", fake_run)
        monkeypatch.setattr(enum_smb.shutil, "which",
                            lambda name: "/usr/bin/nmap" if name == "nmap" else None)
        SmbEnum(stealth=enum_smb.get_profile("normal"))._nmap_smb(ctx(), HOST, [4445])

        cmd = calls[0]
        assert "--script-args=smbport=4445" in cmd
        assert cmd[cmd.index("-p") + 1] == "4445"
        assert "--script=" in " ".join(cmd)
        assert "-oX" in cmd and "-" in cmd, "le XML doit être lu sur la sortie standard"

    def test_one_pass_per_port(self, monkeypatch):
        """L'argument étant global au scan, chaque port exige sa propre passe."""
        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, REAL_XML, "")

        monkeypatch.setattr(enum_smb.subprocess, "run", fake_run)
        monkeypatch.setattr(enum_smb.shutil, "which", lambda name: "nmap")
        SmbEnum(stealth=enum_smb.get_profile("normal"))._nmap_smb(ctx(), HOST, [4139, 4445])

        assert len(calls) == 2
        assert "--script-args=smbport=4139" in calls[0]
        assert "--script-args=smbport=4445" in calls[1]

    def test_script_passes_are_bounded(self, monkeypatch):
        calls: list[list[str]] = []
        monkeypatch.setattr(
            enum_smb.subprocess,
            "run",
            lambda cmd, **kw: (calls.append(list(cmd)),
                               subprocess.CompletedProcess(cmd, 0, REAL_XML, ""))[1],
        )
        monkeypatch.setattr(enum_smb.shutil, "which", lambda name: "nmap")
        SmbEnum(stealth=enum_smb.get_profile("normal"))._nmap_smb(
            ctx(), HOST, [1000 + i for i in range(6)]
        )
        assert len(calls) == enum_smb.MAX_SCRIPT_PORTS

    def test_missing_nmap_is_logged(self, monkeypatch):
        monkeypatch.setattr(enum_smb.shutil, "which", lambda name: None)
        context = ctx()
        SmbEnum(stealth=enum_smb.get_profile("normal"))._nmap_smb(context, HOST, [4445])
        assert any("nmap introuvable" in e["message"] for e in context.timeline)


class TestXmlParsing:
    def test_doctype_does_not_block_parsing(self):
        scripts = SmbEnum.parse_nmap_scripts(REAL_XML)
        assert set(scripts) == {"smb-os-discovery", "smb-enum-shares"}

    def test_non_smb_scripts_are_ignored(self):
        xml = REAL_XML.replace('id="smb-os-discovery"', 'id="http-title"')
        assert "http-title" not in SmbEnum.parse_nmap_scripts(xml)

    def test_garbage_input_returns_empty(self):
        assert SmbEnum.parse_nmap_scripts("pas du tout du xml") == {}
        assert SmbEnum.parse_nmap_scripts("") == {}

    def test_share_permissions_are_extracted(self):
        scripts = SmbEnum.parse_nmap_scripts(REAL_XML)
        shares = SmbEnum.parse_share_permissions(scripts["smb-enum-shares"])
        by_name = {s["name"]: s for s in shares}
        assert by_name["tmp"]["access"] == "READ/WRITE"
        assert by_name["tmp"]["type"] == "STYPE_DISKTREE"
        assert by_name["opt"]["access"] == "<none>"

    def test_users_are_extracted_when_enumeration_succeeds(self):
        scripts = SmbEnum.parse_nmap_scripts(USERS_XML)
        users = SmbEnum.parse_nmap_users(scripts["smb-enum-users"])
        assert users == ["WORKGROUP\\msfadmin", "WORKGROUP\\root", "WORKGROUP\\service"]

    def test_error_output_yields_no_users(self):
        scripts = SmbEnum.parse_nmap_scripts(ERROR_XML)
        assert SmbEnum.parse_nmap_users(scripts["smb-enum-users"]) == []

    def test_verbose_rid_output_is_parsed(self):
        """Sortie réelle du lab : un compte par ligne, suivi de son RID.

        C'est la forme que rend nmap en mode verbeux ; le parseur doit en extraire
        les noms sans se laisser perturber par les lignes « Full name » et
        « Flags » qui suivent chaque compte.
        """
        scripts = SmbEnum.parse_nmap_scripts(VERBOSE_USERS_XML)
        users = SmbEnum.parse_nmap_users(scripts["smb-enum-users"])
        assert users == [
            "34E80A382307\\backup",
            "34E80A382307\\bin",
            "34E80A382307\\user",
            "34E80A382307\\www-data",
        ]


class TestFindings:
    def _report(self, xml: str, port: int = 4445) -> Context:
        context = ctx()
        SmbEnum(stealth=enum_smb.get_profile("normal"))._report_nmap_scripts(
            context, HOST, port, SmbEnum.parse_nmap_scripts(xml)
        )
        return context

    def test_anonymous_write_is_high_and_confirmed(self):
        context = self._report(REAL_XML)
        write = [f for f in context.findings if f.dedup_key == "smb-anon-write"]
        assert len(write) == 1
        assert write[0].severity == "high"
        assert write[0].confidence == "confirmed"
        assert "tmp" in write[0].title
        assert "smbport=4445" in write[0].evidence

    def test_ipc_share_is_not_a_file_write(self):
        """IPC$ en READ/WRITE est normal pour un canal nommé, pas pour des fichiers."""
        context = self._report(REAL_XML)
        write = next(f for f in context.findings if f.dedup_key == "smb-anon-write")
        assert "IPC$" not in write.title
        assert "IPC$" not in write.detail

    def test_share_without_anonymous_access_is_silent(self):
        context = self._report(REAL_XML.replace("READ/WRITE", "&lt;none&gt;"))
        assert not [f for f in context.findings if f.dedup_key.startswith("smb-anon")]

    def test_read_only_share_is_medium(self):
        context = self._report(REAL_XML.replace("READ/WRITE", "READ"))
        read = [f for f in context.findings if f.dedup_key == "smb-anon-read"]
        assert len(read) == 1
        assert read[0].severity == "medium"

    def test_script_error_is_logged_not_turned_into_a_finding(self):
        """Un « fault » MSRPC n'est pas une vulnérabilité : on le dit, sans conclure."""
        context = self._report(ERROR_XML, port=4445)
        assert not [f for f in context.findings if f.dedup_key == "smb-users-enumerated"]
        assert any("MSRPC call returned a fault" in e["message"] for e in context.timeline)

    def test_enumerated_users_are_high(self):
        context = self._report(USERS_XML)
        users = [f for f in context.findings if f.dedup_key == "smb-users-enumerated"]
        assert len(users) == 1
        assert users[0].severity == "high"
        assert "msfadmin" in users[0].detail

    def test_os_disclosure_is_low_and_needs_real_data(self):
        xml = REAL_XML.replace(
            'output="ERROR: Script execution failed (use -d to debug)"',
            'output="OS: Linux 2.6.9 - 2.6.33&#xa;Computer name: 34e80a382307"',
        )
        context = self._report(xml)
        os_findings = [f for f in context.findings if f.dedup_key == "smb-os-disclosure"]
        assert len(os_findings) == 1
        assert os_findings[0].severity == "low"
        assert "Linux" in os_findings[0].detail

    def test_error_only_os_script_produces_nothing(self):
        context = self._report(REAL_XML)
        assert not [f for f in context.findings if f.dedup_key == "smb-os-disclosure"]


class TestIntegration:
    def test_run_calls_nmap_scripts_even_on_a_high_port(self, monkeypatch):
        """Régression : le module sautait les scripts si le port n'était pas 445/139."""
        context = Context()
        host = context.add_host(HOST)
        host.services.append(Service(host=HOST, port=4445, name="upnotifyp", method="table"))
        scope = Scope(networks=[ipaddress.ip_network("127.0.0.1/32")], allowed_ports={4445})

        monkeypatch.setattr(enum_smb, "smb_negotiate", lambda h, p, timeout=3: "SMB1")
        seen: list[tuple[int, ...]] = []

        def fake_nmap(self, ctx_arg, host_arg, ports):
            seen.append(tuple(ports))

        monkeypatch.setattr(SmbEnum, "_nmap_smb", fake_nmap)
        monkeypatch.setattr(SmbEnum, "_smbclient_shares", lambda *a, **k: None)
        monkeypatch.setattr(SmbEnum, "smbclient_availability", staticmethod(lambda: "none"))

        SmbEnum(stealth=enum_smb.get_profile("normal")).run(context, scope)
        assert seen == [(4445,)], "les scripts nmap doivent être lancés sur le port haut"
