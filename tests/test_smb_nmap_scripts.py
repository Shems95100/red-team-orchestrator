"""Tests de l'exécution des scripts nmap SMB sur un port non standard.

Ce que l'on vérifie, avec des données **réellement capturées** sur le lab :

1. la commande nmap porte ``--script-args=smbport=N`` — sans cet argument, la
   pile ``smb.lua`` ne regarde que 445/139 et aucun script ne s'exécute ;
2. le XML nmap est lu sans se laisser arrêter par sa ``<!DOCTYPE>`` ;
3. les droits anonymes par partage sont extraits, et un partage IPC (canal
   nommé) n'est pas traité comme un partage de fichiers ;
4. une écriture anonyme produit un constat ``high`` confirmé, une simple
   lecture un ``medium`` ;
5. un échec de script (``ERROR:``) est journalisé, jamais transformé en faille ;
6. quand **aucun** script ne répond, la limite déclarée ne nomme une cause que
   si le XML la soutient (port fermé, service identifié, simple numéro de port).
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


#: Port 445 **fermé** : nmap rend un port sans script. Cas d'un port importé
#: d'un scan antérieur qui n'écoute plus — la source est périmée, pas la cible.
CLOSED_PORT = r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="closed" reason="resets" reason_ttl="0"/>
<service name="microsoft-ds" method="table" conf="3"/></port></ports>
</host>
</nmaprun>
"""

#: Port 445 **ouvert** mais identifié par table seulement : c'est la signature du
#: serveur SMB livré avec Windows (PID 4), qui ne parle pas SMB aux scripts nmap.
OPEN_TABLE_ONLY = r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open" reason="syn-ack" reason_ttl="128"/>
<service name="microsoft-ds" method="table" conf="3"/></port></ports>
</host>
</nmaprun>
"""

#: Port ouvert et **Samba identifié** : le service répond, donc le silence vient
#: des scripts nmap (Samba 3.0.20 refuse le RPC moderne) et non de la cible.
OPEN_SAMBA = r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open" reason="syn-ack" reason_ttl="64"/>
<service name="netbios-ssn" product="Samba smbd" version="3.0.20-Debian" hostname="34e80a382307" method="probed" conf="10"/></port></ports>
</host>
</nmaprun>
"""

#: Port ouvert, **aucun** élément ``<service>`` : nmap n'a rien su en dire.
OPEN_UNIDENTIFIED = r"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open" reason="syn-ack" reason_ttl="64"/></port></ports>
</host>
</nmaprun>
"""


class TestCollectionLimitations:
    """Un échec de collecte doit être **déclaré**, jamais tu ni transformé en constat.

    Le rapport lit ``ctx.limitations`` : sans ces entrées, une énumération muette
    se lirait comme une cible saine — exactement le faux négatif que l'outil doit
    éviter.
    """

    @staticmethod
    def _report(xml: str, port: int = 4445) -> Context:
        context = ctx()
        SmbEnum(stealth=enum_smb.get_profile("normal"))._report_nmap_scripts(
            context, HOST, port, SmbEnum.parse_nmap_scripts(xml)
        )
        return context

    @staticmethod
    def _run_against(xml: str, host: str = "127.0.0.1", port: int = 445, monkeypatch=None):
        monkeypatch.setattr(
            enum_smb.subprocess, "run",
            lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, xml, ""),
        )
        monkeypatch.setattr(enum_smb.shutil, "which", lambda name: "nmap")
        context = ctx()
        SmbEnum(stealth=enum_smb.get_profile("normal"))._nmap_smb(context, host, [port])
        return context

    def test_closed_port_is_reported_as_stale_data(self, monkeypatch):
        """Le port n'est plus ouvert : le problème est la source, pas un proxy.

        Cas réel : un port importé d'un scan précédent qui n'écoute plus. Accuser
        Docker Desktop ici enverrait le lecteur enquêter au mauvais endroit.
        """
        context = self._run_against(CLOSED_PORT, monkeypatch=monkeypatch)

        assert len(context.limitations) == 1
        message = context.limitations[0]
        assert "vu « closed »" in message
        assert "Docker Desktop" not in message
        assert "périmée" in message

    def test_listener_identified_only_by_port_number_points_to_a_local_service(self, monkeypatch):
        """Sans bannière SMB, l'écoute locale peut être le serveur Windows."""
        context = self._run_against(OPEN_TABLE_ONLY, monkeypatch=monkeypatch)

        message = context.limitations[0]
        assert "ne l'identifie que par son numéro" in message
        assert "netstat -ano" in message, "le lecteur doit pouvoir vérifier lui-même"
        assert "absence de résultat ne vaut pas" in message

    def test_identified_service_shifts_blame_to_the_scripts(self, monkeypatch):
        """Samba identifié mais scripts muets : l'échec est côté nmap."""
        context = self._run_against(OPEN_SAMBA, monkeypatch=monkeypatch)

        message = context.limitations[0]
        assert "Samba smbd" in message
        assert "côté scripts nmap" in message
        assert "--script-trace" in message

    def test_unidentified_listener_is_stated_as_unknown(self, monkeypatch):
        """Ni produit ni méthode : on ne prétend rien sur la nature de l'écoute."""
        context = self._run_against(OPEN_UNIDENTIFIED, monkeypatch=monkeypatch)

        message = context.limitations[0]
        assert "nature de l'écoute reste inconnue" in message
        assert "Docker Desktop" not in message

    def test_failed_user_enumeration_is_declared(self):
        context = self._report(ERROR_XML)
        assert any("smb-enum-users a échoué" in item for item in context.limitations)

    def test_absent_user_script_is_declared_as_a_limitation(self, monkeypatch):
        """Cas réel du lab : les partages sortent, mais smb-enum-users est absent.

        nmap n'émet alors aucun élément ``<script id="smb-enum-users">`` : sans
        déclaration, le rapport laisserait croire que la liste des comptes a été
        obtenue et s'est révélée vide.
        """
        xml = (
            '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap">'
            '<host><status state="up"/><hostscript>'
            '<script id="smb-enum-shares" output="account_used: &lt;blank&gt;">'
            '<table key="\\\\127.0.0.1\\tmp"><elem key="Type">STYPE_DISKTREE</elem>'
            '<elem key="Anonymous access">READ/WRITE</elem></table></script>'
            '</hostscript></host></nmaprun>'
        )
        monkeypatch.setattr(
            enum_smb.subprocess, "run",
            lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, xml, ""),
        )
        monkeypatch.setattr(enum_smb.shutil, "which", lambda name: "nmap")

        context = ctx()
        SmbEnum(stealth=enum_smb.get_profile("normal"))._nmap_smb(context, "127.0.0.1", [4445])

        assert any("smb-enum-users" in item and "aucun résultat" in item
                   for item in context.limitations), context.limitations
        # Et le constat d'écriture anonyme reste bien produit, lui.
        assert any(f.dedup_key == "smb-anon-write" for f in context.findings)

    def test_access_denied_is_not_declared_as_a_limitation(self, monkeypatch):
        """Un refus d'accès est un bon signe : ce n'est pas un angle mort."""
        denied = (
            '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap">'
            '<host><status state="up"/><hostscript>'
            '<script id="smb-enum-users" output="NT_STATUS_ACCESS_DENIED"/>'
            '</hostscript></host></nmaprun>'
        )
        monkeypatch.setattr(
            enum_smb.subprocess, "run",
            lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, denied, ""),
        )
        monkeypatch.setattr(enum_smb.shutil, "which", lambda name: "nmap")

        context = ctx()
        SmbEnum(stealth=enum_smb.get_profile("normal"))._nmap_smb(context, "127.0.0.1", [4445])
        assert context.limitations == [], context.limitations

    def test_two_ports_without_users_produce_a_single_limitation(self, monkeypatch):
        """Deux ports muets ne doivent pas produire deux avertissements jumeaux.

        Le lab expose SMB sur 4139 et 4445 : sans agrégation, le rapport affiche
        deux lignes quasi identiques, ce qui donne l'impression d'un incident
        multiple alors qu'il s'agit d'une seule limite de collecte. Le message
        doit nommer les deux ports, pour rester traçable.
        """
        shares_only = (
            '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap">'
            '<host><status state="up"/><hostscript>'
            '<script id="smb-enum-shares" output="account_used: &lt;blank&gt;">'
            '<table key="\\\\127.0.0.1\\tmp"><elem key="Type">STYPE_DISKTREE</elem>'
            '<elem key="Anonymous access">READ/WRITE</elem></table></script>'
            '</hostscript></host></nmaprun>'
        )
        monkeypatch.setattr(
            enum_smb.subprocess, "run",
            lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, shares_only, ""),
        )
        monkeypatch.setattr(enum_smb.shutil, "which", lambda name: "nmap")

        context = ctx()
        SmbEnum(stealth=enum_smb.get_profile("normal"))._nmap_smb(
            context, "127.0.0.1", [4139, 4445]
        )

        assert len(context.limitations) == 1, context.limitations
        assert "4139" in context.limitations[0]
        assert "4445" in context.limitations[0]

    def test_missing_nmap_is_declared_as_a_limitation(self, monkeypatch):
        monkeypatch.setattr(enum_smb.shutil, "which", lambda name: None)
        context = ctx()
        SmbEnum(stealth=enum_smb.get_profile("normal"))._nmap_smb(context, HOST, [445])
        assert any("nmap introuvable" in item for item in context.limitations)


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
