"""
enum_smb.py — Phase enum : énumération SMB / Active Directory (Windows ou Samba).

Se déclenche si la recon a trouvé du SMB (445/tcp, 139/tcp) **ou** si un service
n'a pas pu être identifié : le module tente alors une négociation SMB1 minimale
pour trancher. C'est indispensable dans un lab Docker, où le 445 du conteneur est
publié sur un port haut (127.0.0.1:4445) et où nmap n'ose pas nommer le service.

Trois niveaux, du plus fiable au plus dégradé :

1. **Négociation protocolaire** (toujours) — une trame ``NEGOTIATE`` SMB1 est
   envoyée au port ; la réponse prouve qu'on parle à SMB, quel que soit le
   numéro de port. Indispensable sur un port publié en haut par Docker.
2. **Énumération des partages** par ``smbclient -L -N``, si le binaire existe.
3. **Repli conteneurisé** — si ``smbclient`` manque (cas de Windows) mais que
   Docker est présent, le client est exécuté dans une image dédiée. Le nom
   ``host.docker.internal`` permet alors de joindre un port publié sur l'hôte.

Le repli SMB1 (``NT1``) n'est tenté qu'en cas d'échec de négociation : c'est le
seul cas où il apprend quelque chose (Samba 3.0.x ne parle que SMB1), et un
refus d'authentification ne doit pas être rejoué.

C'est de l'énumération : on cartographie partages, OS et comptes exposés.
On n'altère rien. Scope-guardé + furtif + mappé ATT&CK.

Prérequis : nmap pour les scripts smb-* ; ``smbclient`` ou Docker pour les
partages. Sans l'un des deux, le module le dit et se limite à la négociation.
"""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET

from core.context import Context, Finding
from core.scope import Scope, ScopeViolation, guard
from core.stealth import StealthProfile, get_profile
from modules.base import Module

#: Ports canoniques de SMB / NetBIOS.
SMB_PORTS = (445, 139)

#: Adresses qui désignent la machine locale. Sous Docker Desktop, elles sont
#: relayées par un proxy en espace utilisateur — utile à savoir pour expliquer
#: une collecte incomplète.
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")

#: Noms de service qui désignent SMB dans une sortie nmap.
SMB_NAME_HINTS = ("microsoft-ds", "netbios-ssn", "smb", "netbios")

#: Noms rendus par nmap quand il n'a pas su identifier le service.
UNIDENTIFIED_NAMES = ("", "unknown", "tcpwrapped", "unidentified")

#: Nombre maximal de ports « non identifiés » sondés par hôte.
MAX_UNKNOWN_PROBES = 8

#: Nombre maximal de ports SMB dont on énumère les partages (borne de requêtes).
MAX_SHARE_PORT_ENUM = 3

#: Nombre maximal de ports SMB sur lesquels on lance les scripts nmap.
MAX_SCRIPT_PORTS = 2

#: Délai maximal d'une passe de scripts nmap SMB (s).
NMAP_SCRIPT_TIMEOUT = 300

#: Scripts nmap utilisés. ``smb-enum-users`` et ``smb-os-discovery`` résolvent
#: eux-mêmes le port via ``smb.get_port()``, qui ne gère 445/139 que par défaut.
SMB_SCRIPTS = "smb-os-discovery,smb-enum-shares,smb-enum-users,smb-security-mode"

#: Délai d'une sonde de négociation SMB (s).
PROBE_TIMEOUT = 3.0

#: Image utilisée pour exécuter smbclient quand il manque sur l'hôte.
#: Elle est petite et fournit un client Samba à jour.
SMB_CLIENT_IMAGE = "dperson/samba:latest"

#: Partages administratifs normaux d'un serveur Windows/Samba. Leur présence
#: n'est pas un défaut : on ne signale que les partages **non standards**.
STANDARD_SHARES = frozenset({"ipc$", "admin$", "c$", "print$", "netlogon", "sysvol"})

#: Signature d'une session anonyme acceptée par le serveur.
ANONYMOUS_OK = "anonymous login successful"

#: Signatures d'un échec de négociation : le serveur ne parle pas le dialecte
#: proposé par le client. C'est le cas de Samba 3.0.x, qui n'implémente que SMB1.
NEGOTIATION_FAILURES = (
    "protocol negotiation failed",
    "nt_status_invalid_parameter_mix",
    "nt_status_connection_disconnected",
    "lp_load_ex",
)

#: Une ligne de partage dans la sortie de ``smbclient -L``.
#: Les blancs sont limités à l'espace et à la tabulation (``[ \t]``) : avec
#: ``\s``, un partage **sans commentaire** (``opt   Disk``) absorbait le saut de
#: ligne et volait la ligne suivante — ``IPC$`` disparaissait du listing.
_SHARE_RE = re.compile(r"^[ \t]*(\S+)[ \t]+(Disk|IPC|Printer)[ \t]*(.*)$", re.MULTILINE)

#: Version du serveur Samba, divulguée dans le commentaire IPC Service.
_SAMBA_RE = re.compile(r"\(([^()]*Samba[^()]*)\)")

#: Déclaration de DTD d'une sortie XML nmap (toujours présente).
_DOCTYPE_RE = re.compile(r"<!DOCTYPE[^>]*>", re.IGNORECASE)

#: « DOMAIN\\user (RID: 1000) » dans une sortie smb-enum-users.
_RID_USER_RE = re.compile(r"([\w.$-]+)\\([\w.$-]+)\s*\(RID:\s*\d+\)")

#: « Domain: X; Users: a, b » (sortie compacte de smb-enum-users).
_DOMAIN_USERS_RE = re.compile(r"Domain:\s*([^;]+);\s*Users:\s*(.+)")


def _user_lines(script: ET.Element) -> list[str]:
    """Lignes de sortie de ``smb-enum-users``, quel que soit leur emplacement.

    nmap place la forme détaillée (compte suivi de son RID) dans l'attribut
    ``output`` du script et non dans des enfants ``<elem>`` : en ne lisant que
    les ``<elem>``, la liste des comptes ressortait vide alors que la sortie
    les contenait. On concatène donc les deux sources, découpées en lignes.
    """
    texts = [script.get("output") or ""]
    texts.extend(elem.text or "" for elem in script.iter("elem"))
    return [line for text in texts for line in text.splitlines()]

# Corps de la requête SMB_COM_NEGOTIATE (dialecte NT LM 0.12).
_SMB1_BODY = (
    b"\xffSMB"              # protocole SMB1
    b"\x72"                 # commande : SMB_COM_NEGOTIATE
    b"\x00\x00\x00\x00"     # status
    b"\x18"                 # flags
    b"\x53\xc8"             # flags2
    b"\x00\x00"             # PID high
    b"\x00\x00\x00\x00\x00\x00\x00\x00"  # signature (8 octets)
    b"\x00\x00"             # réservé
    b"\x00\x00"             # TID
    b"\xfe\xff"             # PID
    b"\x00\x00"             # UID
    b"\x00\x00"             # MID
    b"\x00"                 # word count
    b"\x0c\x00"             # byte count = 12
    b"\x02NT LM 0.12\x00"   # dialecte proposé
)

#: Trame complète : en-tête de session NetBIOS + négociation SMB1.
SMB1_NEGOTIATE = b"\x00" + len(_SMB1_BODY).to_bytes(3, "big") + _SMB1_BODY


def smb_negotiate(host: str, port: int, timeout: float = PROBE_TIMEOUT) -> str | None:
    """Vérifie par le protocole qu'un service parle SMB.

    On envoie une négociation SMB1 minimale : seul un vrai serveur SMB répond
    par un en-tête ``\\xffSMB`` (SMB1) ou ``\\xfeSMB`` (SMB2). C'est une preuve
    protocolaire, pas une déduction sur un numéro de port : indispensable quand
    SMB écoute sur un port haut.

    Retourne une bannière courte si SMB est confirmé, ``None`` sinon.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(SMB1_NEGOTIATE)
            sock.settimeout(timeout)
            data = sock.recv(1024)
    except OSError:
        return None
    if len(data) < 9:
        return None
    body = data[4:] if data[:1] == b"\x00" else data
    if body.startswith(b"\xffSMB"):
        return "SMB1"
    if body.startswith(b"\xfeSMB"):
        return "SMB2"
    return None


class SmbEnum(Module):
    name = "smb-enum"
    phase = "enum"
    attack_refs = ["T1135", "T1087", "T1018"]  # Shares + Accounts + Remote System Discovery

    def __init__(self, stealth: StealthProfile | None = None):
        self.stealth = stealth or get_profile("quiet")

    # ------------------------------------------------------------------ #
    def should_run(self, ctx: Context) -> bool:
        if any(self._looks_like_smb(svc) for svc in ctx.all_services()):
            return True
        # Aucun SMB nommé : reste-t-il un port qu'on n'a pas su identifier ?
        return any(self._is_unidentified(svc) for svc in ctx.all_services())

    @staticmethod
    def _looks_like_smb(svc) -> bool:
        name = (svc.name or "").lower()
        if svc.port in SMB_PORTS or name in SMB_NAME_HINTS:
            return True
        blob = f"{svc.product} {svc.version} {svc.banner}".lower()
        return "samba" in blob or "smb" in blob

    @staticmethod
    def _is_unidentified(svc) -> bool:
        """Le service n'a-t-il **pas** été réellement identifié ?

        Trois cas : nmap n'a rien reconnu, il a rendu un nom ambigu, ou il s'est
        contenté d'une correspondance de numéro de port (``method="table"``).
        Ce dernier cas est décisif : sur un port publié en haut par Docker,
        nmap annonce « upnotifyp » parce que le 4445 figure dans sa table —
        c'est une coïncidence de numéro, pas une observation.
        """
        name = (svc.name or "").lower()
        if name in UNIDENTIFIED_NAMES or name.endswith("?"):
            return True
        return (svc.method or "").lower() == "table"

    def run(self, ctx: Context, scope: Scope) -> None:
        for host in sorted({svc.host for svc in ctx.all_services()}):
            ports = self._smb_ports(ctx, scope, host)
            if not ports:
                continue
            for port in ports:
                try:
                    guard(scope, host, port=port)
                except ScopeViolation:
                    ctx.log(self.name, f"SMB {host}:{port} hors périmètre, ignoré.")
                    continue
            self.stealth.sleep()
            # Les scripts nmap SMB fonctionnent aussi sur un port haut, à condition
            # de leur indiquer où chercher (``--script-args smbport=N``).
            self._nmap_smb(ctx, host, ports)
            # On énumère **chaque** port SMB : un serveur peut refuser la session
            # anonyme sur l'un et l'accepter sur l'autre. Se limiter au premier
            # port rendait le constat dépendant de l'ordre de découverte.
            for port in ports[:MAX_SHARE_PORT_ENUM]:
                self._smbclient_shares(ctx, host, port)

    # ------------------------------------------------------------------ #
    def _smb_ports(self, ctx: Context, scope: Scope, host: str) -> list[int]:
        """Ports SMB de l'hôte : ceux déjà identifiés, sinon découverte active."""
        services = [svc for svc in ctx.all_services() if svc.host == host]
        known = sorted({svc.port for svc in services if self._looks_like_smb(svc)})
        if known:
            return known
        return self._discover_ports(ctx, scope, host, services)

    def _discover_ports(self, ctx: Context, scope: Scope, host: str, services) -> list[int]:
        """Sonde les ports non identifiés : négociation SMB1 = preuve."""
        suspects = [svc for svc in services if self._is_unidentified(svc)][:MAX_UNKNOWN_PROBES]
        if not suspects:
            return []
        found: list[int] = []
        for svc in suspects:
            try:
                guard(scope, host, port=svc.port)
            except ScopeViolation:
                continue
            self.stealth.sleep()
            banner = smb_negotiate(host, svc.port)
            if banner is None:
                continue
            found.append(svc.port)
            # Le service est désormais identifié par preuve : on corrige le contexte
            # pour que les modules suivants (AD, winrm) raisonnent juste.
            if self._is_unidentified(svc):
                svc.name = "microsoft-ds"
            svc.banner = svc.banner or f"{banner} (négociation SMB acceptée)"
            ctx.log(self.name, f"SMB confirmé par négociation sur {host}:{svc.port} ({banner}).")
            if banner == "SMB1":
                self._report_smb1(ctx, host, svc.port)
            ctx.add_finding(Finding(
                host=host,
                title=f"Service SMB exposé sur un port non standard ({svc.port})",
                severity="low",
                detail=(
                    f"Le port {svc.port} répond à une négociation SMB ({banner}) alors que la "
                    "reconnaissance ne l'avait pas identifié. Déplacer SMB sur un port haut "
                    "n'est pas une mesure de sécurité : le service reste joignable, et il "
                    "échappe ainsi à une supervision qui ne surveille que 445."
                ),
                evidence=f"négociation SMB acceptée sur {host}:{svc.port} ({banner})",
                source_module=self.name,
                confidence="firm",
                attack_refs=["T1135", "T1018"],
                dedup_key=f"smb-nonstandard-port:{svc.port}",
                remediation=(
                    "Filtrer SMB au pare-feu (jamais exposé hors du réseau d'administration), "
                    "et ne pas compter sur un changement de port comme mesure de sécurité."
                ),
            ))
        return found

    def _report_smb1(self, ctx: Context, host: str, port: int) -> None:
        """Signale l'acceptation de SMB1 : protocole obsolète, à désactiver.

        Le fait observé est précis : le serveur a répondu à une négociation SMB1
        avec un en-tête SMB1. Cela ne prouve pas qu'une opération SMB1 aboutira
        (le serveur peut refuser plus loin), mais l'acceptation du dialecte est
        déjà un défaut : SMB1 est déprécié, vulnérable au relais et supprimé par
        défaut des systèmes récents.
        """
        ctx.add_finding(Finding(
            host=host,
            title="Dialecte SMB1 accepté par le serveur",
            severity="medium",
            detail=(
                "Le serveur répond à une négociation SMB1 (dialecte NT LM 0.12), ce qui "
                "indique un SMB1 encore activé. SMB1 est déprécié : absence de signature "
                "obligatoire côté client, vecteur de relais NTLM et d'exploits historiques "
                "(EternalBlue), désactivé par défaut sur les systèmes à jour."
            ),
            evidence=f"négociation SMB1 acceptée sur {host}:{port} (réponse SMB1 du serveur)",
            source_module=self.name,
            confidence="firm",
            attack_refs=["T1210", "T1135"],
            dedup_key="smb1-accepted",
            remediation=(
                "Désactiver SMB1 (Windows : fonctionnalité SMB1 supprimée / GPO ; "
                "Samba : « server min protocol = SMB2_02 »), imposer la signature SMB "
                "et limiter SMB au réseau d'administration."
            ),
            steps=[
                f"nmap -p {port} --script smb-security-mode {host}",
                "Vérifier la version négociée avec un client SMB2/SMB3 uniquement",
            ],
        ))

    # ------------------------------------------------------------------ #
    # Scripts nmap SMB (y compris sur un port non standard)
    # ------------------------------------------------------------------ #
    def _nmap_smb(self, ctx: Context, host: str, ports: list[int]) -> None:
        """Lance les scripts SMB de nmap, **un port à la fois**.

        ``smb-enum-users``, ``smb-os-discovery`` et ``smb-security-mode`` sont des
        scripts « hostrule » : ils résolvent eux-mêmes leur port via
        ``smb.get_port()``, qui ne considère que 445/139 — *sauf* si l'argument
        ``smbport`` est fourni (cf. ``nselib/smb.lua``). Sans lui, un SMB publié
        sur un port haut est purement invisible : les scripts ne s'exécutent pas
        et nmap ne signale aucune erreur. L'argument étant global au scan, il faut
        une passe par port.
        """
        if not shutil.which("nmap"):
            ctx.log(self.name, "nmap introuvable, scripts SMB ignorés.")
            ctx.add_limitation(
                self.name,
                "nmap introuvable : les scripts SMB (partages, comptes, OS) n'ont pas "
                "pu être exécutés, la surface SMB reste partiellement inconnue.",
            )
            return
        missing_users: list[int] = []
        for port in ports[:MAX_SCRIPT_PORTS]:
            had_scripts, had_users = self._nmap_smb_port(ctx, host, port)
            if had_scripts and not had_users:
                missing_users.append(port)
        if missing_users:
            # Une seule limite par hôte : deux lignes quasi identiques (une par
            # port) donneraient l'impression d'un incident multiple.
            self._declare_unreached_users(ctx, host, missing_users)

    def _nmap_smb_port(self, ctx: Context, host: str, port: int) -> tuple[bool, bool]:
        """Une passe de scripts sur un port.

        Retourne ``(des_scripts_ont_repondu, smb_enum_users_a_repondu)`` : c'est
        ce qui permet de distinguer « aucun script » (limite déjà déclarée) de
        « les partages ont répondu mais pas les comptes » (limite à déclarer).
        """
        cmd = [
            "nmap", "-p", str(port), f"--script={SMB_SCRIPTS}",
            f"--script-args=smbport={port}",
            f"-T{self.stealth.nmap_timing}", "-Pn", "-oX", "-", host,
        ]
        ctx.log(self.name, f"nmap SMB : {' '.join(cmd)}")
        try:
            # stdin explicite : sans lui, Windows échoue (WinError 6) quand le
            # parent n'a pas de descripteur 0 valide (mission pipée, service, GUI).
            res = subprocess.run(cmd, check=False, capture_output=True, text=True,
                                 timeout=NMAP_SCRIPT_TIMEOUT, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            ctx.log(self.name, f"Timeout des scripts nmap SMB sur {host}:{port}")
            return False, False
        scripts = self.parse_nmap_scripts(res.stdout or "")
        if not scripts:
            # On passe le XML : sans lui, on ne peut pas distinguer « port ouvert
            # mais illisible » de « port fermé depuis le scan importé ».
            self._declare_missing_scripts(ctx, host, port, res.stdout or "")
            return False, False
        self._report_nmap_scripts(ctx, host, port, scripts)
        return True, "smb-enum-users" in scripts

    def _declare_unreached_users(self, ctx: Context, host: str, ports: list[int]) -> None:
        """Déclare la liste des comptes SMB comme **non obtenue**.

        Distinction essentielle : un script qui répond ``NT_STATUS_ACCESS_DENIED``
        prouve un durcissement, on ne déclare rien. Un script qui ne produit
        aucune sortie ne prouve rien du tout — sans cette limite, le rapport
        laisserait croire que l'énumération des comptes a été menée et s'est
        révélée vide.
        """
        where = ", ".join(str(port) for port in ports)
        message = (
            f"Comptes SMB non énumérés sur {host} (port(s) {where}) : le script "
            "smb-enum-users n'a rendu aucun résultat. L'absence de comptes n'est "
            "donc pas démontrée, seulement l'absence de réponse."
        )
        if host in LOOPBACK_HOSTS:
            # Piste mesurée sur le lab (seul smb-enum-users se perd à travers un
            # port publié, les partages non), mais jamais prouvée sur cette cible :
            # on la présente comme une piste à vérifier, pas comme une cause.
            message += (
                " Piste non vérifiée ici : si ce port est publié par un conteneur "
                "Docker Desktop, son proxy peut rompre l'énumération MSRPC (mesuré "
                "sur le lab). Relancer la collecte depuis le réseau Docker du "
                "conteneur pour trancher."
            )
        ctx.add_limitation(self.name, message)

    def _declare_missing_scripts(
        self, ctx: Context, host: str, port: int, xml_text: str = ""
    ) -> None:
        """Déclare une passe de scripts SMB muette, en disant ce qui est **observé**.

        Trois situations produisent le même silence, et elles n'appellent pas la
        même conclusion :

        * le port n'est plus ouvert — la donnée amont est périmée, et le problème
          n'est pas la cible mais la source ;
        * le port répond mais nmap ne l'identifie que par son numéro, faute de
          bannière SMB — sur un poste local, l'écoute peut être le serveur SMB du
          système et non le conteneur du lab ;
        * le port répond et le service est identifié — l'échec est alors côté
          scripts, pas côté cible.

        Sans cette distinction, le rapport accuserait un composant au hasard. Le
        message ne nomme donc une cause que lorsqu'une observation la soutient.
        """
        state, _svc, product, method = self._nmap_port_facts(xml_text, port)

        if state != "open":
            ctx.add_limitation(
                self.name,
                f"Port {port} sur {host} annoncé par les données amont mais vu "
                f"« {state} » par nmap : la source est périmée ou le flux est "
                "filtré. L'énumération SMB n'a donc pas eu lieu.",
            )
            return

        head = (
            f"Scripts nmap SMB sans résultat sur {host}:{port} : ni partages ni "
            "comptes n'ont pu être énumérés. Une absence de résultat ne vaut pas "
            "absence d'exposition."
        )
        if product:
            ctx.add_limitation(
                self.name,
                head + f" Le service répond pourtant et s'identifie comme « {product} » : "
                "l'échec est donc côté scripts nmap, pas côté cible. Relancer avec "
                "--script-trace, ou interroger le conteneur directement.",
            )
            return
        if method == "table":
            ctx.add_limitation(
                self.name,
                head + " Un service répond, mais nmap ne l'identifie que par son numéro "
                "de port (aucune bannière SMB lue). Cause non établie : sur un poste "
                f"local, {host} désigne la machine elle-même — sous Windows, c'est "
                "souvent le serveur SMB du système, pas le conteneur du lab. Vérifier "
                "qui écoute (netstat -ano puis tasklist) avant de conclure, et cibler "
                "le conteneur par son adresse ou depuis le réseau Docker.",
            )
            return
        ctx.add_limitation(
            self.name,
            head + " nmap n'a pas non plus identifié le service : la nature de "
            "l'écoute reste inconnue.",
        )

    @staticmethod
    def _nmap_port_facts(xml_text: str, port: int) -> tuple[str, str, str, str]:
        """Ce que nmap a **observé** sur un port : (état, service, produit, méthode).

        L'état vaut ``unknown`` quand le XML ne dit rien de ce port (sortie
        tronquée, hôte injoignable). On ne suppose alors ni ouvert ni fermé.
        """
        raw = _DOCTYPE_RE.sub("", xml_text or "")
        if not raw.strip():
            return "unknown", "", "", ""
        try:
            root = ET.fromstring(raw)  # noqa: S314 — DTD neutralisée ci-dessus
        except ET.ParseError:
            return "unknown", "", "", ""
        for port_el in root.iter("port"):
            if (port_el.get("portid") or "").strip() != str(port):
                continue
            state_el = port_el.find("state")
            state = ((state_el.get("state") if state_el is not None else "") or "unknown")
            svc = port_el.find("service")
            if svc is None:
                return state, "", "", ""
            return state, svc.get("name") or "", svc.get("product") or "", svc.get("method") or ""
        return "unknown", "", "", ""

    @staticmethod
    def parse_nmap_scripts(xml_text: str) -> dict[str, ET.Element]:
        """Extrait les éléments ``<script>`` SMB d'une sortie XML nmap.

        nmap écrit toujours ``<!DOCTYPE nmaprun>`` : on le retire avant de confier
        le document au parseur, qui refuse ainsi toute entité externe.
        """
        raw = _DOCTYPE_RE.sub("", xml_text or "")
        if not raw.strip():
            return {}
        try:
            root = ET.fromstring(raw)  # noqa: S314 — DTD neutralisée ci-dessus
        except ET.ParseError:
            return {}
        found: dict[str, ET.Element] = {}
        for script in root.iter("script"):
            name = script.get("id") or ""
            if name.startswith("smb-"):
                found[name] = script
        return found

    @staticmethod
    def parse_share_permissions(script: ET.Element) -> list[dict[str, str]]:
        """Lit les droits anonymes par partage dans ``smb-enum-shares``.

        nmap rend une ``<table key="\\\\hote\\partage">`` par partage, avec un
        ``<elem key="Anonymous access">`` qui vaut ``<none>``, ``READ`` ou
        ``READ/WRITE``. C'est cette information — et non la seule liste des
        partages — qui distingue une simple visibilité d'un droit réel.
        """
        shares: list[dict[str, str]] = []
        for table in script.findall("table"):
            key = table.get("key") or ""
            name = key.rsplit("\\", 1)[-1] if "\\" in key else key
            info = {
                (elem.get("key") or ""): (elem.text or "").strip()
                for elem in table.findall("elem")
            }
            shares.append({
                "name": name,
                "type": info.get("Type", ""),
                "access": info.get("Anonymous access", ""),
            })
        return shares

    @staticmethod
    def parse_nmap_users(script: ET.Element) -> list[str]:
        """Comptes rendus par ``smb-enum-users`` (vide si l'énumération échoue)."""
        users: list[str] = []
        output = script.get("output") or ""
        # Forme détaillée : « DOMAIN\user (RID: 1000) ».
        # nmap place cette forme dans l'attribut ``output`` (et non dans des
        # enfants ``<elem>``) pour ce script : se limiter aux ``<elem>`` rendait
        # la liste vide alors que la sortie contenait bien les comptes.
        for text in _user_lines(script):
            found = _RID_USER_RE.search(text)
            if found:
                users.append(f"{found.group(1)}\\{found.group(2)}")
        # Forme compacte : « Domain: X; Users: a, b ».
        for line in output.splitlines():
            found = _DOMAIN_USERS_RE.search(line)
            if found:
                for name in found.group(2).split(","):
                    candidate = name.strip()
                    if candidate:
                        users.append(f"{found.group(1)}\\{candidate}")
        return sorted(dict.fromkeys(users))

    def _report_nmap_scripts(self, ctx: Context, host: str, port: int,
                             scripts: dict[str, ET.Element]) -> None:
        """Transforme les résultats des scripts en constats, sans extrapoler."""
        for name, script in scripts.items():
            output = script.get("output") or ""
            if output.lstrip().upper().startswith("ERROR"):
                # Un échec de script n'est pas un défaut de la cible : on le
                # journalise pour rester honnête sur ce qui n'a pas été obtenu.
                ctx.log(
                    self.name,
                    f"{name} sur {host}:{port} : {output.strip()[:200]}",
                )

        shares_script = scripts.get("smb-enum-shares")
        if shares_script is not None:
            shares = self.parse_share_permissions(shares_script)
            # Un partage IPC (canal nommé) accepte légitimement l'anonyme : seul
            # un partage disque donne la main sur des fichiers.
            disks = [s for s in shares if "IPC" not in s["type"].upper()]
            writable = [s for s in disks if "WRITE" in s["access"].upper()]
            readable = [
                s for s in disks
                if "READ" in s["access"].upper() and s not in writable
            ]
            command = f"nmap -p {port} --script smb-enum-shares --script-args=smbport={port}"
            details = [
                f"\\\\{host}\\{s['name']} ({s['type'] or 'type inconnu'}) -> "
                f"Anonymous access: {s['access']}"
                for s in (writable + readable)
            ]
            evidence = " | ".join([command, *details])
            if writable:
                names = ", ".join(s["name"] for s in writable)
                ctx.add_finding(Finding(
                    host=host,
                    title=f"Écriture anonyme sur un partage SMB ({names})",
                    severity="high",
                    detail=(
                        f"Le serveur SMB accorde un accès anonyme en **lecture/écriture** "
                        f"sur {names}. Un attaquant du réseau peut y déposer des fichiers "
                        "(charge utile, page web, tâche planifiée) sans aucun identifiant, "
                        "ce qui sert de tremplin pour une exécution de code ou une "
                        "exfiltration de données."
                    ),
                    evidence=evidence,
                    source_module=self.name,
                    confidence="confirmed",
                    attack_refs=["T1135", "T1105"],
                    dedup_key="smb-anon-write",
                    remediation=(
                        "Retirer le droit d'écriture au compte invité (« write list » vide, "
                        "« read only = yes » côté Samba), désactiver l'accès anonyme et "
                        "restreindre SMB au réseau d'administration (CIS Control 4, "
                        "ANSSI — Guide d'hygiène, mesure 11)."
                    ),
                    steps=[
                        f"nmap -p {port} --script smb-enum-shares "
                        f"--script-args=smbport={port} {host}",
                        "Constater « Anonymous access: READ/WRITE » sur le partage",
                        "Après correctif : « Anonymous access: <none> »",
                    ],
                ))
            if readable:
                names = ", ".join(s["name"] for s in readable)
                ctx.add_finding(Finding(
                    host=host,
                    title=f"Lecture anonyme d'un partage SMB ({names})",
                    severity="medium",
                    detail=(
                        f"Le serveur accorde un accès anonyme en lecture sur {names}. "
                        "Le contenu des fichiers devient consultable sans identifiant."
                    ),
                    evidence=evidence,
                    source_module=self.name,
                    confidence="confirmed",
                    attack_refs=["T1135"],
                    dedup_key="smb-anon-read",
                    remediation=(
                        "Exiger une authentification pour tout partage de fichiers et "
                        "appliquer le moindre privilège par groupe."
                    ),
                ))

        users_script = scripts.get("smb-enum-users")
        if users_script is not None:
            users = self.parse_nmap_users(users_script)
            if users:
                ctx.add_finding(Finding(
                    host=host,
                    title=f"Comptes SMB énumérés sans authentification ({len(users)})",
                    severity="high",
                    detail=(
                        "Les comptes locaux ou de domaine ont pu être listés sans "
                        f"identifiant : {', '.join(users[:12])}"
                        + ("…" if len(users) > 12 else "")
                        + ". Cette liste alimente directement une attaque par mot de "
                        "passe ou par pulvérisation."
                    ),
                    evidence=f"nmap -p {port} --script smb-enum-users "
                             f"--script-args=smbport={port} | {', '.join(users[:12])}",
                    source_module=self.name,
                    confidence="confirmed",
                    attack_refs=["T1087", "T1135"],
                    dedup_key="smb-users-enumerated",
                    remediation=(
                        "Interdire l'énumération anonyme (RestrictAnonymous, "
                        "« restrict anonymous = 2 » côté Samba) et limiter les partages "
                        "aux utilisateurs authentifiés."
                    ),
                    steps=[
                        f"nmap -p {port} --script smb-enum-users "
                        f"--script-args=smbport={port} {host}",
                        "Constater la liste des comptes",
                    ],
                ))
            elif re.search(r"error|fault", users_script.get("output") or "", re.IGNORECASE):
                # Un refus d'accès serait un bon signe ; un échec technique, non.
                ctx.add_limitation(
                    self.name,
                    f"Liste des comptes SMB non obtenue sur {host}:{port} : le script "
                    "smb-enum-users a échoué (SAMR/LSA). L'échec est technique, donc "
                    "l'énumération reste à mener — ce n'est pas un durcissement prouvé.",
                )

        os_script = scripts.get("smb-os-discovery")
        if os_script is not None:
            output = os_script.get("output") or ""
            match = re.search(r"OS:\s*(.+)", output)
            if match:
                details = [f"OS: {match.group(1).strip()}"]
                for label in ("Computer name", "Domain name", "Workgroup", "NetBIOS computer name"):
                    found = re.search(rf"{label}:\s*(.+)", output)
                    if found:
                        details.append(f"{label}: {found.group(1).strip()}")
                ctx.add_finding(Finding(
                    host=host, title="Système divulgué par SMB",
                    severity="low", detail=" | ".join(details),
                    evidence=f"nmap -p {port} --script smb-os-discovery "
                             f"--script-args=smbport={port}",
                    source_module=self.name, confidence="firm",
                    attack_refs=["T1018", "T1592"],
                    dedup_key="smb-os-disclosure",
                    remediation=(
                        "Limiter la divulgation d'informations système via SMB et "
                        "restreindre le service au réseau d'administration."
                    ),
                ))

        if re.search(r"message_signing:\s*disabled",
                     scripts.get("smb-security-mode").get("output", "")
                     if "smb-security-mode" in scripts else "", re.IGNORECASE):
            ctx.add_finding(Finding(
                host=host, title="Signature SMB désactivée",
                severity="medium",
                detail="La signature SMB est désactivée — expose à des attaques de relais.",
                evidence=f"nmap -p {port} --script smb-security-mode "
                         f"--script-args=smbport={port}",
                source_module=self.name, confidence="confirmed",
                attack_refs=["T1557"],
                dedup_key="smb-signing-disabled",
                remediation="Activer et imposer la signature SMB (SMB signing) sur les hôtes et le domaine.",
            ))

    # ------------------------------------------------------------------ #
    # Énumération réelle des partages (smbclient)
    # ------------------------------------------------------------------ #
    @staticmethod
    def smbclient_availability() -> str:
        """Comment smbclient peut être exécuté : ``"native"``, ``"docker"`` ou ``"none"``.

        ``smbclient`` est l'outil de référence pour lister des partages : il
        distingue une vraie session anonyme d'un simple refus. Il n'est
        toutefois pas fourni avec Windows. Plutôt que de renoncer — ce qui
        laissait le module muet sur le lab —, on l'exécute dans une image
        conteneurisée quand Docker est disponible.
        """
        if shutil.which("smbclient"):
            return "native"
        if shutil.which("docker"):
            return "docker"
        return "none"

    @staticmethod
    def build_smbclient_command(host: str, port: int, mode: str, *, legacy: bool = False) -> list[str]:
        """Construit la commande de listing des partages.

        ``legacy`` force SMB1 (dialecte ``NT1``) **des deux côtés** : le maximum
        du client et son minimum. Sans les deux, un client Samba moderne refuse
        la négociation (« Max protocol NT1 is less than min protocol SMB2 ») —
        c'est ce qui se produisait face à Samba 3.0.20 de Metasploitable.
        """
        target = host
        prefix: list[str] = ["smbclient"]
        if mode == "docker":
            # Depuis un conteneur, 127.0.0.1 désigne le conteneur lui-même : il
            # faut passer par le nom spécial qui pointe vers l'hôte Docker.
            target = "host.docker.internal" if host in LOOPBACK_HOSTS else host
            prefix = [
                "docker", "run", "--rm",
                "--add-host=host.docker.internal:host-gateway",
                "--entrypoint", "smbclient", SMB_CLIENT_IMAGE,
            ]
        cmd = [*prefix, "-L", f"//{target}", "-p", str(port), "-N"]  # -N = session null
        if legacy:
            cmd += ["-m", "NT1", "--option=client min protocol=NT1"]
        return cmd

    @staticmethod
    def parse_smbclient(output: str) -> dict[str, object]:
        """Extrait les faits **observés** de la sortie de ``smbclient -L``.

        Retourne un dictionnaire avec :

        - ``anonymous`` : le serveur a accepté une session sans identifiants ;
        - ``shares`` : liste de ``(nom, type, commentaire)`` ;
        - ``server`` : chaîne de version du serveur, si divulguée ;
        - ``denied`` : le serveur a refusé la session anonyme (bon signe).
        """
        lowered = output.lower()
        # Le motif exige un type littéral (Disk/IPC/Printer) : les lignes de
        # titre et de séparation de smbclient ne peuvent donc pas être capturées.
        shares = [
            (name, kind, comment.strip())
            for name, kind, comment in _SHARE_RE.findall(output)
        ]
        server = None
        found = _SAMBA_RE.search(output)
        if found:
            server = found.group(1).strip()
        return {
            "anonymous": ANONYMOUS_OK in lowered,
            "shares": shares,
            "server": server,
            "denied": "nt_status_logon_failure" in lowered or "access_denied" in lowered,
        }

    def _run_smbclient(self, ctx: Context, host: str, port: int) -> tuple[str, str, bool] | None:
        """Liste les partages. Retourne ``(sortie, mode, smb1)`` ou ``None``.

        Deux tentatives au plus : protocole négocié normalement, puis repli SMB1
        si — et seulement si — l'échec est bien un échec de négociation. Un
        refus d'authentification n'est pas un échec de protocole : le rejouer
        en SMB1 ne servirait à rien et brouillerait le diagnostic.
        """
        mode = self.smbclient_availability()
        if mode == "none":
            ctx.log(
                self.name,
                "smbclient absent et Docker indisponible : énumération des partages "
                "impossible (seule la négociation protocolaire est vérifiée).",
            )
            return None

        for legacy in (False, True):
            cmd = self.build_smbclient_command(host, port, mode, legacy=legacy)
            ctx.log(self.name, f"smbclient ({mode}{', SMB1' if legacy else ''}) : {' '.join(cmd)}")
            self.stealth.sleep()
            try:
                res = subprocess.run(
                    cmd, check=False, capture_output=True, text=True,
                    # Le premier lancement en mode Docker télécharge l'image.
                    timeout=240 if mode == "docker" else 60,
                    stdin=subprocess.DEVNULL,
                )
            except subprocess.TimeoutExpired:
                ctx.log(self.name, f"smbclient : timeout sur {host}:{port}.")
                return None
            except FileNotFoundError:  # pragma: no cover - dépend de l'hôte
                ctx.log(self.name, "smbclient : binaire introuvable à l'exécution.")
                return None

            output = (res.stdout or "") + (res.stderr or "")
            lowered = output.lower()
            if any(signature in lowered for signature in NEGOTIATION_FAILURES) and not legacy:
                ctx.log(self.name, "négociation refusée : nouvelle tentative en SMB1 (NT1).")
                continue
            return output, mode, legacy
        return None

    def _smbclient_shares(self, ctx: Context, host: str, port: int) -> None:
        """Énumère les partages et publie ce qui est réellement observé."""
        result = self._run_smbclient(ctx, host, port)
        if result is None:
            return
        output, mode, legacy = result
        facts = self.parse_smbclient(output)
        dialect = "SMB1 (NT1)" if legacy else "négocié"

        if not facts["anonymous"] and not facts["shares"]:
            if facts["denied"]:
                ctx.log(self.name, "session anonyme refusée par le serveur : pas de partage listé.")
            else:
                ctx.log(self.name, "smbclient n'a rendu aucun partage exploitable.")
            return

        shares: list[tuple[str, str, str]] = facts["shares"]  # type: ignore[assignment]
        names = [name for name, _, _ in shares]
        unusual = [name for name in names if name.lower() not in STANDARD_SHARES]
        tool = "smbclient" if mode == "native" else f"smbclient (conteneur {SMB_CLIENT_IMAGE})"
        evidence = (
            f"{tool} -L //{host} -p {port} -N ({dialect}) | "
            f"session anonyme acceptée | partages : {', '.join(names) if names else 'aucun'}"
        )
        if facts["server"]:
            evidence += f" | serveur : {facts['server']}"

        if facts["anonymous"]:
            ctx.add_finding(Finding(
                host=host,
                title=f"Session SMB anonyme acceptée ({len(names)} partage(s) listés)",
                severity="high",
                detail=(
                    "Le serveur SMB accepte une session **sans aucun identifiant** et expose "
                    f"la liste de ses partages ({', '.join(names) if names else 'aucun'}). "
                    "Un attaquant du réseau obtient ainsi une cartographie complète des "
                    "volumes partagés, ainsi que le nom et la version du serveur, sans "
                    "laisser de trace d'authentification."
                ),
                evidence=evidence,
                source_module=self.name,
                confidence="confirmed",
                attack_refs=["T1135", "T1087"],
                # Clé sans le port : la même faiblesse sur deux ports est une
                # seule cause racine. Les preuves de chaque port sont conservées,
                # donc le rapport montre bien la couverture réelle.
                dedup_key="smb-null-session",
                remediation=(
                    "Désactiver l'accès anonyme SMB : « restrict anonymous = 2 » et "
                    "« map to guest = never » côté Samba, RestrictNullSessAccess côté "
                    "Windows ; restreindre SMB au réseau d'administration (CIS Control 4, "
                    "ANSSI — Guide d'hygiène, mesure 11)."
                ),
                steps=[
                    f"smbclient -L //{host} -p {port} -N",
                    "Constater la liste des partages sans fournir d'identifiants",
                    "Après correctif : la commande doit renvoyer NT_STATUS_ACCESS_DENIED",
                ],
            ))

        if unusual:
            ctx.add_finding(Finding(
                host=host,
                title=f"Partages SMB non standards exposés ({len(unusual)})",
                severity="medium",
                detail=(
                    f"Outre les partages administratifs habituels, le serveur expose "
                    f"{', '.join(unusual)}. Un partage applicatif accessible en anonyme est "
                    "souvent inscriptible : il permet de déposer un fichier piégé ou de "
                    "lire des données métier."
                ),
                evidence=evidence,
                source_module=self.name,
                confidence="confirmed",
                attack_refs=["T1135"],
                dedup_key="smb-unusual-shares",
                remediation=(
                    "Retirer les partages non nécessaires, exiger une authentification et "
                    "appliquer le moindre privilège sur chaque volume."
                ),
            ))

        if facts["server"]:
            ctx.add_finding(Finding(
                host=host,
                title="Version du serveur SMB divulguée",
                severity="low",
                detail=f"Le serveur annonce « {facts['server']} » en clair dans le listing anonyme.",
                evidence=evidence,
                source_module=self.name,
                confidence="firm",
                attack_refs=["T1592"],
                dedup_key="smb-version",
                remediation=(
                    "Masquer la version du serveur SMB (mise à jour régulière et "
                    "durcissement de la bannière) ; la divulgation facilite le ciblage "
                    "d'exploits connus."
                ),
            ))
