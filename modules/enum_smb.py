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

from core.context import Context, Finding
from core.scope import Scope, ScopeViolation, guard
from core.stealth import StealthProfile, get_profile
from modules.base import Module

#: Ports canoniques de SMB / NetBIOS.
SMB_PORTS = (445, 139)

#: Noms de service qui désignent SMB dans une sortie nmap.
SMB_NAME_HINTS = ("microsoft-ds", "netbios-ssn", "smb", "netbios")

#: Noms rendus par nmap quand il n'a pas su identifier le service.
UNIDENTIFIED_NAMES = ("", "unknown", "tcpwrapped", "unidentified")

#: Nombre maximal de ports « non identifiés » sondés par hôte.
MAX_UNKNOWN_PROBES = 8

#: Nombre maximal de ports SMB dont on énumère les partages (borne de requêtes).
MAX_SHARE_PORT_ENUM = 3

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
            if any(port in SMB_PORTS for port in ports):
                self._nmap_smb(ctx, host, ports)
            else:
                ctx.log(
                    self.name,
                    f"SMB sur port non standard {ports} : scripts nmap non applicables "
                    "(nmap les restreint à 139/445), smbclient utilisé si présent.",
                )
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
    def _nmap_smb(self, ctx: Context, host: str, ports: list[int]) -> None:
        if not shutil.which("nmap"):
            ctx.log(self.name, "nmap introuvable, scripts SMB ignorés.")
            return
        scripts = "smb-os-discovery,smb-enum-shares,smb-enum-users,smb-security-mode"
        port_arg = ",".join(str(port) for port in sorted(ports))
        cmd = ["nmap", "-p", port_arg, f"--script={scripts}",
               f"-T{self.stealth.nmap_timing}", "-Pn", host]
        ctx.log(self.name, f"nmap SMB : {' '.join(cmd)}")
        try:
            # stdin explicite : sans lui, Windows échoue (WinError 6) quand le
            # parent n'a pas de descripteur 0 valide (mission pipée, service, GUI).
            res = subprocess.run(cmd, check=False, capture_output=True, text=True,
                                 timeout=300, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            ctx.log(self.name, f"Timeout nmap SMB sur {host}")
            return
        out = res.stdout or ""
        self._parse_nmap_smb(ctx, host, out)

    def _parse_nmap_smb(self, ctx: Context, host: str, out: str) -> None:
        # OS Windows détecté
        m = re.search(r"OS:\s*(.+)", out)
        if m:
            ctx.add_finding(Finding(
                host=host, title="OS détecté via SMB",
                severity="info", detail=m.group(1).strip(),
                evidence="nmap smb-os-discovery", source_module=self.name,
                attack_refs=["T1018"],
            ))
        # Partages énumérés
        shares = re.findall(r"\\\\[^\\]+\\([^\s:]+)", out)
        shares = sorted(set(shares))
        if shares:
            ctx.add_finding(Finding(
                host=host, title=f"Partages SMB énumérés ({len(shares)})",
                severity="medium", detail="Partages : " + ", ".join(shares),
                evidence="nmap smb-enum-shares", source_module=self.name,
                attack_refs=["T1135"],
                remediation="Restreindre l'accès aux partages, désactiver les sessions null, "
                            "appliquer le principe du moindre privilège.",
            ))
        # Signing désactivé = classique en AD
        if re.search(r"message_signing:\s*disabled", out, re.IGNORECASE):
            ctx.add_finding(Finding(
                host=host, title="Signature SMB désactivée",
                severity="medium",
                detail="La signature SMB est désactivée — expose à des attaques de relais.",
                evidence="nmap smb-security-mode", source_module=self.name,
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
            target = "host.docker.internal" if host in ("127.0.0.1", "localhost", "::1") else host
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
