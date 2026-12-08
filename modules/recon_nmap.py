"""recon_nmap.py — Phase recon : orchestration de nmap.

Le bot ne réinvente pas le scan : il pilote nmap (``-sV`` pour les versions),
parse le XML et remplit le Context. Les phases suivantes s'appuient dessus.

Durcissements apportés :

* **validation de la cible** avant construction de la ligne de commande : une
  entrée de ``scope.yaml`` commençant par ``-`` ne peut pas devenir une option
  nmap (injection d'arguments) ;
* **contrôle du code retour et de ``stderr``** : un nmap qui échoue (droits
  insuffisants, cible morte) est journalisé, plus confondu avec « aucun port
  ouvert » ;
* **parsing XML protégé** : refus des déclarations d'entité (XXE / billion
  laughs), DOCTYPE légitime ``nmaprun`` tolérée puis retirée avant analyse, et
  capture de ``ET.ParseError`` pour ne pas perdre les hôtes suivants ;
* **``-Pn``** activé : en test de pentest, une cible qui filtre l'ICMP ne doit
  pas produire un faux négatif silencieux ;
* timeout configurable et ports restreints au périmètre ;
* **scan de plusieurs hôtes en parallèle borné** : le nombre de nmap simultanés
  est plafonné (et retombe à 1 en profil ``ghost``), puis les résultats sont
  appliqués au contexte dans l'ordre des hôtes — deux missions identiques
  produisent donc le même rapport.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from core.context import Context, Service
from core.scope import Scope, guard
from core.stealth import StealthProfile, get_profile
from modules.base import Module

#: Un nom d'hôte valide, sans caractère de contrôle ni option.
SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]]{1,253}$")

#: Taille maximale de XML acceptée (un hôte très bavard reste sous 32 Mo).
MAX_XML_BYTES = 32 * 1024 * 1024

#: Déclaration DOCTYPE : on ne garde que le nom d'élément racine.
DOCTYPE_RE = re.compile(rb"<!DOCTYPE\s+([A-Za-z0-9_.:\-]+)", re.IGNORECASE)

#: Toute déclaration d'entité est refusée (XXE, billion laughs, expansion).
ENTITY_RE = re.compile(rb"<!ENTITY", re.IGNORECASE)


def is_safe_target(target: str) -> bool:
    """True si la cible peut être passée telle quelle à nmap.

    Refuse explicitement ce qui ressemble à une option (``-sS``, ``--script``),
    à une liste (``10.0.0.1,10.0.0.2``) ou à une injection shell.
    """
    if not target or target.startswith("-") or "," in target:
        return False
    if not SAFE_TARGET_RE.match(target):
        return False
    try:
        ipaddress.ip_address(target.strip("[]"))
        return True
    except ValueError:
        return "." in target or target == "localhost"


@dataclass
class HostScan:
    """Résultat d'un scan pour **un** hôte, sans effet sur le contexte.

    Séparer la collecte de l'écriture est ce qui permet de scanner plusieurs
    hôtes en parallèle sans livrer le contexte à des écritures concurrentes.
    """

    address: str
    services: list[Service] = field(default_factory=list)
    os_guess: str = ""
    logs: list[str] = field(default_factory=list)
    #: Renseigné si le scan n'a pas abouti (timeout, nmap absent, XML illisible).
    error: str = ""


class NmapRecon(Module):
    name = "nmap-recon"
    phase = "recon"
    attack_refs = ["T1595", "T1046"]  # Active Scanning + Network Service Discovery

    def __init__(
        self,
        stealth: StealthProfile | None = None,
        extra_args: list[str] | None = None,
        *,
        timeout: int = 600,
        skip_host_discovery: bool = True,
        parallel: int = 4,
    ):
        self.stealth = stealth or get_profile("quiet")
        self.base_args = ["-sV", *self.stealth.nmap_args()]
        self.extra_args = extra_args or []
        self.timeout = timeout
        self.skip_host_discovery = skip_host_discovery
        self.parallel = max(1, parallel)

    def should_run(self, ctx: Context) -> bool:
        return not ctx.all_services()

    # ------------------------------------------------------------------ #
    def run(self, ctx: Context, scope: Scope) -> None:
        if not shutil.which("nmap"):
            ctx.log(self.name, "nmap introuvable. Installe-le : sudo apt install nmap")
            # Sans cartographie, toutes les phases suivantes sont aveugles : le
            # rapport doit le dire, sinon son absence de constats se lirait comme
            # une cible saine.
            ctx.add_limitation(
                self.name,
                "nmap introuvable : aucune découverte de ports ni de services n'a pu "
                "être menée, donc aucune surface n'a été analysée par les phases "
                "suivantes.",
            )
            return

        port_scope = (
            ",".join(str(port) for port in sorted(scope.allowed_ports))
            if scope.allowed_ports
            else f"top-{self.stealth.top_ports}"
        )
        ctx.log(self.name, f"Profil : {self.stealth.name} (timing -T{self.stealth.nmap_timing}, ports={port_scope})")

        addresses = list(ctx.hosts.keys())
        for address in addresses:
            guard(scope, address)  # refuse si hors périmètre
            # Le filtrage de ports doit être vérifié AVANT le scan : si le
            # périmètre n'autorise que 80/443, on ne scanne pas autre chose.
            if scope.allowed_ports:
                for port in sorted(scope.allowed_ports):
                    guard(scope, address, port=port)

        workers = self.worker_count(len(addresses))
        if workers <= 1:
            for address in addresses:
                self._apply(ctx, self._scan_host_safe(address, scope))
                self.stealth.sleep()
            return

        ctx.log(self.name, f"Scan parallèle borné : {workers} hôte(s) à la fois.")
        with ThreadPoolExecutor(max_workers=workers) as pool:
            scans = list(pool.map(lambda a: self._scan_host_safe(a, scope), addresses))
        # Application dans l'ordre des hôtes : l'ordre d'arrivée des scans ne doit
        # pas changer le contenu du rapport.
        for scan in scans:
            self._apply(ctx, scan)
        self.stealth.sleep()

    def worker_count(self, hosts: int) -> int:
        """Nombre d'hôtes scannés simultanément.

        Le profil ``ghost`` reste strictement séquentiel : multiplier les nmap
        simultanés rendrait la mission bien plus visible, ce qui contredirait la
        raison d'être de ce profil. Ailleurs, on plafonne à ``self.parallel``.
        """
        if self.stealth.name == "ghost":
            return 1
        return max(1, min(self.parallel, hosts))

    def _scan_command(self, address: str, scope: Scope, xml_path: Path | None = None) -> list[str]:
        """Construit la commande nmap (liste d'arguments, jamais de shell)."""
        if not is_safe_target(address):
            raise ValueError(f"cible refusée pour nmap (format invalide) : {address!r}")

        args = list(self.base_args)
        if scope.allowed_ports and "--top-ports" in args:
            index = args.index("--top-ports")
            del args[index:index + 2]

        cmd = ["nmap", *args, *self.extra_args]
        if self.skip_host_discovery and "-Pn" not in cmd:
            cmd.append("-Pn")
        if scope.allowed_ports:
            cmd.extend(["-p", ",".join(str(port) for port in sorted(scope.allowed_ports))])
        if xml_path is not None:
            cmd.extend(["-oX", str(xml_path)])
        cmd.append(address)
        return cmd

    # ------------------------------------------------------------------ #
    def _scan_host(self, ctx: Context, address: str, scope: Scope) -> None:
        """Version séquentielle : collecte puis application immédiate."""
        self._apply(ctx, self._scan_host_data(address, scope))

    def _scan_host_data(self, address: str, scope: Scope) -> HostScan:
        """Collecte le scan d'un hôte **sans écrire dans le contexte**.

        Plusieurs nmap peuvent ainsi tourner en même temps : seul le fil
        appelant remplit le contexte, qui n'est pas conçu pour l'écriture
        concurrente (listes partagées, journalisation ordonnée).
        """
        scan = HostScan(address=address)
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "scan.xml"
            try:
                cmd = self._scan_command(address, scope, xml_path)
            except ValueError as exc:
                scan.logs.append(str(exc))
                scan.error = "cible refusée"
                return scan

            scan.logs.append(f"Scan : {' '.join(cmd)}")
            try:
                result = subprocess.run(
                    cmd, check=False, capture_output=True, text=True, timeout=self.timeout,
                    # Windows : quand le processus parent n'a pas de stdin valide
                    # (exécution pipée, service, GUI), l'héritage du descripteur 0
                    # fait échouer CreateProcess avec WinError 6 « Descripteur non
                    # valide ». Un stdin explicite rend l'appel portable.
                    stdin=subprocess.DEVNULL,
                )
            except subprocess.TimeoutExpired:
                scan.logs.append(f"Timeout après {self.timeout}s sur {address}")
                scan.error = "timeout"
                return scan
            except OSError as exc:
                scan.logs.append(f"Échec d'exécution de nmap : {exc}")
                scan.error = "nmap non exécutable"
                return scan

            if result.returncode not in (0, 1):
                scan.logs.append(
                    f"nmap a échoué (code {result.returncode}) : {result.stderr.strip()[:300]}"
                )
            elif result.stderr.strip():
                scan.logs.append(f"nmap stderr : {result.stderr.strip()[:300]}")

            if not xml_path.exists():
                scan.logs.append(f"Pas de sortie XML pour {address}")
                scan.error = "pas de sortie XML"
                return scan
            return self._parse_file(address, xml_path, scan)

    def _scan_host_safe(self, address: str, scope: Scope) -> HostScan:
        """Collecte un hôte en isolant les pannes.

        Sans cette barrière, une exception inattendue sur un hôte interromprait
        le scan des suivants (et, en parallèle, ferait remonter l'exception du
        pool). Un hôte cassé doit coûter **un** hôte, pas la mission.
        """
        try:
            return self._scan_host_data(address, scope)
        except Exception as exc:  # barrière volontaire : journalisée, jamais silencieuse
            scan = HostScan(address=address)
            scan.logs.append(f"Erreur inattendue sur {address} : {exc!r}")
            scan.error = "erreur inattendue"
            return scan

    def _parse(self, ctx: Context, address: str, xml_path: Path) -> None:
        """Analyse un XML nmap puis l'applique au contexte (fil appelant)."""
        self._apply(ctx, self._parse_file(address, xml_path))

    def _apply(self, ctx: Context, scan: HostScan) -> None:
        """Écrit le résultat d'un scan dans le contexte.

        Appelée uniquement par le fil appelant : c'est le point où l'ordre des
        hôtes est fixé, donc celui où le rapport devient reproductible.
        """
        for message in scan.logs:
            ctx.log(self.name, message)
        if scan.error:
            return  # rien à enregistrer : l'échec est déjà journalisé
        host = ctx.add_host(scan.address)
        if scan.os_guess:
            host.os_guess = scan.os_guess
        host.services.extend(scan.services)
        ctx.log(self.name, f"{len(scan.services)} service(s) ouvert(s) sur {scan.address}")

    def _parse_file(
        self, address: str, xml_path: Path, scan: HostScan | None = None
    ) -> HostScan:
        """Parse le XML nmap en neutralisant le vecteur XXE.

        nmap écrit *toujours* ``<!DOCTYPE nmaprun>`` : refuser toute DTD, comme
        le faisait la version précédente, rejetait donc **tous** les scans réels
        et rendait la recon définitivement vide (faux négatif silencieux).

        Le vrai risque n'est pas la DOCTYPE mais les **déclarations d'entité**
        (XXE, expansion). On refuse donc :

        * toute ``<!ENTITY`` ;
        * toute DOCTYPE dont la racine n'est pas ``nmaprun`` ;
        * un XML anormalement gros.

        La DOCTYPE légitime est ensuite **retirée** avant analyse : le document
        confié à :mod:`xml.etree` ne contient plus aucune DTD.
        """
        scan = scan or HostScan(address=address)
        raw = xml_path.read_bytes()
        if len(raw) > MAX_XML_BYTES:
            scan.logs.append(f"XML nmap trop volumineux ({len(raw)} o) pour {address}")
            scan.error = "XML trop volumineux"
            return scan
        if ENTITY_RE.search(raw):
            scan.logs.append(f"XML nmap refusé (déclaration d'entité) pour {address}")
            scan.error = "XML refusé (entité)"
            return scan
        doctype = DOCTYPE_RE.search(raw)
        if doctype is not None:
            if doctype.group(1).lower() != b"nmaprun":
                scan.logs.append(f"XML nmap refusé (DOCTYPE inattendu) pour {address}")
                scan.error = "XML refusé (DOCTYPE)"
                return scan
            end = raw.find(b">", doctype.end())
            raw = raw[: doctype.start()] + raw[end + 1 :] if end != -1 else raw
        try:
            root = ET.fromstring(raw)  # noqa: S314 — entités et DTD neutralisées ci-dessus
        except ET.ParseError as exc:
            scan.logs.append(f"XML nmap illisible pour {address} : {exc}")
            scan.error = "XML illisible"
            return scan

        for host_el in root.findall("host"):
            for osmatch in host_el.findall("./os/osmatch"):
                scan.os_guess = osmatch.get("name", "")
                break
            for port_el in host_el.findall("./ports/port"):
                state = port_el.find("state")
                if state is None or state.get("state") != "open":
                    continue
                portid = int(port_el.get("portid", "0"))
                proto = port_el.get("protocol", "tcp")
                svc_el = port_el.find("service")
                svc = Service(
                    host=address,
                    port=portid,
                    proto=proto,
                    name=(svc_el.get("name", "") if svc_el is not None else ""),
                    product=(svc_el.get("product", "") if svc_el is not None else ""),
                    version=(svc_el.get("version", "") if svc_el is not None else ""),
                    method=(svc_el.get("method", "") if svc_el is not None else ""),
                )
                scan.services.append(svc)
                hint = " (hypothèse de port)" if svc.method == "table" else ""
                scan.logs.append(
                    f"Ouvert {address}:{portid} -> {svc.name} {svc.product} {svc.version}{hint}".rstrip()
                )
        return scan
