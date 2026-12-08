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
* timeout configurable et ports restreints au périmètre.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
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
    ):
        self.stealth = stealth or get_profile("quiet")
        self.base_args = ["-sV", *self.stealth.nmap_args()]
        self.extra_args = extra_args or []
        self.timeout = timeout
        self.skip_host_discovery = skip_host_discovery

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

        for address in list(ctx.hosts.keys()):
            guard(scope, address)  # refuse si hors périmètre
            # Le filtrage de ports doit être vérifié AVANT le scan : si le
            # périmètre n'autorise que 80/443, on ne scanne pas autre chose.
            if scope.allowed_ports:
                for port in sorted(scope.allowed_ports):
                    guard(scope, address, port=port)
            self._scan_host(ctx, address, scope)
            self.stealth.sleep()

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
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "scan.xml"
            try:
                cmd = self._scan_command(address, scope, xml_path)
            except ValueError as exc:
                ctx.log(self.name, str(exc))
                return

            ctx.log(self.name, f"Scan : {' '.join(cmd)}")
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
                ctx.log(self.name, f"Timeout après {self.timeout}s sur {address}")
                return
            except OSError as exc:
                ctx.log(self.name, f"Échec d'exécution de nmap : {exc}")
                return

            if result.returncode not in (0, 1):
                ctx.log(self.name, f"nmap a échoué (code {result.returncode}) : {result.stderr.strip()[:300]}")
            elif result.stderr.strip():
                ctx.log(self.name, f"nmap stderr : {result.stderr.strip()[:300]}")

            if not xml_path.exists():
                ctx.log(self.name, f"Pas de sortie XML pour {address}")
                return
            self._parse(ctx, address, xml_path)

    def _parse(self, ctx: Context, address: str, xml_path: Path) -> None:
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
        raw = xml_path.read_bytes()
        if len(raw) > MAX_XML_BYTES:
            ctx.log(self.name, f"XML nmap trop volumineux ({len(raw)} o) pour {address}")
            return
        if ENTITY_RE.search(raw):
            ctx.log(self.name, f"XML nmap refusé (déclaration d'entité) pour {address}")
            return
        doctype = DOCTYPE_RE.search(raw)
        if doctype is not None:
            if doctype.group(1).lower() != b"nmaprun":
                ctx.log(self.name, f"XML nmap refusé (DOCTYPE inattendu) pour {address}")
                return
            end = raw.find(b">", doctype.end())
            raw = raw[: doctype.start()] + raw[end + 1 :] if end != -1 else raw
        try:
            root = ET.fromstring(raw)  # noqa: S314 — entités et DTD neutralisées ci-dessus
        except ET.ParseError as exc:
            ctx.log(self.name, f"XML nmap illisible pour {address} : {exc}")
            return

        host = ctx.add_host(address)
        count = 0
        for host_el in root.findall("host"):
            for osmatch in host_el.findall("./os/osmatch"):
                host.os_guess = osmatch.get("name", "")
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
                host.services.append(svc)
                count += 1
                hint = " (hypothèse de port)" if svc.method == "table" else ""
                ctx.log(self.name,
                        f"Ouvert {address}:{portid} -> {svc.name} {svc.product} {svc.version}{hint}".rstrip())
        ctx.log(self.name, f"{count} service(s) ouvert(s) sur {address}")
