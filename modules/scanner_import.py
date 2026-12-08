"""scanner_import.py — réinjecte un rapport de scanner existant dans la mission.

Un pentester n'arrive presque jamais sur un terrain vierge : il y a déjà un
Nessus, un OpenVAS ou un rapport d'audit précédent. Ce module permet de partir
de ce matériau au lieu de tout rescanner, tout en gardant les garanties du bot.

Ce qui est repris du fichier (format ``.nessus`` v2, documenté par Tenable) :

* les **hôtes** et leurs **services** (port, protocole, nom de service), ce qui
  suffit aux modules aval (énumération web, matching CVE, raisonnement) ;
* les **constats** ``ReportItem`` : sévérité 0–4, ``pluginID``, description,
  solution, CVE et ``cvss3_base_score`` quand il est présent.

Trois règles non négociables, héritées de l'audit :

1. **Le périmètre s'applique aussi à l'import.** Un hôte présent dans le fichier
   mais absent du périmètre est ignoré, et l'ignorance est **déclarée** : sans
   cela, le rapport laisserait croire qu'il a été couvert.
2. **Rien n'est promu en preuve.** Un constat importé reste
   ``confidence="scanner"`` : le fichier affirme, le bot n'a pas vérifié. Il ne
   peut donc pas devenir un constat « confirmé » par simple import.
3. **Rien n'est inventé.** Un fichier illisible, un format inconnu ou une
   sévérité 0 ne produisent aucun constat ; les deux premiers sont déclarés
   comme limites de collecte, le troisième est simplement compté.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from core.context import Context, Finding, Host, Service
from core.scope import Scope
from modules.base import Module

#: Taille maximale lue (un export de plusieurs milliers d'hôtes reste dessous).
MAX_REPORT_BYTES = 64 * 1024 * 1024

#: Toute déclaration d'entité est refusée (XXE, expansion d'entités).
ENTITY_RE = re.compile(rb"<!ENTITY", re.IGNORECASE)

#: DOCTYPE : seul le nom d'élément racine est conservé pour contrôle.
DOCTYPE_RE = re.compile(rb"<!DOCTYPE\s+([A-Za-z0-9_.:\-]+)", re.IGNORECASE)

#: Racine attendue d'un export Nessus v2.
NESSUS_ROOT = b"nessusclientdata_v2"

#: Correspondance sévérité Nessus (0–4) → sévérité interne.
SEVERITY_MAP = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}

#: Le module ne lit que ces fichiers.
SUPPORTED_SUFFIXES = (".nessus", ".xml")


class ScannerImport(Module):
    """Importe un export Nessus v2 comme point de départ de la mission."""

    name = "scanner-import"
    phase = "recon"
    #: Le fichier est une donnée d'entrée, pas une action réseau : aucune
    #: technique ATT&CK n'est revendiquée par l'import lui-même.
    attack_refs: list[str] = []

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        # Sans fichier fourni, le module ne doit pas exister dans la mission :
        # le moteur l'ignore via ``is_active()``.
        self.enabled = self.path is not None

    def should_run(self, ctx: Context) -> bool:
        return self.path is not None

    # ------------------------------------------------------------------ #
    def run(self, ctx: Context, scope: Scope) -> None:
        if self.path is None:  # contexte -O : on ne dépend pas de should_run()
            return
        payload = self._read(ctx)
        if payload is None:
            return
        root = self._parse(ctx, payload)
        if root is None:
            return
        if root.tag.lower() != NESSUS_ROOT.decode():
            ctx.add_limitation(
                self.name,
                f"Rapport scanner de format non reconnu (racine <{root.tag}> au lieu de "
                "<NessusClientData_v2>) : aucun constat n'a été importé.",
            )
            return
        self._import_nessus(ctx, scope, root)

    # ------------------------------------------------------------------ #
    def _read(self, ctx: Context) -> bytes | None:
        path = self.path
        if path is None:
            return None
        if path.suffix.lower() not in SUPPORTED_SUFFIXES:
            ctx.log(self.name, f"Extension inattendue pour {path.name} : traitement quand même.")
        if not path.is_file():
            ctx.log(self.name, f"Fichier d'import introuvable : {path}")
            ctx.add_limitation(
                self.name,
                f"Rapport scanner introuvable ({path.name}) : la mission a démarré sans "
                "les données de ce scan, donc sans les hôtes qu'il contenait.",
            )
            return None
        raw = path.read_bytes()
        if len(raw) > MAX_REPORT_BYTES:
            ctx.log(self.name, f"Rapport trop volumineux ({len(raw)} o), import annulé.")
            ctx.add_limitation(
                self.name,
                f"Rapport scanner trop volumineux ({len(raw)} o > {MAX_REPORT_BYTES} o) : "
                "aucun constat n'a été importé.",
            )
            return None
        if not raw.strip():
            ctx.log(self.name, "Rapport vide.")
            ctx.add_limitation(self.name, "Rapport scanner vide : aucun constat importé.")
            return None
        return raw

    def _parse(self, ctx: Context, raw: bytes) -> ET.Element | None:
        """Analyse le XML en neutralisant les vecteurs classiques (XXE)."""
        if ENTITY_RE.search(raw):
            ctx.log(self.name, "Rapport refusé : déclaration d'entité (XXE).")
            ctx.add_limitation(
                self.name,
                "Rapport scanner refusé : il contient une déclaration d'entité XML "
                "(vecteur XXE). Aucun constat n'a été importé.",
            )
            return None
        doctype = DOCTYPE_RE.search(raw)
        if doctype is not None:
            end = raw.find(b">", doctype.end())
            if end != -1:
                raw = raw[: doctype.start()] + raw[end + 1 :]
        try:
            return ET.fromstring(raw)  # noqa: S314 — entités refusées, DTD retirée
        except ET.ParseError as exc:
            ctx.log(self.name, f"Rapport illisible : {exc}")
            ctx.add_limitation(
                self.name,
                f"Rapport scanner illisible ({exc}) : aucun constat n'a été importé, "
                "la couverture de ces hôtes reste inconnue.",
            )
            return None

    # ------------------------------------------------------------------ #
    def _import_nessus(self, ctx: Context, scope: Scope, root: ET.Element) -> None:
        imported_hosts = 0
        imported_findings = 0
        skipped_hosts: list[str] = []
        skipped_ports: set[int] = set()
        informational = 0

        for report_host in root.iter("ReportHost"):
            tags = {
                tag.get("name", ""): (tag.text or "").strip()
                for tag in report_host.findall("./HostProperties/tag")
            }
            address = tags.get("host-ip") or report_host.get("name", "")
            address = address.strip()
            if not address:
                continue
            if not scope.is_in_scope(address):
                skipped_hosts.append(address)
                continue

            host = ctx.add_host(
                address,
                hostname=tags.get("host-fqdn") or tags.get("hostname") or "",
            )
            if not host.os_guess:
                host.os_guess = tags.get("operating-system", "")
            imported_hosts += 1

            for item in report_host.findall("./ReportItem"):
                severity_code = _to_int(item.get("severity"), default=-1)
                port = _to_int(item.get("port"), default=0)
                proto = (item.get("protocol") or "tcp").lower()

                if severity_code < 0:
                    continue  # sévérité absente : donnée inexploitable
                if scope.allowed_ports and port not in scope.allowed_ports:
                    if port:
                        skipped_ports.add(port)
                    continue

                self._add_service(ctx, host, item, port, proto)

                if severity_code == 0:
                    informational += 1
                    continue
                finding = self._build_finding(address, item, severity_code, port)
                ctx.add_finding(finding)
                imported_findings += 1

        self._summarise(
            ctx, imported_hosts, imported_findings, informational, skipped_hosts, skipped_ports
        )

    def _add_service(
        self, ctx: Context, host: Host, item: ET.Element, port: int, proto: str
    ) -> None:
        """Enregistre le service vu par le scanner, une seule fois par port."""
        if port <= 0:
            return  # constat « général », sans port associé
        if any(s.port == port and s.proto == proto for s in host.services):
            return
        host.services.append(
            Service(
                host=host.address,
                port=port,
                proto=proto,
                name=(item.get("svc_name") or "").strip(),
                # Provenance explicite : le service vient d'un tiers, il n'a pas
                # été sondé par le bot. Les modules aval ne doivent pas le
                # présenter comme une identification directe.
                method="scanner",
            )
        )
        ctx.log(self.name, f"Service importé {host.address}:{port}/{proto} ({item.get('svc_name', '?')})")

    def _build_finding(self, address: str, item: ET.Element, code: int, port: int) -> Finding:
        plugin_id = (item.get("pluginID") or "").strip()
        title = (item.get("pluginName") or f"Plugin {plugin_id}").strip()
        cves = [
            (el.text or "").strip()
            for el in item.findall("./cve")
            if (el.text or "").strip()
        ]
        output = (item.findtext("./plugin_output") or "").strip()
        description = (item.findtext("./description") or "").strip()
        solution = (item.findtext("./solution") or "").strip()
        risk_factor = (item.findtext("./risk_factor") or "").strip()
        cvss = _to_float(item.findtext("./cvss3_base_score") or item.findtext("./cvss_base_score"))

        detail_parts = [description or f"Signalé par le plugin {plugin_id}."]
        if len(cves) > 1:
            detail_parts.append("CVE associées : " + ", ".join(cves) + ".")
        if risk_factor:
            detail_parts.append(f"Risque évalué par le scanner : {risk_factor}.")
        detail_parts.append(
            "Constat importé d'un scanner tiers, non rejoué par cet outil : "
            "il doit être confirmé avant d'être présenté comme une vulnérabilité."
        )

        evidence_parts = [f"pluginID {plugin_id}"]
        if port:
            evidence_parts.append(f"port {port}")
        source_name = self.path.name if self.path else "rapport"
        evidence = f"Import {source_name} — " + ", ".join(evidence_parts)
        if output:
            evidence += f" — sortie : {output[:300]}"

        steps = [
            f"Rejouer le plugin {plugin_id} ({title}) dans le scanner d'origine",
            "Confirmer manuellement le constat sur la cible avant remédiation",
        ]

        return Finding(
            host=address,
            title=title,
            severity=SEVERITY_MAP.get(code, "medium"),
            detail=" ".join(detail_parts),
            evidence=evidence,
            source_module=self.name,
            cve=cves[0] if cves else "",
            # ``cvss3_base_score`` du scanner est une mesure : on la garde telle
            # quelle. Absente, le scoring retombera sur son estimation marquée.
            cvss=cvss,
            # Un fichier n'est pas une preuve : rien ne devient « confirmé ».
            confidence="scanner",
            remediation=solution or (
                "Appliquer la correction préconisée par l'éditeur du plugin, "
                "puis vérifier que le constat disparaît au scan suivant."
            ),
            steps=steps,
            # Cause racine = plugin. Deux ports touchés par le même plugin sur le
            # même hôte sont une seule faiblesse, vue deux fois.
            dedup_key=f"nessus-{plugin_id}" if plugin_id else "",
            attack_refs=[],
        )

    def _summarise(
        self,
        ctx: Context,
        hosts: int,
        findings: int,
        informational: int,
        skipped_hosts: list[str],
        skipped_ports: set[int],
    ) -> None:
        ctx.log(
            self.name,
            f"Import terminé : {hosts} hôte(s), {findings} constat(s), "
            f"{informational} informatif(s) ignoré(s).",
        )
        if skipped_hosts:
            listed = ", ".join(sorted(set(skipped_hosts))[:5])
            extra = "" if len(set(skipped_hosts)) <= 5 else "…"
            ctx.log(self.name, f"Hôtes hors périmètre ignorés : {listed}{extra}")
            ctx.add_limitation(
                self.name,
                f"{len(set(skipped_hosts))} hôte(s) du rapport scanner étaient hors "
                f"périmètre et n'ont pas été importés ({listed}{extra}) : ces hôtes "
                "ne sont donc pas couverts par cette mission.",
            )
        if skipped_ports:
            listed = ", ".join(str(p) for p in sorted(skipped_ports)[:6])
            ctx.log(self.name, f"Ports hors périmètre ignorés : {listed}")
            ctx.add_limitation(
                self.name,
                f"Constat(s) écarté(s) sur des ports non autorisés par le périmètre "
                f"({listed}) : ces services ne sont pas couverts par cette mission.",
            )
        if hosts == 0:
            ctx.add_limitation(
                self.name,
                "Aucun hôte exploitable n'a été importé du rapport scanner : "
                "le fichier ne contenait aucun hôte dans le périmètre.",
            )


def _to_int(value: str | None, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _to_float(value: str | None) -> float | None:
    """Convertit un score CVSS texte ; ``None`` si absent ou illisible."""
    try:
        score = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return score if score > 0 else None
