"""scanner_import.py — réinjecte un rapport de scanner existant dans la mission.

Un pentester n'arrive presque jamais sur un terrain vierge : il y a déjà un
Nessus, un OpenVAS ou un rapport d'audit précédent. Ce module permet de partir
de ce matériau au lieu de tout rescanner, tout en gardant les garanties du bot.

Deux formats sont reconnus **automatiquement** d'après l'élément racine, sans
dépendre de l'extension du fichier :

* **Nessus v2** (Tenable) — racine ``NessusClientData_v2`` : hôtes, services,
  constats ``ReportItem`` (sévérité 0–4, ``pluginID``, CVE, ``cvss3_base_score``) ;
* **OpenVAS/GVM** (Greenbone) — racine ``get_reports_response`` (sortie GMP
  ``get_reports``) ou ``report`` : résultats ``result`` avec ``host``, ``port``,
  ``nvt`` (``oid``, ``cvss_base``, ``refs`` CVE), ``threat`` et ``severity``.

Ce qui est repris dans les deux cas : les **hôtes** et leurs **services** (port,
protocole, nom de service), ce qui suffit aux modules aval (énumération web,
matching CVE, raisonnement), puis les **constats** avec leur gravité, leur score
CVSS quand le scanner en fournit un, leurs CVE et leur solution éditeur.

Trois règles non négociables, héritées de l'audit :

1. **Le périmètre s'applique aussi à l'import.** Un hôte présent dans le fichier
   mais absent du périmètre est ignoré, et l'ignorance est **déclarée** : sans
   cela, le rapport laisserait croire qu'il a été couvert.
2. **Rien n'est promu en preuve.** Un constat importé reste
   ``confidence="scanner"`` : le fichier affirme, le bot n'a pas vérifié. Il ne
   peut donc pas devenir un constat « confirmé » par simple import.
3. **Rien n'est inventé.** Un fichier illisible, un format inconnu ou une
   sévérité nulle ne produisent aucun constat ; les deux premiers sont déclarés
   comme limites de collecte, le troisième est simplement compté.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from core.context import Context, Finding, Host, Service
from core.cvss import severity_from_score
from core.scope import Scope
from modules.base import Module

#: Taille maximale lue (un export de plusieurs milliers d'hôtes reste dessous).
MAX_REPORT_BYTES = 64 * 1024 * 1024

#: Toute déclaration d'entité est refusée (XXE, expansion d'entités).
ENTITY_RE = re.compile(rb"<!ENTITY", re.IGNORECASE)

#: DOCTYPE : seul le nom d'élément racine est conservé pour contrôle.
DOCTYPE_RE = re.compile(rb"<!DOCTYPE\s+([A-Za-z0-9_.:\-]+)", re.IGNORECASE)

#: Racines reconnues → nom du format.
FORMAT_ROOTS: dict[str, str] = {
    "nessusclientdata_v2": "nessus",
    "get_reports_response": "openvas",
    # gvm-cli peut rendre directement l'élément <report> du rapport XML.
    "report": "openvas",
}

#: Racine attendue d'un export Nessus v2 (conservé pour la rétrocompatibilité).
NESSUS_ROOT = b"nessusclientdata_v2"

#: Correspondance sévérité Nessus (0–4) → sévérité interne.
SEVERITY_MAP = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}

#: Niveaux de menace OpenVAS → sévérité interne, quand aucun score n'est fourni.
THREAT_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "log": "info",
    "debug": "info",
    "false positive": "info",
}

#: Le module ne lit que ces fichiers.
SUPPORTED_SUFFIXES = (".nessus", ".xml")


@dataclass
class _Counters:
    """Compteurs d'un import, partagés par les deux formats.

    Les regrouper évite de faire passer six arguments positionnels à
    ``_summarise`` et rend le résumé identique quel que soit le format lu.
    """

    findings: int = 0
    informational: int = 0
    skipped_hosts: list[str] = field(default_factory=list)
    skipped_ports: set[int] = field(default_factory=set)
    with_cvss: int = 0
    seen_hosts: set[str] = field(default_factory=set)


class ScannerImport(Module):
    """Importe un export de scanner (Nessus v2 ou OpenVAS) comme point de départ."""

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

        scanner_format = FORMAT_ROOTS.get(root.tag.lower())
        if scanner_format is None:
            supported = ", ".join(f"<{tag}>" for tag in FORMAT_ROOTS)
            ctx.add_limitation(
                self.name,
                f"Rapport scanner de format non reconnu (racine <{root.tag}> ; formats "
                f"acceptés : {supported}) : aucun constat n'a été importé.",
            )
            return

        counters = _Counters()
        ctx.log(self.name, f"Format détecté : {scanner_format} (racine <{root.tag}>).")
        if scanner_format == "nessus":
            self._import_nessus(ctx, scope, root, counters)
        else:
            self._import_openvas(ctx, scope, root, counters)
        self._summarise(ctx, counters)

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
    def _import_nessus(
        self, ctx: Context, scope: Scope, root: ET.Element, counters: _Counters
    ) -> None:
        """Importe un export Nessus v2."""
        for report_host in root.iter("ReportHost"):
            tags = {
                tag.get("name", ""): (tag.text or "").strip()
                for tag in report_host.findall("./HostProperties/tag")
            }
            address = (tags.get("host-ip") or report_host.get("name", "")).strip()
            if not address:
                continue
            if not scope.is_in_scope(address):
                counters.skipped_hosts.append(address)
                continue

            host = ctx.add_host(
                address,
                hostname=tags.get("host-fqdn") or tags.get("hostname") or "",
            )
            if not host.os_guess:
                host.os_guess = tags.get("operating-system", "")
            counters.seen_hosts.add(address)

            for item in report_host.findall("./ReportItem"):
                severity_code = _to_int(item.get("severity"), default=-1)
                port = _to_int(item.get("port"), default=0)
                proto = (item.get("protocol") or "tcp").lower()

                if severity_code < 0:
                    continue  # sévérité absente : donnée inexploitable
                if scope.allowed_ports and port not in scope.allowed_ports:
                    if port:
                        counters.skipped_ports.add(port)
                    continue

                self._add_service(ctx, host, port, proto, (item.get("svc_name") or "").strip())

                if severity_code == 0:
                    counters.informational += 1
                    continue
                finding = self._build_finding(address, item, severity_code, port)
                if finding.cvss:
                    counters.with_cvss += 1
                ctx.add_finding(finding)
                counters.findings += 1

    def _import_openvas(
        self, ctx: Context, scope: Scope, root: ET.Element, counters: _Counters
    ) -> None:
        """Importe une sortie OpenVAS/GVM (``get_reports``).

        Structure confirmée sur la documentation Greenbone (GMP 20.8 à 22.8) :
        ``<result>`` porte ``<host>``, ``<port>`` (``"22/tcp"``), ``<nvt oid=…>``
        (avec ``cvss_base``, ``refs`` CVE, ``solution``), ``<threat>`` et
        ``<severity>``. Seuls les éléments ``result`` sont lus : le rapport
        contient aussi des ``<port>`` de synthèse, qui ne sont pas des constats.
        """
        for item in root.iter("result"):
            address = (item.findtext("./host") or "").strip()
            if not address:
                continue
            if not scope.is_in_scope(address):
                counters.skipped_hosts.append(address)
                continue

            nvt = item.find("./nvt")
            oid = ((nvt.get("oid") if nvt is not None else "") or "").strip()
            title = (
                (item.findtext("./name") or "")
                or ((nvt.findtext("./name") if nvt is not None else "") or "")
                or f"NVT {oid}"
            ).strip()
            threat = (item.findtext("./threat") or "").strip()
            score = _to_float(item.findtext("./severity"))
            if score is None and nvt is not None:
                # Certains exports ne portent le score que dans le NVT.
                score = _to_float(nvt.findtext("./cvss_base"))

            # Sans score ni niveau de menace, la donnée n'est pas exploitable :
            # l'inventer produirait un constat que le scanner n'a pas fait.
            if score is None and not threat:
                continue

            port, proto = _parse_gmp_port(item.findtext("./port") or "")
            if scope.allowed_ports and port not in scope.allowed_ports:
                if port:
                    counters.skipped_ports.add(port)
                continue

            host = ctx.add_host(address)
            counters.seen_hosts.add(address)
            # OpenVAS ne nomme pas le service dans le résultat : on laisse vide
            # plutôt que de déduire « http » d'un port 443.
            self._add_service(ctx, host, port, proto, "")

            severity = (
                severity_from_score(score)
                if score is not None
                else THREAT_MAP.get(threat.lower(), "medium")
            )
            if severity == "info":
                counters.informational += 1
                continue

            finding = self._build_openvas_finding(
                address, item, title, oid, severity, score, port
            )
            if finding.cvss:
                counters.with_cvss += 1
            ctx.add_finding(finding)
            counters.findings += 1

    # ------------------------------------------------------------------ #
    def _add_service(
        self, ctx: Context, host: Host, port: int, proto: str, svc_name: str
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
                name=svc_name,
                # Provenance explicite : le service vient d'un tiers, il n'a pas
                # été sondé par le bot. Les modules aval ne doivent pas le
                # présenter comme une identification directe.
                method="scanner",
            )
        )
        ctx.log(
            self.name,
            f"Service importé {host.address}:{port}/{proto} ({svc_name or 'nom non fourni'})",
        )

    @staticmethod
    def _scanner_note() -> str:
        """Phrase commune aux deux formats : un fichier n'est pas une preuve."""
        return (
            "Constat importé d'un scanner tiers, non rejoué par cet outil : "
            "il doit être confirmé avant d'être présenté comme une vulnérabilité."
        )

    def _build_finding(self, address: str, item: ET.Element, code: int, port: int) -> Finding:
        """Construit un constat depuis un ``ReportItem`` Nessus."""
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
        cvss = _to_float(
            item.findtext("./cvss3_base_score") or item.findtext("./cvss_base_score")
        )

        detail_parts = [description or f"Signalé par le plugin {plugin_id}."]
        if len(cves) > 1:
            detail_parts.append("CVE associées : " + ", ".join(cves) + ".")
        if risk_factor:
            detail_parts.append(f"Risque évalué par le scanner : {risk_factor}.")
        detail_parts.append(self._scanner_note())

        evidence_parts = [f"pluginID {plugin_id}"]
        if port:
            evidence_parts.append(f"port {port}")
        source_name = self.path.name if self.path else "rapport"
        evidence = f"Import {source_name} — " + ", ".join(evidence_parts)
        if output:
            evidence += f" — sortie : {output[:300]}"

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
            steps=[
                f"Rejouer le plugin {plugin_id} ({title}) dans le scanner d'origine",
                "Confirmer manuellement le constat sur la cible avant remédiation",
            ],
            # Cause racine = plugin. Deux ports touchés par le même plugin sur le
            # même hôte sont une seule faiblesse, vue deux fois.
            dedup_key=f"nessus-{plugin_id}" if plugin_id else "",
            attack_refs=[],
        )

    def _build_openvas_finding(
        self,
        address: str,
        item: ET.Element,
        title: str,
        oid: str,
        severity: str,
        score: float | None,
        port: int,
    ) -> Finding:
        """Construit un constat depuis un ``result`` OpenVAS/GVM."""
        nvt = item.find("./nvt")
        description = (item.findtext("./description") or "").strip()
        if not description and nvt is not None:
            description = (nvt.findtext("./description") or "").strip()
        solution = ((nvt.findtext("./solution") if nvt is not None else "") or "").strip()
        family = ((nvt.findtext("./family") if nvt is not None else "") or "").strip()
        cves = _gmp_cves(nvt)

        detail_parts = [description or f"Signalé par le NVT {oid}."]
        if family:
            detail_parts.append(f"Famille de test : {family}.")
        if len(cves) > 1:
            detail_parts.append("CVE associées : " + ", ".join(cves) + ".")
        detail_parts.append(self._scanner_note())

        evidence_parts = [f"NVT {oid}" if oid else "NVT sans OID"]
        if port:
            evidence_parts.append(f"port {port}")
        source_name = self.path.name if self.path else "rapport"
        evidence = f"Import {source_name} — " + ", ".join(evidence_parts)
        qod = (item.findtext("./qod/value") or "").strip()
        if qod:
            # « Quality of Detection » : fiabilité que le scanner s'accorde.
            # Utile au lecteur pour pondérer le constat.
            evidence += f" — QoD {qod}%"

        return Finding(
            host=address,
            title=title,
            severity=severity,
            detail=" ".join(detail_parts),
            evidence=evidence,
            source_module=self.name,
            cve=cves[0] if cves else "",
            # ``severity``/``cvss_base`` d'OpenVAS est un score CVSS : mesure du
            # scanner, conservée telle quelle.
            cvss=score,
            confidence="scanner",
            remediation=solution or (
                "Appliquer la correction préconisée par l'éditeur du test (NVT), "
                "puis vérifier que le constat disparaît au scan suivant."
            ),
            steps=[
                (
                    f"Rejouer le NVT {oid} ({title}) dans le scanner d'origine"
                    if oid
                    else f"Rejouer le test « {title} » dans le scanner d'origine"
                ),
                "Confirmer manuellement le constat sur la cible avant remédiation",
            ],
            # Cause racine = NVT : le même test sur deux ports reste une faiblesse.
            dedup_key=f"openvas-{oid}" if oid else "",
            attack_refs=[],
        )

    # ------------------------------------------------------------------ #
    def _summarise(self, ctx: Context, counters: _Counters) -> None:
        cvss_note = (
            f", {counters.with_cvss} score(s) CVSS repris du scanner"
            if counters.with_cvss
            else ""
        )
        ctx.log(
            self.name,
            f"Import terminé : {len(counters.seen_hosts)} hôte(s), "
            f"{counters.findings} constat(s), {counters.informational} "
            f"informatif(s) ignoré(s){cvss_note}.",
        )
        if counters.skipped_hosts:
            listed = ", ".join(sorted(set(counters.skipped_hosts))[:5])
            extra = "" if len(set(counters.skipped_hosts)) <= 5 else "…"
            ctx.log(self.name, f"Hôtes hors périmètre ignorés : {listed}{extra}")
            ctx.add_limitation(
                self.name,
                f"{len(set(counters.skipped_hosts))} hôte(s) du rapport scanner étaient "
                f"hors périmètre et n'ont pas été importés ({listed}{extra}) : ces hôtes "
                "ne sont donc pas couverts par cette mission.",
            )
        if counters.skipped_ports:
            listed = ", ".join(str(p) for p in sorted(counters.skipped_ports)[:6])
            ctx.log(self.name, f"Ports hors périmètre ignorés : {listed}")
            ctx.add_limitation(
                self.name,
                f"Constat(s) écarté(s) sur des ports non autorisés par le périmètre "
                f"({listed}) : ces services ne sont pas couverts par cette mission.",
            )
        if not counters.seen_hosts:
            ctx.add_limitation(
                self.name,
                "Aucun hôte exploitable n'a été importé du rapport scanner : "
                "le fichier ne contenait aucun hôte dans le périmètre.",
            )


def _parse_gmp_port(value: str) -> tuple[int, str]:
    """Décompose ``"22/tcp"`` (format GMP) en ``(22, "tcp")``.

    ``"general/tcp"`` — constat non rattaché à un port — donne ``(0, "tcp")``.
    Toute valeur inattendue est traitée comme « pas de port » plutôt que de
    faire échouer l'import entier.
    """
    text = (value or "").strip().lower()
    if not text:
        return 0, "tcp"
    number, _, proto = text.partition("/")
    return _to_int(number, default=0), (proto or "tcp").strip() or "tcp"


def _gmp_cves(nvt: ET.Element | None) -> list[str]:
    """CVE d'un ``nvt`` OpenVAS, quel que soit l'emplacement exact.

    Selon la version de GMP, les CVE apparaissent en ``<nvt><cve>`` ou en
    ``<nvt><refs><ref type="cve" id="CVE-…" /></refs>``. Les entrées vides
    (``<cve/>``) sont fréquentes dans les exemples officiels : on les écarte.
    """
    if nvt is None:
        return []
    found: list[str] = []
    for element in nvt.iter("cve"):
        text = (element.text or "").strip()
        if text:
            found.append(text)
    for ref in nvt.iter("ref"):
        if (ref.get("type") or "").lower() != "cve":
            continue
        ref_id = (ref.get("id") or "").strip()
        if ref_id:
            found.append(ref_id)
    # Ordre stable et sans doublon : le rapport ne doit pas varier d'un run à l'autre.
    return list(dict.fromkeys(found))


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
