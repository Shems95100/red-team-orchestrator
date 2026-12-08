"""
cve_lookup.py — Phase vuln : matching des versions détectées avec des CVE À JOUR.

C'est la bonne réponse au besoin "connaître les failles récentes" : on ne stocke
PAS une base d'exploits en dur (impossible à maintenir et périmée en une semaine).
On interroge l'API publique NVD du NIST au moment du scan avec le produit + la
version détectés, et on récupère les CVE connues, triées par score CVSS.

API NVD 2.0 : https://services.nvd.nist.gov/rest/json/cves/2.0
Sans clé API : ~5 requêtes / 30 s. Avec clé (gratuite) : bien plus.

Points durs traités ici :

* **429 / 5xx / coupures réseau** : recul exponentiel borné, puis disjoncteur —
  on ne martèle pas un service public et on ne bloque pas la mission ;
* **clé API** : elle vient de la configuration (``RTO_NVD_API_KEY``), plus d'un
  argument en clair sur la ligne de commande ;
* **une CVE NVD n'est pas une preuve d'exploitabilité** : le finding est marqué
  ``confidence="scanner"`` et l'impact est présenté comme *théorique*.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from core.config import Settings
from core.context import Context, Finding, Service
from core.scope import Scope
from modules.base import Module

#: Nombre d'échecs consécutifs avant d'arrêter les requêtes NVD de la mission.
MAX_CONSECUTIVE_FAILURES = 2


def _cvss_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


class CveLookup(Module):
    name = "cve-lookup"
    phase = "vuln"
    attack_refs = ["T1595.002"]  # Vulnerability Scanning

    def __init__(
        self,
        api_key: str | None = None,
        max_per_service: int = 5,
        delay: float | None = None,
        *,
        settings: Settings | None = None,
    ):
        self.settings = settings or Settings()
        # La clé passée explicitement (surcharge CLI) reste prioritaire.
        self.api_key = api_key or self.settings.nvd_api_key
        self.max_per_service = max(0, max_per_service)
        self.delay = self.settings.nvd_interval() if delay is None else max(0.0, delay)
        self._failures = 0
        self._disabled = False

    def should_run(self, ctx: Context) -> bool:
        # On ne tourne que si la recon a trouvé au moins un service versionné.
        return any(s.product and s.version for s in ctx.all_services())

    def run(self, ctx: Context, scope: Scope) -> None:
        # On constitue d'abord la liste : en cas de coupe-circuit, il faut pouvoir
        # dire combien de services restent non vérifiés, au lieu d'interrompre en
        # silence. Un service muet se lirait sinon comme « aucune CVE connue ».
        seen: set[str] = set()
        targets: list[Service] = []
        for svc in ctx.all_services():
            if not (svc.product and svc.version):
                continue
            key = f"{svc.product} {svc.version}".lower()
            if key in seen:
                continue
            seen.add(key)
            targets.append(svc)

        for index, svc in enumerate(targets):
            if self._disabled:
                remaining = len(targets) - index
                ctx.log(
                    self.name,
                    f"NVD indisponible : {remaining} service(s) versionné(s) restent "
                    "non confrontés aux CVE (disjoncteur ouvert).",
                )
                break
            if index:
                self._respect_quota()
            self._lookup(ctx, svc)

    # ------------------------------------------------------------------ #
    def _respect_quota(self) -> None:
        """Respecte le quota NVD (6 s sans clé, ~0,7 s avec clé)."""
        if self.delay:
            time.sleep(self.delay)

    def _lookup(self, ctx: Context, svc: Service) -> None:
        query = f"{svc.product} {svc.version}".strip()
        params = {"keywordSearch": query, "resultsPerPage": self.settings.nvd_max_results}
        url = f"{self.settings.nvd_base_url}?{urllib.parse.urlencode(params)}"
        headers = {"User-Agent": self.settings.user_agent, "Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key

        ctx.log(self.name, f"NVD : recherche CVE pour '{query}'")
        data = self._fetch(ctx, url, headers, query)
        if data is None:
            return

        scored: list[tuple[float, str, str, str]] = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            score = _extract_cvss(cve)
            scored.append((score, cve_id, _extract_desc(cve), _impact_summary(cve)))

        # Les plus graves d'abord
        scored.sort(key=lambda x: x[0], reverse=True)
        for score, cve_id, desc, impact in scored[: self.max_per_service]:
            ctx.add_finding(
                Finding(
                    host=svc.host,
                    title=f"{cve_id} — {svc.product} {svc.version} (CVSS {score})",
                    severity=_cvss_severity(score),
                    detail=f"{desc[:280]} {impact}".strip(),
                    evidence=f"Service {svc.name} sur {svc.host}:{svc.port}",
                    source_module=self.name,
                    cve=cve_id,
                    # Score CVSS officiel de la NVD : c'est une mesure, pas une estimation.
                    cvss=score if score > 0 else None,
                    # Un match NVD par mot-clé est une PISTE, pas une preuve d'exploitabilité.
                    confidence="scanner",
                    attack_refs=["T1190"],  # Exploit Public-Facing Application
                    remediation=f"Mettre à jour {svc.product} vers une version non affectée par {cve_id} "
                                f"et appliquer les correctifs du fournisseur.",
                    steps=[f"Vérifier la version exacte de {svc.product} {svc.version}",
                           f"Confirmer l'applicabilité de {cve_id} à cette version/configuration"],
                )
            )

    # ------------------------------------------------------------------ #
    def _fetch(self, ctx: Context, url: str, headers: dict[str, str], query: str) -> dict | None:
        """Requête NVD avec recul borné et disjoncteur (jamais d'acharnement)."""
        attempts = max(1, self.settings.http_retries + 1)
        for attempt in range(attempts):
            try:
                req = urllib.request.Request(url, headers=headers)  # noqa: S310
                # URL construite depuis `nvd_base_url`, validé en https:// par Settings :
                # aucune entrée utilisateur ne peut changer le schéma.
                with urllib.request.urlopen(req, timeout=self.settings.http_timeout) as resp:  # noqa: S310
                    raw = resp.read(self.settings.http_max_bytes)
                self._failures = 0
                return json.loads(raw.decode("utf-8", "replace"))
            except urllib.error.HTTPError as exc:
                # 403 = clé absente/invalide : inutile de réessayer.
                if exc.code == 403:
                    ctx.log(self.name, "NVD a refusé la requête (403) : clé API absente ou invalide.")
                    self._disabled = True
                    ctx.add_limitation(
                        self.name,
                        "Matching CVE impossible : le NVD a refusé la clé API (HTTP 403). "
                        "Les versions détectées n'ont donc pas été confrontées aux CVE "
                        "connues ; l'absence de CVE dans ce rapport ne prouve rien.",
                    )
                    return None
                if exc.code == 404:
                    ctx.log(self.name, f"Aucune CVE trouvée pour '{query}' (404).")
                    return None
                retryable = exc.code == 429 or 500 <= exc.code < 600
                if not retryable or attempt == attempts - 1:
                    ctx.log(self.name, f"Échec NVD pour '{query}' : HTTP {exc.code}")
                    self._count_failure(ctx)
                    return None
                backoff = min(30.0, self.delay * (2 ** attempt) or 2.0)
                ctx.log(self.name, f"NVD saturé (HTTP {exc.code}) : pause {backoff:.1f}s puis nouvel essai.")
                time.sleep(backoff)
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
                if attempt == attempts - 1:
                    ctx.log(self.name, f"Échec requête NVD pour '{query}' : {exc!r}")
                    self._count_failure(ctx)
                    return None
                backoff = min(30.0, self.delay * (2 ** attempt) or 2.0)
                ctx.log(self.name, f"NVD injoignable ({exc!r}) : pause {backoff:.1f}s puis nouvel essai.")
                time.sleep(backoff)
        return None

    def _count_failure(self, ctx: Context) -> None:
        self._failures += 1
        if self._failures >= MAX_CONSECUTIVE_FAILURES and not self._disabled:
            self._disabled = True
            ctx.log(self.name, "Trop d'échecs NVD consécutifs : matching CVE interrompu pour cette mission.")
            ctx.add_limitation(
                self.name,
                "Matching CVE interrompu après plusieurs échecs NVD consécutifs : les "
                "versions restantes n'ont pas été confrontées aux CVE connues. Une "
                "absence de CVE ici ne vaut pas absence de faille connue.",
            )


def _extract_cvss(cve: dict) -> float:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if arr:
            try:
                return float(arr[0]["cvssData"]["baseScore"])
            except (KeyError, IndexError, TypeError, ValueError):
                continue
    return 0.0


def _extract_desc(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def _impact_summary(cve: dict) -> str:
    metrics = cve.get("metrics", {})
    cvss_data = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            cvss_data = entries[0].get("cvssData", {})
            break
    if not cvss_data:
        return "Impact théorique CVSS (non vérifié) : métriques CIA indisponibles."

    labels = {"HIGH": "élevée", "COMPLETE": "totale", "LOW": "limitée", "PARTIAL": "partielle", "NONE": "nulle"}
    impacts = []
    for key, label in (
        ("confidentialityImpact", "confidentialité"),
        ("integrityImpact", "intégrité"),
        ("availabilityImpact", "disponibilité"),
    ):
        raw = str(cvss_data.get(key, "")).upper()
        impacts.append(f"{label}: {labels.get(raw, 'non précisée')}")
    return "Impact théorique CVSS (non vérifié) : " + ", ".join(impacts) + "."
