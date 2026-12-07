"""verification_probes.py — Probes réelles du moteur d'investigation.

Le moteur (`core/investigation.py`) savait déjà poser des hypothèses et les
chaîner, mais aucune probe n'était enregistrée : la phase d'investigation
tournait pour rien et le rapport affichait « 0 test ». Ce module fournit les
« mains » qui manquaient.

Principe commun à toutes les probes ci-dessous :

* **lecture seule** (`Risk.SAFE`) : une requête GET, aucune écriture, aucun
  payload d'exploitation. Rien qui puisse modifier la cible ou alerter un tiers ;
* **périmètre vérifié** : chaque requête passe par ``guard(scope, host, port)``
  puis par ``scoped_request``, qui refuse une redirection hors périmètre ;
* **verdict honnête** : ``SUPPORTS`` si l'indice est réellement observé,
  ``REFUTES`` si l'hypothèse est démentie — c'est ce cas qui a de la valeur,
  puisqu'il **écarte un faux positif** —, ``INCONCLUSIVE`` sinon ;
* **preuve citable** : le ``ProbeResult`` contient la requête et la réponse
  observées, pour que le rapport puisse être reproduit.

Ce que ces probes ne font pas : elles ne confirment pas l'exploitabilité d'un
CVE. Une bannière n'est pas une preuve d'exploitation, et le code le dit.
"""

from __future__ import annotations

import re

from core.context import Context, Service
from core.investigation import (
    Confidence,
    Hypothesis,
    ImpactStatus,
    Probe,
    ProbeOutcome,
    ProbeResult,
    Risk,
)
from core.net import HttpResponse, NetworkError, scoped_request
from core.scope import Scope, ScopeViolation, guard
from modules.osint import detect_secrets
from modules.web_probe import ADMIN_PATHS, SECURITY_HEADERS

#: Noms de services considérés comme du web.
WEB_SERVICE_NAMES = ("http", "https", "http-proxy")

#: Ports web usuels (utilisés quand nmap n'a pas nommé le service).
WEB_PORTS = (80, 443, 8080, 8443)

#: Taille maximale de corps lue par une probe (bornée : un serveur bavard ne doit
#: pas faire exploser la mémoire de l'outil).
MAX_BODY_BYTES = 64 * 1024


def web_service_for(ctx: Context, host: str) -> Service | None:
    """Premier service web connu pour cet hôte, ou ``None``."""
    for service in ctx.all_services():
        if service.host != host:
            continue
        if service.name in WEB_SERVICE_NAMES or service.port in WEB_PORTS:
            return service
    return None


def web_base_url(service: Service) -> str:
    """URL de base du service, en respectant le schéma attendu."""
    scheme = "https" if (service.name == "https" or service.port in (443, 8443)) else "http"
    return f"{scheme}://{service.host}:{service.port}"


class WebVerificationProbe(Probe):
    """Base des probes web : lecture seule, filtrée par mots-clés du constat.

    Le filtre par mots-clés est indispensable : une hypothèse issue d'un constat
    sur les cookies ne doit pas être « vérifiée » en testant les en-têtes. Sans
    ce filtre, chaque probe s'appliquait à toutes les hypothèses web et le
    rapport mélangeait les conclusions.
    """

    risk = Risk.SAFE
    vuln_types: set[str] = {"web-probe"}
    keywords: tuple[str, ...] = ()
    excludes: tuple[str, ...] = ()
    timeout: float = 8.0

    def applies_to(self, hyp: Hypothesis) -> bool:
        if not super().applies_to(hyp):
            return False
        title = hyp.title.lower()
        if any(word in title for word in self.excludes):
            return False
        return not self.keywords or any(word in title for word in self.keywords)

    def preconditions_met(self, hyp: Hypothesis, ctx: Context) -> bool:
        return web_service_for(ctx, hyp.target) is not None

    def _get(self, hyp: Hypothesis, ctx: Context, scope: Scope, url: str) -> HttpResponse:
        """GET dans le périmètre, sur le **port découvert** (jamais un port par défaut)."""
        service = web_service_for(ctx, hyp.target)
        if service is None:
            raise ScopeViolation(f"aucun service web connu pour {hyp.target}")
        guard(scope, service.host, port=service.port)
        return scoped_request(
            scope, url, timeout=self.timeout, retries=0, max_bytes=MAX_BODY_BYTES,
        )

    @staticmethod
    def _blocked(url: str, exc: Exception) -> ProbeResult:
        return ProbeResult(
            ProbeOutcome.BLOCKED,
            note=f"Requête impossible sur {url} : {type(exc).__name__}",
        )


# --------------------------------------------------------------------------- #
# 1. En-têtes de sécurité
# --------------------------------------------------------------------------- #
class SecurityHeadersProbe(WebVerificationProbe):
    """Vérifie que les en-têtes annoncés absents le sont toujours."""

    name = "verify-security-headers"
    keywords = ("en-tête", "entete", "header")
    vuln_types = {"web-probe"}

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = web_service_for(ctx, hyp.target)
        if service is None:  # pragma: no cover - garanti par preconditions_met
            return ProbeResult(ProbeOutcome.BLOCKED, note="aucun service web")
        url = web_base_url(service) + "/"
        try:
            response = self._get(hyp, ctx, scope, url)
        except NetworkError as exc:
            return self._blocked(url, exc)

        missing = [
            label
            for header, label, _severity in SECURITY_HEADERS
            # HSTS n'a de sens qu'en HTTPS : son absence sur HTTP n'est pas un défaut.
            if not (header == "strict-transport-security" and not url.startswith("https"))
            and not response.header(header)
        ]
        if not missing:
            return ProbeResult(
                ProbeOutcome.REFUTES,
                evidence=f"GET {url} -> HTTP {response.status} : tous les en-têtes attendus sont présents",
                note="Les en-têtes sont désormais présents : constat retiré.",
            )
        return ProbeResult(
            ProbeOutcome.SUPPORTS,
            new_confidence=Confidence.CONFIRMED,
            impact=ImpactStatus.THEORETICAL,
            evidence=(
                f"GET {url} -> HTTP {response.status} : {len(missing)} en-tête(s) absent(s) "
                f"({', '.join(missing)})"
            ),
        )


# --------------------------------------------------------------------------- #
# 2. Divulgation de version
# --------------------------------------------------------------------------- #
_VERSION_RE = re.compile(r"\d+\.\d+")


class VersionDisclosureProbe(WebVerificationProbe):
    """Vérifie qu'un numéro de version est réellement exposé dans les en-têtes."""

    name = "verify-version-disclosure"
    keywords = ("version", "bannière", "banner", "fingerprint", "divulg")
    vuln_types = {"web-probe", "http-enum"}

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = web_service_for(ctx, hyp.target)
        if service is None:  # pragma: no cover
            return ProbeResult(ProbeOutcome.BLOCKED, note="aucun service web")
        url = web_base_url(service) + "/"
        try:
            response = self._get(hyp, ctx, scope, url)
        except NetworkError as exc:
            return self._blocked(url, exc)

        exposed = []
        for header in ("server", "x-powered-by", "x-aspnet-version"):
            value = response.header(header)
            if value and _VERSION_RE.search(value):
                exposed.append(f"{header}: {value}")

        if not exposed:
            return ProbeResult(
                ProbeOutcome.REFUTES,
                evidence=f"GET {url} -> HTTP {response.status} : aucun numéro de version dans les en-têtes",
            )
        return ProbeResult(
            ProbeOutcome.SUPPORTS,
            new_confidence=Confidence.CONFIRMED,
            impact=ImpactStatus.THEORETICAL,
            evidence=f"GET {url} -> HTTP {response.status} : {' ; '.join(exposed)}",
        )


# --------------------------------------------------------------------------- #
# 3. Attributs de cookie
# --------------------------------------------------------------------------- #
class CookieFlagsProbe(WebVerificationProbe):
    """Vérifie les attributs de sécurité des cookies réellement émis."""

    name = "verify-cookie-flags"
    keywords = ("cookie",)
    vuln_types = {"web-probe"}

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = web_service_for(ctx, hyp.target)
        if service is None:  # pragma: no cover
            return ProbeResult(ProbeOutcome.BLOCKED, note="aucun service web")
        url = web_base_url(service) + "/"
        try:
            response = self._get(hyp, ctx, scope, url)
        except NetworkError as exc:
            return self._blocked(url, exc)

        cookies = response.header_all("set-cookie")
        if not cookies:
            return ProbeResult(
                ProbeOutcome.REFUTES,
                evidence=f"GET {url} -> HTTP {response.status} : aucun cookie posé",
                note="Aucun cookie émis sur cette page : rien à durcir.",
            )

        weak = [
            cookie.split("=", 1)[0].strip()
            for cookie in cookies
            if "httponly" not in cookie.lower() or "samesite" not in cookie.lower()
        ]
        if not weak:
            return ProbeResult(
                ProbeOutcome.REFUTES,
                evidence=f"GET {url} : {len(cookies)} cookie(s), tous avec HttpOnly et SameSite",
            )
        return ProbeResult(
            ProbeOutcome.SUPPORTS,
            new_confidence=Confidence.CONFIRMED,
            impact=ImpactStatus.THEORETICAL,
            evidence=(
                f"GET {url} -> HTTP {response.status} : cookie(s) sans HttpOnly/SameSite "
                f"({', '.join(sorted(set(weak)))})"
            ),
        )


# --------------------------------------------------------------------------- #
# 4. Surface d'administration
# --------------------------------------------------------------------------- #
class AdminSurfaceProbe(WebVerificationProbe):
    """Vérifie qu'une console d'administration est réellement accessible.

    Un 200 confirme l'exposition ; un 401/403 la **réfute** comme vulnérabilité
    (le contrôle d'accès fonctionne). C'est la distinction qui manquait au
    module ``web_probe`` et qui produisait un faux positif critique.
    """

    name = "verify-admin-surface"
    keywords = ("administration", "admin", "console", "chemin sensible")
    excludes = ("protégé",)  # « protégé » n'est pas « exposé » : rien à confirmer
    vuln_types = {"web-probe"}

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = web_service_for(ctx, hyp.target)
        if service is None:  # pragma: no cover
            return ProbeResult(ProbeOutcome.BLOCKED, note="aucun service web")
        base = web_base_url(service)

        accessible: list[str] = []
        protected: list[str] = []
        for path, label, _severity in ADMIN_PATHS:
            url = base + path
            try:
                response = self._get(hyp, ctx, scope, url)
            except NetworkError:
                continue
            if response.status == 200:
                accessible.append(f"{path} ({label})")
            elif response.status in (401, 403):
                protected.append(f"{path} -> {response.status}")

        if accessible:
            return ProbeResult(
                ProbeOutcome.SUPPORTS,
                new_confidence=Confidence.CONFIRMED,
                impact=ImpactStatus.THEORETICAL,
                evidence=f"GET {base}{' , '.join(accessible)} -> HTTP 200 sans authentification",
                derived=[],
            )
        if protected:
            return ProbeResult(
                ProbeOutcome.REFUTES,
                evidence=f"Chemins protégés : {', '.join(protected)} (contrôle d'accès actif)",
                note="Aucune console n'est accessible sans authentification.",
            )
        return ProbeResult(
            ProbeOutcome.INCONCLUSIVE,
            note=f"Aucun des {len(ADMIN_PATHS)} chemins testés ne répond.",
        )


# --------------------------------------------------------------------------- #
# 5. Secret exposé
# --------------------------------------------------------------------------- #
class SecretExposureProbe(WebVerificationProbe):
    """Rejoue la détection de secret sur la page pour confirmer ou écarter.

    Utile contre les faux positifs : une expression trop large (le simple mot
    « password ») produit un constat, et cette probe le dément en réappliquant
    la règle stricte (affectation explicite ou format de clé reconnu).
    """

    name = "verify-secret-exposure"
    keywords = ("secret", "clé", "token")
    vuln_types = {"osint", "web-probe"}

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = web_service_for(ctx, hyp.target)
        if service is None:  # pragma: no cover
            return ProbeResult(ProbeOutcome.BLOCKED, note="aucun service web")
        url = web_base_url(service) + "/"
        try:
            response = self._get(hyp, ctx, scope, url)
        except NetworkError as exc:
            return self._blocked(url, exc)

        hits = detect_secrets(response.text)
        if not hits:
            return ProbeResult(
                ProbeOutcome.REFUTES,
                evidence=(
                    f"GET {url} -> HTTP {response.status} : aucune affectation de type "
                    "« nom = valeur » ni format de clé reconnu"
                ),
                note="Le motif initial ne se confirme pas avec la règle stricte.",
            )
        summary = ", ".join(f"{hit.kind} « {hit.key} »" for hit in hits[:3])
        return ProbeResult(
            ProbeOutcome.SUPPORTS,
            new_confidence=Confidence.CONFIRMED,
            impact=ImpactStatus.THEORETICAL,
            evidence=f"GET {url} -> HTTP {response.status} : {summary} (valeur masquée)",
        )


def default_verification_probes() -> list[Probe]:
    """Probes enregistrées par défaut : toutes en lecture seule.

    Aucune n'écrit, n'exploite ni ne modifie la cible. Elles peuvent donc être
    exécutées sans autorisation supplémentaire (``Risk.SAFE``).
    """
    return [
        SecurityHeadersProbe(),
        VersionDisclosureProbe(),
        CookieFlagsProbe(),
        AdminSurfaceProbe(),
        SecretExposureProbe(),
    ]


__all__ = [
    "AdminSurfaceProbe",
    "CookieFlagsProbe",
    "SecretExposureProbe",
    "SecurityHeadersProbe",
    "VersionDisclosureProbe",
    "WebVerificationProbe",
    "default_verification_probes",
    "web_base_url",
    "web_service_for",
]
