"""verification_probes.py — Probes réelles du moteur d'investigation.

Le moteur (`core/investigation.py`) savait déjà poser des hypothèses et les
chaîner, mais aucune probe n'était enregistrée : la phase d'investigation
tournait pour rien et le rapport affichait « 0 test ». Ce module fournit les
« mains » qui manquaient.

Principe commun à toutes les probes ci-dessous :

* **lecture seule** (`Risk.SAFE`) : une requête GET ou une conversation de
  protocole minimale (bannière FTP/Telnet), aucune écriture, aucun payload
  d'exploitation. Rien qui puisse modifier la cible ou alerter un tiers ;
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

import contextlib
import ftplib
import re
import socket
import ssl
from collections.abc import Iterable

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
from core.knowledge import speaks_tls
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


def hypothesis_service(hyp: Hypothesis) -> str:
    """Clé du service exact visé par l'hypothèse (``""`` si non précisée).

    Toutes les probes ne reçoivent pas une hypothèse du raisonneur : les tests
    et les appels directs peuvent en fournir une sans service. On tolère donc
    l'absence de l'attribut plutôt que d'imposer un modèle unique.
    """
    return getattr(hyp, "service", "") or ""


def web_service_for(ctx: Context, host: str, service_key: str = "") -> Service | None:
    """Service web visé par l'hypothèse, ou premier service web de l'hôte.

    ``service_key`` (``"10.0.0.5:8081/tcp"``) fixe la **provenance** : quand le
    raisonneur raisonne service par service, la probe doit tester ce service-là.
    Sans cette clé, une hypothèse portant sur le 8081 pouvait être vérifiée sur
    le 443 (ou l'inverse) et le rapport attribuait la preuve au mauvais port.
    """
    for service in ctx.all_services():
        if service.host != host:
            continue
        if service_key and service.key() != service_key:
            continue
        if service.name in WEB_SERVICE_NAMES or service.port in WEB_PORTS:
            return service
    return None


def web_base_url(service: Service) -> str:
    """URL de base du service, en respectant le schéma attendu."""
    scheme = "https" if (service.name == "https" or service.port in (443, 8443)) else "http"
    return f"{scheme}://{service.host}:{service.port}"


def service_for(
    ctx: Context,
    host: str,
    service_key: str = "",
    ports: Iterable[int] = (),
    names: Iterable[str] = (),
) -> Service | None:
    """Service non-HTTP visé par une hypothèse, ou premier service du bon type.

    Même règle de provenance que :func:`web_service_for` : quand l'hypothèse
    désigne un service précis (``service_key``), on ne se rabat **pas** sur un
    autre port. Une preuve attribuée au mauvais service est pire qu'aucune
    preuve, parce qu'elle est irreproductible.
    """
    wanted_ports = {int(port) for port in ports}
    wanted_names = {str(name).lower() for name in names}
    fallback: Service | None = None
    for service in ctx.all_services():
        if service.host != host:
            continue
        if service.port not in wanted_ports and (service.name or "").lower() not in wanted_names:
            continue
        if service_key:
            if service.key() == service_key:
                return service
            continue
        fallback = fallback or service
    return fallback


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

    def _service(self, hyp: Hypothesis, ctx: Context) -> Service | None:
        """Service web exact visé par l'hypothèse (provenance du constat)."""
        return web_service_for(ctx, hyp.target, hypothesis_service(hyp))

    def preconditions_met(self, hyp: Hypothesis, ctx: Context) -> bool:
        return self._service(hyp, ctx) is not None

    def _get(self, hyp: Hypothesis, ctx: Context, scope: Scope, url: str) -> HttpResponse:
        """GET dans le périmètre, sur le **port découvert** (jamais un port par défaut)."""
        service = self._service(hyp, ctx)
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


class ServiceProbe(Probe):
    """Base des probes qui parlent à un service non-HTTP (FTP, Telnet…).

    Elles restent en lecture seule : aucun identifiant n'est deviné, le seul
    compte essayé est ``anonymous`` (norme FTP), et Telnet est seulement écouté.
    Le filtre par mots-clés du titre évite qu'une hypothèse « FTP anonyme » soit
    « vérifiée » en se connectant à un service sans rapport.
    """

    risk = Risk.SAFE
    keywords: tuple[str, ...] = ()
    timeout: float = 8.0
    #: Ports et noms usuels du protocole concerné, renseignés par la sous-classe.
    ports: tuple[int, ...] = ()
    names: tuple[str, ...] = ()

    def applies_to(self, hyp: Hypothesis) -> bool:
        if not super().applies_to(hyp):
            return False
        title = hyp.title.lower()
        return not self.keywords or any(word in title for word in self.keywords)

    def service(self, hyp: Hypothesis, ctx: Context) -> Service | None:
        """Service exact visé par l'hypothèse (provenance du constat)."""
        return service_for(ctx, hyp.target, hypothesis_service(hyp), self.ports, self.names)

    def preconditions_met(self, hyp: Hypothesis, ctx: Context) -> bool:
        return self.service(hyp, ctx) is not None


# --------------------------------------------------------------------------- #
# 1. En-têtes de sécurité
# --------------------------------------------------------------------------- #
class SecurityHeadersProbe(WebVerificationProbe):
    """Vérifie que les en-têtes annoncés absents le sont toujours."""

    name = "verify-security-headers"
    keywords = ("en-tête", "entete", "header")
    vuln_types = {"web-probe"}

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = self._service(hyp, ctx)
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
        service = self._service(hyp, ctx)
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
        service = self._service(hyp, ctx)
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
        service = self._service(hyp, ctx)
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
        service = self._service(hyp, ctx)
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


# --------------------------------------------------------------------------- #
# 6. Listing de répertoire
# --------------------------------------------------------------------------- #
#: Répertoires testés quand l'hypothèse ne nomme pas le chemin en cause. Liste
#: volontairement courte : chaque entrée est une requête de plus sur la cible, et
#: un index automatique se trouve rarement au-delà de ces emplacements classiques.
LISTING_PATHS = ("/", "/backup/", "/uploads/", "/files/", "/images/")

#: Signatures d'un index réellement généré par le serveur. Volontairement
#: strictes : « des liens vers des fichiers » n'est pas un listing, et confondre
#: les deux est exactement le faux positif que cette probe doit trancher.
#: ``index of /`` couvre Apache, nginx et lighttpd ; ``directory listing for``
#: couvre le serveur de test de Python et plusieurs appliances.
LISTING_SIGNATURES = ("index of /", "directory listing for")

#: Page de refus d'IIS : elle *ressemble* à un listing mais signifie l'inverse.
#: La confondre avec un index activé produirait un faux positif critique.
LISTING_REFUSED = ("directory listing denied",)


class DirectoryListingProbe(WebVerificationProbe):
    """Vérifie qu'un répertoire rend réellement un index automatique.

    Le module d'énumération peut signaler un « listing » sur la seule présence
    de liens : c'est un indice, pas une preuve. Ici on cherche la signature du
    serveur dans le corps de la réponse — un 200 sans cette signature **écarte**
    le constat au lieu de le laisser dans le livrable.
    """

    name = "verify-directory-listing"
    keywords = ("listing", "répertoire", "repertoire", "répertoires", "index of")
    vuln_types = {"web-probe", "http-enum"}

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = self._service(hyp, ctx)
        if service is None:  # pragma: no cover - garanti par preconditions_met
            return ProbeResult(ProbeOutcome.BLOCKED, note="aucun service web")
        base = web_base_url(service)

        listed: list[str] = []
        answered: list[str] = []
        for path in LISTING_PATHS:
            url = base + path
            try:
                response = self._get(hyp, ctx, scope, url)
            except NetworkError:
                continue
            if response.status != 200:
                continue
            answered.append(path)
            body = response.text.lower()
            has_index = any(signature in body for signature in LISTING_SIGNATURES)
            refused = any(denial in body for denial in LISTING_REFUSED)
            if has_index and not refused:
                listed.append(path)

        if listed:
            return ProbeResult(
                ProbeOutcome.SUPPORTS,
                new_confidence=Confidence.CONFIRMED,
                impact=ImpactStatus.THEORETICAL,
                evidence=(
                    f"GET {base}{listed[0]} -> HTTP 200 avec un index automatique : le "
                    "contenu du répertoire est listé sans authentification"
                ),
            )
        if answered:
            return ProbeResult(
                ProbeOutcome.REFUTES,
                evidence=(
                    f"{len(answered)} répertoire(s) répondent 200 sur {base} sans index "
                    "automatique détecté"
                ),
                note="Le listing supposé n'est pas reproduit : indice écarté.",
            )
        return ProbeResult(
            ProbeOutcome.INCONCLUSIVE,
            note=f"Aucun des {len(LISTING_PATHS)} répertoires testés ne répond 200.",
        )


# --------------------------------------------------------------------------- #
# 7. Configuration TLS
# --------------------------------------------------------------------------- #
#: Suites considérées comme faibles : cassables ou sans confidentialité réelle.
#:
#: ``DES-CBC3`` est le nom OpenSSL du 3DES : sans lui, un serveur qui n'offre que
#: du triple-DES aurait été déclaré conforme sur la seule base de son numéro de
#: version TLS. ``DES_`` vise le DES simple, sous sa forme soulignée.
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-CBC3", "DES_", "NULL", "EXPORT")

#: Versions héritées à tester. TLS 1.0/1.1 sont dépréciés (RFC 8996).
LEGACY_TLS_VERSIONS = (("TLS 1.0", "TLSv1"), ("TLS 1.1", "TLSv1_1"))


def tls_service_for(ctx: Context, host: str, service_key: str = "") -> Service | None:
    """Service TLS visé par l'hypothèse, ou premier service TLS de l'hôte.

    On ne réutilise pas ``web_service_for`` : sur un hôte qui écoute à la fois
    en HTTP (80) et en HTTPS (443), il rendrait le port 80 et la probe TLS
    conclurait à tort que la cible ne parle pas TLS.

    ``service_key`` verrouille la provenance : la probe négocie sur le port de
    l'hypothèse, et non sur « le premier service TLS de l'hôte ». C'est ce qui a
    corrigé un constat observé où la preuve TLS du 8443 était rapportée sur le
    8081, en HTTP clair.
    """
    for service in ctx.all_services():
        if service.host != host:
            continue
        if service_key and service.key() != service_key:
            continue
        if speaks_tls(service):
            return service
    return None


class TlsConfigProbe(WebVerificationProbe):
    """Mesure la configuration TLS réelle : versions acceptées, suite négociée.

    La probe ne fait qu'une **négociation** : aucune requête HTTP, aucune donnée
    applicative échangée, aucun certificat présenté au nom d'un tiers. C'est ce
    qui la maintient en lecture seule.

    Point d'honnêteté central : si la bibliothèque TLS locale refuse de parler
    TLS 1.0/1.1, ce refus est **local** et ne dit rien du serveur. Le distinguer
    d'un refus serveur évite de déclarer « cible durcie » une cible qu'on n'a
    pas pu tester.
    """

    name = "verify-tls-config"
    keywords = ("tls", "ssl", "chiffrement", "cipher", "suite", "certificat")
    vuln_types = {"web-probe", "ssl", "tls"}
    timeout = 6.0

    def _service(self, hyp: Hypothesis, ctx: Context) -> Service | None:
        """Service TLS exact visé par l'hypothèse (provenance de la preuve)."""
        return tls_service_for(ctx, hyp.target, hypothesis_service(hyp))

    def preconditions_met(self, hyp: Hypothesis, ctx: Context) -> bool:
        return self._service(hyp, ctx) is not None

    def _handshake(self, host: str, port: int, version: str | None = None) -> tuple[str, str]:
        """Négocie une session TLS et rend ``(version, suite)`` négociées.

        Lève l'exception d'origine si la négociation échoue : l'appelant décide
        s'il s'agit d'un refus du serveur ou d'une impossibilité locale.
        """
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # On mesure la configuration du serveur, pas la validité de sa chaîne de
        # confiance : cette vérification-là est une autre hypothèse.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        if version is not None:
            chosen = getattr(ssl.TLSVersion, version)
            context.minimum_version = chosen
            context.maximum_version = chosen
            # OpenSSL 3 refuse les protocoles hérités au niveau de sécurité par
            # défaut : sans ce réglage, « refusé par le client » serait confondu
            # avec « refusé par le serveur ».
            with contextlib.suppress(ssl.SSLError):
                context.set_ciphers("DEFAULT@SECLEVEL=0")
        with (
            socket.create_connection((host, port), timeout=self.timeout) as raw,
            context.wrap_socket(raw, server_hostname=host) as session,
        ):
            cipher = session.cipher()
            return session.version() or "", (cipher[0] if cipher else "")

    @staticmethod
    def _refused_locally(exc: Exception) -> bool:
        """Vrai si c'est *notre* bibliothèque qui refuse, pas le serveur."""
        text = str(exc).upper()
        return any(
            token in text
            for token in (
                "NO_PROTOCOLS_AVAILABLE",
                "UNSUPPORTED_PROTOCOL",
                "NO CIPHER",
                "NO_CIPHERS_AVAILABLE",
            )
        )

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = self._service(hyp, ctx)
        if service is None:  # pragma: no cover - garanti par preconditions_met
            return ProbeResult(ProbeOutcome.BLOCKED, note="aucun service TLS connu")

        guard(scope, service.host, port=service.port)
        target = service.key()
        try:
            version, cipher = self._handshake(service.host, service.port)
        except (OSError, ssl.SSLError) as exc:
            return ProbeResult(
                ProbeOutcome.BLOCKED,
                note=f"Négociation TLS impossible sur {target} : {type(exc).__name__}",
            )

        accepted: list[str] = []
        untested: list[str] = []
        for label, constant in LEGACY_TLS_VERSIONS:
            try:
                self._handshake(service.host, service.port, constant)
            except (OSError, ssl.SSLError, AttributeError) as exc:
                if isinstance(exc, AttributeError) or self._refused_locally(exc):
                    untested.append(label)
                continue
            accepted.append(label)

        weak_cipher = next(
            (token for token in WEAK_CIPHER_TOKENS if token in cipher.upper()), ""
        )
        baseline = f"TLS sur {target} : {version or 'version inconnue'} négocié"
        if cipher:
            baseline += f", suite {cipher}"

        if accepted or weak_cipher:
            details: list[str] = []
            if accepted:
                details.append(f"versions héritées acceptées : {', '.join(accepted)}")
            if weak_cipher:
                details.append(f"suite faible négociée ({weak_cipher})")
            return ProbeResult(
                ProbeOutcome.SUPPORTS,
                new_confidence=Confidence.CONFIRMED,
                impact=ImpactStatus.THEORETICAL,
                evidence=f"{baseline} ; " + " ; ".join(details),
            )

        if untested:
            return ProbeResult(
                ProbeOutcome.INCONCLUSIVE,
                evidence=baseline,
                note=(
                    f"{', '.join(untested)} n'ont pas pu être testées depuis ce poste "
                    "(bibliothèque TLS locale) : le serveur n'est donc pas disculpé sur "
                    "ces versions."
                ),
            )

        return ProbeResult(
            ProbeOutcome.REFUTES,
            evidence=f"{baseline} ; TLS 1.0 et TLS 1.1 refusés par le serveur",
            note="Configuration TLS conforme sur les versions testées.",
        )


# --------------------------------------------------------------------------- #
# 8. Accès FTP anonyme
# --------------------------------------------------------------------------- #
#: Compte conventionnel de l'accès anonyme FTP (RFC 1635).
ANONYMOUS_FTP_USER = "anonymous"

#: Mot de passe conventionnel des clients FTP pour le compte anonyme (RFC 1635).
#: Ce n'est pas un secret : il identifie le client, il ne devine rien.
ANONYMOUS_FTP_EMAIL = "rto@example.invalid"

#: Texte d'un refus 5xx qui relève d'une **politique de transport**, pas d'un
#: refus d'anonymat. « 534 Policy requires SSL » ne dit pas que le compte
#: anonyme est fermé : il dit qu'il faut d'abord chiffrer. Le lire comme un
#: démenti retirerait du rapport un accès anonyme bien réel.
TLS_POLICY_RE = re.compile(r"(?i)\b(ssl|tls|encrypt\w*|chiffr\w*)\b")


def _unverified_tls_context() -> ssl.SSLContext:
    """Contexte TLS volontairement non vérifiant, pour du **diagnostic**.

    La probe ne juge pas la validité du certificat (c'est le rôle de
    :class:`TlsConfigProbe`) : elle veut seulement savoir si le compte anonyme
    est accepté. Refuser un certificat auto-signé de labo ferait échouer le test
    pour une raison sans rapport avec la question posée.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class AnonymousFtpProbe(ServiceProbe):
    """Vérifie qu'un serveur FTP accepte réellement le compte ``anonymous``.

    L'hypothèse ``ftp-anonymous`` reposait sur la seule présence du port 21.
    La probe tente le login conventionnel — aucune liste de mots de passe, aucun
    téléchargement, aucune écriture — puis rend la main. Un refus explicite
    (par exemple 530 *Permission denied*) démentit l'hypothèse, ce qui a autant
    de valeur que sa confirmation.

    Trois nuances qui évitent autant de faux verdicts : un serveur qui annonce
    ``AUTH TLS`` est d'abord chiffré (sinon le refus porterait sur le transport) ;
    un refus motivé par le chiffrement n'est pas un refus d'anonymat ; et une
    impossible négociation TLS donne « non testé », jamais « pas d'accès ».
    """

    name = "verify-anonymous-ftp"
    keywords = ("ftp",)
    ports = (21, 2121)
    names = ("ftp",)

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = self.service(hyp, ctx)
        if service is None:  # pragma: no cover - garanti par preconditions_met
            return ProbeResult(ProbeOutcome.BLOCKED, note="aucun service FTP connu")

        guard(scope, service.host, port=service.port)
        target = service.key()
        # S321 vise l'usage de FTP pour transporter des données. Ici, FTP est la
        # cible de l'audit : on se connecte pour constater l'accès anonyme, sans
        # jamais transférer de fichier. `FTP_TLS` reste un client FTP simple tant
        # que le serveur n'annonce pas AUTH TLS : aucune négociation n'est forcée.
        client = ftplib.FTP_TLS(context=_unverified_tls_context())  # noqa: S321
        try:
            return self._attempt(client, target, service)
        finally:
            # `quit()` sur un client jamais connecté lève AttributeError : on
            # ferme « au mieux », une session laissée ouverte ne doit pas faire
            # échouer le diagnostic.
            with contextlib.suppress(*ftplib.all_errors, AttributeError):
                client.quit()

    def _attempt(self, client: ftplib.FTP, target: str, service: Service) -> ProbeResult:
        """Mène la conversation jusqu'au verdict, sans jamais deviner de secret."""
        try:
            client.connect(service.host, service.port, timeout=self.timeout)
            welcome = client.getwelcome()
        except ftplib.all_errors as exc:  # inclut OSError et EOFError
            return ProbeResult(
                ProbeOutcome.BLOCKED,
                note=f"Connexion FTP impossible sur {target} : {type(exc).__name__}",
            )

        # Un serveur FTPS explicite annonce AUTH TLS dans FEAT. S'authentifier en
        # clair y est refusé pour raison de transport, pas d'anonymat : on chiffre
        # donc la session avant de conclure quoi que ce soit.
        encrypted = "auth tls" in self._features(client)
        if encrypted:
            try:
                client.auth()
            except ftplib.all_errors as exc:
                return ProbeResult(
                    ProbeOutcome.INCONCLUSIVE,
                    evidence=f"{target} : « {welcome} »",
                    note=(
                        "AUTH TLS annoncé mais négociation impossible "
                        f"({type(exc).__name__}) : le login anonyme n'a pas pu être évalué."
                    ),
                )

        try:
            reply = self._login_anonymous(client)
        except ftplib.error_perm as exc:
            if not encrypted and TLS_POLICY_RE.search(str(exc)):
                return ProbeResult(
                    ProbeOutcome.INCONCLUSIVE,
                    evidence=f"{target} : « {welcome} » ; USER anonymous -> {exc}",
                    note=(
                        "Le serveur exige un canal chiffré avant l'authentification : "
                        "l'accès anonyme n'a pas pu être mesuré en clair. Aucune "
                        "conclusion n'est tirée d'un refus de politique de transport."
                    ),
                )
            return ProbeResult(
                ProbeOutcome.REFUTES,
                evidence=f"{target} : « {welcome} » ; USER anonymous -> {exc}",
                note="Le serveur refuse l'accès anonyme : le constat est écarté.",
            )
        except ftplib.all_errors as exc:
            return ProbeResult(
                ProbeOutcome.INCONCLUSIVE,
                evidence=f"{target} : « {welcome} »",
                note=f"Réponse inattendue au login anonyme : {type(exc).__name__}",
            )

        transport = "en TLS (AUTH TLS)" if encrypted else "en clair"
        return ProbeResult(
            ProbeOutcome.SUPPORTS,
            new_confidence=Confidence.CONFIRMED,
            impact=ImpactStatus.THEORETICAL,
            evidence=f"{target} : « {welcome} » ; login anonyme accepté {transport} -> {reply}",
        )

    @staticmethod
    def _login_anonymous(client: ftplib.FTP) -> str:
        """Envoie ``USER`` puis ``PASS`` sans passer par ``FTP_TLS.login()``.

        Piège réel : ``FTP_TLS.login()`` commence par envoyer ``AUTH TLS`` (son
        paramètre ``secure`` vaut ``True`` par défaut). Sur un serveur FTP en
        clair, ce ``AUTH`` reçoit un 500 et le refus était attribué à l'anonymat
        — donc un faux démenti sur *tous* les serveurs FTP classiques. La
        conversation est donc menée ici, explicitement, une commande à la fois.
        """
        reply = client.sendcmd(f"USER {ANONYMOUS_FTP_USER}")
        if not reply.startswith("3"):
            # Le serveur a déjà tranché (par exemple 230) : pas de mot de passe.
            return reply
        return client.sendcmd(f"PASS {ANONYMOUS_FTP_EMAIL}")

    @staticmethod
    def _features(client: ftplib.FTP) -> str:
        """Réponse de ``FEAT`` en minuscules, ou chaîne vide si non supporté.

        Beaucoup de serveurs répondent 500 à ``FEAT`` : c'est normal, pas une
        erreur. L'absence de cette information ne doit jamais faire échouer la
        probe, seulement la priver du test chiffré.
        """
        try:
            return client.sendcmd("FEAT").lower()
        except ftplib.all_errors:
            return ""


# --------------------------------------------------------------------------- #
# 9. Telnet en clair
# --------------------------------------------------------------------------- #
#: Invite d'authentification typique d'un serveur Telnet.
TELNET_PROMPT_RE = re.compile(r"(?i)\b(login|username|user|password)\s*[:>]")

#: Octet de commande Telnet (IAC) : sa présence prouve le protocole lui-même.
TELNET_IAC = 0xFF


class TelnetExposureProbe(ServiceProbe):
    """Écoute la bannière d'un service Telnet, sans jamais s'authentifier.

    La probe n'envoie **aucune** commande : elle ouvre la connexion, lit ce que
    le serveur annonce, puis ferme. Trois verdicts utiles : négociation Telnet
    ou invite de login (``SUPPORTS``), bannière SSH sur le port 23 (``REFUTES``,
    le port est mal attribué), silence (``INCONCLUSIVE``).
    """

    name = "verify-telnet-cleartext"
    keywords = ("telnet",)
    ports = (23, 2323)
    names = ("telnet",)
    banner_timeout: float = 4.0

    def run(self, hyp: Hypothesis, ctx: Context, scope: Scope) -> ProbeResult:
        service = self.service(hyp, ctx)
        if service is None:  # pragma: no cover - garanti par preconditions_met
            return ProbeResult(ProbeOutcome.BLOCKED, note="aucun service Telnet connu")

        guard(scope, service.host, port=service.port)
        target = service.key()
        try:
            with socket.create_connection((service.host, service.port), timeout=self.timeout) as sock:
                sock.settimeout(self.banner_timeout)
                try:
                    data = sock.recv(1024)
                except TimeoutError:
                    data = b""
        except OSError as exc:
            return ProbeResult(
                ProbeOutcome.BLOCKED,
                note=f"Connexion impossible sur {target} : {type(exc).__name__}",
            )

        text = data.decode("latin-1", "replace")
        printable = "".join(char if char.isprintable() else "." for char in text).strip()
        if text.startswith("SSH-"):
            return ProbeResult(
                ProbeOutcome.REFUTES,
                evidence=f"{target} : « {printable} »",
                note="Ce port parle SSH, pas Telnet : le constat est écarté.",
            )
        if TELNET_IAC in data or TELNET_PROMPT_RE.search(text):
            return ProbeResult(
                ProbeOutcome.SUPPORTS,
                new_confidence=Confidence.CONFIRMED,
                impact=ImpactStatus.THEORETICAL,
                evidence=f"{target} : « {printable or '<négociation Telnet>'} »",
            )
        if not data:
            return ProbeResult(
                ProbeOutcome.INCONCLUSIVE,
                note=f"{target} accepte la connexion mais n'annonce rien : protocole non identifié.",
            )
        return ProbeResult(
            ProbeOutcome.INCONCLUSIVE,
            evidence=f"{target} : « {printable} »",
            note="Réponse non identifiable comme du Telnet : pas de conclusion.",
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
        DirectoryListingProbe(),
        TlsConfigProbe(),
        AnonymousFtpProbe(),
        TelnetExposureProbe(),
    ]


__all__ = [
    "AdminSurfaceProbe",
    "AnonymousFtpProbe",
    "CookieFlagsProbe",
    "DirectoryListingProbe",
    "SecretExposureProbe",
    "SecurityHeadersProbe",
    "ServiceProbe",
    "TelnetExposureProbe",
    "TlsConfigProbe",
    "VersionDisclosureProbe",
    "WebVerificationProbe",
    "default_verification_probes",
    "service_for",
    "tls_service_for",
    "web_base_url",
    "web_service_for",
]
