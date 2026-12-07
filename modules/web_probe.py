"""web_probe.py — Vérification web active, bornée et fondée sur des preuves.

Ce module transforme des hypothèses en **constats vérifiés** en interrogeant
réellement le service web du périmètre. Il reste volontairement passif :

* uniquement des ``GET``/``HEAD`` sur des chemins publics connus ;
* aucune charge d'injection, aucun formulaire soumis, aucun brute-force ;
* nombre de requêtes borné par service (``max_paths``) + temporisation ;
* chaque requête repasse par :func:`core.net.scoped_request` (périmètre,
  redirections, timeout, taille bornée).

Ce qu'il vérifie : en-têtes de sécurité, divulgation de version, listing de
répertoire, consoles d'administration accessibles, dépôt Git exposé, drapeaux de
cookies, version TLS. Chaque constat porte la preuve brute (ligne de statut et
en-têtes réellement reçus) : c'est ce qui permet de le reproduire en soutenance.
"""

from __future__ import annotations

import socket
import ssl
from collections.abc import Iterable
from pathlib import Path

from core.context import Context, Finding, Service
from core.net import HttpResponse, NetworkError, build_url, scoped_request
from core.scope import Scope, guard
from core.stealth import StealthProfile, get_profile
from modules.base import Module

#: En-têtes de sécurité attendus. (nom, libellé, sévérité si absent)
SECURITY_HEADERS: tuple[tuple[str, str, str], ...] = (
    ("content-security-policy", "Content-Security-Policy (CSP)", "medium"),
    ("strict-transport-security", "Strict-Transport-Security (HSTS)", "medium"),
    ("x-content-type-options", "X-Content-Type-Options", "low"),
    ("x-frame-options", "X-Frame-Options", "low"),
    ("referrer-policy", "Referrer-Policy", "low"),
    ("permissions-policy", "Permissions-Policy", "info"),
)

#: Chemins d'administration courants. Volontairement peu nombreux et sans
#: énumération agressive : on cherche les consoles les plus fréquentes.
ADMIN_PATHS: tuple[tuple[str, str, str], ...] = (
    ("/manager/html", "Console d'administration Tomcat", "high"),
    ("/phpmyadmin/", "Interface phpMyAdmin exposée", "high"),
    ("/.git/HEAD", "Dépôt Git exposé (fuite de code source)", "high"),
    ("/server-status", "Statut du serveur Apache exposé", "medium"),
    ("/actuator/env", "Endpoint Spring Boot Actuator exposé", "high"),
)

#: Vecteurs CVSS utilisés (calculés ensuite par core.cvss).
#: ``VECTOR_ADMIN`` ne vaut que pour une console réellement accessible sans
#: authentification (HTTP 200) : sur un 401/403, aucun impact n'est démontré et
#: le finding reste informatif (voir ``_check_admin_paths``).
VECTOR_HEADERS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
VECTOR_BANNER = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
VECTOR_LISTING = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
VECTOR_ADMIN = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
VECTOR_COOKIE = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
VECTOR_TLS = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N"

TLS_WEAK = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}
TLS_PORTS = {443, 8443, 9443}


class WebProbe(Module):
    """Vérifications web passives mais réelles (preuves observées)."""

    name = "web-probe"
    phase = "enum"
    attack_refs = ["T1595.002", "T1190"]

    def __init__(
        self,
        stealth: StealthProfile | None = None,
        *,
        timeout: float = 10.0,
        retries: int = 1,
        max_paths: int = 5,
        verify_tls: bool = False,
        capture_dir: str | Path | None = None,
    ):
        self.stealth = stealth or get_profile("quiet")
        self.timeout = timeout
        self.retries = retries
        self.max_paths = max(0, max_paths)
        self.verify_tls = verify_tls
        self.capture_dir = Path(capture_dir) if capture_dir else None

    # ------------------------------------------------------------------ #
    def should_run(self, ctx: Context) -> bool:
        return any(self._is_web(service) for service in ctx.all_services())

    @staticmethod
    def _is_web(service: Service) -> bool:
        name = (service.name or "").lower()
        if name in {"http", "https", "http-proxy", "http-alt", "ssl/http"}:
            return True
        return service.port in TLS_PORTS or service.port in {80, 8000, 8080, 8888}

    # ------------------------------------------------------------------ #
    def run(self, ctx: Context, scope: Scope) -> None:
        for service in ctx.all_services():
            if not self._is_web(service):
                continue
            try:
                guard(scope, service.host, port=service.port)
            except Exception as exc:
                ctx.log(self.name, f"{service.key()} refusé par le périmètre : {exc}")
                continue
            self._probe(ctx, scope, service)

    # ------------------------------------------------------------------ #
    def _probe(self, ctx: Context, scope: Scope, service: Service) -> None:
        tls = service.port in TLS_PORTS or (service.name or "").lower() == "https"
        url = build_url(service.host, service.port, tls=tls)
        try:
            response = scoped_request(
                scope, url,
                timeout=self.timeout, retries=self.retries,
                verify_tls=self.verify_tls,
            )
        except NetworkError as exc:
            ctx.log(self.name, f"{url} injoignable : {exc}")
            return

        self._capture(service, "GET", url, response)
        ctx.log(self.name, f"{url} -> HTTP {response.status} ({response.elapsed_ms} ms)")

        self._check_headers(ctx, service, url, response)
        self._check_banner(ctx, service, url, response)
        self._check_listing(ctx, service, url, response)
        self._check_cookies(ctx, service, url, response)
        if tls:
            self._check_tls(ctx, service)
        self._check_admin_paths(ctx, scope, service, tls)

    # ------------------------------------------------------------------ #
    # Contrôles
    # ------------------------------------------------------------------ #
    def _check_headers(self, ctx: Context, service: Service, url: str, response: HttpResponse) -> None:
        missing: list[tuple[str, str, str]] = []
        for header, label, severity in SECURITY_HEADERS:
            if header == "strict-transport-security" and not url.startswith("https"):
                continue
            if not response.header(header):
                missing.append((header, label, severity))
        if not missing:
            return

        severity = "medium" if any(sev == "medium" for _, _, sev in missing) else "low"
        present = sorted(k for k in response.headers if k.lower() in {h for h, _, _ in SECURITY_HEADERS})
        self._add(
            ctx, service,
            title="En-têtes de sécurité HTTP manquants",
            severity=severity,
            dedup_key="security-headers",
            detail=(
                "L'application n'envoie pas les en-têtes de sécurité attendus. Sans CSP, une "
                "injection HTML devient exploitable ; sans HSTS, le trafic peut être dégradé en clair."
            ),
            evidence=(
                f"GET {url} -> HTTP {response.status} | absents : "
                f"{', '.join(label for _, label, _ in missing)} | présents : {', '.join(present) or 'aucun'}"
            ),
            vector=VECTOR_HEADERS,
            refs=["T1059.007"],
            remediation=(
                "Ajouter HSTS (max-age ≥ 31536000), une CSP restrictive, "
                "X-Content-Type-Options: nosniff, X-Frame-Options: DENY et Referrer-Policy: no-referrer."
            ),
            steps=[f"curl -sS -D- {url} -o /dev/null", "Vérifier la présence des en-têtes listés ci-dessus"],
        )

    def _check_banner(self, ctx: Context, service: Service, url: str, response: HttpResponse) -> None:
        server = response.header("server")
        powered = response.header("x-powered-by")
        banner = " | ".join(part for part in (f"Server: {server}" if server else "", f"X-Powered-By: {powered}" if powered else "") if part)
        if not banner:
            return
        if not any(char.isdigit() for char in banner):
            return  # version non divulguée : pas un constat
        self._add(
            ctx, service,
            title="Version du serveur web divulguée",
            severity="low",
            detail="Le fingerprint exact (produit + version) accélère la sélection d'exploits connus.",
            evidence=f"GET {url} -> HTTP {response.status} | {banner}",
            vector=VECTOR_BANNER,
            refs=["T1592.002"],
            remediation="Réduire la verbosité : Apache `ServerTokens Prod`, NGINX `server_tokens off`, retirer X-Powered-By.",
            steps=[f"curl -sSI {url}"],
        )

    def _check_listing(self, ctx: Context, service: Service, url: str, response: HttpResponse) -> None:
        body = response.text[:8192].lower()
        if response.status != 200 or "index of /" not in body:
            return
        self._add(
            ctx, service,
            title="Listing de répertoire activé",
            severity="medium",
            detail="L'index automatique révèle sauvegardes, fichiers de configuration et points d'entrée oubliés.",
            evidence=f"GET {url} -> HTTP 200 | corps contenant « Index of / »",
            vector=VECTOR_LISTING,
            refs=["T1083"],
            remediation="Désactiver l'indexation : Apache `Options -Indexes`, NGINX `autoindex off`.",
            steps=[f"curl -sS {url} | grep -i 'index of'"],
        )

    def _check_cookies(self, ctx: Context, service: Service, url: str, response: HttpResponse) -> None:
        cookies = response.header_all("set-cookie")
        if not cookies:
            return
        weak: list[str] = []
        for cookie in cookies:
            name = cookie.split("=", 1)[0].strip() or "cookie"
            flags = cookie.lower()
            missing = [flag for flag in ("httponly", "secure", "samesite") if flag not in flags]
            if missing:
                weak.append(f"{name} (manque {', '.join(missing)})")
        if not weak:
            return
        severity = "low"
        self._add(
            ctx, service,
            title="Drapeaux de sécurité absents sur les cookies de session",
            severity=severity,
            detail="Sans HttpOnly/Secure/SameSite, un cookie de session est exposé au vol par XSS ou par downgrade HTTP.",
            evidence=f"GET {url} -> Set-Cookie : {' ; '.join(weak)}",
            vector=VECTOR_COOKIE,
            refs=["T1539"],
            remediation="Marquer les cookies de session HttpOnly; Secure; SameSite=Lax (ou Strict).",
            steps=[f"curl -sSI {url} | grep -i set-cookie"],
        )

    def _check_tls(self, ctx: Context, service: Service) -> None:
        version = tls_version(service.host, service.port, timeout=min(self.timeout, 5.0))
        if not version:
            return
        ctx.log(self.name, f"TLS négocié avec {service.host}:{service.port} : {version}")
        if version not in TLS_WEAK:
            return
        self._add(
            ctx, service,
            title=f"Version TLS obsolète acceptée ({version})",
            severity="high",
            detail="TLS 1.0/1.1 et SSLv3 sont dépréciés : interception et attaques de downgrade possibles.",
            evidence=f"négociation TLS sur {service.host}:{service.port} -> {version}",
            vector=VECTOR_TLS,
            refs=["T1040"],
            remediation="N'autoriser que TLS 1.2/1.3 avec suites AEAD, désactiver les protocoles legacy.",
            steps=[f"openssl s_client -connect {service.host}:{service.port} -tls1"],
        )

    def _check_admin_paths(self, ctx: Context, scope: Scope, service: Service, tls: bool) -> None:
        for path, title, severity in ADMIN_PATHS[: self.max_paths]:
            url = build_url(service.host, service.port, tls=tls, path=path)
            try:
                response = scoped_request(
                    scope, url, timeout=self.timeout, retries=0,
                    verify_tls=self.verify_tls, max_bytes=4096,
                )
            except NetworkError:
                continue
            finally:
                self.stealth.sleep()
            self._capture(service, "GET", url, response)
            if response.status not in {200, 401, 403}:
                continue
            # Deux situations très différentes derrière le même chemin :
            #
            # * 200 → la console répond sans authentification : le vecteur
            #   ADMIN (9.8) décrit bien la situation, la sévérité en découle ;
            # * 401/403 → le contrôle d'accès fonctionne. Aucune donnée n'est
            #   obtenue, aucun impact n'est démontré : c'est une observation de
            #   surface, pas une vulnérabilité. Lui attribuer le vecteur ADMIN
            #   produisait un faux positif CRITIQUE (défaut relevé en lab),
            #   d'où l'absence de score CVSS dans ce cas.
            exposed = response.status == 200
            if exposed:
                self._add(
                    ctx, service,
                    title=title,
                    severity=severity,
                    detail=f"Chemin {path} accessible sans authentification (HTTP {response.status}).",
                    evidence=f"GET {url} -> HTTP {response.status}, {len(response.body)} octet(s) reçus",
                    vector=VECTOR_ADMIN,
                    refs=["T1133", "T1078"],
                    remediation=(
                        "Restreindre l'accès par VPN ou liste d'IP source, activer le MFA, "
                        "et supprimer les consoles ou dépôts inutilisés."
                    ),
                    steps=[f"curl -sS -o /dev/null -w '%{{http_code}}' {url}"],
                )
                continue
            self._add(
                ctx, service,
                title=f"Chemin sensible présent mais protégé (HTTP {response.status})",
                severity="info",
                detail=(
                    f"Chemin {path} présent mais refusé (HTTP {response.status}). Le contrôle "
                    "d'accès fonctionne : aucun contenu n'a été obtenu, donc aucun impact n'est "
                    "démontré. Ce constat documente la surface exposée, il ne constitue pas une "
                    "vulnérabilité en soi."
                ),
                evidence=f"GET {url} -> HTTP {response.status}, {len(response.body)} octet(s) reçus",
                vector=None,
                refs=["T1595"],
                remediation=(
                    "Aucune action requise si l'accès est légitimement restreint ; vérifier que la "
                    "restriction est bien appliquée. Supprimer la fonctionnalité si elle est inutile."
                ),
                steps=[f"curl -sS -o /dev/null -w '%{{http_code}}' {url}"],
            )

    # ------------------------------------------------------------------ #
    # Outils
    # ------------------------------------------------------------------ #
    def _add(
        self,
        ctx: Context,
        service: Service,
        *,
        title: str,
        severity: str,
        detail: str,
        evidence: str,
        vector: str | None,
        refs: Iterable[str],
        remediation: str,
        steps: list[str],
        dedup_key: str = "",
    ) -> None:
        """Enregistre un constat issu d'une observation réelle.

        ``vector`` est le vecteur CVSS qui décrit **ce qui a été observé**.
        Quand aucun impact n'est démontré, passer ``None`` : le constat reste
        alors informatif et le rapport n'affiche aucun score mesuré, plutôt
        qu'un score élevé démenti par la preuve.

        Le score calculé est stocké sur le :class:`Finding` (champ ``cvss``),
        ce qui garantit la cohérence entre le détail (« CVSS 5.4 ») et la ligne
        CVSS du rapport (« 5.4 (mesuré) »).
        """
        from core.cvss import CvssError, base_score, describe_vector, severity_from_score
        from core.redact import redact_text

        score: float | None = None
        if vector is None:
            cvss_line = "aucun impact démontré : aucun score CVSS attribué"
        else:
            try:
                score = base_score(vector)
                cvss_line = f"CVSS {score:.1f} — {describe_vector(vector)}"
            except CvssError:
                cvss_line = "CVSS non calculé"

        # Avec un vecteur, la sévérité dérive du score (étiquette et CVSS
        # cohérents) ; sans vecteur, la sévérité déclarée fait foi.
        if score is not None:
            severity = severity_from_score(score)

        ctx.add_finding(Finding(
            host=service.host,
            title=title,
            severity=severity,
            cvss=score,
            detail=f"{detail} ({cvss_line})",
            evidence=redact_text(f"{service.key()} | {evidence}"),
            source_module=self.name,
            attack_refs=list(refs),
            remediation=remediation,
            confidence="confirmed",   # observable directement dans la réponse HTTP
            steps=steps,
            dedup_key=dedup_key,
        ))

    def _capture(self, service: Service, method: str, url: str, response: HttpResponse) -> None:
        """Écrit une trace bornée de l'échange (preuve reproductible)."""
        if self.capture_dir is None:
            return
        self.capture_dir.mkdir(parents=True, exist_ok=True)
        safe_host = service.host.replace(":", "_").replace("/", "_")
        path = self.capture_dir / f"web_{safe_host}_{service.port}.log"
        headers = "\n".join(f"  {key}: {value}" for key, value in response.raw_headers[:15])
        body_preview = response.text[:400].replace("\n", " ")
        with path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"### {method} {url}\n{headers}\n  -> HTTP {response.status} ({response.elapsed_ms} ms)\n"
                f"  body[0:400]={body_preview!r}\n\n"
            )


def tls_version(host: str, port: int, *, timeout: float = 5.0) -> str | None:
    """Renvoie la version TLS négociée, ou ``None`` si l'échange échoue.

    Isolé dans une fonction pour être testable sans réseau (monkeypatch) et
    réutilisable par d'autres modules.
    """
    # Contexte non vérifié VOLONTAIRE : on ne cherche pas à faire confiance au
    # certificat, seulement à lire la version de TLS négociée par le service.
    context = ssl._create_unverified_context()  # noqa: S323
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as raw,
            context.wrap_socket(raw, server_hostname=host) as tls_sock,
        ):
            return tls_sock.version()
    except (OSError, ssl.SSLError):
        return None


__all__ = ["ADMIN_PATHS", "SECURITY_HEADERS", "WebProbe", "tls_version"]
