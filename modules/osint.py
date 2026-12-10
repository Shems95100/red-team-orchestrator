"""
osint.py — Phase recon : collecte OSINT passive (orienté CTF / reconnaissance).

OSINT = Open Source INTelligence : rassembler l'information publique sur une
cible, sans l'attaquer. Pour un CTF, ça aide à trouver des sous-domaines, des
e-mails, des métadonnées exposées, des enregistrements DNS — autant de points
d'entrée.

Volontairement PASSIF et scope-guardé : résolution DNS, DNS inverse, et
extraction d'e-mails / liens / métadonnées depuis les pages déjà dans le
périmètre. Aucune énumération agressive de sous-domaines par force brute.
"""

from __future__ import annotations

import logging
import re
import socket
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from core.config import Settings
from core.context import Context, Finding
from core.net import NetworkError, scoped_request
from core.redact import mask_secret
from core.scope import Scope, ScopeViolation, guard
from modules.base import Module

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

#: Balise ``<script src=...>`` : les clés d'API vivent plus souvent dans les
#: bundles JavaScript que dans le HTML. Le module annonçait « rechercher dans le
#: JS lié » dans ses étapes de reproduction sans jamais le télécharger : l'étape
#: n'était donc pas reproductible avec l'outil lui-même.
SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

#: Nombre maximal de scripts analysés par page. Borne volontaire : un site
#: moderne référence des dizaines de bundles, et l'OSINT doit rester discret.
MAX_SCRIPTS = 5


def script_urls(body: str, page_url: str, limit: int = MAX_SCRIPTS) -> list[str]:
    """URLs des scripts **de même origine** référencés par la page.

    Les ressources d'un CDN tiers sont écartées : les télécharger sortirait du
    périmètre de la cible et attribuerait à celle-ci un secret qui ne lui
    appartient pas. Les doublons sont éliminés et le résultat est borné.
    """
    page = urlparse(page_url)
    origin = (page.scheme, page.netloc)
    limit = max(0, limit)
    found: list[str] = []
    seen: set[str] = set()
    for raw in SCRIPT_SRC_RE.findall(body):
        if len(found) >= limit:
            break
        candidate = urljoin(page_url, raw.strip())
        parsed = urlparse(candidate)
        if parsed.scheme not in ("http", "https"):
            continue
        if (parsed.scheme, parsed.netloc) != origin:
            continue
        if candidate in seen:
            continue
        seen.add(candidate)
        found.append(candidate)
    return found


# --------------------------------------------------------------------------- #
# Détection de secrets exposés
# --------------------------------------------------------------------------- #
# Défaut corrigé après le lab DVWA : l'ancienne expression cherchait le simple
# mot « password » n'importe où dans la page. Sur n'importe quel formulaire de
# connexion, le libellé ``<label>Password</label>`` déclenchait donc un constat
# de gravité MOYENNE — un faux positif systématique qui décrédibilisait le reste
# du rapport.
#
# Un secret ne vaut comme indice que s'il est *affecté à une valeur* :
# ``password = "..."``, ``api_key: '...'``, ``DB_PASSWORD=...``. Le mot seul,
# un attribut HTML ``type="password"`` ou un nom de champ ``name="password"``
# ne prouvent rien. On ajoute par ailleurs la reconnaissance de formats de clés
# réellement reconnaissables (AWS, GitHub, Slack, clé privée PEM), qui sont des
# preuves bien plus solides qu'un mot-clé.

#: Nom de variable terminé par un mot-clé de secret (``DB_PASSWORD``, ``api_key``).
#: (Nommé « credential » et non « secret » pour ne pas déclencher l'heuristique
#:  de détection de mot de passe en dur du linter : c'est un motif, pas un secret.)
_CREDENTIAL_NAME_RE = (
    r"[A-Za-z0-9_.\-]{0,24}"
    r"(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|apikey|"
    r"private[_-]?key|access[_-]?key|client[_-]?secret|credential)"
)

#: Affectation explicite, valeur entre guillemets (JS, JSON, HTML de config).
SECRET_ASSIGNMENT_RE = re.compile(
    rf"""(?ix)
    (?P<key>{_CREDENTIAL_NAME_RE})  # nom de la variable
    ["']?\s*[:=]\s*                 # affectation
    (?P<quote>["'`])
    (?P<value>[^"'`\s]{{8,200}})    # valeur d'au moins 8 caractères
    (?P=quote)
    """
)

#: Affectation sans guillemets (fichier ``.env``, paramètre d'URL).
SECRET_BARE_ASSIGNMENT_RE = re.compile(
    rf"""(?ix)
    (?P<key>{_CREDENTIAL_NAME_RE})
    \s*[:=]\s*
    (?P<value>[A-Za-z0-9_\-+/=!@#$%^&*.]{{8,80}})
    (?![A-Za-z0-9_\-+/=])
    """
)

#: Formats de clés reconnaissables : ces motifs sont des preuves en eux-mêmes.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("clé privée PEM", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "high"),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    ("jeton GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "high"),
    ("jeton Slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "high"),
    ("clé API Google", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
)

#: Valeurs d'exemple : les signaler serait du bruit, pas une trouvaille.
PLACEHOLDER_VALUES = frozenset({
    "changeme", "change_me", "password", "passwd", "secret", "example",
    "yourpassword", "your_password", "your-api-key", "your_api_key",
    "placeholder", "redacted", "undefined", "null", "none", "string",
    "dummy", "sample", "test1234", "12345678",
})

#: Noms de champs qui transportent un anti-CSRF, pas un secret exploitable.
EXCLUDED_KEY_PARTS = ("csrf", "xsrf", "nonce", "_token", "session_id")


@dataclass(frozen=True)
class SecretHit:
    """Un indice de secret, **sans la valeur en clair**."""

    kind: str      # « affectation », « AWS access key ID »…
    key: str       # nom de la variable (jamais le secret lui-même)
    masked: str    # valeur masquée, pour montrer qu'on l'a vue sans la divulguer
    length: int    # longueur de la valeur, indice de vraisemblance
    severity: str  # faible pour une affectation, élevée pour un format connu


def _is_placeholder(value: str) -> bool:
    """Vrai si la valeur est un exemple, une variable ou un masque.

    Sans ce filtre, les gabarits ``api_key = "VOTRE_CLE_ICI"`` de la moitié des
    documentations du web remonteraient comme des fuites.
    """
    lowered = value.strip().lower()
    if lowered in PLACEHOLDER_VALUES:
        return True
    if any(token in lowered for token in ("${", "{{", "%s", "%(", "your_", "your-", "votre_", "xxxx", "****", "<")):
        return True
    # Gabarit en majuscules (``VOTRE_CLE_ICI``, ``API_KEY_HERE``) : documentaire.
    if re.fullmatch(r"[A-Z0-9_]{8,}", value):
        return True
    # Suite de caractères de masquage (``***``, ``xxx``, ``----``).
    return bool(re.fullmatch(r"[\*xX.\-_]+", value))


def detect_secrets(body: str, limit: int = 5) -> list[SecretHit]:
    """Cherche des secrets **affectés à une valeur** dans une page.

    Isolé en fonction pure : testable sans réseau, et réutilisable par les probes
    d'investigation qui doivent vérifier (ou écarter) ce type de constat.
    """
    hits: list[SecretHit] = []
    seen: set[str] = set()

    # 1) Formats de clés reconnaissables : preuve en eux-mêmes.
    for kind, pattern, severity in SECRET_PATTERNS:
        match = pattern.search(body)
        if match is None:
            continue
        raw = match.group(0)
        hits.append(SecretHit(kind, kind, mask_secret(raw), len(raw), severity))
        seen.add(kind)

    # 2) Affectations nom = valeur.
    for pattern in (SECRET_ASSIGNMENT_RE, SECRET_BARE_ASSIGNMENT_RE):
        for match in pattern.finditer(body):
            key = match.group("key")
            value = match.group("value")
            if key in seen:
                continue
            if any(part in key.lower() for part in EXCLUDED_KEY_PARTS):
                continue
            if _is_placeholder(value):
                continue
            seen.add(key)
            hits.append(SecretHit("affectation", key, mask_secret(value), len(value), "medium"))
            if len(hits) >= limit:
                return hits

    return hits[:limit]


class OsintRecon(Module):
    name = "osint"
    phase = "recon"
    attack_refs = ["T1591", "T1589", "T1596"]

    def __init__(self, settings: Settings | None = None, max_scripts: int = MAX_SCRIPTS):
        self.settings = settings or Settings()
        #: Borne du nombre de scripts liés analysés par page (0 = aucun).
        self.max_scripts = max(0, max_scripts)

    def should_run(self, ctx: Context) -> bool:
        return bool(ctx.hosts)

    def run(self, ctx: Context, scope: Scope) -> None:
        for address in list(ctx.hosts.keys()):
            # Pas de port : on ne fait ici qu'une résolution DNS, aucun paquet TCP.
            guard(scope, address)
            self._dns(ctx, address)

        # Récupère les e-mails / secrets exposés sur les services web du périmètre.
        for svc in ctx.all_services():
            is_web = svc.name in ("http", "https", "http-proxy") or svc.port in (80, 443, 8080, 8443)
            if not is_web:
                continue
            guard(scope, svc.host, port=svc.port)
            scheme = "https" if (svc.name == "https" or svc.port in (443, 8443)) else "http"
            self._harvest(ctx, svc.host, f"{scheme}://{svc.host}:{svc.port}/", scope)

    def _dns(self, ctx: Context, address: str) -> None:
        # Résolution directe
        try:
            ips = sorted({info[4][0] for info in socket.getaddrinfo(address, None)})
        except (socket.gaierror, OSError, UnicodeError):
            ips = []
        if ips:
            ctx.add_finding(Finding(
                host=address, title="Résolution DNS",
                severity="info", confidence="firm",
                detail=f"{address} -> {', '.join(ips)}",
                evidence="DNS A/AAAA", source_module=self.name, attack_refs=["T1596"],
                steps=[f"nslookup {address}"],
            ))
        # DNS inverse (PTR) — révèle parfois un nom d'hôte parlant.
        for ip in ips:
            try:
                ptr = socket.gethostbyaddr(ip)[0]
                if ptr and ptr.lower() != address.lower():
                    ctx.add_finding(Finding(
                        host=address, title=f"DNS inverse : {ip} -> {ptr}",
                        severity="info", confidence="firm",
                        detail="Le PTR peut révéler un nom d'hôte interne ou un indice.",
                        evidence=f"PTR {ip}", source_module=self.name,
                        steps=[f"nslookup {ip}"],
                    ))
            except (OSError, ValueError) as exc:
                # PTR absent ou résolveur muet : information secondaire, pas une erreur.
                logging.getLogger("rto").debug("PTR indisponible pour %s : %s", ip, exc)

    def _harvest(self, ctx: Context, host: str, url: str, scope: Scope) -> None:
        body = self._get(url, scope)
        if not body:
            return
        # Les bundles JavaScript contiennent souvent ce que le HTML ne montre
        # pas (clés d'API, URLs internes). On les télécharge réellement, en
        # restant sur la même origine et sous une borne stricte.
        scripts = [
            (script, self._get(script, scope))
            for script in script_urls(body, url, self.max_scripts)
        ]
        scripts = [(script, text) for script, text in scripts if text]
        where = f"{url} (+{len(scripts)} script(s) lié(s))" if scripts else url

        corpus = "\n".join([body, *(text for _, text in scripts)])
        emails = sorted(set(EMAIL_RE.findall(corpus)))
        if emails:
            ctx.add_finding(Finding(
                host=host, title=f"{len(emails)} e-mail(s) exposé(s) dans la page",
                severity="low", confidence="firm",
                detail="E-mails : " + ", ".join(emails[:10]),
                evidence=where, source_module=self.name, attack_refs=["T1589"],
                steps=[f"curl -s {url}", "Extraire les adresses e-mail (utiles pour du spray/OSINT)."],
            ))
        self._check_secrets(ctx, host, url, body, scripts)

    def _check_secrets(
        self,
        ctx: Context,
        host: str,
        url: str,
        body: str,
        extra: Sequence[tuple[str, str]] = (),
    ) -> None:
        """Signale un secret **uniquement** sur une preuve d'affectation.

        ``extra`` contient les scripts liés réellement téléchargés : la fuite la
        plus fréquente en pratique est une clé laissée dans un bundle JS, pas
        dans le HTML. Le rapport ne recopie jamais la valeur : seuls le nom de la
        variable, une version masquée et l'emplacement apparaissent.
        """
        hits = list(detect_secrets(body))
        locations = {url} if hits else set()
        for js_url, js_body in extra:
            found = detect_secrets(js_body)
            if found:
                hits.extend(found)
                locations.add(js_url)
        if not hits:
            return

        # Une même clé peut apparaître dans le HTML et dans deux bundles.
        unique: dict[tuple[str, str], SecretHit] = {}
        for hit in hits:
            unique.setdefault((hit.kind, hit.key), hit)
        findings = list(unique.values())

        strongest = "high" if any(f.severity == "high" for f in findings) else "medium"
        confidence = "firm" if strongest == "high" else "tentative"
        described = " ; ".join(
            f"{f.kind} « {f.key} » (valeur masquée {f.masked}, {f.length} caractères)"
            for f in findings[:3]
        )
        places = ", ".join(sorted(locations)[:3])
        ctx.add_finding(Finding(
            host=host,
            title="Secret potentiellement exposé dans le contenu web",
            severity=strongest,
            confidence=confidence,
            detail=(
                f"{described}. Une affectation de type « nom = valeur » a été trouvée. "
                f"Emplacement : {places}. "
                "À vérifier manuellement : il peut s'agir d'une vraie clé ou d'un exemple. "
                "La valeur n'est volontairement pas reproduite dans ce rapport."
            ),
            evidence=url,
            source_module=self.name,
            attack_refs=["T1552.001"],
            remediation=(
                "Retirer la valeur du contenu servi, la révoquer et la remplacer, puis "
                "déplacer le secret côté serveur (variable d'environnement ou coffre-fort). "
                "ANSSI — Guide d'hygiène, mesure 34 (secrets d'authentification)."
            ),
            steps=[f"curl -s {url}", "Rechercher les affectations de type clé = valeur dans le HTML et le JS liés."],
        ))

    def _get(self, url: str, scope: Scope) -> str:
        """Récupère une page **dans le périmètre** (redirections vérifiées)."""
        try:
            response = scoped_request(
                scope, url,
                timeout=self.settings.http_timeout,
                max_bytes=self.settings.http_max_bytes,
                retries=0,
            )
        except (NetworkError, ScopeViolation):
            return ""
        return response.text
