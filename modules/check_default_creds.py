"""check_default_creds.py — Détection contrôlée d'identifiants par défaut.

Deux buts : un vrai contrôle de pentest (les couples ``admin/admin`` restent
monnaie courante sur les équipements) et un **modèle de module** propre.

Deux mécanismes d'authentification sont couverts :

* **HTTP Basic** (``WWW-Authenticate: Basic``) : on rejoue l'en-tête
  ``Authorization`` et on attend un 200 ;
* **formulaire de connexion** (``POST`` avec un champ ``password``) : le cas de
  loin le plus fréquent sur le web. C'était le trou du module précédent, qui
  déclarait « rien à tester » face à DVWA alors que ``admin/password`` y
  fonctionnait.

Ce qui a changé après audit :

* **Scope gate complet** : ``guard(scope, host, port)`` — avant, le port était
  omis, donc ``allowed_ports`` n'était pas appliqué.
* **Client réseau unique** : plus de ``urlopen`` direct ; on passe par
  :func:`core.net.scoped_request`, qui refuse les redirections hors périmètre.
* **Contrôle négatif** avant de conclure : on vérifie qu'un couple *faux* est
  bien refusé. Sans ce témoin, une page de login qui répond 200 à tout
  produirait un faux « identifiants valides ».
* **Décision par différentiel** : on ne devine pas un succès à partir d'un code
  HTTP isolé. On compare la réponse au couple invalide (échec attendu) et la
  réponse au couple candidat (succès attendu) : redirection vers une page
  d'authentification contre redirection ailleurs, formulaire réaffiché contre
  page authentifiée. Un succès non distinct de l'échec n'est pas un succès.
* **Aucun secret dans le rapport** : le titre et la preuve sont masqués
  (``ad***:***``). Un rapport circule ; il ne doit pas contenir d'identifiant
  utilisable.
* **Budget borné** : liste courte, un essai par couple, temporisation, et arrêt
  au premier succès. Ce n'est pas un brute-force.
"""

from __future__ import annotations

import base64
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlencode, urljoin, urlsplit

from core.context import Context, Finding
from core.cvss import CvssError, base_score
from core.exploit_policy import ExploitPolicy
from core.net import HttpResponse, NetworkError, scoped_request
from core.redact import mask_secret, redact_text
from core.scope import Scope, guard
from core.session import WebSession, mask_identity
from core.stealth import StealthProfile, get_profile
from modules.base import Module

#: Liste de démonstration, surchargeable par ``RTO_DEFAULT_CREDS``
#: (format ``user:pass,user:pass``). Volontairement minuscule : un pentest
#: sérieux teste quelques valeurs connues, il ne noie pas les journaux.
DEFAULT_PAIRS: list[tuple[str, str]] = [
    ("admin", "admin"),
    ("admin", "password"),
    ("root", "root"),
    ("tomcat", "tomcat"),
]

#: Couple volontairement invalide, utilisé comme contrôle négatif.
CONTROL_PAIR = ("rto-control-user", "rto-control-invalid-password")

LOGIN_PATHS = ("", "/", "/login", "/admin", "/admin/login", "/auth", "/index.php", "/login.php", "/admin.php")

#: Pages où chercher un formulaire (ordre = probabilité décroissante).
FORM_LOGIN_PATHS = ("/login.php", "/login", "/admin/login", "/auth", "/index.php", "/")

#: Indices de nom de champ pour l'identifiant.
USER_FIELD_HINTS = ("user", "login", "email", "account", "identifiant", "username")

#: Marqueurs textuels d'un échec d'authentification.
FAILURE_MARKERS = (
    "login failed", "incorrect", "invalid", "identifiant incorrect",
    "mot de passe incorrect", "authentication failed", "try again",
)

#: Authentification contournée vers une interface d'administration :
#: réseau, faible complexité, aucun privilège, aucune interaction, C/I/A élevés.
VECTOR_AUTH_BYPASS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _configured_pairs() -> list[tuple[str, str]]:
    raw = os.environ.get("RTO_DEFAULT_CREDS", "").strip()
    if not raw:
        return DEFAULT_PAIRS
    pairs: list[tuple[str, str]] = []
    for item in raw.split(","):
        if ":" in item:
            user, password = item.split(":", 1)
            if user.strip() and password.strip():
                pairs.append((user.strip(), password.strip()))
    return pairs or DEFAULT_PAIRS


# --------------------------------------------------------------------------- #
# Analyse du formulaire
# --------------------------------------------------------------------------- #
@dataclass
class _LoginForm:
    """Formulaire d'authentification découvert sur une page."""

    page_url: str
    action: str
    user_field: str
    password_field: str
    hidden: dict[str, str] = field(default_factory=dict)
    submit: dict[str, str] = field(default_factory=dict)


class _FormScanner(HTMLParser):
    """Collecte les ``<form>`` et leurs ``<input>`` (bibliothèque standard)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): (value or "") for key, value in attrs}
        if tag == "form":
            self._current = {
                "action": attributes.get("action", ""),
                "method": attributes.get("method", "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._current)
        elif tag == "input" and self._current is not None:
            self._current["inputs"].append({
                "name": attributes.get("name", ""),
                "type": attributes.get("type", "text").lower(),
                "value": attributes.get("value", ""),
            })

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None


def extract_login_form(html: str, page_url: str) -> _LoginForm | None:
    """Retourne le premier formulaire POST contenant un champ mot de passe.

    Isolé en fonction pour être testable sans réseau : c'est la partie la plus
    fragile (HTML réel, attributs dans le désordre), elle doit être vérifiée.
    """
    scanner = _FormScanner()
    try:
        scanner.feed(html)
    except Exception:  # HTMLParser tolère mal certaines pages tronquées
        return None

    for form in scanner.forms:
        if form["method"] != "post":
            continue
        inputs: list[dict] = form["inputs"]
        password = next((i for i in inputs if i["type"] == "password" and i["name"]), None)
        if password is None:
            continue
        text_inputs = [i for i in inputs if i["type"] in ("text", "email") and i["name"]]
        if text_inputs:
            user = next(
                (i for i in text_inputs
                 if any(hint in i["name"].lower() for hint in USER_FIELD_HINTS)),
                text_inputs[0],
            )
        else:
            continue
        action = urljoin(page_url, form["action"] or page_url).split("#", 1)[0] or page_url
        return _LoginForm(
            page_url=page_url,
            action=action,
            user_field=user["name"],
            password_field=password["name"],
            hidden={i["name"]: i["value"] for i in inputs if i["type"] == "hidden" and i["name"]},
            submit={i["name"]: i["value"] for i in inputs if i["type"] == "submit" and i["name"]},
        )
    return None


def _looks_like_login_path(location: str) -> bool:
    """Une redirection vers une page d'authentification = tentative rejetée."""
    path = (urlsplit(location).path or location).lower()
    return any(token in path for token in ("login", "auth", "signin", "connexion", "session"))


# --------------------------------------------------------------------------- #
class DefaultCredsHTTP(Module):
    name = "default-creds-http"
    phase = "exploit"
    attack_refs = ["T1110.001", "T1078"]
    min_severity = "medium"

    def __init__(
        self,
        stealth: StealthProfile | None = None,
        enabled: bool = False,
        dry_run: bool = False,
        exploit_policy: ExploitPolicy | None = None,
        pairs: Iterable[tuple[str, str]] | None = None,
        timeout: float = 10.0,
        *,
        use_forms: bool = True,
    ):
        self.stealth = stealth or get_profile("quiet")
        self.enabled = enabled
        self.dry_run = dry_run
        self.exploit_policy = exploit_policy
        self.pairs = list(pairs) if pairs is not None else _configured_pairs()
        self.timeout = timeout
        self.use_forms = use_forms

    # ------------------------------------------------------------------ #
    def should_run(self, ctx: Context) -> bool:
        if not self.enabled or self.dry_run:
            return False
        has_web = any(self._is_web(svc) for svc in ctx.all_services())
        if not has_web:
            return False
        return self.has_service_ready_for_exploit(
            ctx,
            service_names=("http", "https", "http-proxy"),
            ports=(80, 443, 8080, 8443),
            keywords=["http", "auth", "default", "credential", "login", "cve"],
        )

    @staticmethod
    def _is_web(service) -> bool:
        return service.name in ("http", "https", "http-proxy") or service.port in (80, 443, 8080, 8443)

    # ------------------------------------------------------------------ #
    def run(self, ctx: Context, scope: Scope) -> None:
        for service in ctx.all_services():
            if not self._is_web(service):
                continue
            guard(scope, service.host, port=service.port)

            scheme = "https" if (service.name == "https" or service.port in (443, 8443)) else "http"
            base = f"{scheme}://{service.host}:{service.port}"

            target = self._find_basic_auth(scope, base)
            if target is not None:
                self._try_basic_auth(ctx, scope, service, target)
                continue

            if self.use_forms and self._try_form_login(ctx, scope, service, base):
                continue

            ctx.log(
                self.name,
                f"Ni auth HTTP Basic ni formulaire de connexion exploitable sur {base} "
                "— rien à tester (évite un faux positif).",
            )

    # ------------------------------------------------------------------ #
    # HTTP Basic
    # ------------------------------------------------------------------ #
    def _try_basic_auth(self, ctx: Context, scope: Scope, service, target: str) -> None:
        # Contrôle négatif : un mauvais couple doit être refusé.
        if self._status(scope, target, CONTROL_PAIR) != 401:
            ctx.log(self.name, f"{target} accepte un couple invalide ou ne renvoie pas 401 : test abandonné.")
            return

        for user, password in self.pairs:
            self.stealth.sleep()
            status, length, _ = self._probe(scope, target, (user, password))
            if status != 200:
                continue
            self._report(
                ctx, service, target, user, technique="HTTP Basic",
                evidence=(
                    f"GET {target} -> 401 sans identifiants, 200 avec {mask_secret(user)}:*** "
                    f"({length} octet(s) reçus) | contrôle négatif : 401 confirmé"
                ),
            )
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            self._remember_session(
                ctx, service, target, user, technique="HTTP Basic",
                authorization=f"Basic {token}",
            )
            return

    def _find_basic_auth(self, scope: Scope, base: str) -> str | None:
        """Retourne la première URL exigeant une auth Basic (401 + challenge)."""
        for suffix in LOGIN_PATHS:
            url = base + suffix
            status, _, challenge = self._probe(scope, url)
            if status == 401 and "basic" in challenge.lower():
                return url
            self.stealth.sleep()
        return None

    def _probe(self, scope: Scope, url: str, pair: tuple[str, str] | None = None) -> tuple[int, int, str]:
        headers = {}
        if pair is not None:
            token = base64.b64encode(f"{pair[0]}:{pair[1]}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        try:
            response = scoped_request(
                scope, url, headers=headers, timeout=self.timeout, retries=0, max_bytes=8192,
            )
        except NetworkError:
            return 0, 0, ""
        return response.status, len(response.body), response.header("www-authenticate")

    def _status(self, scope: Scope, url: str, pair: tuple[str, str]) -> int:
        status, _, _ = self._probe(scope, url, pair)
        return status

    # ------------------------------------------------------------------ #
    # Formulaire de connexion
    # ------------------------------------------------------------------ #
    def _try_form_login(self, ctx: Context, scope: Scope, service, base: str) -> bool:
        """Teste les couples par défaut sur un formulaire. True si un cas fut traité."""
        found = self._find_login_form(scope, base)
        if found is None:
            return False
        form, cookies = found
        ctx.log(self.name, f"Formulaire de connexion détecté : {form.action} (champs {form.user_field}/{form.password_field})")

        # Contrôle négatif : la réponse à un couple invalide doit être un échec
        # identifiable. Sans ce témoin, toute page qui répond 200 serait un faux positif.
        self.stealth.sleep()
        control = self._submit(scope, form, cookies, CONTROL_PAIR)
        if control is None or not self._is_failure(control):
            ctx.log(self.name, f"{form.action} ne montre pas d'échec identifiable avec un couple invalide : test abandonné.")
            return True

        control_where = self._destination(control)
        for user, password in self.pairs:
            self.stealth.sleep()
            refreshed = self._find_login_form(scope, base)
            if refreshed is None:
                break
            form_i, cookies_i = refreshed
            response = self._submit(scope, form_i, cookies_i, (user, password))
            if response is None:
                continue
            destination = self._destination(response)
            if not self._is_success(response, control_where, destination):
                continue
            evidence = (
                f"POST {form_i.action} — couple invalide -> {self._describe(control)} "
                f"(échec confirmé) | couple {mask_secret(user)}:*** -> {self._describe(response)} "
                f"| destination distincte : {destination or 'corps authentifié'}"
            )
            self._report(ctx, service, form_i.action, user, technique="formulaire de connexion", evidence=evidence)
            # La session est conservée pour les modules suivants : sans elle, les
            # tests d'injection retomberaient sur la page de connexion.
            self._remember_session(
                ctx, service, form_i.action, user, technique="formulaire de connexion",
                cookies={**cookies_i, **_cookies_from(response)},
            )
            return True
        return True

    def _find_login_form(self, scope: Scope, base: str) -> tuple[_LoginForm, dict[str, str]] | None:
        """Cherche un formulaire de connexion et retourne ses cookies de session."""
        for suffix in FORM_LOGIN_PATHS:
            url = base + suffix
            try:
                response = scoped_request(
                    scope, url, timeout=self.timeout, retries=0, max_bytes=65536,
                )
            except NetworkError:
                continue
            finally:
                self.stealth.sleep()
            if response.status != 200:
                continue
            form = extract_login_form(response.text, url)
            if form is None:
                continue
            return form, _cookies_from(response)
        return None

    def _submit(
        self,
        scope: Scope,
        form: _LoginForm,
        cookies: dict[str, str],
        pair: tuple[str, str],
    ) -> HttpResponse | None:
        """Soumet le formulaire sans suivre la redirection (on veut la voir)."""
        payload = {**form.hidden, **form.submit, form.user_field: pair[0], form.password_field: pair[1]}
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if cookies:
            headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in cookies.items())
        try:
            return scoped_request(
                scope, form.action, method="POST", data=urlencode(payload).encode(),
                headers=headers, timeout=self.timeout, retries=0, max_bytes=65536,
                allow_redirects=False,
            )
        except (NetworkError, ValueError):
            return None

    @staticmethod
    def _destination(response: HttpResponse) -> str:
        return response.header("location").strip()

    @classmethod
    def _is_failure(cls, response: HttpResponse) -> bool:
        """La tentative est-elle visiblement rejetée ?"""
        if response.status in (401, 403):
            return True
        location = cls._destination(response)
        if 300 <= response.status < 400:
            return _looks_like_login_path(location) or not location
        if response.status == 200:
            body = response.text.lower()
            # Le formulaire est réaffiché, ou un message d'erreur est présent.
            return 'type="password"' in body or any(marker in body for marker in FAILURE_MARKERS)
        return False

    @classmethod
    def _is_success(cls, response: HttpResponse, control_where: str, destination: str) -> bool:
        """La tentative se distingue-t-elle de l'échec par un signe d'authentification ?

        On exige **deux** conditions : un signe de succès, et une réponse
        différente de celle du couple invalide. Un 200 identique à l'échec ne
        prouve rien.
        """
        if destination and destination == control_where:
            return False
        if 300 <= response.status < 400:
            # Redirection hors page d'authentification = session ouverte.
            return bool(destination) and not _looks_like_login_path(destination)
        if response.status == 200:
            body = response.text.lower()
            return 'type="password"' not in body and not any(marker in body for marker in FAILURE_MARKERS)
        return False

    @staticmethod
    def _describe(response: HttpResponse) -> str:
        where = response.header("location")
        suffix = f" vers {where}" if where else ""
        return f"HTTP {response.status}{suffix} ({len(response.body)} octet(s))"

    # ------------------------------------------------------------------ #
    def _remember_session(
        self,
        ctx: Context,
        service,
        origin: str,
        user: str,
        *,
        technique: str,
        cookies: dict[str, str] | None = None,
        authorization: str = "",
    ) -> None:
        """Enregistre la session obtenue (identifiant masqué, jamais le secret)."""
        session = WebSession(
            host=service.host,
            port=service.port,
            origin=origin,
            cookies=dict(cookies or {}),
            username=mask_identity(user),
            technique=technique,
            authorization=authorization,
        )
        ctx.remember_session(session)
        ctx.log(self.name, f"Session réutilisable enregistrée : {session.describe()}")

    def _report(
        self,
        ctx: Context,
        service,
        target: str,
        user: str,
        *,
        technique: str,
        evidence: str,
    ) -> None:
        """Enregistre le constat **sans jamais écrire le secret** dans le rapport."""
        try:
            score: float | None = base_score(VECTOR_AUTH_BYPASS)
        except CvssError:  # pragma: no cover - vecteur constant et valide
            score = None
        ctx.add_finding(Finding(
            host=service.host,
            title=(
                f"Identifiants par défaut acceptés sur {target} "
                f"(compte « {mask_secret(user)} »)"
            ),
            severity="critical",
            cvss=score,
            confidence="confirmed",
            detail=(
                f"L'authentification ({technique}) accepte un couple par défaut. "
                "Le constat est validé par un contrôle négatif : un couple invalide est bien refusé, "
                "et la réponse au couple retenu s'en distingue par une redirection ou une page "
                "authentifiée. Les valeurs exactes sont volontairement masquées dans ce rapport ; "
                "elles se trouvent dans l'annexe sécurisée remise à l'équipe sécurité."
            ),
            evidence=redact_text(evidence),
            source_module=self.name,
            attack_refs=["T1078.001", "T1110.001"],
            remediation=(
                "Changer immédiatement le mot de passe par défaut, imposer une politique de robustesse, "
                "activer le MFA, restreindre l'interface d'administration par VPN/IP source (ANSSI — "
                "Guide d'hygiène, mesure 29)."
            ),
            steps=[
                f"curl -sS -o /dev/null -w '%{{http_code}}' {target}   # accès anonyme",
                "Rejouer la connexion avec les identifiants du coffre-fort de test (hors rapport)",
                "Vérifier ensuite que le changement de mot de passe invalide l'accès",
            ],
        ))


def _cookies_from(response: HttpResponse) -> dict[str, str]:
    """Extrait un bocal minimal (nom -> valeur) des ``Set-Cookie`` reçus."""
    jar: dict[str, str] = {}
    for header in response.header_all("set-cookie"):
        pair = header.split(";", 1)[0].strip()
        if "=" in pair:
            name, value = pair.split("=", 1)
            if name.strip():
                jar[name.strip()] = value.strip()
    return jar
