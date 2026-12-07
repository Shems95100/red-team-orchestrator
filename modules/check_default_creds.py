"""check_default_creds.py — Détection contrôlée d'identifiants par défaut (HTTP Basic).

Deux buts : un vrai contrôle de pentest (les couples ``admin/admin`` restent
monnaie courante sur les équipements) et un **modèle de module** propre.

Ce qui a changé après audit :

* **Scope gate complet** : ``guard(scope, host, port)`` — avant, le port était
  omis, donc ``allowed_ports`` n'était pas appliqué.
* **Client réseau unique** : plus de ``urlopen`` direct ; on passe par
  :func:`core.net.scoped_request`, qui refuse les redirections hors périmètre.
* **Contrôle négatif** avant de conclure : on vérifie qu'un couple *faux* est
  bien refusé (401). Sans ce témoin, une page de login qui répond 200 à tout
  produirait un faux « identifiants valides ».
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

from core.context import Context, Finding
from core.exploit_policy import ExploitPolicy
from core.net import NetworkError, scoped_request
from core.redact import mask_secret, redact_text
from core.scope import Scope, guard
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
    ):
        self.stealth = stealth or get_profile("quiet")
        self.enabled = enabled
        self.dry_run = dry_run
        self.exploit_policy = exploit_policy
        self.pairs = list(pairs) if pairs is not None else _configured_pairs()
        self.timeout = timeout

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
            if target is None:
                ctx.log(self.name, f"Pas d'auth HTTP Basic sur {base} — rien à tester (évite un faux positif).")
                continue

            # Contrôle négatif : un mauvais couple doit être refusé.
            if self._status(scope, target, CONTROL_PAIR) != 401:
                ctx.log(self.name, f"{target} accepte un couple invalide ou ne renvoie pas 401 : test abandonné.")
                continue

            for user, password in self.pairs:
                self.stealth.sleep()
                status, length = self._status(scope, target, (user, password))
                if status != 200:
                    continue
                self._report(ctx, service, target, user, length)
                break

    # ------------------------------------------------------------------ #
    def _find_basic_auth(self, scope: Scope, base: str) -> str | None:
        """Retourne la première URL exigeant une auth Basic (401 + challenge)."""
        for suffix in LOGIN_PATHS:
            url = base + suffix
            status, _, challenge = self._probe(scope, url)
            if status == 401 and "basic" in challenge.lower():
                return url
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
    def _report(self, ctx: Context, service, target: str, user: str, length: int) -> None:
        """Enregistre le constat **sans jamais écrire le secret** dans le rapport."""
        masked = f"{mask_secret(user)}:{'***'}"
        ctx.add_finding(Finding(
            host=service.host,
            title=f"Identifiants par défaut acceptés sur {target} (compte « {mask_secret(user)} »)",
            severity="critical",
            confidence="confirmed",
            detail=(
                "L'authentification HTTP Basic accepte un couple par défaut. "
                "Le constat est validé par un contrôle négatif : un couple invalide est bien refusé (401). "
                "Les valeurs exactes sont volontairement masquées dans ce rapport ; elles se trouvent "
                "dans l'annexe sécurisée remise à l'équipe sécurité."
            ),
            evidence=redact_text(
                f"GET {target} -> 401 sans identifiants, 200 avec {masked} "
                f"({length} octet(s) reçus) | contrôle négatif : 401 confirmé"
            ),
            source_module=self.name,
            attack_refs=["T1078.001", "T1110.001"],
            remediation=(
                "Changer immédiatement le mot de passe par défaut, imposer une politique de robustesse, "
                "activer le MFA, restreindre l'interface d'administration par VPN/IP source (ANSSI — "
                "Guide d'hygiène, mesure 29)."
            ),
            steps=[
                f"curl -sS -o /dev/null -w '%{{http_code}}' {target}   # attendu : 401",
                "Rejouer avec les identifiants du coffre-fort de test (hors rapport)",
                "Vérifier ensuite que le changement de mot de passe invalide l'accès",
            ],
        ))
