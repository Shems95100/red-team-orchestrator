"""net.py — Client HTTP unique, périmètre-aware, avec timeouts et retries.

Problème corrigé ici : chaque module faisait son propre
``urllib.request.urlopen(...)``. Ce n'est pas seulement de la duplication :
c'est un contournement du scope gate, car l'opener global **suit les
redirections** sans repasser par :meth:`core.scope.Scope.authorize_url`.

Toute requête sortante du framework passe donc désormais par
:func:`scoped_request`, qui :

1. valide schéma + hôte + port contre le périmètre (fail-closed) ;
2. utilise l'opener durci : une 302 hors périmètre lève au lieu d'être suivie ;
3. applique un timeout et une taille de réponse bornée (pas de OOM) ;
4. retente uniquement les erreurs transitoires (429/502/503/504, timeouts)
   en respectant ``Retry-After`` et un backoff exponentiel plafonné ;
5. ne lève jamais d'exception « nue » : soit une réponse, soit :class:`NetworkError`.

Le paramètre ``sleep`` est injectable pour que les tests n'attendent pas.
"""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from core.scope import Scope, ScopeViolation, make_scoped_opener

#: En-têtes envoyés par défaut. Pas de marqueur produit trompeur : un test
#: autorisé doit être identifiable par la blue team qui reçoit le trafic.
DEFAULT_USER_AGENT = "RedTeamOrchestrator/2.0 (authorized-assessment)"
DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_BYTES = 262_144
RETRY_STATUS = frozenset({429, 502, 503, 504})
MAX_RETRY_AFTER = 30.0


class NetworkError(RuntimeError):
    """Échec réseau normalisé (transport, timeout, refus de périmètre).

    ``retryable`` permet à l'appelant de décider sans reparser le message.
    """

    def __init__(self, message: str, *, retryable: bool = False, cause: BaseException | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.cause = cause


@dataclass(frozen=True)
class HttpResponse:
    """Réponse HTTP normalisée, indépendante de ``urllib``."""

    url: str
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: int = 0
    #: En-têtes bruts, doublons conservés (indispensable pour ``Set-Cookie``).
    raw_headers: tuple[tuple[str, str], ...] = ()

    @property
    def text(self) -> str:
        """Corps décodé (UTF-8 tolérant) pour l'analyse de contenu."""
        return self.body.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def header(self, name: str) -> str:
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return ""

    def header_all(self, name: str) -> list[str]:
        """Toutes les valeurs d'un en-tête (ex. plusieurs ``Set-Cookie``)."""
        lowered = name.lower()
        return [value for key, value in self.raw_headers if key.lower() == lowered]


# Un opener est coûteux à construire : on le met en cache par
# (périmètre, TLS, suivi des redirections).
_OPENER_CACHE: dict[tuple[int, bool, bool], urllib.request.OpenerDirector] = {}


def _opener_for(
    scope: Scope, verify_tls: bool, follow_redirects: bool = True
) -> urllib.request.OpenerDirector:
    key = (id(scope), verify_tls, follow_redirects)
    opener = _OPENER_CACHE.get(key)
    if opener is None:
        # `verify_tls=False` est réservé aux labs à certificat auto-signé ; il est
        # explicite, par appel, et jamais le défaut du framework.
        context = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()  # noqa: S323
        opener = make_scoped_opener(scope, context, follow_redirects=follow_redirects)
        _OPENER_CACHE[key] = opener
    return opener


def _retry_delay(attempt: int, retry_after: str, base: float = 0.5) -> float:
    """Délai d'attente borné : ``Retry-After`` prioritaire, sinon backoff."""
    try:
        seconds = float(retry_after)
    except (TypeError, ValueError):
        seconds = base * (2 ** attempt)
    return max(0.0, min(seconds, MAX_RETRY_AFTER))


def scoped_request(
    scope: Scope,
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    retries: int = 1,
    sleep: Callable[[float], None] = time.sleep,
    allow_redirects: bool = True,
    verify_tls: bool = True,
) -> HttpResponse:
    """Exécute une requête HTTP **dans le périmètre** et retourne la réponse.

    Lève :class:`core.scope.ScopeViolation` si l'URL ou une redirection sort du
    périmètre (on ne « rattrape » pas cette erreur : c'est une décision de
    sécurité, pas une panne), et :class:`NetworkError` pour le reste.

    >>> from core.scope import Scope
    >>> scoped_request(Scope(), "http://169.254.169.254/latest/meta-data/")
    Traceback (most recent call last):
    ...
    core.scope.ScopeViolation: hôte hors périmètre ...
    """
    scope.authorize_url(url)  # fail-closed, AVANT tout paquet

    merged = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*"}
    if headers:
        merged.update(headers)

    request = urllib.request.Request(url, data=data, headers=merged, method=method)  # noqa: S310
    opener = _opener_for(scope, verify_tls, allow_redirects)

    last_error: NetworkError | None = None
    for attempt in range(max(0, retries) + 1):
        started = time.monotonic()
        try:
            # `authorize_url` ci-dessus a déjà restreint le schéma à http/https :
            # aucun `file:` ou schéma exotique ne peut arriver ici.
            with opener.open(request, timeout=timeout) as response:
                body = response.read(max_bytes)
                items = tuple(response.headers.items())
                return HttpResponse(
                    url=response.geturl(),
                    status=int(getattr(response, "status", 0) or 0),
                    headers=dict(items),
                    body=body,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    raw_headers=items,
                )
        except urllib.error.HTTPError as exc:
            body = b""
            try:
                body = exc.read(max_bytes)
            except Exception:
                body = b""
            items = tuple(exc.headers.items()) if exc.headers else ()
            result = HttpResponse(
                url=exc.geturl() or url,
                status=int(exc.code),
                headers=dict(items),
                body=body,
                elapsed_ms=int((time.monotonic() - started) * 1000),
                raw_headers=items,
            )
            if result.status in RETRY_STATUS and attempt < retries:
                sleep(_retry_delay(attempt, result.header("Retry-After")))
                continue
            return result  # 4xx/5xx : réponse légitime, pas une exception
        except ScopeViolation:
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            last_error = NetworkError(f"{method} {url} -> {reason}", retryable=True, cause=exc)
            if attempt < retries:
                sleep(_retry_delay(attempt, ""))
                continue
            raise last_error from exc

    raise last_error or NetworkError(f"{method} {url} -> échec inconnu")


def build_url(host: str, port: int, *, tls: bool = False, path: str = "/") -> str:
    """Construit une URL de base sans jamais doubler le schéma.

    >>> build_url("lab.local", 443, tls=True)
    'https://lab.local:443/'
    """
    scheme = "https" if tls else "http"
    return f"{scheme}://{host}:{int(port)}{path if path.startswith('/') else '/' + path}"


__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_TIMEOUT",
    "DEFAULT_USER_AGENT",
    "HttpResponse",
    "NetworkError",
    "build_url",
    "scoped_request",
]
