"""session.py — sessions web authentifiées réutilisables entre modules.

Un pentest réaliste ne s'arrête pas à la page de connexion : une fois un accès
obtenu (identifiants par défaut, Basic auth…), les modules suivants doivent
pouvoir travailler **dans** l'application. Sans ce partage d'état, chaque module
rejouait une connexion anonyme et ne voyait que la page de login — c'est
exactement ce qui rendait la phase d'exploitation stérile.

Ce module ne stocke **que** ce qui est nécessaire pour rejouer la session
(cookies, éventuel en-tête d'autorisation) et expose un identifiant déjà masqué :
aucune valeur secrète n'est écrite dans un rapport ou un export JSON.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from core.redact import mask_secret


@dataclass
class WebSession:
    """Session HTTP authentifiée sur un service web précis.

    >>> session = WebSession(host="10.0.0.5", port=8080, origin="http://10.0.0.5:8080")
    >>> session.headers()
    {}
    """

    host: str
    port: int
    #: Origine HTTP utilisée pour la connexion (``http://10.0.0.5:8080``).
    origin: str
    #: Bocal minimal nom -> valeur, tel que reçu dans les ``Set-Cookie``.
    cookies: dict[str, str] = field(default_factory=dict)
    #: Compte utilisé, **déjà masqué** (``ad***``) : jamais le secret.
    username: str = ""
    #: Technique d'obtention (``"formulaire de connexion"``, ``"Basic auth"``…).
    technique: str = ""
    #: En-tête ``Authorization`` éventuel (Basic). Volontairement exclu du
    #: ``repr`` pour qu'un log de débogage ne le divulgue pas.
    authorization: str = field(default="", repr=False)

    def headers(self) -> dict[str, str]:
        """En-têtes à ajouter aux requêtes pour rester authentifié."""
        out: dict[str, str] = {}
        if self.authorization:
            out["Authorization"] = self.authorization
        if self.cookies:
            out["Cookie"] = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
        return out

    def describe(self) -> str:
        """Description publiable (aucun secret) de la session."""
        compte = self.username or "compte inconnu"
        via = f" via {self.technique}" if self.technique else ""
        return f"session {self.origin} ({compte}{via})"


def session_key(host: str, port: int) -> str:
    """Clé de rangement d'une session dans le contexte.

    >>> session_key("10.0.0.5", 8080)
    '10.0.0.5:8080'
    """
    return f"{host}:{port}"


def mask_identity(value: str) -> str:
    """Masque un identifiant avant stockage.

    >>> mask_identity("admin")
    'ad***'
    >>> mask_identity("")
    ''
    """
    return mask_secret(value)
