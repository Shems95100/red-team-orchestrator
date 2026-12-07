"""redact.py — Masquage déterministe des secrets avant persistance.

Pourquoi ce module existe : un rapport de pentest est un livrable qui circule
(mail, dépôt, soutenance). Y écrire ``admin:admin`` en clair revient à publier
un identifiant valide. On masque donc **à l'entrée du système de rapport**,
c'est-à-dire au moment où un ``Finding`` est créé, et non à l'affichage : tout
format (Markdown, JSON, HTML, PDF) hérite alors de la protection.

La fonction est volontairement conservatrice : elle ne touche pas aux numéros
de port, aux URL ni aux adresses IP, mais masque les couples
``utilisateur:motdepasse``, les en-têtes ``Authorization``, les jetons
``Bearer`` et les paramètres ``password=``/``token=``.
"""

from __future__ import annotations

import re

#: Marqueur utilisé à la place du secret.
MASK = "***"

#: Longueur de préfixe conservée pour rester exploitable en soutenance
#: (on veut pouvoir dire « le compte admin était concerné » sans donner le mot de passe).
KEEP_PREFIX = 2

_PAIR_RE = re.compile(r"(?P<user>[A-Za-z0-9._%+\-]{1,32}):(?P<pass>[^\s:@/]{1,64})")
_AUTH_HEADER_RE = re.compile(r"(?i)\b(basic|bearer|digest|negotiate)\s+[A-Za-z0-9+/=._\-]{4,}")
_KV_RE = re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*[^\s,;&\"']+")
_URL_CREDS_RE = re.compile(r"(?P<scheme>[a-z][a-z0-9+.\-]*)://(?P<user>[^:/@\s]+):(?P<pwd>[^@/\s]+)@")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

#: Étiquettes de version/tag d'image qui ne sont pas des mots de passe.
#: Défaut observé en lab : ``dperson/samba:latest`` devenait
#: ``dperson/sa***:la***`` dans le rapport — une preuve corrompue à cause d'un
#: masquage trop zélé. Un tag est identifié par son contexte (précédé de ``/``)
#: ou par sa forme (``latest``, ``1.2``, ``v3``).
IMAGE_TAGS = frozenset({
    "latest", "stable", "slim", "alpine", "bookworm", "bullseye", "buster",
    "noble", "jammy", "focal", "edge", "main", "debian", "ubuntu",
})

_VERSION_TAG_RE = re.compile(r"^v?\d+(?:\.\d+){0,3}$")


def mask_secret(value: str, keep: int = KEEP_PREFIX) -> str:
    """Masque une valeur en ne gardant qu'un préfixe court.

    >>> mask_secret("admin")
    'ad***'
    >>> mask_secret("")
    ''
    """
    if not value:
        return ""
    if len(value) <= keep:
        return MASK
    return f"{value[:keep]}{MASK}"


def _is_credential_pair(user: str, password: str) -> bool:
    """Filtre les faux positifs ``host:port``, ``http://…`` et ``image:tag``.

    On ne masque que si les deux côtés ressemblent à des identifiants : le côté
    droit ne doit pas être un port, et le côté gauche ne doit pas être une IP.
    """
    if _IPV4_RE.match(user):
        return False
    # Un port (80, 8080, 443…) n'est pas un mot de passe.
    return not (password.isdigit() and len(password) <= 5)


def _is_image_tag(text: str, match: re.Match[str]) -> bool:
    """La paire ``mot:mot`` est-elle une référence d'image (``samba:latest``) ?

    Deux indices : le contexte (le membre de gauche suit une barre oblique,
    comme dans ``dperson/samba:latest``) et la forme du membre de droite
    (``latest``, ``v1``, ``3.13``). Sans ce filtre, toute preuve citant une
    image Docker devenait illisible.
    """
    if text[: match.start()].endswith("/"):
        return True
    password = match.group("pass")
    return password.lower() in IMAGE_TAGS or bool(_VERSION_TAG_RE.match(password))


def redact_text(text: str) -> str:
    """Retourne ``text`` avec les secrets connus masqués.

    >>> redact_text("admin:admin -> 200")
    'ad***:ad*** -> 200'
    >>> redact_text("http://lab.local:8080/admin")
    'http://lab.local:8080/admin'
    """
    if not text:
        return text

    def _pair(match: re.Match[str]) -> str:
        user, password = match.group("user"), match.group("pass")
        if not _is_credential_pair(user, password) or _is_image_tag(text, match):
            return match.group(0)
        return f"{mask_secret(user)}:{mask_secret(password)}"

    out = _PAIR_RE.sub(_pair, text)
    out = _URL_CREDS_RE.sub(lambda m: f"{m.group('scheme')}://{mask_secret(m.group('user'))}:{MASK}@", out)
    out = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)} {MASK}", out)
    out = _KV_RE.sub(lambda m: f"{m.group(1)}={MASK}", out)
    return out


def redact_finding_fields(*values: str) -> tuple[str, ...]:
    """Applique :func:`redact_text` à un lot de champs de finding."""
    return tuple(redact_text(value) for value in values)


__all__ = ["MASK", "mask_secret", "redact_finding_fields", "redact_text"]
