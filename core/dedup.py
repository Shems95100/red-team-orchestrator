"""dedup.py — Fusion des findings qui décrivent la **même cause racine**.

Pourquoi ce module existe
-------------------------
Deux modules d'énumération regardent souvent la même chose sous deux angles.
Constaté en lab (DVWA) :

    [MOYENNE] En-têtes de sécurité HTTP manquants     (module web-probe)
    [FAIBLE]  En-têtes de sécurité manquants          (module http-enum)

Deux lignes pour un seul défaut à corriger. C'est exactement ce qui décrédibilise
un rapport : le lecteur compte deux problèmes, l'équipe n'en corrige qu'un.

Principe retenu
---------------
On ne fusionne **pas** sur la sévérité ni sur la source, mais sur la **cause
racine**. Trois règles, appliquées dans cet ordre :

1. **Clé explicite** — un module peut déclarer ``dedup_key`` (``"security-headers"``).
   C'est la règle la plus fiable : elle vient de l'auteur du module, pas d'une
   heuristique sur le texte.
2. **Similarité de titre** — même hôte et recouvrement de vocabulaire ≥ 75 %
   (Jaccard sur des tokens normalisés). Couvre les modules qui n'ont pas encore
   de clé, sans exiger qu'ils s'y conforment.
3. **Même CVE sur le même hôte** — deux lignes qui parlent du même CVE sont le
   même sujet, même formulées différemment (NVD, script nmap, bannière).

Ce qui est conservé lors de la fusion
-------------------------------------
On garde le finding le plus **grave** comme porteur, puis on enrichit :
sévérité la pire, CVSS réel max, confiance la plus haute (une preuve confirmée
ne doit pas être écrasée par une observation « tentative »), et concaténation
des preuves distinctes. Les sources fusionnées sont tracées dans
``merged_from`` / ``merged_count`` : le rapport peut dire « constat croisé »
(modules différents) et « N occurrences fusionnées » au lieu
de cacher la fusion.

Ce qui n'est **pas** fusionné
-----------------------------
Deux hôtes différents (deux serveurs mal configurés = deux corrections), deux
CVE différents, et tout ce dont le vocabulaire ne se recoupe pas assez.

Le point d'application est unique : :func:`core.reporting.ensure_analysis`, donc
les quatre formats de rapport et le score utilisent la même liste consolidée.
"""

from __future__ import annotations

import re
import unicodedata

from core.context import Context, Finding

#: Rang de gravité : sert à choisir le finding porteur d'une fusion.
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: Rang de confiance : une preuve confirmée prime sur une observation.
CONFIDENCE_RANK = {"refuted": -1, "tentative": 0, "scanner": 1, "firm": 2, "confirmed": 3}

#: Mots trop génériques pour identifier une cause racine (« http » n'est pas
#: un défaut). Les retirer évite de fusionner deux constats qui parlent juste du web.
STOPWORDS = frozenset({
    "http", "https", "web", "le", "la", "les", "un", "une", "des", "de", "du",
    "en", "et", "sur", "au", "aux", "dans", "par", "pour", "selon", "est",
})

#: Sujets techniques dont la confusion fausse la déduplication.
#: Défaut observé en lab : « Version du serveur SMB divulguée » et « Version du
#: serveur web divulguée » se ressemblent à 0,75 (le seuil exact) et ont été
#: fusionnées. Le constat SMB a alors disparu du rapport et hérité de la
#: remédiation Apache — une information fausse pour Samba. Deux titres qui
#: nomment des protocoles **disjoints** ne parlent pas de la même cause racine.
PROTOCOL_SUBJECTS = frozenset({
    "smb", "netbios", "ssh", "ftp", "smtp", "ldap", "kerberos", "winrm",
    "rdp", "mysql", "postgres", "postgresql", "redis", "mongodb", "tomcat",
    "apache", "nginx", "web", "http", "https", "tls", "ssl", "snmp",
})

#: Seuil de recouvrement (Jaccard) au-delà duquel deux titres disent la même chose.
SIMILARITY_THRESHOLD = 0.75

#: Marqueurs de statut ajoutés par l'investigation, à ignorer dans la comparaison.
_STATUS_MARKERS = ("[écarté]", "[éconfirme]", "[confirmé]", "[fusionné]")

_WORD_RE = re.compile(r"[a-z0-9]+")


def _strip_accents(text: str) -> str:
    return "".join(
        char for char in unicodedata.normalize("NFD", text)
        if unicodedata.category(char) != "Mn"
    )


def _stem(word: str) -> str:
    """Racinisation **minimale** du français, volontairement limitée.

    Le but n'est pas la linguistique : il s'agit de rapprocher ``manquants`` de
    ``manquante``, ou ``cookie`` de ``cookies``. On coupe donc une seule fois le
    pluriel (``s``) puis, si le mot est assez long, la marque du féminin (``e``).
    """
    if len(word) > 4 and word.endswith("s"):
        word = word[:-1]
    if len(word) > 5 and word.endswith("e"):
        word = word[:-1]
    return word


def tokens_for(text: str) -> frozenset[str]:
    """Vocabulaire normalisé d'un titre : minuscules, sans accents ni mots vides."""
    cleaned = _strip_accents(text.lower())
    for marker in _STATUS_MARKERS:
        cleaned = cleaned.replace(marker, " ")
    words = _WORD_RE.findall(cleaned)
    return frozenset(_stem(word) for word in words if word not in STOPWORDS and len(word) > 2)


def similarity(left: frozenset[str], right: frozenset[str]) -> float:
    """Indice de Jaccard entre deux vocabulaires (0 = étrangers, 1 = identiques)."""
    if not left or not right:
        return 0.0
    union = left | right
    return len(left & right) / len(union) if union else 0.0


def _subjects(title: str) -> frozenset[str]:
    """Sujets techniques nommés par un titre (``smb``, ``web``, ``ssh``…)."""
    words = set(_WORD_RE.findall(_strip_accents(title.lower())))
    return frozenset(words & PROTOCOL_SUBJECTS)


def _same_cause(left: Finding, right: Finding) -> bool:
    """Deux findings décrivent-ils la même cause racine ?"""
    if left.host != right.host:
        return False
    subjects_a, subjects_b = _subjects(left.title), _subjects(right.title)
    if subjects_a and subjects_b and not (subjects_a & subjects_b):
        # Protocoles différents (« SMB » vs « web ») : causes racines distinctes,
        # même si les titres se ressemblent. On ne fusionne pas.
        return False
    key_a, key_b = (left.dedup_key or "").strip(), (right.dedup_key or "").strip()
    # Un même module peut signaler la même faiblesse sur deux points d'entrée
    # différents (deux pages injectables) : ce sont deux constats distincts, pas
    # un doublon. Deux clés explicites différentes suffisent à les séparer ; la
    # fusion entre modules reste possible (constat croisé).
    if left.source_module == right.source_module and key_a and key_b and key_a != key_b:
        return False
    if key_a and key_b and key_a == key_b:
        return True
    if left.cve and left.cve == right.cve:
        return True
    tokens_a, tokens_b = tokens_for(left.title), tokens_for(right.title)
    if len(tokens_a) < 2 or len(tokens_b) < 2:
        # Un titre d'un seul mot (« Timeout ») est trop ambigu pour fusionner.
        return False
    return similarity(tokens_a, tokens_b) >= SIMILARITY_THRESHOLD


#: Nombre maximal de lignes de preuve après fusion. Assez large pour couvrir
#: plusieurs ports d'une même cible, assez court pour rester lisible.
MAX_MERGED_EVIDENCE = 8

#: Motif d'un couple hôte:port (ou d'une URL avec port) dans une ligne de preuve.
_PORT_RE = re.compile(r"(?::|/)(\d{2,5})(?:/|\s|$)")


def _mentions_new_target(line: str, kept: list[str]) -> bool:
    """La ligne cite-t-elle un port absent des preuves déjà conservées ?"""
    known: set[str] = set()
    for existing in kept:
        known.update(_PORT_RE.findall(existing))
    return any(port not in known for port in _PORT_RE.findall(line))


def _merge_into(target: Finding, other: Finding) -> None:
    """Enrichit ``target`` avec les informations de ``other``, sans rien perdre."""
    # Sévérité : on garde la pire des deux.
    if SEVERITY_RANK.get(other.severity, 0) > SEVERITY_RANK.get(target.severity, 0):
        target.severity = other.severity
    # CVSS : un score réel prime sur une estimation, sinon on garde le plus élevé.
    if other.cvss is not None and (target.cvss is None or other.cvss > target.cvss):
        target.cvss = other.cvss
    # Confiance : la meilleure preuve gagne (« refuted » reste le plus faible).
    if CONFIDENCE_RANK.get(other.confidence, 0) > CONFIDENCE_RANK.get(target.confidence, 0):
        target.confidence = other.confidence
    # Preuves : on ajoute les lignes qui apportent une information nouvelle.
    # Le plafond précédent (3) faisait perdre la cible d'un constat fusionné :
    # « en-têtes manquants » observé sur 8080 **et** 8181 ne gardait que le 8080,
    # alors que le finding prétendait couvrir l'hôte. On borne plus haut, et on
    # ajoute en priorité les lignes qui nomment une cible pas encore citée.
    others = [line.strip() for line in other.evidence.split("|") if line.strip()]
    kept = [line.strip() for line in target.evidence.split("|") if line.strip()]
    fresh = [line for line in others if line not in kept]
    fresh.sort(key=lambda line: 0 if _mentions_new_target(line, kept) else 1)
    for line in fresh:
        if len(kept) >= MAX_MERGED_EVIDENCE:
            break
        kept.append(line)
    target.evidence = " | ".join(kept)
    # Références MITRE : union, sans doublon.
    for ref in other.attack_refs:
        if ref not in target.attack_refs:
            target.attack_refs.append(ref)
    # Traçabilité : on compte les occurrences absorbées, et on ne cite que les
    # modules **autres** que celui du porteur. Sans cette distinction, un constat
    # fusionné avec lui-même affichait « croisé avec 1 autre module (smb-enum) »
    # en se citant comme source — un artefact qui décrédibilise la preuve.
    target.merged_count += 1 + other.merged_count
    for source in [other.source_module, *other.merged_from]:
        if source and source != target.source_module and source not in target.merged_from:
            target.merged_from.append(source)
    if other.detail and other.detail not in target.detail:
        target.detail = f"{target.detail} {other.detail}".strip()


def _prefer(left: Finding, right: Finding) -> tuple[Finding, Finding]:
    """Retourne (porteur, absorbé) : le porteur est le plus grave et le mieux prouvé."""
    score_left = (SEVERITY_RANK.get(left.severity, 0), CONFIDENCE_RANK.get(left.confidence, 0))
    score_right = (SEVERITY_RANK.get(right.severity, 0), CONFIDENCE_RANK.get(right.confidence, 0))
    return (left, right) if score_left >= score_right else (right, left)


def dedupe(ctx: Context) -> int:
    """Fusionne les doublons de ``ctx.findings``. Retourne le nombre de fusions.

    Idempotent : après un premier appel, plus aucun couple n'est fusionnable.
    On ne supprime jamais silencieusement : chaque fusion est journalisée dans
    la timeline, et le finding porteur garde la trace des sources absorbées.
    """
    kept: list[Finding] = []
    merges = 0

    for finding in ctx.findings:
        match: Finding | None = None
        for candidate in kept:
            if _same_cause(candidate, finding):
                match = candidate
                break
        if match is None:
            kept.append(finding)
            continue
        winner, loser = _prefer(match, finding)
        _merge_into(winner, loser)
        if winner is not match:
            kept[kept.index(match)] = winner
        merges += 1
        ctx.log(
            "dedup",
            f"Fusion : « {loser.title[:60]} » ({loser.source_module}) "
            f"→ « {winner.title[:60]} » ({winner.source_module})",
        )

    if merges:
        ctx.findings = kept
        ctx.log("dedup", f"{merges} doublon(s) fusionné(s) par cause racine "
                         f"({len(kept)} finding(s) uniques).")
    return merges


def duplicates(ctx: Context) -> list[tuple[str, str]]:
    """Paires de titres jugées doublons, **sans modifier le contexte** (diagnostic)."""
    pairs: list[tuple[str, str]] = []
    for index, left in enumerate(ctx.findings):
        for right in ctx.findings[index + 1:]:
            if _same_cause(left, right):
                pairs.append((left.title, right.title))
    return pairs


__all__ = [
    "CONFIDENCE_RANK",
    "MAX_MERGED_EVIDENCE",
    "PROTOCOL_SUBJECTS",
    "SEVERITY_RANK",
    "SIMILARITY_THRESHOLD",
    "dedupe",
    "duplicates",
    "similarity",
    "tokens_for",
]
