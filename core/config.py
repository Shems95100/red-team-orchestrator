"""config.py — Configuration centralisée (YAML + variables d'environnement).

Avant, la configuration vivait dans ``argparse`` et la clé NVD était passée en
argument de ligne de commande : visible dans ``ps``, l'historique du shell et
les logs de la CI. Ici :

* un fichier ``rto.yaml`` (ou ``--config``) porte les réglages non sensibles ;
* **la clé API ne vient que de l'environnement** (``RTO_NVD_API_KEY``, avec
  ``NVD_API_KEY`` en alias usuel) — jamais du fichier, jamais d'un ``--flag``
  par défaut ;
* précédence explicite : défauts < fichier < environnement < surcharge CLI ;
* :meth:`Settings.redacted_dict` garantit qu'on peut journaliser la config
  sans jamais faire fuiter le secret.

Le module ne lit aucun fichier s'il n'existe pas : la configuration par défaut
suffit pour lancer une démo.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, MutableMapping
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from core.redact import MASK

ENV_PREFIX = "RTO_"
ENV_NVD_KEYS = ("RTO_NVD_API_KEY", "NVD_API_KEY")
CONFIG_FILENAME = "rto.yaml"

VALID_MODES = ("audit", "validate", "exploit")
VALID_STEALTH = ("ghost", "quiet", "normal")


class ConfigError(ValueError):
    """Configuration invalide (valeur hors domaine, type incohérent)."""


@dataclass(frozen=True)
class Settings:
    """Réglages immuables du framework.

    ``frozen=True`` est volontaire : une mission ne doit pas voir sa politique
    changer en cours d'exécution parce qu'un module a modifié un objet partagé.
    """

    # --- Réseau ------------------------------------------------------------ #
    http_timeout: float = 10.0
    http_retries: int = 1
    http_max_bytes: int = 262_144
    user_agent: str = "RedTeamOrchestrator/2.0 (authorized-assessment)"

    # --- NVD (matching CVE) ------------------------------------------------ #
    nvd_api_key: str = ""
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_min_interval: float = 6.0      # sans clé : 6 s (quota public)
    nvd_min_interval_keyed: float = 0.7  # avec clé : ~50 req / 30 s
    nvd_max_results: int = 20

    # --- Mission ----------------------------------------------------------- #
    mode: str = "audit"
    stealth: str = "quiet"
    report_dir: str = "reports"
    min_severity: str = "low"

    # --- Raisonnement (moteur de décision) --------------------------------- #
    max_plan_actions: int = 12
    max_attack_paths: int = 8
    max_path_depth: int = 4

    # --- Boucle adaptative (planifier, agir, réviser) ----------------------- #
    #: Nombre de re-planifications après recueil de preuves. 0 désactive la
    #: boucle : le plan reste alors une intention affichée dans le rapport.
    adaptive_rounds: int = 2
    #: Nombre maximal de vérifications en lecture seule par mission. C'est une
    #: borne de bruit sur la cible, pas un objectif à atteindre.
    adaptive_budget: int = 6

    # --- Parallélisme (recon) ---------------------------------------------- #
    #: Nombre d'hôtes scannés simultanément. Mis à 1, la recon redevient
    #: strictement séquentielle ; le profil ``ghost`` l'impose de toute façon.
    max_parallel_hosts: int = 4

    # --- Journalisation ---------------------------------------------------- #
    log_level: str = "INFO"
    log_file: str = ""

    #: Origines des valeurs (traçabilité : utile en entretien pour expliquer
    #: d'où vient chaque réglage). Non sérialisé par ``asdict``.
    sources: Mapping[str, str] = field(default_factory=dict, repr=False, compare=False)

    # ------------------------------------------------------------------ #
    # Chargement
    # ------------------------------------------------------------------ #
    @classmethod
    def load(
        cls,
        path: str | Path | None = None,
        *,
        env: Mapping[str, str] | None = None,
        overrides: Mapping[str, Any] | None = None,
    ) -> Settings:
        """Construit les réglages par fusion défauts → fichier → env → overrides."""
        environ = os.environ if env is None else env
        values: dict[str, Any] = {}
        sources: dict[str, str] = {}

        config_path = Path(path) if path else Path(CONFIG_FILENAME)
        if path or config_path.is_file():
            if not config_path.is_file():
                raise ConfigError(f"fichier de configuration introuvable : {config_path}")
            raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
            if not isinstance(raw, dict):
                raise ConfigError(f"{config_path} doit contenir un mapping YAML")
            for key, value in raw.items():
                if key in cls.__dataclass_fields__:
                    values[key] = value
                    sources[key] = f"file:{config_path.name}"

        env_map = {
            "http_timeout": "HTTP_TIMEOUT",
            "http_retries": "HTTP_RETRIES",
            "http_max_bytes": "HTTP_MAX_BYTES",
            "nvd_min_interval": "NVD_MIN_INTERVAL",
            "nvd_max_results": "NVD_MAX_RESULTS",
            "mode": "MODE",
            "stealth": "STEALTH",
            "report_dir": "REPORT_DIR",
            "min_severity": "MIN_SEVERITY",
            "max_plan_actions": "MAX_PLAN_ACTIONS",
            "max_attack_paths": "MAX_ATTACK_PATHS",
            "max_path_depth": "MAX_PATH_DEPTH",
            "adaptive_rounds": "ADAPTIVE_ROUNDS",
            "adaptive_budget": "ADAPTIVE_BUDGET",
            "max_parallel_hosts": "MAX_PARALLEL_HOSTS",
            "log_level": "LOG_LEVEL",
            "log_file": "LOG_FILE",
            "user_agent": "USER_AGENT",
        }
        for field_name, suffix in env_map.items():
            raw_value = environ.get(f"{ENV_PREFIX}{suffix}")
            if raw_value not in (None, ""):
                values[field_name] = raw_value
                sources[field_name] = f"env:{ENV_PREFIX}{suffix}"

        for name in ENV_NVD_KEYS:
            key = environ.get(name, "").strip()
            if key:
                values["nvd_api_key"] = key
                sources["nvd_api_key"] = f"env:{name}"
                break

        if overrides:
            for key, value in overrides.items():
                if value is None:
                    continue
                if key in cls.__dataclass_fields__:
                    values[key] = value
                    sources[key] = "cli"

        settings = cls(**cls._coerce(values))
        settings.validate()
        return replace(settings, sources=sources)

    @staticmethod
    def _coerce(values: Mapping[str, Any]) -> dict[str, Any]:
        """Convertit les valeurs texte (env) vers le type attendu du dataclass."""
        out: dict[str, Any] = {}
        for key, value in values.items():
            if key in ("sources",):
                continue
            if value is None:
                continue
            default = Settings.__dataclass_fields__[key].default
            try:
                if isinstance(default, bool):
                    out[key] = value if isinstance(value, bool) else str(value).lower() in {"1", "true", "yes", "on"}
                elif isinstance(default, int) and not isinstance(default, bool):
                    out[key] = int(value)
                elif isinstance(default, float):
                    out[key] = float(value)
                else:
                    out[key] = str(value)
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"valeur invalide pour '{key}' : {value!r}") from exc
        return out

    def validate(self) -> None:
        """Vérifie les invariants ; lève :class:`ConfigError` sinon."""
        if self.mode not in VALID_MODES:
            raise ConfigError(f"mode '{self.mode}' invalide (attendu : {', '.join(VALID_MODES)})")
        if self.stealth not in VALID_STEALTH:
            raise ConfigError(f"stealth '{self.stealth}' invalide (attendu : {', '.join(VALID_STEALTH)})")
        if self.http_timeout <= 0:
            raise ConfigError("http_timeout doit être > 0")
        if self.http_retries < 0:
            raise ConfigError("http_retries doit être >= 0")
        if self.http_max_bytes <= 0:
            raise ConfigError("http_max_bytes doit être > 0")
        if self.max_path_depth < 1:
            raise ConfigError("max_path_depth doit être >= 1")
        if self.adaptive_rounds < 0:
            raise ConfigError("adaptive_rounds doit être >= 0")
        if self.adaptive_budget < 0:
            raise ConfigError("adaptive_budget doit être >= 0")
        if not self.nvd_base_url.startswith("https://"):
            raise ConfigError("nvd_base_url doit utiliser https:// (la clé API ne doit jamais transiter en clair)")

    # ------------------------------------------------------------------ #
    # Aides
    # ------------------------------------------------------------------ #
    @property
    def has_nvd_key(self) -> bool:
        return bool(self.nvd_api_key.strip())

    def nvd_interval(self) -> float:
        """Cadence NVD adaptée à la présence d'une clé (quota public vs privé)."""
        return self.nvd_min_interval_keyed if self.has_nvd_key else self.nvd_min_interval

    def redacted_dict(self) -> dict[str, Any]:
        """Représentation journalisable : la clé NVD est remplacée par ``***``."""
        data = asdict(self)
        data.pop("sources", None)
        if data.get("nvd_api_key"):
            data["nvd_api_key"] = MASK if len(str(data["nvd_api_key"])) < 8 else f"{str(data['nvd_api_key'])[:4]}{MASK}"
        data["sources"] = dict(self.sources)
        return data

    def apply_to_args(self, args: MutableMapping[str, Any]) -> None:
        """Reporte les réglages dans un espace d'arguments CLI (compatibilité)."""
        args.setdefault("stealth", self.stealth)
        args.setdefault("mode", self.mode)
        args.setdefault("nvd_key", self.nvd_api_key or None)


def load_settings(
    config_path: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    overrides: Mapping[str, Any] | None = None,
) -> Settings:
    """Raccourci de :meth:`Settings.load` (nom explicite pour les appelants)."""
    return Settings.load(config_path, env=env, overrides=overrides)


__all__ = ["CONFIG_FILENAME", "ENV_NVD_KEYS", "ConfigError", "Settings", "load_settings"]
