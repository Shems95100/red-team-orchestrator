#!/usr/bin/env python3
"""
main.py — Point d'entrée du Red Team Orchestrator.

Usage :
    python main.py --scope scope.yaml --targets 192.168.56.101 10.0.0.5
    python main.py --scope scope.yaml --targets-file cibles.txt --nvd-key XXXX

Le bot :
  1. charge le périmètre autorisé (scope.yaml) ;
  2. filtre les cibles hors périmètre ;
  3. déroule recon -> vuln -> exploit -> report en s'adaptant à ce qu'il trouve ;
  4. écrit rapport.md.

C'est l'endroit où tu ENREGISTRES tes modules : ajoute une ligne dans build_modules().
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from core.config import ConfigError, Settings
from core.engine import Engine
from core.exploit_policy import ExploitPolicy
from core.scope import Scope
from core.stealth import get_profile
from modules.adaptive_loop import AdaptiveLoop
from modules.ai_planner import AiPlanner
from modules.audit_notice import AuditNotice
from modules.base import Module
from modules.check_default_creds import DefaultCredsHTTP
from modules.command_injection import CommandInjection
from modules.cve_lookup import CveLookup
from modules.enum_ad import AdEnum
from modules.enum_http import HttpEnum
from modules.enum_identity import IdentityEnum
from modules.enum_smb import SmbEnum
from modules.enum_winrm import WinRmEnum
from modules.exploit_ssh import ExploitSSH
from modules.exploit_web import ExploitWeb
from modules.investigation_module import InvestigationModule
from modules.osint import OsintRecon
from modules.post_exploit import PostExploit
from modules.privilege_path import PrivilegePath
from modules.recon_nmap import NmapRecon
from modules.report_module import ReportModule
from modules.scanner_import import ScannerImport
from modules.web_injection import WebInjection
from modules.web_probe import WebProbe


def setup_logging(verbose: bool, log_file: str | None) -> None:
    """Configure le logging du framework (logger 'rto').

    Par défaut : rendu identique à avant (juste le message), sur la sortie
    standard. Avec --verbose : horodatage + niveau. Avec --log-file : écrit
    aussi dans un fichier (utile pour garder une trace d'une mission).
    """
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s %(levelname)s %(message)s" if verbose else "%(message)s"
    formatter = logging.Formatter(fmt)

    logger = logging.getLogger("rto")
    logger.setLevel(level)
    logger.handlers.clear()   # évite les doublons si appelé deux fois

    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(formatter)
    logger.addHandler(stream)

    if log_file:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(fh)


def resolve_runtime_profile(args: argparse.Namespace) -> None:
    """Consolide la configuration de mission pour le mode automatique, démonstration et validation."""
    if getattr(args, "auto", False):
        args.mode = "exploit"
        args.allow_exploit = True
        args.stealth = "quiet"
        args.require_evidence = False
        args.exploit_min_severity = "low"
        args.dry_run = False

    if getattr(args, "demo", False):
        args.mode = "exploit"
        args.allow_exploit = True
        args.stealth = "quiet"
        args.require_evidence = False
        args.exploit_min_severity = "low"
        args.dry_run = False


def settings_from_args(args: argparse.Namespace) -> Settings:
    """Charge la configuration (défauts → YAML → env → CLI) de façon centralisée.

    La clé NVD n'est plus lue depuis un argument obligatoire : elle vient de
    ``rto.yaml`` ou de ``RTO_NVD_API_KEY``. ``--nvd-key`` reste accepté comme
    surcharge explicite (pratique en CI), mais n'est jamais la seule voie.
    """
    overrides = {
        "nvd_api_key": args.nvd_key,
        "mode": args.mode,
        "stealth": args.stealth,
        "min_severity": args.exploit_min_severity,
        "log_file": args.log_file,
        "report_dir": args.report_dir,
    }
    try:
        return Settings.load(args.config, overrides=overrides)
    except ConfigError as exc:
        sys.exit(f"[!] Configuration invalide : {exc}")


def apply_settings(args: argparse.Namespace, settings: Settings) -> None:
    """Complète les options CLI absentes avec les valeurs de la configuration."""
    if args.mode is None:
        args.mode = settings.mode
    if args.stealth is None:
        args.stealth = settings.stealth
    if args.exploit_min_severity is None:
        args.exploit_min_severity = settings.min_severity
    if args.nvd_key is None:
        args.nvd_key = settings.nvd_api_key or None
    if args.log_file is None and settings.log_file:
        args.log_file = settings.log_file


def build_modules(
    nvd_key: str | None,
    report_path: str,
    stealth_name: str,
    allow_exploit: bool | None = None,
    dry_run: bool = False,
    exploit_min_severity: str = "low",
    # Défaut aligné sur la CLI et le GUI : un appelant qui oublie ce paramètre
    # retombe sur le comportement sûr, pas sur l'absence de contrôle.
    require_evidence: bool = True,
    mode: str | None = None,
    allow_data_access: bool = False,
    allow_service_shutdown: bool = False,
    allow_web_shutdown: bool = False,
    *,
    settings: Settings | None = None,
    evidence_dir: str | None = None,
    import_scan: str | None = None,
) -> list[Module]:
    """Catalogue des capacités du bot. Ajoute tes modules ici."""
    settings = settings or Settings()
    stealth = get_profile(stealth_name)
    resolved_mode = mode or ("exploit" if allow_exploit is None or allow_exploit else "audit")
    resolved_allow = resolved_mode != "audit" and (
        bool(allow_exploit)
        or resolved_mode == "exploit"
        or allow_data_access
        or allow_service_shutdown
        or allow_web_shutdown
    )
    # L'exigence de preuve ne doit pas être annulée par l'autorisation
    # d'exploitation. La forme précédente (« require_evidence and not
    # resolved_allow ») rendait le contrôle inatteignable : soit l'exploitation
    # était autorisée et la preuve n'était plus exigée, soit elle ne l'était pas
    # et `can_exploit` sortait immédiatement. Vérifié : les 7 modules recevaient
    # require_evidence=False même avec l'option à True.
    resolved_require_evidence = require_evidence
    policy = ExploitPolicy(
        min_severity=exploit_min_severity,
        require_evidence=resolved_require_evidence,
        allow_exploit=resolved_allow,
        allow_data_access=allow_data_access,
        allow_service_shutdown=allow_service_shutdown,
        allow_web_shutdown=allow_web_shutdown,
    )

    modules: list[Module] = [
        # Import d'abord : s'il fournit des services, NmapRecon n'a plus rien à
        # faire (should_run devient faux) et la mission ne rescanne pas.
        ScannerImport(import_scan),
        NmapRecon(stealth=stealth, parallel=settings.max_parallel_hosts),
        OsintRecon(settings=settings),         # phase recon (OSINT passif)
        HttpEnum(stealth=stealth, safe_mode=resolved_mode == "audit"),
        WebProbe(                              # phase enum (preuves web réelles)
            stealth=stealth,
            timeout=settings.http_timeout,
            retries=settings.http_retries,
            capture_dir=evidence_dir,
        ),
        SmbEnum(stealth=stealth),              # phase enum (SMB / Active Directory)
        AdEnum(stealth=stealth),               # phase enum (AD / LDAP / Kerberos)
        WinRmEnum(stealth=stealth),            # phase enum (Windows remote management / RDP)
        IdentityEnum(stealth=stealth),         # phase enum (identity / privilege paths / admin surfaces)
        PrivilegePath(stealth=stealth),        # phase post (map likely enterprise privilege route)
        AiPlanner(                             # phase vuln : raisonne avant d'exploiter
            budget=settings.max_plan_actions,
            max_paths=settings.max_attack_paths,
            max_depth=settings.max_path_depth,
        ),
        CveLookup(api_key=nvd_key, settings=settings),  # phase vuln (NVD à jour)
        InvestigationModule(),                 # phase vuln : confirme les findings (anti-faux-positif)
        AdaptiveLoop(                          # phase vuln : exécute le plan (lecture seule)
            max_rounds=settings.adaptive_rounds,
            budget=settings.adaptive_budget,
        ),
        DefaultCredsHTTP(stealth=stealth),     # phase exploit (exemple / template)
        WebInjection(stealth=stealth),         # phase exploit (SQLi/XSS prouvées)
        CommandInjection(stealth=stealth),     # phase exploit (RCE prouvée par jeton echo)
        ExploitSSH(stealth=stealth),           # phase exploit (SSH)
        ExploitWeb(stealth=stealth),           # phase exploit (web)
        PostExploit(
            stealth=stealth,
            enabled=resolved_allow,
            dry_run=dry_run or resolved_mode == "audit",
            exploit_policy=policy,
            allow_data_access=allow_data_access,
            allow_service_shutdown=allow_service_shutdown,
            allow_web_shutdown=allow_web_shutdown,
        ),
        ReportModule(report_path, stealth_name=stealth.name),  # phase report
        # -> tes futurs modules (énum web, AD, exploits de lab...) viennent ici
    ]

    if resolved_mode == "audit":
        modules.append(AuditNotice())

    for module in modules:
        if getattr(module, "phase", None) == "exploit" or getattr(module, "phase", None) == "post":
            module.enabled = resolved_allow
            module.dry_run = dry_run or resolved_mode == "audit"
            module.exploit_policy = policy
            module.min_severity = exploit_min_severity
            if hasattr(module, "allow_data_access"):
                module.allow_data_access = allow_data_access
            if hasattr(module, "allow_service_shutdown"):
                module.allow_service_shutdown = allow_service_shutdown
            if hasattr(module, "allow_web_shutdown"):
                module.allow_web_shutdown = allow_web_shutdown

    return modules


BANNER = r"""
  ____  ____  ____  ____  _   _  ____  _____  ____   ___  ____  _  _
 |  _ \|  _ \|  _ \/ ___|| | | ||  _ \| ____|/ ___| / _ \/ ___|| || |
 | |_) | |_) | |_) \___ \| |_| || | | |  _|  \___ \| | | \___ \| || |
 |  __/|  _ <|  __/ ___) |  _  || |_| | |___  ___) | |_| |___) | || |
 |_|   |_| \_\_|   |_____|_| |_|_____|_____|_____|\___/ \___/|_____|_||_|
                 RED TEAM ORCHESTRATOR   MISSION ACTIVE
                 usage autorisé uniquement — périmètre contrôlé
"""


def resolve_report_path(report: str | None, report_dir: str) -> str:
    """Où écrire le rapport : `--report` explicite, sinon `<report_dir>/rapport.md`.

    Avant, le défaut « rapport.md » s'appliquait tel quel : une mission lancée avec
    `--report-dir /tmp/out` écrivait ses quatre formats dans le répertoire courant,
    donc un chemin de sortie silencieusement ignoré. Le dossier parent est créé au
    besoin, pour que `--report-dir` fonctionne sur un dossier encore inexistant.
    """
    path = report or str(Path(report_dir) / "rapport.md")
    parent = Path(path).parent
    if str(parent) not in ("", "."):
        parent.mkdir(parents=True, exist_ok=True)
    return path


def print_showcase_briefing(args: argparse.Namespace) -> None:
    print("\n[+] Mission briefing")
    print(f"    mode          : {args.mode}")
    print(f"    stealth       : {args.stealth}")
    print(f"    exploit level : {args.exploit_min_severity}")
    print(f"    evidence      : {'required' if args.require_evidence else 'optional'}")
    print(f"    report        : {args.report}")
    print("    objective     : validate live attack paths inside the authorized lab scope\n")


def _hardening_console() -> None:
    """Évite le plantage de argparse sur une console Windows non UTF-8.

    `python main.py --help` écrit l'aide sur `sys.stdout` ; une console cp1252
    lève `UnicodeEncodeError` dès qu'un caractère comme « → » y figure. On garde
    l'encodage du terminal (les accents restent lisibles) et on remplace
    seulement les caractères non représentables au lieu d'avorter.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None or stream.encoding is None:
            continue
        if stream.encoding.lower().replace("-", "") == "utf8":
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):  # flux redirigé ou déjà fermé
            continue


def build_parser() -> argparse.ArgumentParser:
    """Construit le parseur de la ligne de commande.

    Extrait de :func:`main` pour être testable sans lancer de mission : les
    valeurs par défaut de sécurité (exigence de preuve, aucune autorisation
    d'exploitation implicite) doivent être vérifiables par un test.
    """
    p = argparse.ArgumentParser(description="Red Team Orchestrator (usage autorisé uniquement)")
    p.add_argument("--scope", required=True, help="Fichier YAML du périmètre autorisé")
    p.add_argument("--targets", nargs="*", default=[], help="Cibles (IP ou hôtes)")
    p.add_argument("--targets-file", help="Fichier texte, une cible par ligne")
    p.add_argument("--config", default=None,
                   help="Fichier de configuration YAML (défaut : rto.yaml s'il existe à la racine)")
    p.add_argument("--report-dir", default=None,
                   help="Dossier des preuves et des rapports par défaut "
                        "(surcharge report_dir de la config)")
    p.add_argument("--nvd-key", default=None, help="Clé API NVD (surcharge la config / RTO_NVD_API_KEY)")
    p.add_argument("--report", default=None,
                   help="Chemin explicite du rapport Markdown ; les formats JSON/HTML/PDF "
                        "suivent le même dossier. Défaut : <report_dir>/rapport.md")
    p.add_argument(
        "--import-scan",
        default=None,
        metavar="RAPPORT.XML",
        help="Repartir d'un export scanner existant (Nessus v2 ou OpenVAS ; format "
        "détecté automatiquement, périmètre appliqué)",
    )
    p.add_argument(
        "--import-nessus",
        dest="import_scan",
        default=None,
        metavar="FICHIER.nessus",
        help="Alias de --import-scan (export Nessus v2)",
    )
    p.add_argument("--stealth", default=None, choices=["ghost", "quiet", "normal"],
                   help="Profil de furtivité : ghost (le plus discret, mode fantôme) | quiet | normal (rapide)")
    p.add_argument("--mode", choices=["audit", "validate", "exploit"], default=None,
                   help="Mode d'exécution : audit (défaut prudent, aucun exploit), validate, exploit (lab autorisé uniquement).")
    p.add_argument("--demo", action="store_true",
                   help="Active la démonstration premium : mode exploit + autorisation explicite + briefing de mission.")
    p.add_argument("--auto", action="store_true",
                   help="Exécute une mission entièrement automatisée dans le périmètre autorisé : recon → enum → vuln → exploit contrôlé → rapport.")
    p.add_argument("--allow-exploit", action="store_true",
                   help="Autorise explicitement l'exécution des modules d'exploitation (PoC contrôlé).")
    p.add_argument("--allow-data-access", action="store_true",
                   help="Autorise explicitement les actions de post-exploitation sur les données sensibles d'un lab validé.")
    p.add_argument("--allow-service-stop", action="store_true",
                   help="Autorise explicitement un arrêt de service contrôlé dans le périmètre de test, après preuve explicite.")
    p.add_argument("--allow-web-disable", action="store_true",
                   help="Autorise explicitement l'arrêt ou la désactivation d'un service web dans le lab, après preuve explicite.")
    p.add_argument("--exploit-min-severity", choices=["low", "medium", "high", "critical"], default=None,
                   help="Seuil minimum de gravité requis avant qu'un PoC soit autorisé.")
    # Défaut True, comme dans le GUI : une exploitation sans preuve doit être un
    # choix explicite (--no-require-evidence), pas le comportement par défaut.
    p.add_argument("--require-evidence", action=argparse.BooleanOptionalAction, default=True,
                   help="Exige au moins un élément de preuve (CVE, détail, preuve de reproduction) "
                        "avant exploitation. Activé par défaut ; --no-require-evidence pour déroger.")
    p.add_argument("--dry-run", action="store_true",
                   help="Vérifie les pré-conditions sans lancer les PoC d'exploitation.")
    p.add_argument("--verbose", action="store_true", help="Logs détaillés (horodatage + niveau)")
    p.add_argument("--log-file", default=None, help="Écrire aussi les logs dans ce fichier")
    return p


def main() -> None:
    _hardening_console()
    print(BANNER)
    p = build_parser()
    args = p.parse_args()

    # 1) Configuration centralisée (défauts → rto.yaml → variables RTO_* → CLI).
    settings = settings_from_args(args)
    # 2) Les profils --auto / --demo ont le dernier mot sur le mode et la furtivité.
    resolve_runtime_profile(args)
    # 3) Les options encore absentes prennent la valeur de la configuration.
    apply_settings(args, settings)
    if args.mode is None:
        args.mode = "audit"
    if args.stealth is None:
        args.stealth = "quiet"
    if args.exploit_min_severity is None:
        args.exploit_min_severity = "low"

    args.report = resolve_report_path(args.report, settings.report_dir)

    setup_logging(args.verbose, args.log_file)
    log = logging.getLogger("rto")
    print_showcase_briefing(args)

    targets = list(args.targets)
    if args.targets_file:
        targets += [
            line.strip()
            for line in Path(args.targets_file).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]
    if not targets and not args.import_scan:
        p.error(
            "Aucune cible fournie (--targets, --targets-file, --import-scan "
            "ou --import-nessus)."
        )

    scope = Scope.from_file(args.scope)
    log.info(f"[*] Périmètre chargé : {len(scope.hosts)} hôte(s) + {len(scope.networks)} réseau(x) autorisés.")
    log.info(f"[*] Profil de furtivité : {args.stealth}")
    log.info("[*] Configuration chargée : %s", ", ".join(f"{k}={v}" for k, v in sorted(settings.sources.items())) or "défauts")
    log.debug("[*] Réglages effectifs : %s", settings.redacted_dict())
    log.info("[!] Rappel : n'utilise cet outil que sur des cibles explicitement autorisées.")
    effective_allow = args.mode != "audit" and (
        args.allow_exploit or args.mode == "exploit" or args.allow_data_access
        or args.allow_service_stop or args.allow_web_disable
    )
    if args.dry_run:
        log.warning("[!] Mode dry-run activé : validation des prérequis uniquement, sans exploitation réelle.")
    elif not effective_allow:
        log.warning("[!] Modules d'exploitation désactivés par défaut. Ajoute --allow-exploit, --allow-data-access, --allow-service-stop ou --allow-web-disable pour les activer.")
    else:
        log.warning("[!] Modules d'exploitation autorisés : exécution de PoC contrôlée uniquement dans le périmètre.")
    if not args.require_evidence:
        # Ne jamais dégrader silencieusement : le briefing l'affiche, le log le dit.
        log.warning(
            "[!] Exigence de preuve désactivée : un PoC peut être tenté sans preuve "
            "préalable (--no-require-evidence, --auto ou --demo)."
        )
    log.warning(
        "[!] Mode mission : %s | min=%s | preuve=%s | data=%s | service_stop=%s | web_stop=%s",
        args.mode,
        args.exploit_min_severity,
        "requise" if args.require_evidence else "non requise",
        args.allow_data_access,
        args.allow_service_stop,
        args.allow_web_disable,
    )

    engine = Engine(
        scope=scope,
        modules=build_modules(
            args.nvd_key,
            args.report,
            args.stealth,
            allow_exploit=effective_allow,
            dry_run=args.dry_run,
            exploit_min_severity=args.exploit_min_severity,
            require_evidence=args.require_evidence,
            mode=args.mode,
            allow_data_access=args.allow_data_access,
            allow_service_shutdown=args.allow_service_stop,
            allow_web_shutdown=args.allow_web_disable,
            settings=settings,
            evidence_dir=str(Path(settings.report_dir) / "evidence"),
            import_scan=args.import_scan,
        ),
    )
    # Un import peut fournir les hôtes : le moteur ne doit pas s'arrêter sur une
    # liste de cibles vide quand un rapport scanner est fourni.
    engine.run(targets, allow_empty_targets=bool(args.import_scan))


if __name__ == "__main__":
    main()
