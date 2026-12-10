"""knowledge.py — Base de connaissances offensive/défensive du raisonneur.

C'est ce qui distingue « un scanner qui liste des ports » d'un outil qui
**comprend** ce qu'il voit. Pour chaque service observé, la base fournit :

* les **hypothèses d'attaque** plausibles (probabilité a priori, impact CVSS,
  technique MITRE, moyen de vérification) ;
* la **criticité métier** du service (pour pondérer l'exposition) ;
* la **contre-mesure** attendue, avec la référence CIS / ANSSI quand elle
  existe. C'est la matière première du module Blue Team.

Les probabilités a priori (``prior``) ne sont pas des scores de scanner : elles
représentent la fréquence observée de la faiblesse **conditionnellement à
l'exposition du service**. Elles seront révisées par les preuves collectées
(voir :mod:`core.reasoning`). Une hypothèse n'est jamais un finding : elle ne
devient un constat qu'après vérification.

Les références de durcissement citent le **nom du contrôle** (vérifiable) plutôt
qu'un numéro de section, qui change à chaque version des benchmarks.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from core.context import Service

# --------------------------------------------------------------------------- #
# Modèle
# --------------------------------------------------------------------------- #
CATEGORIES = (
    "exposed_service",   # surface d'administration exposée
    "misconfig",         # mauvaise configuration / durcissement incomplet
    "weak_auth",         # authentification faible ou absente
    "outdated",          # composant obsolète / vulnérable connu
    "info_leak",         # fuite d'information
    "cleartext",         # protocole en clair
)


@dataclass(frozen=True)
class HypothesisTemplate:
    """Hypothèse générique, instanciée ensuite par hôte et par service."""

    key: str
    title: str
    category: str
    vector: str                      # vecteur CVSS 3.1 si l'hypothèse est confirmée
    prior: float                     # P(hypothèse vraie | service exposé), 0..1
    check: str                       # ce qu'il faut observer pour confirmer/infirmer
    rationale: str                   # pourquoi cette hypothèse est pertinente
    remediation: str                 # correctif concret
    controls: tuple[str, ...] = ()   # références CIS / ANSSI
    mitre: tuple[str, ...] = ()
    exposure_weight: float = 1.0     # pondération selon l'exposition réseau
    #: Capacité imposée, prioritaire sur la déduction par catégorie.
    #: Nécessaire pour distinguer un accès **aux données** (base, cache, index)
    #: d'un accès **au système** : sans cette surcharge, aucune hypothèse ne
    #: produisait la capacité ``data_access`` et la branche « collecte puis
    #: exfiltration » du graphe d'attaque restait inatteignable.
    capability: str = ""


@dataclass(frozen=True)
class ServicePattern:
    """Règle de reconnaissance d'un service → hypothèses applicables."""

    label: str
    ports: frozenset[int] = frozenset()
    names: frozenset[str] = frozenset()
    product_re: re.Pattern[str] | None = None
    criticality: str = "medium"
    hypotheses: tuple[HypothesisTemplate, ...] = ()

    def matches(self, service: Service) -> bool:
        if service.port in self.ports:
            return True
        if service.name and service.name.lower() in self.names:
            return True
        target = f"{service.product or ''} {service.name or ''}".strip()
        return bool(self.product_re and target and self.product_re.search(target))


#: Ports conventionnellement dédiés à TLS (nmap les nomme ``https``/``ssl``).
TLS_PORTS = frozenset({443, 4443, 8443, 9443, 10443})
#: Noms de service qui impliquent une négociation TLS sur le port observé.
TLS_SERVICE_NAMES = frozenset({"https", "https-alt", "ssl", "ssl/http", "tls"})


def speaks_tls(service: Service) -> bool:
    """Le service négocie-t-il TLS sur son propre port ?

    On s'en tient aux deux signaux que nmap fournit réellement — nom de service
    et numéro de port — parce que ni le produit ni la bannière ne prouvent un
    handshake TLS. Cette fonction existe pour une raison précise : sans elle,
    l'hypothèse « TLS faible » était attachée au HTTP en clair (port 8081), et
    la probe allait négocier sur un *autre* port (8443) tout en étant rapportée
    contre le 8081. La preuve était réelle, sa provenance était fausse.
    """
    name = (service.name or "").strip().lower()
    return service.port in TLS_PORTS or name in TLS_SERVICE_NAMES


# --------------------------------------------------------------------------- #
# Références de durcissement (noms de contrôles vérifiables)
# --------------------------------------------------------------------------- #
CIS_WIN_SMB_SIGN = "CIS Microsoft Windows Server — « Microsoft network server: Digitally sign communications (always) »"
CIS_WIN_SMBV1 = "CIS Microsoft Windows Server — « Configure SMBv1 client/server: Disabled »"
CIS_WIN_RDP_NLA = "CIS Microsoft Windows Server — « Require use of specific security layer for remote (RDP) connections »"
CIS_WIN_LDAP_SIGN = "CIS Microsoft Windows Server — « Domain controller: LDAP server signing requirements »"
CIS_WIN_WINRM = "CIS Microsoft Windows Server — « WinRM: Allow Basic authentication = Disabled »"
CIS_APACHE_HEADERS = "CIS Apache HTTP Server 2.4 Benchmark — « Server tokens and banner disclosure »"
CIS_APACHE_TLS = "CIS Apache HTTP Server 2.4 Benchmark — « SSL/TLS protocol and cipher configuration »"
CIS_NGINX_TLS = "CIS NGINX Benchmark — « TLS protocol and cipher configuration »"
CIS_MYSQL_BIND = "CIS MySQL Benchmark — « Bind address / network exposure »"
CIS_PG_AUTH = "CIS PostgreSQL Benchmark — « Ensure login trust is not used »"
CIS_MSSQL_AUTH = "CIS Microsoft SQL Server Benchmark — « Ensure 'sa' account is disabled or renamed »"
CIS_REDIS_AUTH = "CIS Redis Benchmark — « Ensure requirepass is set »"
CIS_SSH_ROOT = "CIS Distribution Independent Linux — « Ensure SSH root login is disabled »"
CIS_SSH_CRYPTO = "CIS Distribution Independent Linux — « Ensure weak SSH algorithms are disabled »"
ANSSI_HYGIENE_8 = "ANSSI — Guide d'hygiène informatique, mesure 8 (inventaire et cartographie)"
ANSSI_HYGIENE_11 = "ANSSI — Guide d'hygiène informatique, mesure 11 (mises à jour et correctifs)"
ANSSI_HYGIENE_20 = "ANSSI — Guide d'hygiène informatique, mesure 20 (cloisonnement réseau)"
ANSSI_HYGIENE_24 = "ANSSI — Guide d'hygiène informatique, mesure 24 (journalisation et supervision)"
ANSSI_HYGIENE_29 = "ANSSI — Guide d'hygiène informatique, mesure 29 (authentification et mots de passe)"
ANSSI_HYGIENE_33 = "ANSSI — Guide d'hygiène informatique, mesure 33 (administration sécurisée)"
ANSSI_TLS = "ANSSI — Recommandations de sécurité relatives à TLS, annexe A (profils TLS 1.2/1.3)"
ANSSI_AD = "ANSSI — Recommandations pour l'administration sécurisée d'un Active Directory"

# --------------------------------------------------------------------------- #
# Bibliothèque d'hypothèses
# --------------------------------------------------------------------------- #
SMB_SIGNING = HypothesisTemplate(
    key="smb-signing-disabled",
    title="Signature SMB non obligatoire (relais NTLM possible)",
    category="misconfig",
    vector="CVSS:3.1/AV:A/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N",
    prior=0.55,
    check="Négociation SMB2 : champ SecurityMode sans SIGNING_REQUIRED.",
    rationale=(
        "Sans signature obligatoire, un attaquant positionné sur le réseau peut relayer "
        "l'authentification NTLM vers un autre serveur (attaque NTLM relay) et réutiliser "
        "les droits de la victime sans connaître son mot de passe."
    ),
    remediation=(
        "Activer « Digitally sign communications (always) » côté serveur et client, "
        "puis désactiver NTLMv1. Vérification : `Get-SmbServerConfiguration | select RequireSecuritySignature`."
    ),
    controls=(CIS_WIN_SMB_SIGN, ANSSI_AD, ANSSI_HYGIENE_20),
    mitre=("T1557.001", "T1021.002"),
)

SMB_V1 = HypothesisTemplate(
    key="smb-v1-enabled",
    title="SMBv1 encore activé",
    category="outdated",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    prior=0.30,
    check="Réponse à la négociation dialecte SMB1 (0x02) acceptée.",
    rationale="SMBv1 est obsolète et porteur de vulnérabilités critiques (EternalBlue, CVE-2017-0143..0148).",
    remediation="Désactiver SMBv1 (rôle/dispositif), puis SMB2/3 avec signature obligatoire.",
    controls=(CIS_WIN_SMBV1, ANSSI_HYGIENE_11),
    mitre=("T1210",),
)

SMB_NULL = HypothesisTemplate(
    key="smb-null-session",
    title="Session nulle SMB (énumération anonyme)",
    category="info_leak",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    prior=0.40,
    check="Connexion IPC$ sans identifiants : partages, utilisateurs, groupes retournés.",
    rationale="Une session nulle exposée permet de cartographier comptes et partages avant toute attaque.",
    remediation="Refuser les sessions anonymes (RestrictNullSessAccess, RestrictAnonymous=1).",
    controls=(CIS_WIN_SMB_SIGN, ANSSI_AD),
    mitre=("T1087", "T1135"),
)

RDP_NLA = HypothesisTemplate(
    key="rdp-nla-disabled",
    title="RDP sans Network Level Authentication",
    category="misconfig",
    vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    prior=0.40,
    check="Réponse de négociation RDP (X.224) sans exigence de CredSSP/NLA.",
    rationale="Sans NLA, l'authentification intervient après l'ouverture de session graphique : surface d'attaque et risque de fuite d'identifiants accrus.",
    remediation="Activer NLA, restreindre le 3389 par pare-feu/VPN, imposer le MFA sur l'accès distant.",
    controls=(CIS_WIN_RDP_NLA, ANSSI_HYGIENE_20, ANSSI_HYGIENE_33),
    mitre=("T1021.001",),
)

RDP_EXPOSED = HypothesisTemplate(
    key="rdp-internet-exposed",
    title="Service RDP exposé (surface de brute-force)",
    category="exposed_service",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
    prior=0.90,
    check="Port 3389 joignable depuis la zone de test.",
    rationale="Le RDP exposé est la première cause de compromission par rançongiciel (brute-force, revente d'accès).",
    remediation="Le placer derrière un VPN ou une passerelle RDP avec MFA, restreindre par IP, activer le verrouillage de compte.",
    controls=(ANSSI_HYGIENE_20, ANSSI_HYGIENE_29),
    mitre=("T1021.001", "T1110"),
)

LDAP_ANON = HypothesisTemplate(
    key="ldap-anonymous-bind",
    title="Bind LDAP anonyme accepté",
    category="info_leak",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    prior=0.35,
    check="Bind LDAP sans identifiants (simple bind vide) : annuaire lisible.",
    rationale="Un annuaire lisible en anonyme livre la structure de l'AD (comptes, groupes, chemins d'administration).",
    remediation="Refuser les binds anonymes, exiger LDAPS (636) et la signature LDAP.",
    controls=(CIS_WIN_LDAP_SIGN, ANSSI_AD),
    mitre=("T1087.002",),
)

LDAP_CLEARTEXT = HypothesisTemplate(
    key="ldap-cleartext",
    title="LDAP en clair (389) exposé",
    category="cleartext",
    vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
    prior=0.60,
    check="Port 389 ouvert sans équivalent TLS (636/3269) sur la même zone.",
    rationale="Un simple bind sur 389 transmet le mot de passe en clair : capture triviale sur le réseau local.",
    remediation="Imposer LDAPS et la signature LDAP, bloquer 389 depuis les zones non administratives.",
    controls=(CIS_WIN_LDAP_SIGN, ANSSI_TLS),
    mitre=("T1040",),
)

WINRM_EXPOSED = HypothesisTemplate(
    key="winrm-exposed",
    title="WinRM (gestion à distance) exposé",
    category="exposed_service",
    vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    prior=0.80,
    check="5985/5986 joignable ; en-tête /wsman répondant.",
    rationale="WinRM est un chemin d'exécution à distance légitime : un identifiant valide suffit pour prendre la main sur l'hôte.",
    remediation="Restreindre WinRM au réseau d'administration, désactiver Basic auth, exiger Kerberos et HTTPS.",
    controls=(CIS_WIN_WINRM, ANSSI_HYGIENE_33),
    mitre=("T1021.006",),
)

TELNET = HypothesisTemplate(
    key="telnet-cleartext",
    title="Telnet exposé (protocole en clair)",
    category="cleartext",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    prior=0.95,
    check="Port 23 acceptant une session Telnet.",
    rationale="Telnet transmet identifiants et commandes sans chiffrement : toute capture réseau livre l'accès.",
    remediation="Désactiver Telnet, migrer vers SSH avec authentification par clé.",
    controls=(ANSSI_HYGIENE_33, CIS_SSH_CRYPTO),
    mitre=("T1040", "T1021.004"),
)

FTP_ANON = HypothesisTemplate(
    key="ftp-anonymous",
    title="FTP anonyme accessible",
    category="weak_auth",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    prior=0.45,
    check="Login FTP avec utilisateur `anonymous` accepté.",
    rationale="Le FTP anonyme expose des fichiers et sert souvent de dépôt d'échange non contrôlé.",
    remediation="Désactiver l'accès anonyme, migrer vers SFTP/FTPS, restreindre les répertoires accessibles.",
    controls=(ANSSI_HYGIENE_29,),
    mitre=("T1083", "T1078"),
)

SSH_PASSWORD_AUTH = HypothesisTemplate(
    key="ssh-password-auth",
    title="Authentification SSH par mot de passe autorisée",
    category="weak_auth",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    prior=0.65,
    check="Méthodes d'authentification annoncées (`publickey,password`).",
    rationale="Un mot de passe SSH exposé autorise le bourrage d'identifiants et le brute-force distribué.",
    remediation="Passer à l'authentification par clé, désactiver PasswordAuthentication, activer Fail2ban/verrouillage.",
    controls=(CIS_SSH_ROOT, ANSSI_HYGIENE_29),
    mitre=("T1110.001",),
)

SSH_LEGACY = HypothesisTemplate(
    key="ssh-legacy-crypto",
    title="Algorithmes SSH obsolètes acceptés",
    category="outdated",
    vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    prior=0.35,
    check="Algorithmes négociés (ssh-rsa, diffie-hellman-group1-sha1, CBC).",
    rationale="Les algorithmes legacy permettent des attaques cryptographiques et la réutilisation de clés compromises.",
    remediation="Restreindre les KexAlgorithms/Ciphers/MACs aux suites modernes, rotation des clés hôtes.",
    controls=(CIS_SSH_CRYPTO, ANSSI_TLS),
    mitre=("T1040",),
)

HTTP_HEADERS = HypothesisTemplate(
    key="http-missing-headers",
    title="En-têtes de sécurité HTTP manquants",
    category="misconfig",
    #: Une absence d'en-têtes de sécurité ne donne **aucun** accès : c'est une
    #: faiblesse de durcissement, pas un point d'entrée. La classer comme telle
    #: produisait un chemin « Compromission de l'hôte » de probabilité 96 % alors
    #: que rien n'avait été compromis.
    capability="hardening",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
    prior=0.75,
    check="Absence de Content-Security-Policy, HSTS, X-Content-Type-Options.",
    rationale="Sans CSP/HSTS, une injection HTML devient exploitable durablement et le trafic peut être dégradé en clair.",
    remediation="Ajouter HSTS (max-age ≥ 1 an, includeSubDomains), CSP restrictive, X-Content-Type-Options: nosniff.",
    controls=(ANSSI_HYGIENE_11,),
    mitre=("T1059.007",),
)

HTTP_DIR_LISTING = HypothesisTemplate(
    key="http-directory-listing",
    title="Listing de répertoire activé",
    category="info_leak",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    prior=0.25,
    check="Réponse 200 avec index auto-généré (`Index of /`).",
    rationale="Le listing révèle sauvegardes, fichiers de configuration et points d'entrée oubliés.",
    remediation="Désactiver `Options -Indexes` (Apache) / `autoindex off` (NGINX).",
    controls=(CIS_APACHE_HEADERS,),
    mitre=("T1083",),
)

HTTP_ADMIN_PANEL = HypothesisTemplate(
    key="http-admin-panel",
    title="Interface d'administration exposée",
    category="exposed_service",
    vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    prior=0.45,
    check="/admin, /manager/html, /wp-admin, /phpmyadmin accessibles sans restriction réseau.",
    rationale="Une console d'administration accessible depuis la zone de test est une cible directe (identifiants par défaut, CVE du composant).",
    remediation="Restreindre par VPN/IP source, ajouter MFA, et supprimer les consoles inutilisées.",
    controls=(ANSSI_HYGIENE_33, ANSSI_HYGIENE_20),
    mitre=("T1133", "T1078"),
)

HTTP_VERSION = HypothesisTemplate(
    key="http-version-disclosure",
    title="Version du serveur web divulguée",
    category="info_leak",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    prior=0.85,
    check="En-tête `Server:` contenant produit et version exacte.",
    rationale="Le fingerprint exact accélère la sélection d'exploits et de CVE applicables.",
    remediation="Réduire la verbosité (`ServerTokens Prod` / `server_tokens off`).",
    controls=(CIS_APACHE_HEADERS,),
    mitre=("T1592.002",),
)

HTTP_TLS_WEAK = HypothesisTemplate(
    key="tls-weak-config",
    title="Configuration TLS faible (versions/ciphers obsolètes)",
    category="outdated",
    vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
    prior=0.40,
    check="Négociation TLS 1.0/1.1 acceptée, ou suites RC4/3DES/CBC.",
    rationale="TLS 1.0/1.1 et RC4 sont dépréciés ; ils permettent interception et déchiffrement partiel.",
    remediation="N'autoriser que TLS 1.2/1.3 avec suites AEAD, activer HSTS.",
    controls=(ANSSI_TLS, CIS_APACHE_TLS),
    mitre=("T1040",),
)

DB_EXPOSED = HypothesisTemplate(
    key="db-exposed",
    title="Base de données joignable depuis la zone de test",
    category="exposed_service",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    prior=0.85,
    check="Port du SGBD joignable et handshake applicatif répondu.",
    rationale="Un SGBD exposé cumule surface d'attaque (CVE), authentification faible et accès direct aux données métier.",
    remediation="Cloisonner la base dans un VLAN applicatif, n'autoriser que les serveurs applicatifs, imposer TLS et des comptes nominatifs.",
    controls=(ANSSI_HYGIENE_20, CIS_MYSQL_BIND, CIS_PG_AUTH, CIS_MSSQL_AUTH),
    mitre=("T1190", "T1078"),
    capability="data_access",
)

REDIS_NOAUTH = HypothesisTemplate(
    key="redis-noauth",
    title="Redis accessible sans authentification",
    category="weak_auth",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    prior=0.55,
    check="Commande `PING` répondant `+PONG` sans AUTH.",
    rationale="Un Redis ouvert permet lecture/écriture de données et souvent l'écriture de fichiers (cron, clé SSH) → exécution de code.",
    remediation="Activer `requirepass`/ACL, bind sur localhost, désactiver les commandes dangereuses (CONFIG, MODULE).",
    controls=(CIS_REDIS_AUTH, ANSSI_HYGIENE_20),
    mitre=("T1190",),
    capability="data_access",
)

MONGO_NOAUTH = HypothesisTemplate(
    key="mongodb-noauth",
    title="MongoDB accessible sans authentification",
    category="weak_auth",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    prior=0.50,
    check="Commande `isMaster` répondant sans authentification.",
    rationale="L'accès non authentifié expose l'intégralité des collections (données personnelles, comptes).",
    remediation="Activer l'authentification (SCRAM), bind localhost, cloisonner le port 27017.",
    controls=(ANSSI_HYGIENE_20, ANSSI_HYGIENE_29),
    mitre=("T1190",),
    capability="data_access",
)

ELASTIC_NOAUTH = HypothesisTemplate(
    key="elasticsearch-open",
    title="Elasticsearch accessible sans authentification",
    category="weak_auth",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    prior=0.45,
    check="`GET /_cat/indices` répondant sans credentials.",
    rationale="Un cluster ouvert expose les journaux et données indexées, souvent les plus sensibles du SI.",
    remediation="Activer la sécurité (xpack/OpenSearch security), TLS, RBAC et cloisonnement réseau.",
    controls=(ANSSI_HYGIENE_20, ANSSI_HYGIENE_24),
    mitre=("T1213",),
)

VNC_NOAUTH = HypothesisTemplate(
    key="vnc-noauth",
    title="VNC sans authentification",
    category="weak_auth",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    prior=0.30,
    check="Handshake RFB acceptant le type de sécurité « None ».",
    rationale="Un VNC sans mot de passe donne un accès graphique complet à la session.",
    remediation="Activer un mot de passe fort/VNC over SSH, restreindre l'accès, migrer vers un accès chiffré.",
    controls=(ANSSI_HYGIENE_33,),
    mitre=("T1021.005",),
)

SMTP_RELAY = HypothesisTemplate(
    key="smtp-open-relay",
    title="Relais SMTP ouvert (test de relais)",
    category="misconfig",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
    prior=0.20,
    check="`RCPT TO` vers un domaine externe accepté sans authentification.",
    rationale="Un relais ouvert sert au phishing et dégrade la réputation du domaine.",
    remediation="Exiger l'authentification (submission 587 + STARTTLS), limiter les domaines de relais.",
    controls=(ANSSI_HYGIENE_20, ANSSI_HYGIENE_29),
    mitre=("T1071.003",),
)

DNS_AXFR = HypothesisTemplate(
    key="dns-zone-transfer",
    title="Transfert de zone DNS autorisé",
    category="misconfig",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    prior=0.25,
    check="AXFR accepté depuis la zone de test.",
    rationale="Un AXFR révèle l'inventaire complet (serveurs internes, sous-domaines d'administration).",
    remediation="Restreindre les transferts aux serveurs secondaires (allow-transfer), séparer interne/externe.",
    controls=(ANSSI_HYGIENE_8,),
    mitre=("T1590.002",),
)

DEFAULT_CREDS = HypothesisTemplate(
    key="default-credentials",
    title="Identifiants par défaut acceptés",
    category="weak_auth",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    prior=0.25,
    check="Couples par défaut documentés du produit (liste courte, sans brute-force).",
    rationale="Les identifiants constructeur sont publics et massivement scannés ; ils donnent un accès légitime immédiat.",
    remediation="Changer les identifiants à l'installation, imposer une politique de complexité et le MFA.",
    controls=(ANSSI_HYGIENE_29, ANSSI_HYGIENE_33),
    mitre=("T1078.001", "T1110.001"),
)

TEMPLATE_INDEX: dict[str, HypothesisTemplate] = {
    t.key: t
    for t in (
        SMB_SIGNING, SMB_V1, SMB_NULL, RDP_NLA, RDP_EXPOSED, LDAP_ANON, LDAP_CLEARTEXT,
        WINRM_EXPOSED, TELNET, FTP_ANON, SSH_PASSWORD_AUTH, SSH_LEGACY, HTTP_HEADERS,
        HTTP_DIR_LISTING, HTTP_ADMIN_PANEL, HTTP_VERSION, HTTP_TLS_WEAK, DB_EXPOSED,
        REDIS_NOAUTH, MONGO_NOAUTH, ELASTIC_NOAUTH, VNC_NOAUTH, SMTP_RELAY, DNS_AXFR,
        DEFAULT_CREDS,
    )
}

HTTP_APP_CHECK = HypothesisTemplate(
    key="http-app-vulnerability",
    title="Surface applicative web à vérifier (injection, contrôle d'accès)",
    category="misconfig",
    vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    prior=0.35,
    check="Cartographie des paramètres, formulaires et points d'entrée, puis tests ciblés (SQLi, XSS, IDOR).",
    rationale=(
        "Une application web expose en moyenne plusieurs points d'entrée non maîtrisés ; "
        "l'injection et les contrôles d'accès défaillants restent les causes n°1 de compromission."
    ),
    remediation="Revue de code sécurisée, requêtes paramétrées, validation serveur, contrôles d'accès par objet, WAF en défense en profondeur.",
    controls=("OWASP ASVS v4 — V5 Validation, V8 Autorisation", ANSSI_HYGIENE_11),
    mitre=("T1190",),
)
TEMPLATE_INDEX[HTTP_APP_CHECK.key] = HTTP_APP_CHECK


# --------------------------------------------------------------------------- #
# Catalogue de services
# --------------------------------------------------------------------------- #
PATTERNS: tuple[ServicePattern, ...] = (
    ServicePattern(
        label="SMB / partage de fichiers Windows",
        ports=frozenset({139, 445}),
        names=frozenset({"microsoft-ds", "netbios-ssn", "smb"}),
        criticality="critical",
        hypotheses=(SMB_SIGNING, SMB_V1, SMB_NULL),
    ),
    ServicePattern(
        label="Bureau à distance Windows",
        ports=frozenset({3389}),
        names=frozenset({"ms-wbt-server", "rdp"}),
        criticality="high",
        hypotheses=(RDP_EXPOSED, RDP_NLA),
    ),
    ServicePattern(
        label="Annuaire LDAP",
        ports=frozenset({389, 636, 3268, 3269}),
        names=frozenset({"ldap", "ldaps", "ldapssl", "globalcatLDAP"}),
        criticality="critical",
        hypotheses=(LDAP_ANON, LDAP_CLEARTEXT),
    ),
    ServicePattern(
        label="Gestion à distance Windows (WinRM)",
        ports=frozenset({5985, 5986}),
        names=frozenset({"wsman", "winrm"}),
        criticality="high",
        hypotheses=(WINRM_EXPOSED,),
    ),
    ServicePattern(
        label="Telnet",
        ports=frozenset({23}),
        names=frozenset({"telnet"}),
        criticality="medium",
        hypotheses=(TELNET,),
    ),
    ServicePattern(
        label="FTP",
        ports=frozenset({21}),
        names=frozenset({"ftp", "ftp-data"}),
        criticality="medium",
        hypotheses=(FTP_ANON,),
    ),
    ServicePattern(
        label="SSH",
        ports=frozenset({22, 2222}),
        names=frozenset({"ssh"}),
        criticality="high",
        hypotheses=(SSH_PASSWORD_AUTH, SSH_LEGACY),
    ),
    ServicePattern(
        label="Serveur web",
        ports=frozenset({80, 443, 8080, 8443, 8000, 8888}),
        names=frozenset({"http", "https", "http-proxy", "http-alt", "ssl/http"}),
        criticality="high",
        hypotheses=(HTTP_HEADERS, HTTP_APP_CHECK, HTTP_DIR_LISTING, HTTP_ADMIN_PANEL, HTTP_VERSION),
    ),
    ServicePattern(
        label="Base de données",
        ports=frozenset({1433, 1521, 3306, 5432, 5984, 9042}),
        names=frozenset({"ms-sql-s", "mysql", "postgresql", "oracle", "couchdb"}),
        criticality="critical",
        hypotheses=(DB_EXPOSED,),
    ),
    ServicePattern(
        label="Redis",
        ports=frozenset({6379}),
        names=frozenset({"redis"}),
        criticality="high",
        hypotheses=(REDIS_NOAUTH,),
    ),
    ServicePattern(
        label="MongoDB",
        ports=frozenset({27017}),
        names=frozenset({"mongodb"}),
        criticality="high",
        hypotheses=(MONGO_NOAUTH,),
    ),
    ServicePattern(
        label="Elasticsearch",
        ports=frozenset({9200, 9300}),
        names=frozenset({"elasticsearch", "elastic"}),
        criticality="high",
        hypotheses=(ELASTIC_NOAUTH,),
    ),
    ServicePattern(
        label="VNC",
        ports=frozenset({5900, 5901}),
        names=frozenset({"vnc"}),
        criticality="high",
        hypotheses=(VNC_NOAUTH,),
    ),
    ServicePattern(
        label="SMTP",
        ports=frozenset({25, 465, 587}),
        names=frozenset({"smtp", "smtps", "submission"}),
        criticality="medium",
        hypotheses=(SMTP_RELAY,),
    ),
    ServicePattern(
        label="DNS",
        ports=frozenset({53}),
        names=frozenset({"domain", "dns"}),
        criticality="high",
        hypotheses=(DNS_AXFR,),
    ),
    ServicePattern(
        label="Serveur Apache",
        product_re=re.compile(r"apache", re.I),
        criticality="high",
        hypotheses=(HTTP_VERSION, HTTP_DIR_LISTING, HTTP_HEADERS),
    ),
    ServicePattern(
        label="Serveur NGINX",
        product_re=re.compile(r"nginx", re.I),
        criticality="high",
        hypotheses=(HTTP_VERSION, HTTP_HEADERS),
    ),
)

#: CVE « célèbres » exploitables immédiatement : (regex produit+version, CVE, correctif, CVSS).
KNOWN_CVE_PATTERNS: tuple[tuple[str, str, str, str], ...] = (
    (r"apache/?2\.4\.49", "CVE-2021-41773", "Passer Apache HTTP Server ≥ 2.4.51 et vérifier la directive Require.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    (r"apache/?2\.4\.5[0-9]", "CVE-2021-42013", "Passer Apache HTTP Server ≥ 2.4.51 ; bloquer les chemins avec encodage double.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    (r"openssh[_ ]8\.5", "CVE-2021-41617", "Mettre à jour OpenSSH ≥ 9.1 ; restreindre les comptes autorisés aux binaires privilégiés.", "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:L"),
    (r"openssh[_ ]8\.[0-3]", "CVE-2020-14145", "Mettre à jour OpenSSH et désactiver la réutilisation de clés hôte.", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    (r"vsftpd[_ ]2\.3\.4", "CVE-2011-2523", "Remplacer vsftpd 2.3.4 (backdoor) par une version maintenue.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    (r"microsoft windows.*(2003|2008|xP|7)", "CVE-2017-0144", "Appliquer MS17-010/Patch Tuesday et désactiver SMBv1.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    (r"log4j", "CVE-2021-44228", "Passer Log4j ≥ 2.17.1 et retirer les classes JNDI.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
)


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def patterns_for(service: Service) -> list[ServicePattern]:
    """Retourne les règles de connaissance applicables à un service."""
    return [pattern for pattern in PATTERNS if pattern.matches(service)]


def hypotheses_for(service: Service) -> list[HypothesisTemplate]:
    """Hypothèses applicables, dédupliquées et triées par priorité décroissante."""
    seen: dict[str, HypothesisTemplate] = {}
    for pattern in patterns_for(service):
        for template in pattern.hypotheses:
            seen.setdefault(template.key, template)
    # L'hypothèse TLS ne vaut que si CE service négocie TLS : l'attacher à du
    # HTTP en clair faisait tester un autre port que celui décrit dans le
    # rapport. On l'ajoute donc ici, sur le service lui-même, et non dans les
    # motifs « serveur web » qui couvrent aussi 80/8080/8000/8888.
    if speaks_tls(service):
        seen.setdefault(HTTP_TLS_WEAK.key, HTTP_TLS_WEAK)
    return sorted(seen.values(), key=lambda t: t.prior, reverse=True)


def criticality_for(service: Service) -> str:
    """Criticité métier du service (garde la plus élevée si plusieurs règles)."""
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    values = [pattern.criticality for pattern in patterns_for(service)]
    if not values:
        return service.criticality if service.criticality in order else "medium"
    best = max(values, key=lambda v: order.get(v, 1))
    if order.get(service.criticality, 1) > order.get(best, 1):
        return service.criticality
    return best


def known_cves(service: Service) -> list[tuple[str, str, str]]:
    """CVE historiques correspondant au fingerprint observé (produit + version)."""
    fingerprint = f"{service.product or ''} {service.version or ''} {service.name or ''}".strip().lower()
    if not fingerprint:
        return []
    found: list[tuple[str, str, str]] = []
    for pattern, cve, fix, vector in KNOWN_CVE_PATTERNS:
        if re.search(pattern, fingerprint, re.I):
            found.append((cve, fix, vector))
    return found


def template(key: str) -> HypothesisTemplate | None:
    """Accès direct à une hypothèse par clé (utile au module de remédiation)."""
    return TEMPLATE_INDEX.get(key)


def all_templates() -> Iterable[HypothesisTemplate]:
    return TEMPLATE_INDEX.values()


def control_refs(categories: Iterable[str]) -> list[str]:
    """Références de durcissement génériques pour un lot de catégories."""
    mapping = {
        "exposed_service": [ANSSI_HYGIENE_20, ANSSI_HYGIENE_33],
        "misconfig": [ANSSI_HYGIENE_11],
        "weak_auth": [ANSSI_HYGIENE_29],
        "outdated": [ANSSI_HYGIENE_11],
        "info_leak": [ANSSI_HYGIENE_8],
        "cleartext": [ANSSI_TLS],
    }
    refs: list[str] = []
    for category in categories:
        for ref in mapping.get(category, []):
            if ref not in refs:
                refs.append(ref)
    return refs


__all__ = [
    "CATEGORIES",
    "KNOWN_CVE_PATTERNS",
    "PATTERNS",
    "TEMPLATE_INDEX",
    "TLS_PORTS",
    "TLS_SERVICE_NAMES",
    "HypothesisTemplate",
    "ServicePattern",
    "all_templates",
    "control_refs",
    "criticality_for",
    "hypotheses_for",
    "known_cves",
    "patterns_for",
    "speaks_tls",
    "template",
]
