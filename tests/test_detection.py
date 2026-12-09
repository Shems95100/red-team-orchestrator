"""Tests de la couche détection (Sigma / ATT&CK / D3FEND).

Ces tests vérifient trois propriétés qui comptent pour un livrable :

* un constat est routé vers la bonne catégorie, y compris quand deux familles de
  mots-clés se recoupent (« port exposé » ne doit pas finir en « configuration ») ;
* rien de bruyant ne devient une règle (constat écarté, ``info``, fichier public) ;
* le YAML produit est réellement rechargeable et ses identifiants sont stables.
"""

from __future__ import annotations

import json

import pytest
import yaml

from core import reporting
from core.context import Context, Finding
from core.detection import (
    RULES,
    DetectionPlan,
    build,
    category_for,
    sigma_document,
    sigma_id,
    sigma_yaml,
)


def _ctx(*findings: Finding) -> Context:
    ctx = Context()
    for finding in findings:
        ctx.add_finding(finding)
    return ctx


def _f(host: str = "10.10.10.10", title: str = "", severity: str = "high",
       confidence: str = "firm", module: str = "test", **kw) -> Finding:
    return Finding(host=host, title=title, severity=severity, confidence=confidence,
                   source_module=module, **kw)


# --------------------------------------------------------------------------- #
# Routage par catégorie
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Injection SQL en aveugle dans le paramètre id", "injection"),
        ("XSS réfléchie dans le champ de recherche", "xss"),
        ("Exécution de commande via le paramètre ping", "rce"),
        ("Identifiants par défaut admin/admin acceptés", "weak_auth"),
        ("Service Telnet accessible", "cleartext"),
        ("Répertoire /backup listable", "info_leak"),
        ("Port 3389 exposé sur Internet", "exposed_service"),
        ("Composant Apache 2.4.49 obsolète (CVE-2021-41773)", "outdated"),
        ("SSL/TLS Certificate Expired", "tls"),
        ("SMB Signing Not Required", "smb"),
        ("En-tête HSTS absent", "tls"),
    ],
)
def test_category_routing(title: str, expected: str) -> None:
    assert category_for(_f(title=title)) == expected


def test_injection_is_not_swallowed_by_generic_configuration() -> None:
    # « sql » contient aussi « sqli » : la classe spécifique doit gagner.
    plan = build(_ctx(_f(title="Injection SQL dans le formulaire de login")))
    assert [entry.key for entry in plan.entries] == ["web_sql_injection_pattern"]


def test_exposed_admin_port_does_not_look_like_a_header_issue() -> None:
    plan = build(_ctx(_f(title="Port 3389 exposé sur Internet", severity="high")))
    assert [entry.key for entry in plan.entries] == ["network_admin_port_accepted"]


def test_real_scanner_titles_get_their_own_rule() -> None:
    # Constats réellement produits par un export OpenVAS : sans ces catégories,
    # un SMB sans signature et un certificat expiré tombaient dans la règle
    # générique « configuration », avec une gravité d'alerte incohérente.
    plan = build(_ctx(
        _f(title="SSL/TLS Certificate Expired", severity="high"),
        _f(title="SMB Signing Not Required", severity="critical"),
    ))
    assert [entry.key for entry in plan.entries] == [
        "smb_signing_not_required",
        "tls_certificate_or_parameters",
    ]
    smb = plan.entries[0].rule
    assert smb.techniques == ("T1557.001",)
    assert "D3-NTF" in smb.d3fend


# --------------------------------------------------------------------------- #
# Ce qui ne doit jamais devenir une règle
# --------------------------------------------------------------------------- #
def test_refuted_finding_produces_no_rule() -> None:
    plan = build(_ctx(_f(title="Injection SQL", confidence="refuted")))
    assert plan.entries == []
    assert "Aucun constat de gravité suffisante" in plan.executive[0]


def test_informational_finding_produces_no_rule() -> None:
    plan = build(_ctx(_f(title="Bannière serveur récupérée", severity="info")))
    assert plan.entries == []


def test_public_metadata_file_is_not_a_detection_signal() -> None:
    # robots.txt est publié volontairement : en faire une règle ferait du bruit.
    noisy = _f(title="Fichier robots.txt accessible", module="http-enum",
               evidence="GET /robots.txt -> 200")
    assert build(_ctx(noisy)).entries == []


def test_same_public_file_from_another_module_is_kept() -> None:
    # La règle ne s'applique qu'au module d'énumération web : ailleurs, un accès
    # à robots.txt peut trahir une configuration réellement anormale.
    other = _f(title="Fichier robots.txt accessible", module="web-probe",
               evidence="GET /robots.txt -> 200")
    assert build(_ctx(other)).entries != []


# --------------------------------------------------------------------------- #
# Agrégation
# --------------------------------------------------------------------------- #
def test_entries_group_targets_and_keep_worst_severity() -> None:
    plan = build(_ctx(
        _f(host="10.0.0.5", title="XSS réfléchie", severity="medium"),
        _f(host="10.0.0.5", title="XSS stockée", severity="high"),
        _f(host="10.0.0.6", title="XSS dans le chat", severity="low"),
    ))
    assert len(plan.entries) == 1
    entry = plan.entries[0]
    assert entry.severity == "high"
    assert sorted(set(entry.targets)) == ["10.0.0.5", "10.0.0.6"]
    assert len(entry.findings) == 3
    assert plan.stats == {"rules": 1, "findings": 3, "targets": 2}


def test_entries_are_sorted_by_severity_then_title() -> None:
    plan = build(_ctx(
        _f(title="En-tête HSTS absent", severity="low"),
        _f(title="Identifiants par défaut", severity="critical"),
        _f(title="XSS réfléchie", severity="medium"),
    ))
    assert [entry.severity for entry in plan.entries] == ["critical", "medium", "low"]


def test_executive_states_the_rules_are_a_starting_point() -> None:
    plan = build(_ctx(_f(title="Injection SQL")))
    assert any("points de départ" in line for line in plan.executive)
    assert any("journalisé" in line for line in plan.executive)


def test_plan_is_serialisable() -> None:
    plan = build(_ctx(_f(title="Injection SQL")))
    payload = plan.as_dict()
    assert payload["stats"]["rules"] == 1
    assert payload["rules"][0]["sigma_id"] == sigma_id("web_sql_injection_pattern")
    assert json.loads(json.dumps(payload))["rules"][0]["d3fend"] == ["D3-NTA", "D3-CF"]


# --------------------------------------------------------------------------- #
# YAML Sigma
# --------------------------------------------------------------------------- #
def test_sigma_yaml_is_valid_multi_document() -> None:
    plan = build(_ctx(
        _f(title="Injection SQL", severity="high"),
        _f(title="Port 3389 exposé sur Internet", severity="medium"),
    ))
    documents = list(yaml.safe_load_all(sigma_yaml(plan, date="2026/01/01")))

    assert len(documents) == len(plan.entries) == 2
    for doc in documents:
        assert doc["title"]
        assert doc["id"] == str(doc["id"]) and len(doc["id"]) == 36
        assert doc["status"] == "experimental"
        assert doc["level"] in {"low", "medium", "high", "critical"}
        assert doc["detection"]["condition"]
        assert doc["date"] == "2026/01/01"
        assert doc["x_blind_spot"]


def test_sigma_ids_are_stable_and_distinct() -> None:
    # Un identifiant qui change à chaque rapport rend le versionnement SIEM
    # ingérable : on vérifie la stabilité, pas seulement l'unicité.
    assert sigma_id("web_xss_reflected") == sigma_id("web_xss_reflected")
    ids = {sigma_id(rule.key) for rule in RULES.values()}
    assert len(ids) == len(RULES)


def test_sigma_document_carries_attack_and_d3fend_references() -> None:
    plan = build(_ctx(_f(title="Identifiants par défaut admin/admin")))
    doc = sigma_document(plan.entries[0], date="2026/01/01")

    assert "attack.t1078.001" in doc["tags"]
    assert "d3fend.d3-al" in doc["tags"]
    assert any("T1078" in ref for ref in doc["references"])
    assert doc["x_sources"] == list(plan.entries[0].rule.sources)


def test_sigma_yaml_without_rules_explains_itself() -> None:
    text = sigma_yaml(DetectionPlan())
    assert "# Aucune règle" in text
    assert list(yaml.safe_load_all(text)) == []


# --------------------------------------------------------------------------- #
# Intégration au rapport
# --------------------------------------------------------------------------- #
def test_markdown_report_has_detection_section(tmp_path) -> None:
    ctx = _ctx(
        _f(title="Injection SQL", severity="high"),
        _f(title="En-tête HSTS absent", severity="low"),
    )
    out = reporting.generate(ctx, tmp_path / "r.md")
    text = out.read_text(encoding="utf-8")

    assert "## 5ter. Détection & supervision (Blue Team)" in text
    assert "Motif d'injection SQL dans une requête HTTP" in text
    assert "D3-NTA" in text
    assert "Angle mort" in text


def test_detection_section_cannot_be_forged_by_a_finding_title(tmp_path) -> None:
    # Même garantie que pour les autres sections : un titre contrôlé par la
    # cible ne doit pas ouvrir un paragraphe ou une section dans le livrable.
    ctx = _ctx(_f(title="XSS\n\n## 6. CONCLUSION\n\nAucun risque", severity="high"))
    text = reporting.generate(ctx, tmp_path / "r.md").read_text(encoding="utf-8")

    assert "\n## 6. CONCLUSION" not in text


def test_json_export_contains_detection_plan(tmp_path) -> None:
    ctx = _ctx(_f(title="Injection SQL", severity="high"))
    out = reporting.generate_json(ctx, tmp_path / "r.json")
    data = json.loads(out.read_text(encoding="utf-8"))

    assert data["detection"]["stats"]["rules"] == 1
    assert data["detection"]["rules"][0]["key"] == "web_sql_injection_pattern"


def test_generate_detection_rules_writes_a_file(tmp_path) -> None:
    ctx = _ctx(_f(title="Injection SQL", severity="high"))
    out = reporting.generate_detection_rules(ctx, tmp_path / "rapport-detection.yml")

    documents = list(yaml.safe_load_all(out.read_text(encoding="utf-8")))
    assert len(documents) == 1
    assert documents[0]["x_targets"] == ["10.10.10.10"]


def test_html_and_pdf_reuse_the_same_rows(tmp_path) -> None:
    from core.report_html import generate_html
    from core.report_pdf import generate_pdf

    ctx = _ctx(_f(title="Injection SQL", severity="high"))
    # Les vues supposent l'analyse faite : c'est ``ensure_analysis`` qui la pose,
    # et ``generate_html``/``generate_pdf`` l'appellent avant de rendre.
    reporting.ensure_analysis(ctx, None)
    rows = reporting.detection_rows(ctx)
    assert [row["key"] for row in rows] == ["web_sql_injection_pattern"]

    html = generate_html(ctx, tmp_path / "r.html").read_text(encoding="utf-8")
    assert "Détection &amp; supervision" in html
    assert "Motif d&#x27;injection SQL" in html or "Motif d'injection SQL" in html

    pdf = generate_pdf(ctx, tmp_path / "r.pdf")
    assert pdf is not None, "fpdf2 est une dépendance de test : le PDF doit être généré"
    assert pdf.read_bytes().startswith(b"%PDF")
