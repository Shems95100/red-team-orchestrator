"""Provenance des services : un port importé ne doit pas se lire comme un port vu.

Un service découvert par un fichier scanner n'a **pas** été recontacté par la
mission, un service `method="table"` n'est qu'une déduction du numéro de port.
Ces tests vérifient que les quatre formats de rapport le disent, et que le
résumé exécutif ne qualifie plus de « joignables » des ports que nul n'a sondés.
"""

import json
from html import escape

from core import reporting
from core.context import Context, Service
from core.report_html import generate_html


def _ctx_mixed_provenance() -> Context:
    """Un hôte, quatre services, quatre provenances différentes."""
    ctx = Context()
    host = ctx.add_host("127.0.0.1")
    host.services.extend([
        Service(host="127.0.0.1", port=80, name="http", product="Apache",
                version="2.4.49", method="probed"),
        Service(host="127.0.0.1", port=445, name="microsoft-ds", method="scanner"),
        Service(host="127.0.0.1", port=25, name="smtp", method="table"),
        # Cas dégradé : un module qui n'a pas renseigné la méthode.
        Service(host="127.0.0.1", port=9999, name="", method=""),
    ])
    return ctx


def test_executive_summary_no_longer_claims_unprobed_services_are_reachable() -> None:
    text = "\n".join(reporting.executive_paragraphs(_ctx_mixed_provenance()))

    assert "recense 4 service(s)" in text
    assert "1 confirmé(s) par une réponse directe" in text
    assert "1 issu(s) d'un import scanner, non recontacté(s)" in text
    assert "1 déduit(s) du seul numéro de port" in text
    # Le quatrième service n'a pas de méthode : il doit être annoncé, pas escamoté.
    assert "1 sans méthode d'identification consignée" in text
    # La formulation d'avant (« service(s) joignable(s) ») affirmait un fait faux.
    assert "joignable" not in text


def test_markdown_synthesis_splits_service_counts(tmp_path) -> None:
    out = reporting.generate(_ctx_mixed_provenance(), tmp_path / "r.md")
    text = out.read_text(encoding="utf-8")

    assert "- Services recensés : **4**" in text
    assert "dont **1** issu(s) d'un import scanner" in text
    assert "non revérifiée par cet outil" in text
    assert "dont **1** déduit(s) du seul numéro de port" in text
    assert "dont **1** confirmé(s) par une réponse du service" in text
    assert "dont **1** sans méthode d'identification consignée" in text


def test_provenance_categories_always_add_up_to_the_total() -> None:
    """Un décompte qui ne se réconcilie pas est le premier défaut qu'on remarque.

    Le rapport annonce « N services » puis détaille des catégories : leur somme
    doit valoir N, sinon le lecteur conclut à une erreur de calcul.
    """
    ctx = _ctx_mixed_provenance()
    probed, imported, inferred, unknown = reporting._service_provenance(ctx)

    assert (probed, imported, inferred, unknown) == (1, 1, 1, 1)
    assert probed + imported + inferred + unknown == len(ctx.all_services())


def test_markdown_surface_flags_imported_and_inferred_services(tmp_path) -> None:
    out = reporting.generate(_ctx_mixed_provenance(), tmp_path / "r.md")
    text = out.read_text(encoding="utf-8")

    # On vise la ligne de service elle-même : le port apparaît aussi dans le plan
    # de vérification (« 127.0.0.1 (80/tcp) »), qui n'a rien à voir avec la
    # provenance de la découverte.
    imported = [ln for ln in text.splitlines() if ln.startswith("- `445/tcp`")]
    assert imported and "*importé d'un scanner, présence non revérifiée*" in imported[0]

    inferred = [ln for ln in text.splitlines() if ln.startswith("- `25/tcp`")]
    assert inferred and "*identifié par le seul numéro de port*" in inferred[0]

    # Un service sondé est un fait : aucune réserve ne vient alourdir sa ligne.
    probed = [ln for ln in text.splitlines() if ln.startswith("- `80/tcp`")]
    assert probed == ["- `80/tcp` **http** Apache 2.4.49"]


def test_markdown_surface_has_no_empty_bold_name(tmp_path) -> None:
    """Un service sans nom produisait « `9999/tcp` **** » dans le rapport."""
    out = reporting.generate(_ctx_mixed_provenance(), tmp_path / "r.md")
    text = out.read_text(encoding="utf-8")

    assert "****" not in text
    assert "`9999/tcp`" in text


def test_json_exposes_raw_service_method(tmp_path) -> None:
    out = reporting.generate_json(_ctx_mixed_provenance(), tmp_path / "r.json")
    data = json.loads(out.read_text(encoding="utf-8"))
    methods = [svc["method"] for svc in data["hosts"][0]["services"]]

    assert methods == ["probed", "scanner", "table", ""]


def test_html_surface_column_distinguishes_the_three_cases(tmp_path) -> None:
    out = generate_html(_ctx_mixed_provenance(), tmp_path / "r.html")
    text = out.read_text(encoding="utf-8")

    assert "Provenance" in text
    # Les apostrophes sont échappées en HTML : on compare à la forme échappée.
    assert escape("importé d'un scanner, présence non revérifiée") in text
    assert "identifié par le seul numéro de port" in text
    assert "sondé (réponse réelle)" in text
    # Provenance non consignée par le module : on ne prétend pas qu'elle est sondée.
    assert "non précisée" in text


def test_html_and_markdown_agree_on_the_unknown_bucket(tmp_path) -> None:
    """Les formats partagent la même vue : aucun ne doit oublier la 4e catégorie."""
    md = reporting.generate(_ctx_mixed_provenance(), tmp_path / "r.md").read_text(
        encoding="utf-8"
    )
    html = generate_html(_ctx_mixed_provenance(), tmp_path / "r.html").read_text(
        encoding="utf-8"
    )

    assert "sans méthode d'identification consignée" in md
    assert escape("sans méthode d'identification consignée") in html


def test_probed_services_keep_a_clean_line(tmp_path) -> None:
    """Non-régression : un scan nmap classique ne doit pas se couvrir de mentions."""
    ctx = Context()
    host = ctx.add_host("10.10.10.10")
    host.services.append(Service(host="10.10.10.10", port=443, name="https",
                                 product="nginx", version="1.24.0", method="probed"))
    out = reporting.generate(ctx, tmp_path / "clean.md")
    text = out.read_text(encoding="utf-8")

    line = next(ln for ln in text.splitlines() if "443/tcp" in ln)
    assert line == "- `443/tcp` **https** nginx 1.24.0"
