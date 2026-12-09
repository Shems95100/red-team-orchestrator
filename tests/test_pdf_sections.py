"""Le PDF est un livrable client : il ne doit pas perdre de sections.

Constat d'origine : le Markdown contenait ``1. Synthèse``, ``3bis. Couverture
MITRE ATT&CK``, ``3quater. Comment le bot a décidé``, ``4. Déroulé de la
mission`` et ``6. Empreinte & furtivité`` ; le PDF n'en rendait aucune. Le
document remis au client était donc plus pauvre que le rapport interne, sans
que rien ne le signale.

Ces tests lisent le PDF produit (via ``pypdf``) : ils vérifient le rendu réel,
pas la présence d'une chaîne dans le code source.
"""

from __future__ import annotations

import unicodedata

import pytest

pytest.importorskip("fpdf", reason="fpdf2 requis pour générer le PDF")
pypdf = pytest.importorskip("pypdf", reason="pypdf requis pour lire le PDF")

from core import reporting  # noqa: E402
from core.context import Context, Finding, Service  # noqa: E402
from core.reasoning import Evidence, reason  # noqa: E402
from core.report_pdf import TIMELINE_PDF_LIMIT, generate_pdf  # noqa: E402

HOST = "10.0.0.9"


def _ctx(timeline_len: int = 0) -> Context:
    """Contexte minimal mais complet : service joignable + finding scanner."""
    ctx = Context()
    ctx.add_host(HOST).services.append(
        Service(host=HOST, port=443, name="https", product="nginx",
                version="1.18.0", method="probed")
    )
    ctx.add_finding(Finding(host=HOST, title="CVE-2021-41773", severity="critical",
                            confidence="scanner", attack_refs=["T1190"]))
    for index in range(timeline_len):
        ctx.log("recon", f"etape {index}")
    return ctx


def _pdf_text(path) -> str:
    """Texte brut du PDF, sans accents (les polices core sont en latin-1)."""
    reader = pypdf.PdfReader(str(path))
    raw = "\n".join(page.extract_text() or "" for page in reader.pages)
    decomposed = unicodedata.normalize("NFKD", raw)
    without_accents = "".join(
        char for char in decomposed if not unicodedata.combining(char)
    )
    # fpdf2 coupe les lignes selon la largeur des cellules : on remet des espaces
    # simples pour que les assertions portent sur le texte, pas sur la mise en page.
    return " ".join(without_accents.split())


def test_pdf_contains_the_five_markdown_sections(tmp_path) -> None:
    out = generate_pdf(_ctx(timeline_len=3), tmp_path / "r.pdf")
    assert out is not None, "fpdf2 est installé, le PDF doit être produit"

    text = _pdf_text(out)

    for title in (
        "1. Synthese",
        "Couverture MITRE ATT&CK",
        "Comment le bot a decide",
        "Deroulement de la mission",
        "Empreinte & furtivite (OPSEC)",
    ):
        assert title in text, f"section absente du PDF : {title}"


def test_pdf_timeline_is_bounded_and_says_so(tmp_path) -> None:
    steps = TIMELINE_PDF_LIMIT + 5
    ctx = _ctx(timeline_len=steps)
    # Le finding et l'hôte ajoutent leurs propres entrées : on mesure le total réel
    # plutôt que de le supposer, sinon le test vérifierait un chiffre inventé.
    total = len(ctx.timeline)
    assert total > TIMELINE_PDF_LIMIT

    out = generate_pdf(ctx, tmp_path / "r.pdf")
    assert out is not None

    text = _pdf_text(out)

    assert f"{total} entrees au total" in text
    assert f"les {TIMELINE_PDF_LIMIT} dernieres" in text
    # La dernière entrée est rendue, la première est hors du PDF (le Markdown la garde).
    assert f"etape {steps - 1}" in text
    assert "etape 0" not in text


def test_pdf_renders_the_steps_of_each_attack_path(tmp_path) -> None:
    """Le Markdown et le HTML détaillent les étapes ; le PDF les omettait."""
    ctx = _ctx()
    out = generate_pdf(ctx, tmp_path / "r.pdf")
    assert out is not None

    rows = reporting.path_rows(ctx)
    assert rows, "le scénario de test doit produire au moins un chemin"
    assert rows[0]["steps"]

    text = _pdf_text(out)

    # Étapes numérotées « <chemin>.<étape> » : sans elles, le PDF affirmait une
    # chaîne d'attaque sans montrer sur quoi elle repose.
    assert "1.1" in text
    first_step = rows[0]["steps"][0]["description"]
    # ``_pdf_text`` retire les accents : on compare une forme normalisée.
    normalised = "".join(
        char for char in unicodedata.normalize("NFKD", first_step)
        if not unicodedata.combining(char)
    )
    assert normalised[:20] in text


def test_pdf_shows_a_mixed_status_for_merged_ports(tmp_path) -> None:
    """Une ligne fusionnée doit dire qu'un seul des deux ports est confirmé."""
    ctx = _ctx()
    ctx.hosts[HOST].services.append(
        Service(host=HOST, port=8443, name="https", product="nginx",
                version="1.18.0", method="probed")
    )
    # ``ensure_analysis`` est idempotent : un raisonnement déjà présent est
    # conservé, donc les statuts posés ici arrivent bien jusqu'au rendu.
    ctx.reasoning = reason(ctx)
    grouped: dict[str, list] = {}
    for hyp in ctx.reasoning.hypotheses:
        grouped.setdefault(hyp.title, []).append(hyp)
    title, group = next((t, g) for t, g in grouped.items() if len(g) > 1)
    assert title
    # ``status`` est dérivé de la probabilité : on ajoute de vraies preuves à un
    # port et on retire celles de l'autre, au lieu de fixer un état fictif.
    group[1].evidence.clear()
    for _ in range(2):
        group[0].evidence.append(Evidence(description="preuve de test", strength=1.0))
    assert group[0].status == "confirmed"
    assert group[1].status != "confirmed"

    out = generate_pdf(ctx, tmp_path / "r.pdf")
    assert out is not None

    assert "(1/2 confirmes)" in _pdf_text(out)


def test_pdf_states_service_provenance_in_the_summary(tmp_path) -> None:
    """Un service « sondé » ne doit pas être présenté comme un import scanner."""
    ctx = _ctx()
    # `scanner` est la valeur posée par `modules/scanner_import.py` : c'est la
    # provenance réelle d'un port importé, pas une invention du test.
    import_gvm = Service(host=HOST, port=8443, name="https", product="", version="",
                         method="scanner")
    ctx.hosts[HOST].services.append(import_gvm)

    out = generate_pdf(ctx, tmp_path / "r.pdf")
    assert out is not None

    text = _pdf_text(out)

    assert "Services recenses : 2" in text
    assert "1 issu(s) d'un import scanner" in text
    assert "1 confirme(s) par une reponse du service" in text
