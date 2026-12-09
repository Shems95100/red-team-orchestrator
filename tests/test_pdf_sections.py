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

from core.context import Context, Finding, Service  # noqa: E402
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
