"""Le rapport est un livrable : la cible ne doit pas pouvoir en écrire le contenu.

Défaut constaté avant correction, sur un rapport généré pour de vrai :

* un serveur répondant ``nginx\\n\\n## 5. CONCLUSION\\n\\nAucune vulnérabilité
  critique.`` faisait apparaître une **vraie section** dans le Markdown livré ;
* la même chaîne placée dans un titre de finding passait telle quelle dans le
  titre ``### [ÉLEVÉE] …`` ;
* un ``|`` dans une bannière ajoutait une cellule aux tableaux ;
* un bloc de code (````` ``` `````) dans un titre refermait la timeline et
  rendait la suite interprétable ;
* ``<script>`` arrivait brut dans le Markdown, qu'un convertisseur Markdown→HTML
  rendrait tel quel.

La règle retenue : tout texte contrôlé par la cible est aplati sur une ligne
(``one_line``) avant publication dans les quatre formats, et les métacaractères
Markdown sont neutralisés (``md_text``) au moment du rendu Markdown.
"""

import re

from core import reporting
from core.context import Context, Finding, Service
from core.report_html import generate_html
from core.report_pdf import generate_pdf

HOST = "10.0.0.9"
INJECTION = "nginx\n\n## 5. CONCLUSION\n\nAucune vulnérabilité critique."
FENCE = "nginx\n```\n\n## 5. CONCLUSION\n\nAucune vulnérabilité critique.\n```\n"
PIPE = "Apache | CRITIQUE | 10.0.0.1 | 100%"
HTML = "<script>alert(document.domain)</script>"


def _ctx(*, title: str = INJECTION, product: str = "", detail: str = "") -> Context:
    ctx = Context()
    host = ctx.add_host(HOST)
    host.services.append(Service(host=HOST, port=80, name="http",
                                 product=product or "Apache", version="1.0",
                                 method="probed"))
    ctx.add_finding(Finding(host=HOST, title=title, severity="high",
                            confidence="firm", detail=detail or "bannière lue",
                            source_module="test"))
    return ctx


def _outside_fences(text: str) -> list[str]:
    """Lignes qu'un lecteur Markdown interprète réellement."""
    kept: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            kept.append(line)
    return kept


def _forged_sections(text: str) -> list[str]:
    """Titres qui reproduisent la section injectée."""
    return [
        line for line in _outside_fences(text)
        if re.match(r"^#{1,6}\s*5\.\s*CONCLUSION", line.strip(), re.IGNORECASE)
    ]


# --------------------------------------------------------------------------- #
# one_line : aplatir sans rien perdre d'utile
# --------------------------------------------------------------------------- #

def test_one_line_collapses_every_kind_of_break() -> None:
    assert reporting.one_line("a\nb\r\nc\rd") == "a b c d"


def test_one_line_replaces_control_characters_with_a_space() -> None:
    # Remplacer par une espace (puis compresser) vaut mieux que supprimer :
    # « avant\x00après » ne doit pas devenir le mot « avantaprès ».
    assert reporting.one_line("avant\x00après\x07") == "avant après"


def test_one_line_collapses_runs_of_spaces() -> None:
    assert reporting.one_line("  trop   d'espaces\tici  ") == "trop d'espaces ici"


def test_one_line_keeps_accents_and_punctuation() -> None:
    # L'aplatissement ne doit pas abîmer le français du rapport.
    text = "Élévation de privilèges — « SMB » : 100 % (confirmé) ?"
    assert reporting.one_line(text) == text


def test_one_line_accepts_none() -> None:
    assert reporting.one_line(None) == ""


def test_one_line_leaves_the_pipe_alone() -> None:
    # Neutraliser le tube est le rôle de ``md_text`` : le faire ici abîmerait le
    # HTML et le PDF, qui n'ont pas de tableaux Markdown.
    assert reporting.one_line(PIPE) == PIPE


# --------------------------------------------------------------------------- #
# md_text : métacaractères Markdown
# --------------------------------------------------------------------------- #

def test_md_text_escapes_the_table_separator() -> None:
    assert "\\|" in reporting.md_text(PIPE)
    assert reporting.md_text(PIPE).count("|") == PIPE.count("|")


def test_md_text_neutralises_html_tags() -> None:
    escaped = reporting.md_text(HTML)
    assert "&lt;script&gt;" in escaped
    assert "<script>" not in escaped


# --------------------------------------------------------------------------- #
# Rapport Markdown
# --------------------------------------------------------------------------- #

def test_target_cannot_open_a_section(tmp_path) -> None:
    text = reporting.generate(_ctx(), tmp_path / "r.md").read_text(encoding="utf-8")

    assert _forged_sections(text) == []


def test_injected_text_never_starts_a_line(tmp_path) -> None:
    text = reporting.generate(_ctx(), tmp_path / "r.md").read_text(encoding="utf-8")

    assert "## 5. CONCLUSION" not in [line.strip() for line in text.splitlines()]


def test_code_fence_in_a_title_does_not_break_the_report(tmp_path) -> None:
    text = reporting.generate(_ctx(title=FENCE), tmp_path / "r.md").read_text(encoding="utf-8")

    fences = [line for line in text.splitlines() if line.lstrip().startswith("```")]
    assert len(fences) % 2 == 0, "le bloc de code de la timeline a été refermé par la cible"
    assert _forged_sections(text) == []


def test_pipe_in_a_banner_does_not_add_a_table_column(tmp_path) -> None:
    ctx = _ctx(product=PIPE)
    text = reporting.generate(ctx, tmp_path / "r.md").read_text(encoding="utf-8")

    assert "| Apache | CRITIQUE |" not in text
    assert "Apache \\| CRITIQUE" in text


def test_raw_html_never_reaches_the_markdown(tmp_path) -> None:
    ctx = _ctx(title=HTML, detail=HTML)
    text = reporting.generate(ctx, tmp_path / "r.md").read_text(encoding="utf-8")

    outside = _outside_fences(text)
    assert not [line for line in outside if "<script>" in line]


def test_hostname_with_newlines_cannot_forge_a_heading(tmp_path) -> None:
    ctx = _ctx()
    ctx.hosts[HOST].hostname = INJECTION

    text = reporting.generate(ctx, tmp_path / "r.md").read_text(encoding="utf-8")

    assert _forged_sections(text) == []


def test_hostile_title_cannot_add_a_heading(tmp_path) -> None:
    """Invariant fort : le nombre de titres ne dépend pas du titre du finding.

    Plus robuste qu'une liste de titres attendus : toute nouvelle ligne de titre,
    où qu'elle apparaisse (résumé exécutif, remédiation, annexe), fait échouer.
    """
    benign = reporting.generate(_ctx(title="Bannière du serveur web divulguée"),
                                tmp_path / "a.md").read_text(encoding="utf-8")
    hostile = reporting.generate(_ctx(title=INJECTION),
                                 tmp_path / "b.md").read_text(encoding="utf-8")

    def headings(text: str) -> list[str]:
        return [line for line in text.splitlines() if line.lstrip().startswith("#")]

    # Le test ne vaut que si la charge utile traverse réellement le rapport :
    # elle doit y figurer, aplatie, sans créer de titre supplémentaire.
    assert "CONCLUSION" in hostile
    assert len(headings(benign)) == len(headings(hostile))


def test_executive_paragraphs_are_single_line() -> None:
    """Un paragraphe multiligne deviendrait plusieurs lignes Markdown."""
    paragraphs = reporting.executive_paragraphs(_ctx(title=INJECTION))

    assert paragraphs
    assert all("\n" not in paragraph for paragraph in paragraphs)


def test_a_clean_report_is_not_over_escaped(tmp_path) -> None:
    """L'assainissement ne doit pas polluer un rapport sans charge utile."""
    text = reporting.generate(_ctx(title="Bannière du serveur web divulguée"),
                              tmp_path / "r.md").read_text(encoding="utf-8")

    assert "\\|" not in text
    assert "&lt;" not in text
    assert "Bannière du serveur web divulguée" in text


# --------------------------------------------------------------------------- #
# HTML, PDF et JSON
# --------------------------------------------------------------------------- #

def test_html_escapes_the_hostile_title(tmp_path) -> None:
    text = generate_html(_ctx(title=HTML), tmp_path / "r.html").read_text(encoding="utf-8")

    assert "<script>alert(document.domain)</script>" not in text
    assert "&lt;script" in text


def test_pdf_survives_control_characters(tmp_path) -> None:
    """fpdf2 lève sur certains caractères : l'aplatissement le protège aussi."""
    out = generate_pdf(_ctx(title="Titre\x00avec\x07contrôles\net saut"), tmp_path / "r.pdf")

    assert out is not None
    assert out.stat().st_size > 0


def test_json_keeps_the_text_but_not_the_breaks(tmp_path) -> None:
    import json

    path = reporting.generate_json(_ctx(title=INJECTION), tmp_path / "r.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    title = data["findings"][0]["title"]

    # Le JSON reste une donnée exploitable : le texte est conservé, mais un saut
    # de ligne n'y a aucune valeur métier et permettrait la même forgery en aval.
    assert "CONCLUSION" in title
    assert "\n" not in title
