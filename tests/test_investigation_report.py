"""Le rapport explique l'arrêt de l'investigation au lieu d'afficher du jargon.

Constat d'origine : le rapport affichait « Arrêt : no_progress » et « Tests
exécutés : 0 » sans explication. Un lecteur ne peut pas savoir si le bot a
abandonné, échoué, ou simplement manqué de cibles joignables — et un bilan
« 5 hypothèses, 0 test » se lit comme un échec non assumé.
"""

import json
from html import escape

from core import reporting
from core.context import Context, Finding
from core.report_html import generate_html

STOP_REASONS = [
    "sufficient_proof",
    "no_progress",
    "frontier_empty",
    "budget_exhausted",
    "time_exhausted",
    "authorization_insufficient",
    "scope_blocked",
]


def _ctx_with_investigation(tests_run: int = 0) -> Context:
    ctx = Context()
    ctx.add_host("10.10.10.5")
    ctx.add_finding(Finding(host="10.10.10.5", title="CVE-2021-41773", severity="critical",
                            confidence="scanner"))
    ctx.investigation = {
        "stop_reason": "no_progress",
        "summary": {"hypotheses_total": 1, "tests_run": tests_run,
                    "scanner_reported": 1 if tests_run == 0 else 0,
                    "confirmed": 1 if tests_run else 0},
    }
    return ctx


def test_every_stop_reason_has_an_explanatory_label() -> None:
    for code in STOP_REASONS:
        label = reporting.stop_reason_label(code)

        assert label != code, f"{code} n'est pas traduit"
        assert " " in label, f"{code} n'est pas expliqué"


def test_unknown_or_missing_stop_reason_stays_readable() -> None:
    assert reporting.stop_reason_label("weird_code") == "weird_code"
    assert reporting.stop_reason_label(None) == "non renseignée"


def test_consequence_is_stated_when_no_test_ran() -> None:
    text = reporting.investigation_consequence(_ctx_with_investigation().investigation)

    assert "Aucun test de confirmation n'a été exécuté" in text
    assert "signalé par scanner" in text


def test_no_consequence_when_tests_ran() -> None:
    assert reporting.investigation_consequence(
        _ctx_with_investigation(tests_run=2).investigation
    ) == ""


def test_markdown_translates_the_stop_reason(tmp_path) -> None:
    out = reporting.generate(_ctx_with_investigation(), tmp_path / "r.md")
    text = out.read_text(encoding="utf-8")

    assert "Arrêt : aucun test restant n'apporterait d'information" in text
    assert "no_progress" not in text
    assert "Aucun test de confirmation n'a été exécuté" in text


def test_html_translates_the_stop_reason(tmp_path) -> None:
    out = generate_html(_ctx_with_investigation(), tmp_path / "r.html")
    text = out.read_text(encoding="utf-8")

    # Le HTML échappe l'apostrophe en &#x27; : on compare la forme échappée.
    assert escape("aucun test restant n'apporterait d'information") in text
    assert "no_progress" not in text


def test_json_keeps_the_machine_readable_code(tmp_path) -> None:
    """Le JSON sert aux outils : il garde le code brut, pas la phrase française."""
    out = reporting.generate_json(_ctx_with_investigation(), tmp_path / "r.json")
    data = json.loads(out.read_text(encoding="utf-8"))

    assert data["investigation"]["stop_reason"] == "no_progress"
