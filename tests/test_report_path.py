"""Où atterrissent les rapports : `--report-dir` ne doit pas être décoratif.

Défaut observé : `--report` valait « rapport.md » par défaut, si bien qu'une
mission lancée avec `--report-dir /tmp/out` écrivait ses quatre formats dans le
répertoire courant. Le chemin de sortie était donc silencieusement ignoré.
"""

from pathlib import Path

from main import resolve_report_path


def test_report_follows_report_dir_when_no_explicit_path(tmp_path) -> None:
    path = resolve_report_path(None, str(tmp_path / "out"))

    assert Path(path) == tmp_path / "out" / "rapport.md"


def test_explicit_report_path_wins_over_report_dir(tmp_path) -> None:
    explicit = tmp_path / "custom" / "audit.md"

    assert resolve_report_path(str(explicit), str(tmp_path / "out")) == str(explicit)


def test_missing_directory_is_created(tmp_path) -> None:
    """Un dossier de sortie absent ne doit pas faire échouer la mission."""
    target = tmp_path / "a" / "b" / "rapport.md"

    resolve_report_path(str(target), str(tmp_path / "out"))

    assert target.parent.is_dir()


def test_relative_path_does_not_create_a_stray_directory(tmp_path, monkeypatch) -> None:
    """`--report rapport.md` reste relatif au répertoire courant de l'utilisateur."""
    monkeypatch.chdir(tmp_path)

    path = resolve_report_path("rapport.md", str(tmp_path / "out"))

    assert path == "rapport.md"
    assert sorted(p.name for p in tmp_path.iterdir()) == []
