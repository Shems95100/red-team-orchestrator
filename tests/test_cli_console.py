"""L'aide du CLI doit rester affichable sur une console Windows non UTF-8.

Constat : `python main.py --help` levait `UnicodeEncodeError` dès que la console
utilisait cp1252 (cas par défaut sous Windows), à cause de la flèche « → » dans
les textes d'aide. `_hardening_console()` conserve l'encodage du terminal et
remplace seulement les caractères non représentables.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_hardening_console_tolere_unicode_non_representable() -> None:
    """Un flux cp1252 ne doit plus lever d'exception sur un caractère absent."""
    from main import _hardening_console

    flux = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    original_stdout, original_stderr = sys.stdout, sys.stderr
    try:
        sys.stdout, sys.stderr = flux, flux
        _hardening_console()
        flux.write("découverte → hôte")  # « → » n'existe pas en cp1252
        flux.flush()
    finally:
        sys.stdout, sys.stderr = original_stdout, original_stderr

    assert b"h" in flux.buffer.getvalue()


def test_hardening_console_supporte_utf8() -> None:
    """Le cas nominal (console UTF-8) ne doit pas être modifié."""
    from main import _hardening_console

    flux = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
    original_stdout, original_stderr = sys.stdout, sys.stderr
    try:
        sys.stdout, sys.stderr = flux, flux
        _hardening_console()
        flux.write("découverte → hôte")
        flux.flush()
    finally:
        sys.stdout, sys.stderr = original_stdout, original_stderr

    assert "→".encode() in flux.buffer.getvalue()


def test_help_ne_plante_pas_en_console_cp1252() -> None:
    """Vérification de bout en bout : `--help` sort en code 0 sous cp1252."""
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    resultat = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--help"],
        capture_output=True,
        cwd=str(ROOT),
        env=env,
        timeout=90,
        check=False,
    )
    assert resultat.returncode == 0, resultat.stderr.decode(errors="replace")[-800:]
    assert b"--import-nessus" in resultat.stdout


@pytest.mark.parametrize("caractere", ["→", "—", "é"])
def test_les_caracteres_signales_existent_dans_l_aide(caractere: str) -> None:
    """Garde-fou : si l'aide perd son contenu accentué, la régression se voit ici."""
    texte = (ROOT / "main.py").read_text(encoding="utf-8")
    assert caractere in texte
