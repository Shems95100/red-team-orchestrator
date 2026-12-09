"""Analyse hors-ligne d'artefacts : bornage, empreinte et identification de format.

Ces helpers sont utilisés par la triage forensique et reverse pour lire un
fichier fourni par l'utilisateur. Le point sensible est le plafond de taille :
un artefact trop gros doit être refusé avant d'être chargé entièrement en
mémoire, pas après.
"""

import hashlib

import pytest

from modules import artifact_analysis
from modules.artifact_analysis import (
    identify_format,
    printable_strings,
    read_artifact,
    sha256,
)


def test_read_artifact_returns_the_raw_bytes(tmp_path) -> None:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"\x00abc\xff")

    assert read_artifact(path) == b"\x00abc\xff"


def test_read_artifact_refuses_oversized_files_before_use(tmp_path, monkeypatch) -> None:
    # On abaisse le plafond plutôt que d'écrire 16 MiB sur disque.
    monkeypatch.setattr(artifact_analysis, "MAX_ARTIFACT_BYTES", 4)
    path = tmp_path / "too-big.bin"
    path.write_bytes(b"12345")

    with pytest.raises(ValueError, match=r"artefact supérieur à \d+ MiB"):
        read_artifact(path)


def test_read_artifact_accepts_a_file_exactly_at_the_limit(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(artifact_analysis, "MAX_ARTIFACT_BYTES", 4)
    path = tmp_path / "exact.bin"
    path.write_bytes(b"1234")

    assert read_artifact(path) == b"1234"


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (b"", hashlib.sha256(b"").hexdigest()),
        (b"abc", hashlib.sha256(b"abc").hexdigest()),
    ],
)
def test_sha256_matches_the_reference_digest(payload: bytes, expected: str) -> None:
    assert sha256(payload) == expected
    assert len(sha256(payload)) == 64


def test_printable_strings_extracts_only_runs_of_four_plus_chars() -> None:
    data = b"\x00\x01\x02hello\x00\xff\xfeworld!\x00abc\x00"

    assert printable_strings(data) == ["hello", "world!"]


def test_printable_strings_honours_the_limit() -> None:
    data = b"\x00".join(b"str%02d" % index for index in range(20))

    assert len(printable_strings(data, limit=5)) == 5


def test_printable_strings_ignores_non_ascii_bytes_instead_of_crashing() -> None:
    # 0xe9 n'est pas de l'ASCII imprimable : il coupe la chaîne, sans lever.
    assert printable_strings(b"caf\xe9XXXX") == ["XXXX"]


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (b"\x7fELF\x02\x01\x01", "ELF executable/object"),
        (b"MZ\x90\x00", "PE/DOS executable candidate"),
        (b"\xd4\xc3\xb2\xa1\x02\x00", "PCAP capture"),
        (b"\xa1\xb2\xc3\xd4\x02\x00", "PCAP capture"),
        (b"\x4d\x3c\xb2\xa1\x02\x00", "PCAP capture"),
        (b"\xa1\xb2\x3c\x4d\x02\x00", "PCAP capture"),
        (b"\x0a\x0d\x0d\x0a\x1c\x00", "PCAPNG capture"),
        (b"PK\x03\x04\x14\x00", "ZIP archive"),
        (b"\x89PNG\r\n\x1a\n\x00\x00", "PNG image"),
        (b"\xff\xd8\xff\xe0\x00\x10", "JPEG image"),
        (b"%PDF-1.7\n", "PDF document"),
        (b"SQLite format 3\x00\x10\x00", "SQLite database"),
        (b"\x1f\x8b\x08\x00", "GZIP stream"),
        (b"\xfe\xed\xfa\xce\x07\x00", "Mach-O executable"),
        (b"\xce\xfa\xed\xfe\x07\x00", "Mach-O executable"),
        (b"\xfe\xed\xfa\xcf\x07\x00", "Mach-O executable"),
        (b"\xcf\xfa\xed\xfe\x07\x00", "Mach-O executable"),
        (b"plain text", "unknown/raw data"),
        (b"", "unknown/raw data"),
    ],
)
def test_identify_format_covers_every_signature(payload: bytes, expected: str) -> None:
    assert identify_format(payload) == expected
