"""Tests du masquage des secrets et du calcul CVSS 3.1.

Ces deux briques portent la crédibilité du rapport : un score doit être
recalculable, un identifiant ne doit jamais sortir en clair.
"""

from __future__ import annotations

import pytest

from core.cvss import (
    Cvss,
    CvssError,
    base_score,
    describe_vector,
    parse_vector,
    severity_from_score,
)
from core.redact import MASK, mask_secret, redact_finding_fields, redact_text


class TestRedact:
    def test_mask_secret_keeps_short_prefix(self):
        assert mask_secret("admin") == "ad***"
        assert mask_secret("") == ""

    def test_mask_secret_hides_short_values_entirely(self):
        assert mask_secret("ab") == MASK

    def test_credential_pair_is_masked(self):
        out = redact_text("admin:admin -> 200")
        assert "admin:admin" not in out
        assert out.startswith("ad***:ad***")
        assert "200" in out

    def test_url_credentials_are_masked(self):
        out = redact_text("http://bob:s3cr3t@lab.local/login")
        assert "s3cr3t" not in out
        assert "***@" in out
        assert "lab.local" in out

    def test_authorization_header_is_masked(self):
        out = redact_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9abc")
        assert "eyJhbGci" not in out
        assert "Bearer ***" in out

    def test_key_value_secret_is_masked(self):
        out = redact_text("POST /login password=hunter2&user=bob")
        assert "hunter2" not in out
        assert "password=***" in out
        assert "user=bob" in out

    def test_host_port_and_ip_are_not_mistaken_for_credentials(self):
        for text in ("http://lab.local:8080/admin", "10.0.0.5:22 open", "192.168.1.10:443"):
            assert redact_text(text) == text

    def test_docker_image_tag_is_not_masked(self):
        """Régression : ``dperson/samba:latest`` devenait ``dperson/sa***:la***``.

        Constaté dans un rapport réel : la preuve citant l'image du client SMB
        était corrompue par un masquage trop zélé, alors qu'un tag d'image n'est
        pas un secret.
        """
        for text in (
            "smbclient (conteneur dperson/samba:latest) -L //127.0.0.1",
            "image mysql:8.0 inspectée",
            "python:3.13",
            "samba:stable",
        ):
            assert redact_text(text) == text, redact_text(text)

    def test_credentials_are_still_masked_next_to_an_image(self):
        """Le filtre d'image ne doit pas relâcher le masquage des vrais secrets."""
        out = redact_text("dperson/samba:latest puis admin:admin")
        assert "dperson/samba:latest" in out
        assert "ad***:ad***" in out
        assert "admin:admin" not in out

    def test_empty_text_is_returned_unchanged(self):
        assert redact_text("") == ""

    def test_finding_fields_are_all_masked(self):
        title, detail, remediation = redact_finding_fields(
            "Identifiants par défaut admin:admin",
            "Connexion réussie avec root:toor",
            "Changer le mot de passe; password=root",
        )
        assert "admin:admin" not in title
        assert "root:toor" not in detail
        assert "password=root" not in remediation


class TestCvss:
    def test_known_critical_vector(self):
        assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8

    def test_known_medium_vector(self):
        assert base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N") == 3.7

    def test_scope_changed_increases_score(self):
        unchanged = base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N")
        changed = base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N")
        assert changed > unchanged

    def test_zero_impact_scores_zero(self):
        assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0

    def test_vector_must_be_v3(self):
        with pytest.raises(CvssError):
            parse_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_missing_metric_is_rejected(self):
        with pytest.raises(CvssError):
            parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")

    def test_unknown_metric_is_rejected(self):
        with pytest.raises(CvssError):
            parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/X:Y")

    def test_invalid_value_is_rejected(self):
        with pytest.raises(CvssError):
            parse_vector("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_severity_bands(self):
        assert severity_from_score(9.8) == "critical"
        assert severity_from_score(7.0) == "high"
        assert severity_from_score(4.0) == "medium"
        assert severity_from_score(0.1) == "low"
        assert severity_from_score(0.0) == "info"

    def test_cvss_object_exposes_score_and_severity(self):
        cvss = Cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        assert cvss.score == 9.8
        assert cvss.severity == "critical"
        assert "9.8" in str(cvss)

    def test_describe_vector_is_human_readable(self):
        text = describe_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        assert "réseau" in text
        assert "confidentialité élevée" in text

    def test_describe_invalid_vector_returns_input(self):
        assert describe_vector("n'importe quoi") == "n'importe quoi"
