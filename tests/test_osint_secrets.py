"""Tests de la détection de secrets exposés (module osint).

Défaut relevé en lab (DVWA) : l'ancienne expression cherchait le simple mot
« password » n'importe où dans la page. Le libellé ``<label>Password</label>``
d'un formulaire de connexion produisait donc un constat de gravité MOYENNE — un
faux positif systématique, présent dans le rapport final.

Règle désormais appliquée : un secret n'est un indice que s'il est **affecté à
une valeur** (``cle = "valeur"``) ou s'il correspond à un format de clé
reconnaissable (AWS, GitHub, clé privée PEM). Le mot seul ne prouve rien.
"""

from __future__ import annotations

import pytest

from modules.osint import detect_secrets

#: Extrait réel de la page de connexion DVWA (la source du faux positif).
DVWA_LOGIN = """
<form action="login.php" method="post">
    <label for="user">Username</label>
    <input type="text" class="loginInput" size="20" name="username"><br />
    <label for="pass">Password</label>
    <input type="password" class="loginInput" AUTOCOMPLETE="off" size="20" name="password"><br />
    <p class="submit"><input type="submit" value="Login" name="Login"></p>
    <input type='hidden' name='user_token' value='8aa77513bf706754511512946e33b331' />
</form>
"""


class TestNoFalsePositive:
    """Ce qui n'est pas un secret ne doit pas être signalé."""

    def test_login_form_labels_are_not_secrets(self):
        assert detect_secrets(DVWA_LOGIN) == []

    @pytest.mark.parametrize("snippet", [
        '<input type="password" name="password">',
        '<label>Password</label>',
        "<label>Mot de passe</label>",
        'name="password"',
        '<input type="text" name="user_token" value="abc123">',
        "Le champ password est obligatoire.",
    ])
    def test_mere_keyword_is_not_a_secret(self, snippet: str):
        assert detect_secrets(snippet) == []

    @pytest.mark.parametrize("value", [
        "changeme", "VOTRE_CLE_ICI", "your_api_key", "${API_KEY}", "{{ secret }}",
        "xxxxxxxx", "********", "placeholder",
    ])
    def test_placeholders_are_ignored(self, value: str):
        assert detect_secrets(f'password = "{value}"') == []

    def test_csrf_token_field_is_ignored(self):
        """Un jeton anti-CSRF protège la session, il ne fuit pas un secret."""
        assert detect_secrets("var user_token = 'a1b2c3d4e5f6a7b8';") == []
        assert detect_secrets("const csrf_token = 'a1b2c3d4e5f6a7b8';") == []

    def test_too_short_value_is_ignored(self):
        assert detect_secrets('password = "abc"') == []


class TestRealSecrets:
    """Une affectation réelle reste détectée, avec sa gravité."""

    def test_javascript_assignment(self):
        hits = detect_secrets('const apiKey = "a1b2c3d4e5f6g7h8i9";')
        assert len(hits) == 1
        assert hits[0].key == "apiKey"
        assert hits[0].severity == "medium"

    def test_json_assignment(self):
        hits = detect_secrets('{"client_secret": "s3cr3t-value-2026"}')
        assert hits and hits[0].key == "client_secret"

    def test_env_file_assignment_without_quotes(self):
        hits = detect_secrets("DB_PASSWORD=Sup3rS3cret!")
        assert hits and hits[0].key == "DB_PASSWORD"

    def test_aws_access_key_is_high_severity(self):
        hits = detect_secrets("credentials AKIAIOSFODNN7EXAMPLE")
        assert hits and hits[0].severity == "high"
        assert "AWS" in hits[0].kind

    def test_private_key_header_is_high_severity(self):
        hits = detect_secrets("-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
        assert hits and hits[0].severity == "high"

    def test_github_token_is_detected(self):
        hits = detect_secrets("token ghp_" + "a" * 36)
        assert hits and hits[0].severity == "high"


class TestSecretStaysSecret:
    """Le rapport ne doit jamais recopier la valeur."""

    @pytest.mark.parametrize("body", [
        'const apiKey = "a1b2c3d4e5f6g7h8i9";',
        "DB_PASSWORD=Sup3rS3cret!",
        "credentials AKIAIOSFODNN7EXAMPLE",
    ])
    def test_value_is_never_returned_in_clear(self, body: str):
        for hit in detect_secrets(body):
            assert "***" in hit.masked or hit.masked.endswith("***")
            assert "a1b2c3d4e5f6g7h8i9" not in hit.masked
            assert "Sup3rS3cret!" not in hit.masked

    def test_result_is_capped(self):
        body = " ".join(f'password{i} = "value{i:04d}xyz"' for i in range(20))
        assert len(detect_secrets(body, limit=3)) <= 3
