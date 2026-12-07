"""Tests de la configuration centralisée (défauts → YAML → env → CLI)."""

from __future__ import annotations

import pytest

from core.config import ConfigError, Settings


def _write(tmp_path, text: str):
    path = tmp_path / "rto.yaml"
    path.write_text(text, encoding="utf-8")
    return path


class TestDefaults:
    def test_defaults_are_prudent(self, tmp_path):
        settings = Settings.load(_write(tmp_path, ""), env={})
        assert settings.mode == "audit"          # jamais d'exploit par défaut
        assert settings.stealth == "quiet"
        assert settings.http_timeout > 0
        assert settings.has_nvd_key is False

    def test_default_interval_is_public_quota(self, tmp_path):
        settings = Settings.load(_write(tmp_path, ""), env={})
        assert settings.nvd_interval() >= 6.0


class TestLayering:
    def test_file_values_are_applied(self, tmp_path):
        path = _write(
            tmp_path,
            "mode: validate\nstealth: ghost\nhttp_timeout: 2.5\nmax_plan_actions: 3\n",
        )
        settings = Settings.load(path, env={})
        assert settings.mode == "validate"
        assert settings.stealth == "ghost"
        assert settings.http_timeout == 2.5
        assert settings.max_plan_actions == 3
        assert settings.sources["mode"].startswith("file:")

    def test_env_overrides_file(self, tmp_path):
        path = _write(tmp_path, "mode: validate\nhttp_timeout: 2.5\n")
        settings = Settings.load(
            path,
            env={"RTO_MODE": "exploit", "RTO_HTTP_TIMEOUT": "7", "RTO_NVD_API_KEY": "k" * 20},
        )
        assert settings.mode == "exploit"
        assert settings.http_timeout == 7.0
        assert settings.has_nvd_key is True
        assert settings.nvd_interval() < 6.0

    def test_cli_overrides_env(self, tmp_path):
        path = _write(tmp_path, "mode: validate\n")
        settings = Settings.load(path, env={"RTO_MODE": "exploit"}, overrides={"mode": "audit"})
        assert settings.mode == "audit"
        assert settings.sources["mode"] == "cli"

    def test_none_overrides_are_ignored(self, tmp_path):
        path = _write(tmp_path, "mode: validate\n")
        settings = Settings.load(path, env={}, overrides={"mode": None, "stealth": None})
        assert settings.mode == "validate"

    def test_unknown_keys_are_ignored(self, tmp_path):
        path = _write(tmp_path, "mode: validate\ncle_inconnue: 42\n")
        settings = Settings.load(path, env={})
        assert settings.mode == "validate"
        assert not hasattr(settings, "cle_inconnue")


class TestValidation:
    def test_missing_explicit_file_raises(self, tmp_path):
        with pytest.raises(ConfigError):
            Settings.load(tmp_path / "absent.yaml", env={})

    def test_invalid_mode_raises(self, tmp_path):
        with pytest.raises(ConfigError):
            Settings.load(_write(tmp_path, "mode: attaque\n"), env={})

    def test_invalid_stealth_raises(self, tmp_path):
        with pytest.raises(ConfigError):
            Settings.load(_write(tmp_path, "stealth: invisible\n"), env={})

    def test_non_mapping_file_raises(self, tmp_path):
        with pytest.raises(ConfigError):
            Settings.load(_write(tmp_path, "- a\n- b\n"), env={})

    def test_invalid_timeout_raises(self, tmp_path):
        with pytest.raises(ConfigError):
            Settings.load(_write(tmp_path, "http_timeout: 0\n"), env={})


class TestHelpers:
    def test_redacted_dict_hides_nvd_key(self, tmp_path):
        settings = Settings.load(_write(tmp_path, ""), env={}, overrides={"nvd_api_key": "0123456789abcdef"})
        assert settings.redacted_dict()["nvd_api_key"] != "0123456789abcdef"
        assert "0123" in settings.redacted_dict()["nvd_api_key"]

    def test_apply_to_args_does_not_override_cli(self, tmp_path):
        settings = Settings.load(_write(tmp_path, ""), env={}, overrides={"mode": "validate"})
        args = {"mode": "exploit"}
        settings.apply_to_args(args)
        assert args["mode"] == "exploit"
        assert args["stealth"] == settings.stealth
