"""Portability tests verifying zero hardcoded paths and working execution from any directory."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ratewatch.config import Settings, get_project_root, get_settings, reset_settings_cache, resolve_env_file
from ratewatch.scheduler.installers import generate_windows_task_script


def test_dynamic_project_root_and_cwd_independence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Running RateWatch AI from a completely unrelated working directory must still resolve
    .env, data/, and data/ratewatch.db relative to the project folder (not CWD)."""
    fake_home = tmp_path / "any_downloaded_folder" / "RateWatch-AI"
    fake_home.mkdir(parents=True)
    env_file = fake_home / ".env"
    env_file.write_text(
        "GEMINI_API_KEY=AQ.TestPortableKey1234567890\nDATA_DIR=data\nDB_PATH=data/ratewatch.db\n",
        encoding="utf-8",
    )

    unrelated_cwd = tmp_path / "somewhere_else"
    unrelated_cwd.mkdir()

    monkeypatch.setenv("RATEWATCH_HOME", str(fake_home))
    monkeypatch.delenv("RATEWATCH_ENV_FILE", raising=False)
    monkeypatch.chdir(unrelated_cwd)
    reset_settings_cache()

    try:
        assert get_project_root() == fake_home.resolve()
        assert resolve_env_file() == env_file.resolve()

        settings = get_settings()
        assert settings.data_dir == (fake_home / "data").resolve()
        assert settings.db_path == (fake_home / "data" / "ratewatch.db").resolve()
        assert settings.gemini_api_key.get_secret_value() == "AQ.TestPortableKey1234567890"
    finally:
        reset_settings_cache()


def test_windows_task_script_has_no_hardcoded_user_paths(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path / "data", db_path=tmp_path / "data" / "test.db")
    script = generate_windows_task_script(settings)
    assert "$PSScriptRoot" in script
    assert "C:\\Users\\" not in script
    assert os.environ.get("USERNAME", "__never__") not in script


def test_dotenv_overrides_stale_ide_terminal_env_vars(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """VS Code terminals often cache stale .env values in os.environ; non-empty .env edits must win."""
    fake_home = tmp_path / "RateWatch-AI"
    fake_home.mkdir()
    (fake_home / ".env").write_text(
        "SMTP_ENABLED=true\nSMTP_HOST=smtp.gmail.com\nSMTP_PASSWORD=\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("RATEWATCH_HOME", str(fake_home))
    monkeypatch.delenv("RATEWATCH_ENV_FILE", raising=False)
    monkeypatch.setenv("SMTP_ENABLED", "false")
    monkeypatch.setenv("SMTP_PASSWORD", "os-vault-secret")
    reset_settings_cache()
    try:
        s = get_settings()
        assert s.smtp_enabled is True
        assert s.smtp_password.get_secret_value() == "os-vault-secret"
    finally:
        reset_settings_cache()
