from pathlib import Path

from scripts.configure_env import configure_environment


def test_configure_environment_generates_secret_and_preserves_template(tmp_path):
    template = tmp_path / ".env.example"
    output = tmp_path / ".env"
    template.write_text("API_ENVIRONMENT=development\nJWT_SECRET_KEY=placeholder\n", encoding="utf-8")

    assert configure_environment(template, output)

    configured = output.read_text(encoding="utf-8")
    assert "API_ENVIRONMENT=development" in configured
    secret = configured.split("JWT_SECRET_KEY=", 1)[1].strip()
    assert len(secret) >= 32
    assert secret != "placeholder"


def test_configure_environment_does_not_replace_existing_file(tmp_path):
    template = tmp_path / ".env.example"
    output = tmp_path / ".env"
    template.write_text("JWT_SECRET_KEY=new-value\n", encoding="utf-8")
    output.write_text("JWT_SECRET_KEY=keep-value\n", encoding="utf-8")

    assert not configure_environment(template, output)
    assert output.read_text(encoding="utf-8") == "JWT_SECRET_KEY=keep-value\n"


def test_configure_environment_force_replaces_existing_file(tmp_path):
    template = tmp_path / ".env.example"
    output = tmp_path / ".env"
    template.write_text("JWT_SECRET_KEY=placeholder\n", encoding="utf-8")
    output.write_text("JWT_SECRET_KEY=old-value\n", encoding="utf-8")

    assert configure_environment(template, output, force=True)
    assert "old-value" not in output.read_text(encoding="utf-8")


def test_configure_environment_requires_secret_setting(tmp_path):
    template = tmp_path / ".env.example"
    template.write_text("API_ENVIRONMENT=development\n", encoding="utf-8")

    try:
        configure_environment(template, Path(tmp_path / ".env"))
    except ValueError as error:
        assert "JWT_SECRET_KEY" in str(error)
    else:
        raise AssertionError("missing JWT_SECRET_KEY should be rejected")


def test_configure_environment_generates_account_and_grafana_passwords(tmp_path):
    template = tmp_path / ".env.example"
    output = tmp_path / ".env"
    template.write_text(
        "JWT_SECRET_KEY=placeholder\n# ADMIN_PASSWORD=\n# VIEWER_PASSWORD=\n# GF_ADMIN_PASSWORD=\n",
        encoding="utf-8",
    )

    assert configure_environment(template, output)

    values = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines() if "=" in line)
    for name in ("ADMIN_PASSWORD", "VIEWER_PASSWORD", "GF_ADMIN_PASSWORD"):
        assert len(values[name]) >= 20, name
    assert len({values["ADMIN_PASSWORD"], values["VIEWER_PASSWORD"], values["GF_ADMIN_PASSWORD"]}) == 3
    assert "# ADMIN_PASSWORD" not in output.read_text(encoding="utf-8")


def test_configure_environment_appends_passwords_missing_from_template(tmp_path):
    template = tmp_path / ".env.example"
    output = tmp_path / ".env"
    template.write_text("JWT_SECRET_KEY=placeholder\n", encoding="utf-8")

    assert configure_environment(template, output)

    assert "ADMIN_PASSWORD=" in output.read_text(encoding="utf-8")


def test_configured_environment_file_is_private(tmp_path):
    import os
    import stat

    template = tmp_path / ".env.example"
    output = tmp_path / ".env"
    template.write_text("JWT_SECRET_KEY=placeholder\n", encoding="utf-8")

    configure_environment(template, output)

    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_repository_template_produces_complete_compose_secrets(tmp_path):
    output = tmp_path / ".env"

    configure_environment(Path(__file__).resolve().parents[1] / ".env.example", output)

    values = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert "CHANGE_ME" not in values["JWT_SECRET_KEY"]
    for name in ("ADMIN_PASSWORD", "VIEWER_PASSWORD", "GF_ADMIN_PASSWORD"):
        assert values[name] and values[name] not in {"admin", "admin123", "viewer123"}
