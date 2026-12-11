from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.render_start import normalize_postgres_url, role_url, stable_tenant_secret


def test_render_postgres_url_is_normalized_and_requires_tls():
    url = normalize_postgres_url("postgres://demo_user:p%40ss@example.internal:5432/nirantara")
    assert url.drivername == "postgresql+psycopg"
    assert url.username == "demo_user"
    assert url.password == "p@ss"
    assert url.host == "example.internal"
    assert url.port == 5432
    assert url.database == "nirantara"
    assert url.query["sslmode"] == "require"


def test_render_generated_tenant_secret_expands_to_required_length():
    expanded = stable_tenant_secret("render-generated-random-secret")
    assert len(expanded) == 128
    assert expanded == stable_tenant_secret("render-generated-random-secret")
    assert expanded != stable_tenant_secret("different-render-secret")


def test_role_url_preserves_database_host_and_tls():
    admin = normalize_postgres_url("postgresql://bootstrap:secret@db.example:5432/nirantara?sslmode=require")
    app = role_url(admin, "nirantara_app", "app-secret")
    assert app.drivername == "postgresql+psycopg"
    assert app.username == "nirantara_app"
    assert app.password == "app-secret"
    assert app.host == admin.host
    assert app.database == admin.database
    assert app.query["sslmode"] == "require"


def test_alembic_migration_chain_is_connected_and_has_expected_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    base = Path(__file__).resolve().parents[1]
    config = Config(str(base / "alembic.ini"))
    config.set_main_option("script_location", str(base / "migrations"))
    script = ScriptDirectory.from_config(config)
    assert script.get_heads() == ["0002_offline_sync"]
    assert script.get_revision("0002_offline_sync").down_revision == "0001_postgres_tenant_schema"


def test_neon_role_membership_is_accepted_as_bootstrap_admin(monkeypatch):
    from scripts.render_start import bootstrap_role_privilege_check

    class FakeResult:
        def __init__(self, value):
            self.value = value

        def fetchone(self):
            return self.value

    class FakeConnection:
        def __init__(self, member):
            self.member = member

        def execute(self, statement):
            assert "neon_superuser" in statement
            return FakeResult((self.member,))

    assert bootstrap_role_privilege_check(FakeConnection(True), ("owner", False, False, True)) is True
    assert bootstrap_role_privilege_check(FakeConnection(False), ("owner", True, False, True)) is True
    assert bootstrap_role_privilege_check(FakeConnection(False), ("owner", False, False, True)) is False



def test_bootstrap_secrets_are_removed_before_web_runtime():
    from scripts.render_start import remove_bootstrap_secrets

    source = {
        "DATABASE_URL": "postgresql://owner:secret@db.example/nirantara",
        "NIRANTARA_MIGRATOR_DATABASE_URL": "postgresql://migrator:secret@db.example/nirantara",
        "NIRANTARA_MIGRATOR_PASSWORD": "migrator-secret",
        "NIRANTARA_APP_PASSWORD": "app-secret",
        "NIRANTARA_DATABASE_URL": "postgresql+psycopg://app:secret@db.example/nirantara",
        "NIRANTARA_TENANT_CONTEXT_SECRET": "x" * 128,
        "PORT": "10000",
    }
    runtime = remove_bootstrap_secrets(source)
    assert "DATABASE_URL" not in runtime
    assert "NIRANTARA_MIGRATOR_DATABASE_URL" not in runtime
    assert "NIRANTARA_MIGRATOR_PASSWORD" not in runtime
    assert "NIRANTARA_APP_PASSWORD" not in runtime
    assert runtime["NIRANTARA_DATABASE_URL"].startswith("postgresql+psycopg://app:")
    assert runtime["NIRANTARA_TENANT_CONTEXT_SECRET"] == "x" * 128
    assert runtime["PORT"] == "10000"
    # The caller's environment is not mutated by sanitization.
    assert "DATABASE_URL" in source
