#!/usr/bin/env python3
"""Idempotent Render + Neon bootstrap for the public portfolio deployment.

DATABASE_URL must be a Neon project-owner connection URL whose role inherits
neon_superuser membership. The owner credential is removed before Uvicorn starts.
The script never reads local .env.db.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import uvicorn
from dotenv import load_dotenv
from sqlalchemy.engine import URL, make_url

BASE = Path(__file__).resolve().parents[1]
# When this file is launched as "python scripts/render_start.py", Python puts
# the scripts/ directory (not the repository root) at sys.path[0]. Add the
# project root explicitly so the top-level "app" module is importable.
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))
load_dotenv(BASE / ".env", override=False)

OWNER_ROLE = "nirantara_owner"
MIGRATOR_ROLE = "nirantara_migrator"
APP_ROLE = "nirantara_app"


def normalize_postgres_url(raw_url: str) -> URL:
    raw_url = (raw_url or "").strip()
    if not raw_url:
        raise RuntimeError("Render must provide DATABASE_URL for the managed PostgreSQL database.")
    if raw_url.startswith("postgres://"):
        raw_url = raw_url.replace("postgres://", "postgresql://", 1)
    if raw_url.startswith("postgresql+psycopg://"):
        raw_url = raw_url.replace("postgresql+psycopg://", "postgresql://", 1)
    parsed = make_url(raw_url)
    if parsed.drivername not in {"postgresql", "postgres"}:
        raise RuntimeError("Render DATABASE_URL must be a PostgreSQL connection URL.")
    if not parsed.host or not parsed.database or not parsed.username:
        raise RuntimeError("Render DATABASE_URL is missing host, database, or username.")
    query = dict(parsed.query)
    query["sslmode"] = "require"
    return URL.create(
        "postgresql+psycopg",
        username=parsed.username,
        password=parsed.password,
        host=parsed.host,
        port=parsed.port or 5432,
        database=parsed.database,
        query=query,
    )


def as_psycopg_dsn(url: URL) -> str:
    return url.render_as_string(hide_password=False).replace(
        "postgresql+psycopg://", "postgresql://", 1
    )


def role_url(base_url: URL, username: str, password: str) -> URL:
    return URL.create(
        "postgresql+psycopg",
        username=username,
        password=password,
        host=base_url.host,
        port=base_url.port or 5432,
        database=base_url.database,
        query=dict(base_url.query),
    )


def stable_tenant_secret(value: str) -> str:
    value = (value or "").strip()
    if not value:
        raise RuntimeError("NIRANTARA_TENANT_CONTEXT_SECRET is missing from Render environment variables.")
    # Render generateValue creates a 256-bit random value encoded as base64 (44 chars).
    # Expand it deterministically to the 64-character minimum expected by the app/migration.
    if len(value) < 64:
        value = hashlib.sha512(value.encode("utf-8")).hexdigest()
    if len(value) < 64:
        raise RuntimeError("NIRANTARA_TENANT_CONTEXT_SECRET must contain at least 64 characters after normalization.")
    return value


def required_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Required Render environment variable is missing: {name}")
    return value


def bootstrap_role_privilege_check(conn, privileges: tuple) -> bool:
    """Recognize direct CREATEROLE and Neon's inherited admin membership."""
    neon_admin_membership = conn.execute("""
        SELECT EXISTS (
            SELECT 1 FROM pg_roles r
            WHERE r.rolname = 'neon_superuser'
              AND pg_has_role(current_user, r.oid, 'USAGE')
        )
    """).fetchone()[0]
    return bool(privileges and (privileges[1] or privileges[2] or neon_admin_membership))


def remove_bootstrap_secrets(environment: dict[str, str]) -> dict[str, str]:
    """Return the least-privilege environment required by the running web app."""
    runtime = environment.copy()
    for key in (
        "DATABASE_URL",
        "NIRANTARA_MIGRATOR_DATABASE_URL",
        "NIRANTARA_MIGRATOR_PASSWORD",
        "NIRANTARA_APP_PASSWORD",
    ):
        runtime.pop(key, None)
    return runtime


def bootstrap_database(admin_dsn: str, app_password: str, migrator_password: str) -> None:
    """Create isolated owner/migrator/runtime roles and required extensions."""
    import psycopg
    from psycopg import sql

    with psycopg.connect(admin_dsn, connect_timeout=15) as conn:
        with conn.transaction():
            privileges = conn.execute(
                "SELECT current_user, rolsuper, rolcreaterole, "
                "has_database_privilege(current_user, current_database(), 'CREATE') "
                "FROM pg_roles WHERE rolname = current_user"
            ).fetchone()
            # Neon Console/API-created project roles inherit neon_superuser. Their
            # pg_roles.rolcreaterole attribute can remain false even though effective
            # role membership supplies CREATEROLE. Recognize that supported path too.
            if not bootstrap_role_privilege_check(conn, privileges):
                raise RuntimeError(
                    "The PostgreSQL bootstrap user cannot create project roles. "
                    "Use a Neon Console/API-created owner role with neon_superuser membership, "
                    "or another provider role with effective CREATEROLE permission."
                )
            if not privileges[1] and not privileges[3]:
                raise RuntimeError("The managed PostgreSQL user cannot create a schema in this database.")

            present = {
                row[0]
                for row in conn.execute(
                    "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)",
                    ([OWNER_ROLE, MIGRATOR_ROLE, APP_ROLE],),
                ).fetchall()
            }
            if OWNER_ROLE not in present:
                conn.execute(
                    sql.SQL("CREATE ROLE {} NOLOGIN").format(
                        sql.Identifier(OWNER_ROLE)
                    )
                )
            conn.execute(
                sql.SQL("ALTER ROLE {} NOLOGIN").format(
                    sql.Identifier(OWNER_ROLE)
                )
            )

            for role_name, password in ((MIGRATOR_ROLE, migrator_password), (APP_ROLE, app_password)):
                if role_name not in present:
                    conn.execute(
                        sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                            sql.Identifier(role_name), sql.Literal(password)
                        )
                    )
                else:
                    conn.execute(
                        sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                            sql.Identifier(role_name), sql.Literal(password)
                        )
                    )

            # The managed bootstrap user created the owner role, and is therefore allowed
            # to grant itself SET membership. The migration login gets SET but no INHERIT.
            bootstrap_name = privileges[0]
            conn.execute(
                sql.SQL("GRANT {} TO {} WITH SET TRUE, INHERIT FALSE").format(
                    sql.Identifier(OWNER_ROLE), sql.Identifier(bootstrap_name)
                )
            )
            conn.execute(
                sql.SQL("GRANT {} TO {} WITH SET TRUE, INHERIT FALSE").format(
                    sql.Identifier(OWNER_ROLE), sql.Identifier(MIGRATOR_ROLE)
                )
            )
            db_name = conn.execute("SELECT current_database()").fetchone()[0]
            conn.execute(
                sql.SQL("GRANT CONNECT, CREATE ON DATABASE {} TO {}").format(
                    sql.Identifier(db_name), sql.Identifier(OWNER_ROLE)
                )
            )
            conn.execute(
                sql.SQL("GRANT CONNECT ON DATABASE {} TO {}, {}").format(
                    sql.Identifier(db_name), sql.Identifier(MIGRATOR_ROLE), sql.Identifier(APP_ROLE)
                )
            )

            # Enable PostGIS and pgcrypto after the provider bootstrap role has passed
            # its effective extension-creation permissions check (Neon supports both).
            conn.execute("CREATE EXTENSION IF NOT EXISTS postgis")
            conn.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")

            conn.execute("SET ROLE nirantara_owner")
            conn.execute("CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION nirantara_owner")
            conn.execute("ALTER SCHEMA app OWNER TO nirantara_owner")
            conn.execute("RESET ROLE")

            extension_rows = conn.execute(
                "SELECT extname FROM pg_extension WHERE extname IN ('postgis','pgcrypto') ORDER BY extname"
            ).fetchall()
            enabled = {row[0] for row in extension_rows}
            if not {"postgis", "pgcrypto"}.issubset(enabled):
                raise RuntimeError("Required PostGIS/pgcrypto extensions were not enabled successfully.")

            # A marker outside the tenant-protected schema makes seeding idempotent.
            # Counting app.organizations without a signed tenant context would always
            # return zero under FORCE ROW LEVEL SECURITY, even after a successful seed.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS public.nirantara_deployment_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
                )
            """)


def run_command(command: list[str], env: dict[str, str]) -> None:
    print("Running:", " ".join(command), flush=True)
    subprocess.run(command, cwd=BASE, env=env, check=True)


def prepare_deployment() -> dict[str, str]:
    env = os.environ.copy()
    env["NIRANTARA_DB_BACKEND"] = "postgresql"
    env["NIRANTARA_DEMO_MODE"] = "false"
    env["NIRANTARA_PUBLIC_DEMO"] = "true"
    env["NIRANTARA_COOKIE_SECURE"] = "true"
    env["NIRANTARA_TENANT_CONTEXT_SECRET"] = stable_tenant_secret(
        required_env("NIRANTARA_TENANT_CONTEXT_SECRET")
    )
    secret_key = required_env("NIRANTARA_SECRET_KEY")
    if len(secret_key) < 32:
        raise RuntimeError("NIRANTARA_SECRET_KEY must be at least 32 characters.")

    raw_database_url = os.getenv("NIRANTARA_DATABASE_URL") or os.getenv("DATABASE_URL") or ""
    bootstrap_url = normalize_postgres_url(raw_database_url)
    app_password = required_env("NIRANTARA_APP_PASSWORD")
    migrator_password = required_env("NIRANTARA_MIGRATOR_PASSWORD")
    app_url = role_url(bootstrap_url, APP_ROLE, app_password)
    migrator_url = role_url(bootstrap_url, MIGRATOR_ROLE, migrator_password)

    env["NIRANTARA_DATABASE_URL"] = app_url.render_as_string(hide_password=False)
    env["NIRANTARA_MIGRATOR_DATABASE_URL"] = migrator_url.render_as_string(hide_password=False)

    bootstrap_database(as_psycopg_dsn(bootstrap_url), app_password, migrator_password)

    # Run the version-controlled schema. Alembic switches to nirantara_owner itself.
    run_command([sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "head"], env)

    # Seed a clean portfolio database once. The marker avoids querying RLS-protected
    # tenant rows without a signed tenant context during later process restarts.
    import psycopg
    with psycopg.connect(as_psycopg_dsn(bootstrap_url), connect_timeout=15) as conn:
        marker = conn.execute(
            "SELECT value FROM public.nirantara_deployment_metadata WHERE key='portfolio_seed_v1'"
        ).fetchone()
    if marker is None:
        seed_file = BASE / "seed" / "nirantara_demo.sqlite"
        if not seed_file.is_file():
            raise RuntimeError("The versioned synthetic demo seed database is missing.")
        run_command(
            [
                sys.executable,
                "scripts/migrate_sqlite_to_postgres.py",
                "--source",
                str(seed_file),
                "--report",
                str(BASE / "seed" / "last_render_seed_report.json"),
            ],
            env,
        )
        with psycopg.connect(as_psycopg_dsn(bootstrap_url), connect_timeout=15) as conn:
            conn.execute(
                "INSERT INTO public.nirantara_deployment_metadata(key,value) VALUES('portfolio_seed_v1','completed') "
                "ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()"
            )
        print("Synthetic portfolio seed imported and marked complete.", flush=True)
    else:
        print("Portfolio seed already imported; skipping demo data import.", flush=True)

    # Run the same two-tenant RLS / least-privilege / cross-tenant FK verification
    # used by the local migration runbook before serving traffic.
    run_command([sys.executable, "scripts/verify_tenant_isolation.py"], env)
    # Do not leave the Neon project-owner or migrator credentials in the long-lived
    # application process. The application retains only its constrained runtime URL.
    return remove_bootstrap_secrets(env)


def main() -> None:
    print("NIRANTARA Render release bootstrap starting.", flush=True)
    env = prepare_deployment()
    for key in (
        "DATABASE_URL",
        "NIRANTARA_MIGRATOR_DATABASE_URL",
        "NIRANTARA_MIGRATOR_PASSWORD",
        "NIRANTARA_APP_PASSWORD",
    ):
        os.environ.pop(key, None)
    os.environ.update(env)
    port = int(os.getenv("PORT", "10000"))
    print("Database schema, seed state and tenant isolation checks completed.", flush=True)
    print(f"Starting NIRANTARA on 0.0.0.0:{port}.", flush=True)
    # Import the ASGI object directly. This also exposes the original Python
    # traceback if an application dependency or module-level initializer fails.
    from app import app as application

    uvicorn.run(
        application,
        host="0.0.0.0",
        port=port,
        proxy_headers=True,
        forwarded_allow_ips="*",
        access_log=True,
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"NIRANTARA DEPLOYMENT STARTUP FAILED: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        raise
