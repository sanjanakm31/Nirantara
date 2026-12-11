from __future__ import annotations

import os
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.engine import URL
from sqlalchemy.pool import NullPool

BASE = Path(__file__).resolve().parents[1]
load_dotenv(BASE / ".env", override=False)
load_dotenv(BASE / ".env.db", override=False)

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)


def migration_url():
    explicit = os.getenv("NIRANTARA_MIGRATOR_DATABASE_URL", "").strip()
    if explicit:
        if explicit.startswith("postgresql://"):
            explicit = explicit.replace("postgresql://", "postgresql+psycopg://", 1)
        if not explicit.startswith("postgresql+psycopg://"):
            raise RuntimeError("NIRANTARA_MIGRATOR_DATABASE_URL must use postgresql+psycopg://")
        return explicit
    password = os.getenv("NIRANTARA_MIGRATOR_PASSWORD", "")
    if not password:
        raise RuntimeError("NIRANTARA_MIGRATOR_PASSWORD is missing from the private environment.")
    return URL.create(
        "postgresql+psycopg",
        username=os.getenv("NIRANTARA_MIGRATOR_USER", "nirantara_migrator"),
        password=password,
        host=os.getenv("NIRANTARA_DB_HOST", "127.0.0.1"),
        port=int(os.getenv("NIRANTARA_DB_PORT", "5433")),
        database=os.getenv("POSTGRES_DB", "nirantara"),
    )


def run_migrations_offline() -> None:
    raise RuntimeError("Offline SQL generation is disabled: migrations require a live, verified database connection.")


def run_migrations_online() -> None:
    engine = create_engine(migration_url(), poolclass=NullPool, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            with connection.begin():
                # This is a controlled role switch: migrator has SET, not inherited, owner rights.
                connection.exec_driver_sql("SET LOCAL ROLE nirantara_owner")
                connection.exec_driver_sql("SET LOCAL TIME ZONE 'UTC'")
                # Fail before migration if PostGIS is missing. Extension creation belongs to DB bootstrap.
                postgis = connection.exec_driver_sql(
                    "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='postgis')"
                ).scalar_one()
                if not postgis:
                    raise RuntimeError("PostGIS extension must be installed before Alembic migrations.")
                context.configure(
                    connection=connection,
                    target_metadata=None,
                    version_table="alembic_version",
                    version_table_schema="app",
                    include_schemas=True,
                    compare_type=True,
                    transactional_ddl=True,
                )
                with context.begin_transaction():
                    context.run_migrations()
                # Runtime application must never modify Alembic's migration ledger.
                connection.exec_driver_sql(
                    "REVOKE ALL ON TABLE app.alembic_version FROM nirantara_app"
                )
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
