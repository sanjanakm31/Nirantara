"""NIRANTARA database connectivity.

SQLite remains available for local development. PostgreSQL mode uses SQLAlchemy 2.x
with Psycopg 3 and applies transaction-local tenant context before every transaction.
The small compatibility adapter intentionally preserves the existing app.py query API
while the service layer is progressively moved to explicit SQLAlchemy statements.
"""
from __future__ import annotations

import os
import re
import hmac
import hashlib
from contextlib import suppress
from datetime import datetime
from typing import Any, Iterable, Mapping

from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.engine import URL, Connection, Engine
from sqlalchemy.exc import SQLAlchemyError

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"), override=False)
load_dotenv(os.path.join(BASE_DIR, ".env.db"), override=False)

DB_BACKEND = os.getenv("NIRANTARA_DB_BACKEND", "sqlite").strip().lower()
if DB_BACKEND not in {"sqlite", "postgresql"}:
    raise RuntimeError("NIRANTARA_DB_BACKEND must be 'sqlite' or 'postgresql'.")

_engine: Engine | None = None


def _postgres_url() -> URL | str:
    explicit = os.getenv("NIRANTARA_DATABASE_URL", "").strip()
    if explicit:
        # Require an explicit Psycopg 3 dialect to avoid accidentally selecting psycopg2.
        if explicit.startswith("postgresql://"):
            explicit = explicit.replace("postgresql://", "postgresql+psycopg://", 1)
        if not explicit.startswith("postgresql+psycopg://"):
            raise RuntimeError("NIRANTARA_DATABASE_URL must use postgresql+psycopg://.")
        return explicit

    password = os.getenv("NIRANTARA_APP_PASSWORD", "")
    if not password:
        raise RuntimeError(
            "PostgreSQL mode requires NIRANTARA_DATABASE_URL or NIRANTARA_APP_PASSWORD in the private environment."
        )
    return URL.create(
        drivername="postgresql+psycopg",
        username=os.getenv("NIRANTARA_APP_USER", "nirantara_app"),
        password=password,
        host=os.getenv("NIRANTARA_DB_HOST", "127.0.0.1"),
        port=int(os.getenv("NIRANTARA_DB_PORT", "5433")),
        database=os.getenv("POSTGRES_DB", "nirantara"),
    )


def _tenant_context_signature(tenant_id: str) -> str:
    """Sign a tenant ID so changing the custom GUC alone cannot forge another tenant."""
    secret = os.getenv("NIRANTARA_TENANT_CONTEXT_SECRET", "")
    if len(secret) < 64:
        raise RuntimeError(
            "PostgreSQL mode requires NIRANTARA_TENANT_CONTEXT_SECRET (at least 64 characters) in the private environment."
        )
    return hmac.new(secret.encode("utf-8"), tenant_id.encode("utf-8"), hashlib.sha256).hexdigest()


def get_engine() -> Engine:
    global _engine
    if DB_BACKEND != "postgresql":
        raise RuntimeError("PostgreSQL engine requested while SQLite backend is selected.")
    if _engine is None:
        _engine = create_engine(
            _postgres_url(),
            pool_pre_ping=True,
            pool_size=int(os.getenv("NIRANTARA_DB_POOL_SIZE", "5")),
            max_overflow=int(os.getenv("NIRANTARA_DB_MAX_OVERFLOW", "5")),
            pool_timeout=int(os.getenv("NIRANTARA_DB_POOL_TIMEOUT", "30")),
            pool_recycle=int(os.getenv("NIRANTARA_DB_POOL_RECYCLE", "1800")),
            connect_args={
                "connect_timeout": int(os.getenv("NIRANTARA_DB_CONNECT_TIMEOUT", "5")),
                "application_name": "nirantara-api",
                "options": "-c timezone=UTC -c search_path=app,public",
            },
        )
    return _engine


class CompatRow(Mapping[str, Any]):
    """Mapping row that supports both row['column'] and row[0] access."""

    def __init__(self, row: Any):
        mapping = dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
        self._mapping = {
            key: (value.isoformat() if isinstance(value, datetime) else value)
            for key, value in mapping.items()
        }
        self._keys = list(self._mapping.keys())

    def __getitem__(self, key: str | int) -> Any:
        if isinstance(key, int):
            return self._mapping[self._keys[key]]
        return self._mapping[key]

    def __iter__(self):
        return iter(self._keys)

    def __len__(self) -> int:
        return len(self._keys)

    def keys(self):
        return self._mapping.keys()


class CompatResult:
    def __init__(self, result: Any):
        self._result = result
        self.rowcount = result.rowcount

    def fetchone(self) -> CompatRow | None:
        row = self._result.fetchone()
        return CompatRow(row) if row is not None else None

    def fetchall(self) -> list[CompatRow]:
        return [CompatRow(row) for row in self._result.fetchall()]

    def first(self) -> CompatRow | None:
        return self.fetchone()


_QMARK_RE = re.compile(r"\?")
_INSERT_IGNORE_RE = re.compile(r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+", re.IGNORECASE)
_ISO_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$"
)


def _replace_qmarks(sql: str) -> str:
    """Translate SQLite qmark placeholders to Psycopg %s, ignoring quoted text."""
    out: list[str] = []
    i = 0
    quote: str | None = None
    while i < len(sql):
        ch = sql[i]
        if quote:
            out.append(ch)
            if ch == quote:
                # SQL escapes single quotes by doubling them.
                if i + 1 < len(sql) and sql[i + 1] == quote:
                    out.append(sql[i + 1])
                    i += 2
                    continue
                quote = None
            elif ch == "\\" and quote == "'" and i + 1 < len(sql):
                out.append(sql[i + 1])
                i += 2
                continue
        else:
            if ch in ("'", '"'):
                quote = ch
                out.append(ch)
            elif ch == "?":
                out.append("%s")
            else:
                out.append(ch)
        i += 1
    return "".join(out)


def _translate_sql(sql: str) -> str:
    translated = _INSERT_IGNORE_RE.sub("INSERT INTO ", sql, count=1)
    if translated != sql:
        translated = translated.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
    return _replace_qmarks(translated)


def _adapt_parameter(value: Any) -> Any:
    # Existing app code stores ISO-8601 timestamps as strings. PostgreSQL columns use
    # TIMESTAMPTZ; adapt only strings that unambiguously match an ISO timestamp.
    if isinstance(value, str) and _ISO_TIMESTAMP_RE.match(value):
        try:
            normalized = value.replace("Z", "+00:00")
            parsed = datetime.fromisoformat(normalized)
            if parsed.tzinfo is None:
                from datetime import timezone
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except ValueError:
            return value
    return value


class PostgresCompatConnection:
    """Small DBAPI-like facade over SQLAlchemy Connection."""

    def __init__(self, tenant_id: str | None = None):
        self._connection: Connection = get_engine().connect()
        self._tenant_id = tenant_id
        self._closed = False

    def _ensure_transaction(self) -> None:
        if self._closed:
            raise RuntimeError("Database connection is closed.")
        if not self._connection.in_transaction():
            self._connection.begin()
            if self._tenant_id:
                signature = _tenant_context_signature(self._tenant_id)
                self._connection.exec_driver_sql(
                    "SELECT set_config('app.tenant_id', %s, true), "
                    "set_config('app.tenant_sig', %s, true)",
                    (self._tenant_id, signature),
                )

    def execute(self, sql: str, parameters: Iterable[Any] | Mapping[str, Any] | None = None) -> CompatResult:
        self._ensure_transaction()
        statement = _translate_sql(sql)
        if parameters is None:
            params: Any = ()
        elif isinstance(parameters, Mapping):
            params = {key: _adapt_parameter(value) for key, value in parameters.items()}
        else:
            params = tuple(_adapt_parameter(value) for value in parameters)
        result = self._connection.exec_driver_sql(statement, params)
        return CompatResult(result)

    def commit(self) -> None:
        if self._closed:
            return
        if self._connection.in_transaction():
            self._connection.commit()

    def rollback(self) -> None:
        if self._closed:
            return
        if self._connection.in_transaction():
            self._connection.rollback()

    def close(self) -> None:
        if self._closed:
            return
        with suppress(Exception):
            if self._connection.in_transaction():
                self._connection.rollback()
        self._connection.close()
        self._closed = True

    @property
    def rowcount(self) -> int:
        return -1

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type:
            self.rollback()
        self.close()


def postgres_connection(tenant_id: str | None = None) -> PostgresCompatConnection:
    return PostgresCompatConnection(tenant_id=tenant_id)


def verify_postgres_schema() -> dict[str, Any]:
    """Verify migrations and PostGIS exist without reading tenant records."""
    with get_engine().connect() as connection:
        objects = connection.exec_driver_sql(
            "SELECT to_regclass('app.organizations') IS NOT NULL AS organizations, "
            "to_regclass('app.incidents') IS NOT NULL AS incidents, "
            "to_regclass('app.alembic_version') IS NOT NULL AS alembic_version"
        ).mappings().one()
        postgis = connection.exec_driver_sql(
            "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='postgis') AS installed"
        ).scalar_one()
        tenant_security = connection.exec_driver_sql(
            "SELECT to_regclass('app.tenant_context_secrets') IS NOT NULL AS secret_table, "
            "to_regprocedure('app.current_tenant_id()') IS NOT NULL AS context_function"
        ).mappings().one()
    if not (objects["organizations"] and objects["incidents"] and objects["alembic_version"]):
        raise RuntimeError("PostgreSQL schema is not migrated. Run Alembic migrations before starting NIRANTARA.")
    if not postgis:
        raise RuntimeError("PostGIS extension is not installed in the NIRANTARA database.")
    if not (tenant_security["secret_table"] and tenant_security["context_function"]):
        raise RuntimeError("Signed tenant-isolation database objects are missing. Run the current Alembic migration.")
    # Verify the application-side key matches the private database key without exposing it.
    probe_tenant = "__nirantara_startup_context_probe__"
    signature = _tenant_context_signature(probe_tenant)
    with get_engine().connect() as connection:
        with connection.begin():
            connection.exec_driver_sql(
                "SELECT set_config('app.tenant_id', %s, true), set_config('app.tenant_sig', %s, true)",
                (probe_tenant, signature),
            )
            resolved = connection.exec_driver_sql("SELECT app.current_tenant_id()").scalar_one()
            if resolved != probe_tenant:
                raise RuntimeError("Signed tenant context key does not match the database. Check private NIRANTARA_TENANT_CONTEXT_SECRET.")
    return {"backend": "postgresql", "postgis": True, "schema_migrated": True, "signed_tenant_context": True}


def dispose_engine() -> None:
    global _engine
    if _engine is not None:
        _engine.dispose()
        _engine = None
