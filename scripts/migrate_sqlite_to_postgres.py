#!/usr/bin/env python3
"""One-time, transactionally safe SQLite -> PostgreSQL/PostGIS migration.

Run only after `alembic upgrade head` and after taking a verified SQLite backup.
The script refuses to import into a non-empty PostgreSQL application schema.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row
from sqlalchemy.engine import URL

BASE = Path(__file__).resolve().parents[1]
load_dotenv(BASE / ".env", override=False)
load_dotenv(BASE / ".env.db", override=False)

TABLE_ORDER = [
    "organizations", "users", "teams", "assets", "incidents", "sessions",
    "team_members", "assignments", "incident_events", "attachments",
    "idempotency_records", "notifications", "duplicate_candidates",
    "repair_submissions", "emergency_acknowledgements", "device_checkins",
    "sync_operations", "sync_change_log", "app_settings",
]

DATE_COLUMNS = {
    "organizations": {"created_at"},
    "users": {"created_at"},
    "teams": {"last_location_at", "created_at"},
    "assets": {"created_at"},
    "incidents": {"sla_ack_due", "sla_assign_due", "sla_resolve_due", "created_at", "updated_at", "closed_at"},
    "sessions": {"expires_at", "created_at"},
    "assignments": {"created_at"},
    "incident_events": {"created_at"},
    "attachments": {"created_at"},
    "idempotency_records": {"created_at"},
    "notifications": {"created_at"},
    "duplicate_candidates": {"created_at"},
    "repair_submissions": {"submitted_at"},
    "emergency_acknowledgements": {"acknowledged_at"},
    "device_checkins": {"last_seen_at", "created_at", "revoked_at"},
    "sync_operations": {"created_at", "processed_at"},
    "sync_change_log": {"created_at"},
}

JSON_COLUMNS = {
    "teams": {"skills": "array"},
    "incident_events": {"details": "object"},
    "idempotency_records": {"response_json": "object"},
    "duplicate_candidates": {"signals": "object"},
    "repair_submissions": {"checklist_json": "object"},
    "sync_operations": {"response_json": "object", "conflict_json": "object"},
    "sync_change_log": {"changed_fields": "array", "details_json": "object"},
    "app_settings": {"setting_value": None},
}


def fail(message: str) -> None:
    raise RuntimeError(message)


def timestamp(value):
    if value is None or isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        fail(f"Expected ISO timestamp string, received {type(value).__name__}.")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def json_validate(table: str, row: dict) -> None:
    for column, expected_type in JSON_COLUMNS.get(table, {}).items():
        raw = row.get(column)
        try:
            parsed = json.loads(raw)
        except Exception as exc:
            fail(f"Invalid JSON in {table}.{column}: {exc}")
        if expected_type == "object" and not isinstance(parsed, dict):
            fail(f"{table}.{column} must contain a JSON object.")
        if expected_type == "array" and not isinstance(parsed, list):
            fail(f"{table}.{column} must contain a JSON array.")


def pg_url() -> str:
    explicit = os.getenv("NIRANTARA_MIGRATOR_DATABASE_URL", "").strip()
    if explicit:
        if explicit.startswith("postgresql+psycopg://"):
            return explicit.replace("postgresql+psycopg://", "postgresql://", 1)
        if explicit.startswith("postgresql://"):
            return explicit
        fail("NIRANTARA_MIGRATOR_DATABASE_URL must use PostgreSQL/Psycopg.")
    password = os.getenv("NIRANTARA_MIGRATOR_PASSWORD", "")
    if not password:
        fail("NIRANTARA_MIGRATOR_PASSWORD is missing from .env.db.")
    url = URL.create(
        "postgresql+psycopg",
        username=os.getenv("NIRANTARA_MIGRATOR_USER", "nirantara_migrator"),
        password=password,
        host=os.getenv("NIRANTARA_DB_HOST", "127.0.0.1"),
        port=int(os.getenv("NIRANTARA_DB_PORT", "5433")),
        database=os.getenv("POSTGRES_DB", "nirantara"),
    )
    return url.render_as_string(hide_password=False).replace("postgresql+psycopg://", "postgresql://", 1)


def read_source(path: Path):
    if not path.is_file():
        fail(f"SQLite backup not found: {path}")
    con = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only=ON")
    integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity != "ok":
        con.close()
        fail(f"SQLite integrity check failed: {integrity}")
    violations = con.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        con.close()
        fail(f"SQLite foreign_key_check reported {len(violations)} violations.")
    data = {}
    for table in TABLE_ORDER:
        data[table] = [dict(r) for r in con.execute(f'SELECT * FROM "{table}"').fetchall()]
    con.close()
    return data


def org_for(parent_map: dict, key: str, table: str, row: dict) -> str:
    value = parent_map.get(key)
    if value is None:
        fail(f"Cannot derive tenant for {table} row; missing parent {key}.")
    return value


def enrich_rows(data: dict[str, list[dict]]) -> dict[str, list[dict]]:
    orgs = {r["id"] for r in data["organizations"]}
    users = {r["id"]: r["organization_id"] for r in data["users"]}
    teams = {r["id"]: r["organization_id"] for r in data["teams"]}
    assets = {r["id"]: r["organization_id"] for r in data["assets"]}
    incidents = {r["id"]: r["organization_id"] for r in data["incidents"]}

    # Reject invalid or partially populated coordinates before attempting PostGIS inserts.
    for table in ("teams", "assets", "incidents"):
        for row in data[table]:
            lat, lon = row.get("latitude"), row.get("longitude")
            if (lat is None) != (lon is None):
                fail(f"{table} row {row.get('id')} has only one coordinate; latitude/longitude must both be present or both be NULL.")
            if lat is not None and (not -90 <= float(lat) <= 90 or not -180 <= float(lon) <= 180):
                fail(f"{table} row {row.get('id')} has out-of-range coordinates.")
            if table in ("assets", "incidents") and (lat is None or lon is None):
                fail(f"{table} row {row.get('id')} requires valid coordinates.")

    for table in ("users", "teams", "assets", "incidents", "device_checkins", "idempotency_records", "notifications", "duplicate_candidates", "app_settings"):
        for row in data[table]:
            if row.get("organization_id") not in orgs:
                fail(f"{table} row references an unknown organization.")

    # Derive and validate tenant keys for child tables that did not carry them in SQLite.
    for row in data["sessions"]:
        row["organization_id"] = org_for(users, row["user_id"], "sessions", row)

    for row in data["team_members"]:
        team_org = org_for(teams, row["team_id"], "team_members", row)
        user_org = org_for(users, row["user_id"], "team_members", row)
        if team_org != user_org:
            fail("Cross-organization team_members relationship found in SQLite backup.")
        row["organization_id"] = team_org

    for table in ("assignments", "incident_events", "attachments", "repair_submissions", "emergency_acknowledgements"):
        for row in data[table]:
            org = org_for(incidents, row["incident_id"], table, row)
            row["organization_id"] = org
            person_fields = {
                "assignments": ("primary_technician_id", "assigned_by"),
                "incident_events": ("actor_id",),
                "attachments": ("uploader_id",),
                "repair_submissions": ("technician_id", "reviewed_by"),
                "emergency_acknowledgements": ("dispatcher_id",),
            }[table]
            for field in person_fields:
                user_id = row.get(field)
                if user_id is not None and org_for(users, user_id, table, row) != org:
                    fail(f"Cross-organization {table}.{field} relationship found.")
            if table == "assignments" and org_for(teams, row["team_id"], table, row) != org:
                fail("Cross-organization assignment team relationship found.")

    for row in data["duplicate_candidates"]:
        org = row["organization_id"]
        if incidents.get(row["incident_id"]) != org or incidents.get(row["candidate_id"]) != org:
            fail("Cross-organization duplicate candidate relationship found.")
        if row.get("reviewed_by") and users.get(row["reviewed_by"]) != org:
            fail("Cross-organization duplicate reviewer relationship found.")

    for row in data["notifications"]:
        if row.get("user_id") and users.get(row["user_id"]) != row["organization_id"]:
            fail("Cross-organization notification recipient found.")

    for row in data["device_checkins"]:
        if users.get(row["user_id"]) != row["organization_id"]:
            fail("Cross-organization device check-in owner found.")

    for table, rows in data.items():
        for row in rows:
            json_validate(table, row)
            for column in DATE_COLUMNS.get(table, set()):
                if column in row:
                    row[column] = timestamp(row[column])

    return data


def insert_rows(conn, table: str, rows: list[dict]) -> int:
    if not rows:
        return 0
    for row in rows:
        columns = list(row.keys())
        expressions = ["%s"] * len(columns)
        values = [row[c] for c in columns]
        cols_sql = ",".join(f'"{c}"' for c in columns)
        vals_sql = ",".join(expressions)
        sql = f"INSERT INTO app.{table} ({cols_sql}) VALUES ({vals_sql})"
        conn.execute(sql, values)
    return len(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate the NIRANTARA SQLite backup to PostgreSQL/PostGIS.")
    parser.add_argument("--source", required=True, help="Path to nirantara_pre_postgres.sqlite")
    parser.add_argument("--report", default="", help="Optional path for migration count report")
    args = parser.parse_args()
    source = Path(args.source).expanduser().resolve()
    print(f"Reading verified SQLite backup: {source}")
    data = enrich_rows(read_source(source))
    source_counts = {table: len(rows) for table, rows in data.items()}
    # Session tokens are ephemeral authentication material. Deliberately revoke them
    # at database cutover so every user must authenticate again on the new database.
    invalidated_sessions = len(data["sessions"])
    data["sessions"] = []
    expected = {table: len(rows) for table, rows in data.items()}
    print("Source counts:", source_counts)
    print(f"Authentication sessions intentionally invalidated at cutover: {invalidated_sessions}")

    conninfo = pg_url()
    migrated: dict[str, int] = {}
    with psycopg.connect(conninfo, row_factory=dict_row, connect_timeout=8) as conn:
        with conn.transaction():
            conn.execute("SET LOCAL ROLE nirantara_owner")
            conn.execute("SET LOCAL TIME ZONE 'UTC'")
            installed = conn.execute("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='postgis') AS ok").fetchone()["ok"]
            if not installed:
                fail("PostGIS is not installed in the destination database.")
            existing = conn.execute("SELECT COUNT(*) AS n FROM app.organizations").fetchone()["n"]
            if existing:
                fail("Destination app.organizations is not empty. Refusing to import over existing data.")
            for table in TABLE_ORDER:
                migrated[table] = insert_rows(conn, table, data[table])
            if migrated.get("sync_change_log", 0):
                conn.execute("SELECT setval(pg_get_serial_sequence('app.sync_change_log','cursor'), (SELECT COALESCE(MAX(cursor),1) FROM app.sync_change_log), true)")
            # Verify target counts inside the same transaction before committing.
            actual = {}
            for table in TABLE_ORDER:
                actual[table] = conn.execute(f"SELECT COUNT(*) AS n FROM app.{table}").fetchone()["n"]
            if actual != expected:
                fail(f"Record count mismatch. Expected {expected}; received {actual}.")
            # Validate every organization-scoped child relationship at the database layer.
            for table in ("users", "teams", "assets", "incidents", "sessions", "team_members", "assignments", "incident_events", "attachments", "idempotency_records", "notifications", "duplicate_candidates", "repair_submissions", "emergency_acknowledgements", "device_checkins", "sync_operations", "sync_change_log", "app_settings"):
                bad = conn.execute(
                    f"SELECT COUNT(*) AS n FROM app.{table} WHERE organization_id IS NULL"
                ).fetchone()["n"]
                if bad:
                    fail(f"Tenant ownership validation failed for {table}: {bad} rows without organization_id.")
            spatial = conn.execute("""
                SELECT
                  (SELECT COUNT(*) FROM app.assets WHERE location IS NULL) AS assets_missing,
                  (SELECT COUNT(*) FROM app.incidents WHERE location IS NULL) AS incidents_missing,
                  (SELECT COUNT(*) FROM app.assets WHERE abs(ST_Y(location::geometry)-latitude)>0.000000001 OR abs(ST_X(location::geometry)-longitude)>0.000000001) AS assets_mismatch,
                  (SELECT COUNT(*) FROM app.incidents WHERE abs(ST_Y(location::geometry)-latitude)>0.000000001 OR abs(ST_X(location::geometry)-longitude)>0.000000001) AS incidents_mismatch
            """).fetchone()
            if any(spatial[key] for key in ("assets_missing", "incidents_missing", "assets_mismatch", "incidents_mismatch")):
                fail(f"Spatial backfill verification failed: {dict(spatial)}")

    report = {
        "source": str(source),
        "source_record_counts": source_counts,
        "migrated_record_counts": migrated,
        "authentication_sessions_intentionally_invalidated": invalidated_sessions,
        "result": "success",
    }
    report_text = json.dumps(report, indent=2)
    print("\nMIGRATION VERIFIED")
    print(report_text)
    if args.report:
        Path(args.report).expanduser().resolve().write_text(report_text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"MIGRATION ABORTED: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
