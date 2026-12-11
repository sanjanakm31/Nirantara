#!/usr/bin/env python3
"""Destructive-free, temporary two-tenant RLS and composite-FK verification."""
from __future__ import annotations

import os
import uuid
import hmac
import hashlib
from dotenv import load_dotenv
from sqlalchemy.engine import URL
import psycopg
from psycopg.errors import InsufficientPrivilege, ForeignKeyViolation

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BASE, ".env"), override=False)
load_dotenv(os.path.join(BASE, ".env.db"), override=False)


def tenant_signature(tenant_id: str) -> str:
    secret = os.getenv("NIRANTARA_TENANT_CONTEXT_SECRET", "")
    if len(secret) < 64:
        raise RuntimeError("NIRANTARA_TENANT_CONTEXT_SECRET is missing or too short.")
    return hmac.new(secret.encode("utf-8"), tenant_id.encode("utf-8"), hashlib.sha256).hexdigest()


def set_tenant_context(conn, tenant_id: str) -> None:
    conn.execute(
        "SELECT set_config('app.tenant_id', %s, true), set_config('app.tenant_sig', %s, true)",
        (tenant_id, tenant_signature(tenant_id)),
    )


def fetch_named_row(cursor) -> dict:
    """Convert a Psycopg tuple row into a mapping using its result column names."""
    row = cursor.fetchone()
    if row is None:
        return {}
    return dict(zip((column.name for column in cursor.description), row))


def url_for(user: str, password_key: str) -> str:
    explicit_key = "NIRANTARA_MIGRATOR_DATABASE_URL" if user == "nirantara_migrator" else "NIRANTARA_DATABASE_URL"
    explicit = os.getenv(explicit_key, "").strip()
    if explicit:
        return explicit.replace("postgresql+psycopg://", "postgresql://", 1)
    password = os.getenv(password_key, "")
    if not password:
        raise RuntimeError(f"Missing {password_key} in .env.db")
    value = URL.create(
        "postgresql+psycopg",
        username=user,
        password=password,
        host=os.getenv("NIRANTARA_DB_HOST", "127.0.0.1"),
        port=int(os.getenv("NIRANTARA_DB_PORT", "5433")),
        database=os.getenv("POSTGRES_DB", "nirantara"),
    )
    return value.render_as_string(hide_password=False).replace("postgresql+psycopg://", "postgresql://", 1)


def main() -> None:
    migrator_url = url_for("nirantara_migrator", "NIRANTARA_MIGRATOR_PASSWORD")
    app_url = url_for("nirantara_app", "NIRANTARA_APP_PASSWORD")
    org_b = str(uuid.uuid4())
    team_b = str(uuid.uuid4())
    user_b = str(uuid.uuid4())
    device_b = str(uuid.uuid4())
    user_a = None
    org_a = None

    with psycopg.connect(migrator_url, connect_timeout=8) as owner_conn:
        with owner_conn.transaction():
            owner_conn.execute("SET LOCAL ROLE nirantara_owner")
            org_a = owner_conn.execute("SELECT id FROM app.organizations ORDER BY created_at LIMIT 1").fetchone()[0]
            user_a = owner_conn.execute(
                "SELECT id FROM app.users WHERE organization_id=%s ORDER BY created_at LIMIT 1", (org_a,)
            ).fetchone()[0]
            owner_conn.execute(
                "INSERT INTO app.organizations(id,name,timezone,created_at) VALUES(%s,%s,'UTC',now())",
                (org_b, "__RLS_TEST_ORGANIZATION__"),
            )
            owner_conn.execute(
                "INSERT INTO app.teams(id,organization_id,name,skills,availability,created_at) VALUES(%s,%s,%s,'[]','available',now())",
                (team_b, org_b, "__RLS_TEST_TEAM__"),
            )
            owner_conn.execute(
                "INSERT INTO app.users(id,organization_id,name,email,password_hash,role,active,created_at) VALUES(%s,%s,%s,%s,%s,'technician',1,now())",
                (user_b, org_b, "__RLS_TEST_USER__", f"{user_b}@rls.invalid", "not-a-real-password-hash"),
            )
            owner_conn.execute(
                "INSERT INTO app.device_checkins(device_id,organization_id,user_id,last_seen_at,reported_pending_count,device_label,client_platform,last_cursor,created_at) VALUES(%s,%s,%s,now(),0,'RLS test device','web',0,now())",
                (device_b, org_b, user_b),
            )
            owner_conn.execute(
                "INSERT INTO app.sync_operations(organization_id,device_id,operation_id,user_id,operation_type,payload_hash,state,created_at,processed_at) VALUES(%s,%s,%s,%s,'incident.create',%s,'accepted',now(),now())",
                (org_b, device_b, str(uuid.uuid4()), user_b, "a" * 64),
            )
            owner_conn.execute(
                "INSERT INTO app.sync_change_log(organization_id,entity_type,entity_id,entity_version,change_type,changed_fields,details_json,created_at) VALUES(%s,'incident','__RLS_TEST_INCIDENT__',1,'incident.created','[]','{}',now())",
                (org_b,),
            )

    try:
        with psycopg.connect(app_url, connect_timeout=8) as app_conn:
            role_cursor = app_conn.execute("""
                SELECT
                    (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user) AS bypass_rls,
                    has_table_privilege(current_user, 'app.sessions', 'SELECT') AS can_read_sessions,
                    has_table_privilege(current_user, 'app.sessions', 'DELETE') AS can_delete_sessions,
                    has_table_privilege(current_user, 'app.tenant_context_secrets', 'SELECT') AS can_read_tenant_secret,
                    has_column_privilege(current_user, 'app.users', 'role', 'UPDATE') AS can_change_user_role,
                    has_column_privilege(current_user, 'app.users', 'password_hash', 'SELECT') AS can_read_password_hash,
                    has_column_privilege(current_user, 'app.users', 'email', 'SELECT') AS can_read_user_email,
                    has_column_privilege(current_user, 'app.users', 'organization_id', 'UPDATE') AS can_change_user_tenant,
                    has_column_privilege(current_user, 'app.incidents', 'organization_id', 'UPDATE') AS can_change_incident_tenant,
                    has_column_privilege(current_user, 'app.device_checkins', 'organization_id', 'UPDATE') AS can_change_device_tenant,
                    has_column_privilege(current_user, 'app.incidents', 'status', 'UPDATE') AS can_update_incident_status,
                    has_table_privilege(current_user, 'app.sync_operations', 'SELECT') AS can_read_sync_operations,
                    has_table_privilege(current_user, 'app.sync_operations', 'INSERT') AS can_insert_sync_operations,
                    has_table_privilege(current_user, 'app.sync_operations', 'DELETE') AS can_delete_sync_operations,
                    has_column_privilege(current_user, 'app.sync_operations', 'organization_id', 'UPDATE') AS can_change_sync_tenant,
                    has_column_privilege(current_user, 'app.sync_operations', 'payload_hash', 'UPDATE') AS can_change_sync_hash,
                    has_table_privilege(current_user, 'app.sync_change_log', 'UPDATE') AS can_update_sync_change_log,
                    has_table_privilege(current_user, 'app.sync_change_log', 'DELETE') AS can_delete_sync_change_log,
                    has_function_privilege(current_user, 'app.auth_session_lookup(text)', 'EXECUTE') AS can_lookup_session,
                    has_function_privilege(current_user, 'app.auth_delete_session(text,text,text)', 'EXECUTE') AS can_revoke_session
            """)
            role_checks = fetch_named_row(role_cursor)
            if (
                role_checks["bypass_rls"]
                or role_checks["can_read_sessions"]
                or role_checks["can_delete_sessions"]
                or role_checks["can_read_tenant_secret"]
                or not role_checks["can_read_user_email"]
                or role_checks["can_change_user_role"]
                or role_checks["can_read_password_hash"]
                or role_checks["can_change_user_tenant"]
                or role_checks["can_change_incident_tenant"]
                or role_checks["can_change_device_tenant"]
                or not role_checks["can_update_incident_status"]
                or not role_checks["can_lookup_session"]
                or not role_checks["can_revoke_session"]
                or not role_checks["can_read_sync_operations"]
                or not role_checks["can_insert_sync_operations"]
                or role_checks["can_delete_sync_operations"]
                or role_checks["can_change_sync_tenant"]
                or role_checks["can_change_sync_hash"]
                or role_checks["can_update_sync_change_log"]
                or role_checks["can_delete_sync_change_log"]
            ):
                raise AssertionError(f"Runtime authentication/column privilege boundary is incorrect: {role_checks}")

            rls_cursor = app_conn.execute("""
                SELECT count(*) AS protected_tables,
                       count(*) FILTER (WHERE c.relrowsecurity AND c.relforcerowsecurity) AS forced_tables
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'app' AND c.relkind = 'r'
                  AND c.relname NOT IN ('alembic_version','tenant_context_secrets')
            """)
            rls_checks = fetch_named_row(rls_cursor)
            if rls_checks["protected_tables"] != 19 or rls_checks["forced_tables"] != 19:
                raise AssertionError(f"Expected 19 forced-RLS application tables; found {rls_checks}")
            with app_conn.transaction():
                set_tenant_context(app_conn, org_a)
                visible_orgs = app_conn.execute("SELECT count(*) FROM app.organizations").fetchone()[0]
                visible_team_b = app_conn.execute(
                    "SELECT count(*) FROM app.teams WHERE id=%s", (team_b,)
                ).fetchone()[0]
                if visible_orgs != 1 or visible_team_b != 0:
                    raise AssertionError(
                        f"RLS read isolation failed: visible_orgs={visible_orgs}, foreign_team={visible_team_b}"
                    )

            # A foreign tenant's sync journal and change feed must remain invisible.
            with app_conn.transaction():
                set_tenant_context(app_conn, org_a)
                foreign_sync_ops = app_conn.execute(
                    "SELECT count(*) FROM app.sync_operations WHERE organization_id=%s", (org_b,)
                ).fetchone()[0]
                foreign_changes = app_conn.execute(
                    "SELECT count(*) FROM app.sync_change_log WHERE organization_id=%s", (org_b,)
                ).fetchone()[0]
                if foreign_sync_ops != 0 or foreign_changes != 0:
                    raise AssertionError("RLS exposed another tenant's offline synchronization metadata.")

            # A tenant-A sync record cannot refer to a device enrolled by tenant B.
            try:
                with app_conn.transaction():
                    set_tenant_context(app_conn, org_a)
                    app_conn.execute(
                        "INSERT INTO app.sync_operations(organization_id,device_id,operation_id,user_id,operation_type,payload_hash,state,created_at,processed_at) VALUES(%s,%s,%s,%s,'incident.create',%s,'accepted',now(),now())",
                        (org_a, device_b, str(uuid.uuid4()), user_a, "f" * 64),
                    )
            except ForeignKeyViolation:
                pass
            else:
                raise AssertionError("Composite tenant FK allowed a sync operation to reference another tenant's device.")

            # Changing only the tenant GUC while retaining tenant A's signature must
            # not grant visibility into tenant B.
            with app_conn.transaction():
                set_tenant_context(app_conn, org_a)
                app_conn.execute("SELECT set_config('app.tenant_id', %s, true)", (org_b,))
                forged_visible = app_conn.execute("SELECT count(*) FROM app.organizations").fetchone()[0]
                resolved_context = app_conn.execute("SELECT app.current_tenant_id()").fetchone()[0]
                if forged_visible != 0 or resolved_context is not None:
                    raise AssertionError("Signed tenant context accepted a forged tenant ID.")

            # The row policy must reject writes for another tenant.
            try:
                with app_conn.transaction():
                    set_tenant_context(app_conn, org_a)
                    app_conn.execute(
                        "INSERT INTO app.teams(id,organization_id,name,skills,availability,created_at) VALUES(%s,%s,%s,'[]','available',now())",
                        (str(uuid.uuid4()), org_b, "__RLS_SHOULD_REJECT__"),
                    )
            except InsufficientPrivilege:
                pass
            else:
                raise AssertionError("RLS allowed the application role to insert into another tenant.")

            # Correct tenant context but a foreign team's ID must still fail the composite FK.
            try:
                with app_conn.transaction():
                    set_tenant_context(app_conn, org_a)
                    app_conn.execute(
                        "INSERT INTO app.team_members(organization_id,team_id,user_id) VALUES(%s,%s,%s)",
                        (org_a, team_b, user_a),
                    )
            except ForeignKeyViolation:
                pass
            else:
                raise AssertionError("Composite tenant FK allowed a cross-organization team membership.")

        print("TENANT ISOLATION TESTS PASSED")
        print("- Application role sees only its selected organization.")
        print("- RLS rejects cross-tenant writes.")
        print("- Changing the tenant GUC without a valid HMAC signature grants no tenant visibility.")
        print("- Composite foreign keys reject cross-tenant relationships.")
        print("- Runtime role cannot read/delete sessions directly; narrow auth functions are executable.")
        print("- Password hashes and the tenant signing secret cannot be selected directly by the runtime role.")
        print("- Sensitive user/tenant ownership columns cannot be updated by the runtime role.")
        print("- All 19 application tables have ENABLE and FORCE ROW LEVEL SECURITY.")
    finally:
        with psycopg.connect(migrator_url, connect_timeout=8) as owner_conn:
            with owner_conn.transaction():
                owner_conn.execute("SET LOCAL ROLE nirantara_owner")
                owner_conn.execute("DELETE FROM app.sync_operations WHERE organization_id=%s", (org_b,))
                owner_conn.execute("DELETE FROM app.sync_change_log WHERE organization_id=%s", (org_b,))
                owner_conn.execute("DELETE FROM app.device_checkins WHERE organization_id=%s", (org_b,))
                owner_conn.execute("DELETE FROM app.teams WHERE id=%s AND organization_id=%s", (team_b, org_b))
                owner_conn.execute("DELETE FROM app.users WHERE id=%s AND organization_id=%s", (user_b, org_b))
                owner_conn.execute("DELETE FROM app.organizations WHERE id=%s", (org_b,))


if __name__ == "__main__":
    main()
