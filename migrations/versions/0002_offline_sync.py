"""Add versioned offline synchronization journal and device lifecycle."""
from alembic import op

revision = "0002_offline_sync"
down_revision = "0001_postgres_tenant_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE app.device_checkins ADD COLUMN device_label TEXT NOT NULL DEFAULT 'Field device'")
    op.execute("ALTER TABLE app.device_checkins ADD COLUMN client_platform TEXT NOT NULL DEFAULT 'web'")
    op.execute("ALTER TABLE app.device_checkins ADD COLUMN last_cursor BIGINT NOT NULL DEFAULT 0")
    op.execute("ALTER TABLE app.device_checkins ADD COLUMN revoked_at TIMESTAMPTZ")
    op.execute("ALTER TABLE app.device_checkins ADD COLUMN created_at TIMESTAMPTZ NOT NULL DEFAULT now()")
    op.execute("ALTER TABLE app.repair_submissions ADD COLUMN client_operation_id TEXT")
    op.execute("CREATE UNIQUE INDEX uq_repair_submission_client_operation ON app.repair_submissions(organization_id, client_operation_id) WHERE client_operation_id IS NOT NULL")
    op.execute("ALTER TABLE app.device_checkins ADD CONSTRAINT uq_device_checkins_org_device UNIQUE (organization_id, device_id)")

    op.execute("""
        CREATE TABLE app.sync_operations (
            organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
            device_id TEXT NOT NULL,
            operation_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            operation_type TEXT NOT NULL,
            entity_id TEXT,
            base_version INTEGER,
            payload_hash TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('accepted','conflict','rejected','discarded')),
            response_json TEXT NOT NULL DEFAULT '{}',
            conflict_json TEXT NOT NULL DEFAULT '{}',
            server_cursor BIGINT NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            processed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            PRIMARY KEY (organization_id, device_id, operation_id),
            CONSTRAINT fk_sync_operation_user FOREIGN KEY (organization_id, user_id)
                REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
            CONSTRAINT fk_sync_operation_device FOREIGN KEY (organization_id, device_id)
                REFERENCES app.device_checkins(organization_id, device_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        )
    """)
    op.execute("""
        CREATE TABLE app.sync_change_log (
            cursor BIGSERIAL PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            entity_version INTEGER NOT NULL DEFAULT 1,
            change_type TEXT NOT NULL,
            changed_fields TEXT NOT NULL DEFAULT '[]',
            details_json TEXT NOT NULL DEFAULT '{}',
            actor_id TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute("CREATE INDEX idx_sync_operations_user_state ON app.sync_operations(organization_id,user_id,state,created_at DESC)")
    op.execute("CREATE INDEX idx_sync_operations_entity ON app.sync_operations(organization_id,entity_id,created_at DESC)")
    op.execute("CREATE INDEX idx_sync_change_tenant_cursor ON app.sync_change_log(organization_id,cursor)")
    op.execute("CREATE INDEX idx_sync_change_entity_version ON app.sync_change_log(organization_id,entity_type,entity_id,entity_version)")

    for table in ("sync_operations", "sync_change_log"):
        op.execute(f"ALTER TABLE app.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE app.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_owner_access ON app.{table} TO nirantara_owner USING (true) WITH CHECK (true)")
        op.execute(
            f"CREATE POLICY {table}_tenant_access ON app.{table} TO nirantara_app "
            "USING (organization_id = NULLIF(app.current_tenant_id(), '')) "
            "WITH CHECK (organization_id = NULLIF(app.current_tenant_id(), ''))"
        )

    # Runtime permissions remain tenant-scoped by FORCE RLS. The application cannot
    # delete sync history or alter immutable operation identity/hash columns.
    op.execute("GRANT SELECT, INSERT ON app.sync_operations TO nirantara_app")
    op.execute("GRANT UPDATE (base_version, state, response_json, conflict_json, server_cursor, processed_at) ON app.sync_operations TO nirantara_app")
    op.execute("GRANT SELECT, INSERT ON app.sync_change_log TO nirantara_app")
    op.execute("GRANT USAGE, SELECT ON SEQUENCE app.sync_change_log_cursor_seq TO nirantara_app")
    op.execute("GRANT UPDATE (device_label, client_platform, last_seen_at, reported_pending_count, last_cursor, revoked_at) ON app.device_checkins TO nirantara_app")
    op.execute("GRANT UPDATE (client_operation_id) ON app.repair_submissions TO nirantara_app")
    # Runtime SQL uses an explicit app,public search_path via the Psycopg connection
    # options in database.py. Avoid ALTER ROLE here: migrations run as the non-login
    # owner role, which should not need CREATEROLE privileges.


def downgrade() -> None:
    raise RuntimeError("Destructive downgrade is disabled. Restore from a verified backup or write a reviewed forward migration.")
