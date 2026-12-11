"""Initial PostgreSQL/PostGIS schema with tenant constraints and RLS.

The schema intentionally keeps identifiers as TEXT and JSON payload columns as TEXT
for lossless compatibility with the existing SQLite application. Timestamps are
upgraded to TIMESTAMPTZ and spatial columns are added alongside legacy lat/lon fields.
"""
import os

from alembic import op

revision = "0001_postgres_tenant_schema"
down_revision = None
branch_labels = None
depends_on = None

DDL = [
    """
    CREATE TABLE app.organizations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        timezone TEXT NOT NULL DEFAULT 'Asia/Kolkata',
        created_at TIMESTAMPTZ NOT NULL
    )
    """,
    """
    CREATE TABLE app.users (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('technician','dispatcher','supervisor','admin')),
        active SMALLINT NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
        created_at TIMESTAMPTZ NOT NULL,
        CONSTRAINT uq_users_org_id UNIQUE (organization_id, id)
    )
    """,
    """
    CREATE TABLE app.teams (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        name TEXT NOT NULL,
        skills TEXT NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(skills::jsonb) = 'array'),
        availability TEXT NOT NULL DEFAULT 'available' CHECK (availability IN ('available','busy','offline')),
        latitude DOUBLE PRECISION,
        longitude DOUBLE PRECISION,
        location geography(Point,4326),
        last_location_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL,
        CONSTRAINT uq_teams_org_id UNIQUE (organization_id, id),
        CONSTRAINT ck_teams_lat_lon_pair CHECK ((latitude IS NULL) = (longitude IS NULL)),
        CONSTRAINT ck_teams_latitude CHECK (latitude IS NULL OR latitude BETWEEN -90 AND 90),
        CONSTRAINT ck_teams_longitude CHECK (longitude IS NULL OR longitude BETWEEN -180 AND 180),
        CONSTRAINT uq_teams_org_name UNIQUE (organization_id, name)
    )
    """,
    """
    CREATE TABLE app.assets (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        asset_code TEXT NOT NULL,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        latitude DOUBLE PRECISION NOT NULL CHECK (latitude BETWEEN -90 AND 90),
        longitude DOUBLE PRECISION NOT NULL CHECK (longitude BETWEEN -180 AND 180),
        location geography(Point,4326) NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        qr_token TEXT NOT NULL UNIQUE,
        created_at TIMESTAMPTZ NOT NULL,
        CONSTRAINT uq_assets_org_id UNIQUE (organization_id, id),
        CONSTRAINT uq_assets_org_code UNIQUE (organization_id, asset_code)
    )
    """,
    """
    CREATE TABLE app.incidents (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        reporter_id TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        category TEXT NOT NULL,
        reported_severity TEXT NOT NULL CHECK (reported_severity IN ('low','medium','high','critical')),
        priority TEXT NOT NULL CHECK (priority IN ('low','medium','high','critical')),
        status TEXT NOT NULL CHECK (status IN ('reported','triaged','assigned','accepted','in_progress','repair_submitted','awaiting_verification','rework_required','closed','duplicate','cancelled')),
        latitude DOUBLE PRECISION NOT NULL CHECK (latitude BETWEEN -90 AND 90),
        longitude DOUBLE PRECISION NOT NULL CHECK (longitude BETWEEN -180 AND 180),
        location geography(Point,4326) NOT NULL,
        location_label TEXT NOT NULL DEFAULT '',
        asset_id TEXT,
        team_id TEXT,
        primary_technician_id TEXT,
        version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
        client_operation_id TEXT,
        public_safety_flag SMALLINT NOT NULL DEFAULT 0 CHECK (public_safety_flag IN (0,1)),
        public_safety_validated SMALLINT NOT NULL DEFAULT 0 CHECK (public_safety_validated IN (0,1)),
        sla_ack_due TIMESTAMPTZ,
        sla_assign_due TIMESTAMPTZ,
        sla_resolve_due TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        closed_at TIMESTAMPTZ,
        canonical_incident_id TEXT,
        CONSTRAINT uq_incidents_org_id UNIQUE (organization_id, id),
        CONSTRAINT uq_incidents_org_operation UNIQUE (organization_id, client_operation_id),
        CONSTRAINT fk_incidents_reporter FOREIGN KEY (organization_id, reporter_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_incidents_asset FOREIGN KEY (organization_id, asset_id) REFERENCES app.assets(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_incidents_team FOREIGN KEY (organization_id, team_id) REFERENCES app.teams(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_incidents_technician FOREIGN KEY (organization_id, primary_technician_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_incidents_canonical FOREIGN KEY (organization_id, canonical_incident_id) REFERENCES app.incidents(organization_id, id) DEFERRABLE INITIALLY DEFERRED
    )
    """,
    """
    CREATE TABLE app.sessions (
        token_hash TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        csrf_token TEXT NOT NULL,
        user_id TEXT NOT NULL,
        expires_at TIMESTAMPTZ NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        CONSTRAINT fk_sessions_user FOREIGN KEY (organization_id, user_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE app.team_members (
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        team_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        PRIMARY KEY (organization_id, team_id, user_id),
        CONSTRAINT fk_team_members_team FOREIGN KEY (organization_id, team_id) REFERENCES app.teams(organization_id, id) ON UPDATE RESTRICT ON DELETE CASCADE,
        CONSTRAINT fk_team_members_user FOREIGN KEY (organization_id, user_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE app.assignments (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        incident_id TEXT NOT NULL,
        team_id TEXT NOT NULL,
        primary_technician_id TEXT,
        assigned_by TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active',
        created_at TIMESTAMPTZ NOT NULL,
        CONSTRAINT fk_assignments_incident FOREIGN KEY (organization_id, incident_id) REFERENCES app.incidents(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_assignments_team FOREIGN KEY (organization_id, team_id) REFERENCES app.teams(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_assignments_technician FOREIGN KEY (organization_id, primary_technician_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_assignments_actor FOREIGN KEY (organization_id, assigned_by) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE app.incident_events (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        incident_id TEXT NOT NULL,
        actor_id TEXT,
        event_type TEXT NOT NULL,
        details TEXT NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(details::jsonb) = 'object'),
        created_at TIMESTAMPTZ NOT NULL,
        CONSTRAINT fk_events_incident FOREIGN KEY (organization_id, incident_id) REFERENCES app.incidents(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_events_actor FOREIGN KEY (organization_id, actor_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE app.attachments (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        incident_id TEXT NOT NULL,
        uploader_id TEXT NOT NULL,
        original_name TEXT NOT NULL,
        stored_name TEXT NOT NULL,
        content_type TEXT NOT NULL,
        size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
        sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
        security_state TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        CONSTRAINT fk_attachments_incident FOREIGN KEY (organization_id, incident_id) REFERENCES app.incidents(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_attachments_uploader FOREIGN KEY (organization_id, uploader_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT uq_attachments_content UNIQUE (organization_id, incident_id, sha256)
    )
    """,
    """
    CREATE TABLE app.idempotency_records (
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        operation_id TEXT NOT NULL,
        request_hash TEXT NOT NULL,
        response_json TEXT NOT NULL CHECK (jsonb_typeof(response_json::jsonb) = 'object'),
        created_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (organization_id, operation_id)
    )
    """,
    """
    CREATE TABLE app.notifications (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        user_id TEXT,
        role_target TEXT,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        severity TEXT NOT NULL DEFAULT 'info',
        entity_type TEXT,
        entity_id TEXT,
        acknowledged SMALLINT NOT NULL DEFAULT 0 CHECK (acknowledged IN (0,1)),
        created_at TIMESTAMPTZ NOT NULL,
        CONSTRAINT fk_notifications_user FOREIGN KEY (organization_id, user_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE app.duplicate_candidates (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        incident_id TEXT NOT NULL,
        candidate_id TEXT NOT NULL,
        score DOUBLE PRECISION NOT NULL CHECK (score BETWEEN 0 AND 1),
        signals TEXT NOT NULL CHECK (jsonb_typeof(signals::jsonb) = 'object'),
        state TEXT NOT NULL DEFAULT 'pending',
        reviewed_by TEXT,
        created_at TIMESTAMPTZ NOT NULL,
        CONSTRAINT ck_duplicate_not_self CHECK (incident_id <> candidate_id),
        CONSTRAINT uq_duplicate_pair UNIQUE (organization_id, incident_id, candidate_id),
        CONSTRAINT fk_duplicate_incident FOREIGN KEY (organization_id, incident_id) REFERENCES app.incidents(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_duplicate_candidate FOREIGN KEY (organization_id, candidate_id) REFERENCES app.incidents(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_duplicate_reviewer FOREIGN KEY (organization_id, reviewed_by) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE app.repair_submissions (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        incident_id TEXT NOT NULL,
        technician_id TEXT NOT NULL,
        notes TEXT NOT NULL,
        checklist_json TEXT NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(checklist_json::jsonb) = 'object'),
        state TEXT NOT NULL,
        attempt_number INTEGER NOT NULL CHECK (attempt_number > 0),
        submitted_at TIMESTAMPTZ NOT NULL,
        reviewed_by TEXT,
        review_note TEXT,
        CONSTRAINT uq_repair_attempt UNIQUE (organization_id, incident_id, attempt_number),
        CONSTRAINT fk_repairs_incident FOREIGN KEY (organization_id, incident_id) REFERENCES app.incidents(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_repairs_technician FOREIGN KEY (organization_id, technician_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_repairs_reviewer FOREIGN KEY (organization_id, reviewed_by) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE app.emergency_acknowledgements (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        incident_id TEXT NOT NULL,
        dispatcher_id TEXT NOT NULL,
        acknowledged_at TIMESTAMPTZ NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        CONSTRAINT fk_emergency_ack_incident FOREIGN KEY (organization_id, incident_id) REFERENCES app.incidents(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_emergency_ack_dispatcher FOREIGN KEY (organization_id, dispatcher_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE app.device_checkins (
        device_id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        user_id TEXT NOT NULL,
        last_seen_at TIMESTAMPTZ NOT NULL,
        reported_pending_count INTEGER NOT NULL DEFAULT 0 CHECK (reported_pending_count >= 0),
        CONSTRAINT fk_device_checkins_user FOREIGN KEY (organization_id, user_id) REFERENCES app.users(organization_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE app.app_settings (
        organization_id TEXT NOT NULL REFERENCES app.organizations(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        setting_key TEXT NOT NULL,
        setting_value TEXT NOT NULL CHECK (jsonb_typeof(setting_value::jsonb) IS NOT NULL),
        PRIMARY KEY (organization_id, setting_key)
    )
    """,
]

INDEXES = [
    "CREATE INDEX idx_users_org_role ON app.users(organization_id, role, active)",
    "CREATE INDEX idx_sessions_org_user ON app.sessions(organization_id, user_id)",
    "CREATE INDEX idx_sessions_expiry ON app.sessions(expires_at)",
    "CREATE INDEX idx_teams_org_availability ON app.teams(organization_id, availability)",
    "CREATE INDEX idx_assets_org_category ON app.assets(organization_id, category)",
    "CREATE INDEX idx_assets_location_gist ON app.assets USING GIST(location)",
    "CREATE INDEX idx_incidents_org_status ON app.incidents(organization_id, status)",
    "CREATE INDEX idx_incidents_org_priority ON app.incidents(organization_id, priority)",
    "CREATE INDEX idx_incidents_created ON app.incidents(organization_id, created_at DESC)",
    "CREATE INDEX idx_incidents_location_gist ON app.incidents USING GIST(location)",
    "CREATE INDEX idx_events_incident_created ON app.incident_events(organization_id, incident_id, created_at)",
    "CREATE INDEX idx_assignments_active ON app.assignments(organization_id, incident_id, status)",
    "CREATE INDEX idx_attachments_incident ON app.attachments(organization_id, incident_id, created_at)",
    "CREATE INDEX idx_notifications_user_unread ON app.notifications(organization_id, user_id, acknowledged, created_at DESC)",
    "CREATE INDEX idx_notifications_role_unread ON app.notifications(organization_id, role_target, acknowledged, created_at DESC)",
    "CREATE INDEX idx_duplicates_pending ON app.duplicate_candidates(organization_id, state, score DESC)",
    "CREATE INDEX idx_repairs_incident_attempt ON app.repair_submissions(organization_id, incident_id, attempt_number DESC)",
    "CREATE INDEX idx_devices_org_last_seen ON app.device_checkins(organization_id, last_seen_at DESC)",
]

TENANT_TABLES = [
    "users", "teams", "assets", "incidents", "sessions", "team_members",
    "assignments", "incident_events", "attachments", "idempotency_records",
    "notifications", "duplicate_candidates", "repair_submissions",
    "emergency_acknowledgements", "device_checkins", "app_settings",
]


def upgrade() -> None:
    # PostGIS is installed by the database bootstrap, never silently created by an app migration.
    installed = op.get_bind().exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='postgis')"
    ).scalar_one()
    if not installed:
        raise RuntimeError("PostGIS must be installed before applying NIRANTARA migrations.")
    pgcrypto = op.get_bind().exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='pgcrypto')"
    ).scalar_one()
    if not pgcrypto:
        raise RuntimeError("pgcrypto must be installed before applying signed tenant-context policies.")
    tenant_context_secret = os.getenv("NIRANTARA_TENANT_CONTEXT_SECRET", "")
    if len(tenant_context_secret) < 64:
        raise RuntimeError("NIRANTARA_TENANT_CONTEXT_SECRET must be at least 64 characters and must be stored in the private environment.")

    for statement in DDL:
        op.execute(statement)

    # The signing key is deliberately inaccessible to the runtime role. RLS policies
    # validate a transaction-local tenant ID against an HMAC, so SQL that only changes
    # app.tenant_id cannot impersonate another organization.
    op.execute("""
        CREATE TABLE app.tenant_context_secrets (
            singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
            secret_key BYTEA NOT NULL CHECK (octet_length(secret_key) >= 32),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute("ALTER TABLE app.tenant_context_secrets OWNER TO nirantara_owner")
    op.get_bind().exec_driver_sql(
        "INSERT INTO app.tenant_context_secrets(singleton, secret_key) VALUES (TRUE, convert_to(%s, 'UTF8'))",
        (tenant_context_secret,),
    )
    op.execute("""
        CREATE FUNCTION app.current_tenant_id()
        RETURNS TEXT
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, app, public
        AS $$
        DECLARE
            requested_tenant TEXT;
            supplied_signature TEXT;
            signing_secret BYTEA;
            expected_signature TEXT;
        BEGIN
            requested_tenant := NULLIF(current_setting('app.tenant_id', true), '');
            supplied_signature := NULLIF(current_setting('app.tenant_sig', true), '');
            IF requested_tenant IS NULL OR supplied_signature IS NULL THEN
                RETURN NULL;
            END IF;
            SELECT secret_key INTO signing_secret
              FROM app.tenant_context_secrets WHERE singleton = TRUE;
            IF signing_secret IS NULL THEN
                RETURN NULL;
            END IF;
            expected_signature := encode(
                public.hmac(convert_to(requested_tenant, 'UTF8'), signing_secret, 'sha256'),
                'hex'
            );
            IF expected_signature = lower(supplied_signature) THEN
                RETURN requested_tenant;
            END IF;
            RETURN NULL;
        END;
        $$
    """)
    op.execute("ALTER FUNCTION app.current_tenant_id() OWNER TO nirantara_owner")
    op.execute("REVOKE ALL ON FUNCTION app.current_tenant_id() FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION app.current_tenant_id() TO nirantara_app")

    # Keep legacy latitude/longitude fields and the canonical PostGIS point synchronized.
    op.execute("""
        CREATE FUNCTION app.sync_location_from_coordinates()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        SET search_path = pg_catalog, app
        AS $$
        BEGIN
            IF NEW.latitude IS NULL OR NEW.longitude IS NULL THEN
                NEW.location := NULL;
            ELSE
                NEW.location := public.ST_SetSRID(
                    public.ST_MakePoint(NEW.longitude, NEW.latitude), 4326
                )::public.geography;
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute("ALTER FUNCTION app.sync_location_from_coordinates() OWNER TO nirantara_owner")
    op.execute("REVOKE ALL ON FUNCTION app.sync_location_from_coordinates() FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION app.sync_location_from_coordinates() TO nirantara_app")
    op.execute("GRANT EXECUTE ON FUNCTION app.sync_location_from_coordinates() TO nirantara_owner")
    for table in ("teams", "assets", "incidents"):
        op.execute(
            f"CREATE TRIGGER trg_{table}_sync_location "
            f"BEFORE INSERT OR UPDATE OF latitude, longitude ON app.{table} "
            "FOR EACH ROW EXECUTE FUNCTION app.sync_location_from_coordinates()"
        )

    for statement in INDEXES:
        op.execute(statement)

    # Explicitly index the tenant key. RLS predicates and composite FKs use this key repeatedly.
    for table in ["organizations", *TENANT_TABLES]:
        key = "id" if table == "organizations" else "organization_id"
        if table != "organizations":
            op.execute(f"CREATE INDEX ix_{table}_organization_id ON app.{table} ({key})")

    # FORCE RLS even for table owners. The non-login owner role has a narrowly-scoped
    # owner policy for migrations and security-definer authentication functions.
    for table in ["organizations", *TENANT_TABLES]:
        op.execute(f"ALTER TABLE app.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE app.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_owner_access ON app.{table} "
            "TO nirantara_owner USING (true) WITH CHECK (true)"
        )
        tenant_expression = "id" if table == "organizations" else "organization_id"
        op.execute(
            f"CREATE POLICY {table}_tenant_access ON app.{table} "
            f"TO nirantara_app USING ({tenant_expression} = NULLIF(app.current_tenant_id(), '')) "
            f"WITH CHECK ({tenant_expression} = NULLIF(app.current_tenant_id(), ''))"
        )

    # Narrow authentication lookup functions. The runtime role cannot SELECT sessions
    # directly; it can only look up one login identity or one opaque session token hash.
    op.execute("""
        CREATE FUNCTION app.auth_login_lookup(p_email TEXT)
        RETURNS TABLE (
            id TEXT, organization_id TEXT, name TEXT, email TEXT,
            password_hash TEXT, role TEXT, active SMALLINT, created_at TIMESTAMPTZ
        )
        LANGUAGE SQL
        SECURITY DEFINER
        SET search_path = pg_catalog, app
        AS $$
            SELECT u.id, u.organization_id, u.name, u.email,
                   u.password_hash, u.role, u.active, u.created_at
            FROM app.users AS u
            WHERE lower(u.email) = lower(p_email) AND u.active = 1
            LIMIT 1
        $$
    """)
    op.execute("ALTER FUNCTION app.auth_login_lookup(TEXT) OWNER TO nirantara_owner")
    op.execute("REVOKE ALL ON FUNCTION app.auth_login_lookup(TEXT) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION app.auth_login_lookup(TEXT) TO nirantara_app")

    op.execute("""
        CREATE FUNCTION app.auth_session_lookup(p_token_hash TEXT)
        RETURNS TABLE (
            csrf_token TEXT, expires_at TIMESTAMPTZ,
            id TEXT, organization_id TEXT, name TEXT, email TEXT,
            role TEXT, active SMALLINT
        )
        LANGUAGE SQL
        SECURITY DEFINER
        SET search_path = pg_catalog, app
        AS $$
            SELECT s.csrf_token, s.expires_at,
                   u.id, u.organization_id, u.name, u.email,
                   u.role, u.active
            FROM app.sessions AS s
            JOIN app.users AS u
              ON u.organization_id = s.organization_id
             AND u.id = s.user_id
            WHERE s.token_hash = p_token_hash
            LIMIT 1
        $$
    """)
    op.execute("ALTER FUNCTION app.auth_session_lookup(TEXT) OWNER TO nirantara_owner")
    op.execute("REVOKE ALL ON FUNCTION app.auth_session_lookup(TEXT) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION app.auth_session_lookup(TEXT) TO nirantara_app")

    op.execute("""
        CREATE FUNCTION app.auth_delete_session(p_organization_id TEXT, p_token_hash TEXT, p_user_id TEXT)
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, app
        AS $$
        DECLARE deleted_count INTEGER;
        BEGIN
            IF p_organization_id IS DISTINCT FROM app.current_tenant_id() THEN
                RETURN FALSE;
            END IF;
            DELETE FROM app.sessions
             WHERE organization_id = p_organization_id
               AND token_hash = p_token_hash
               AND user_id = p_user_id;
            GET DIAGNOSTICS deleted_count = ROW_COUNT;
            RETURN deleted_count > 0;
        END;
        $$
    """)
    op.execute("ALTER FUNCTION app.auth_delete_session(TEXT,TEXT,TEXT) OWNER TO nirantara_owner")
    op.execute("REVOKE ALL ON FUNCTION app.auth_delete_session(TEXT,TEXT,TEXT) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION app.auth_delete_session(TEXT,TEXT,TEXT) TO nirantara_app")

    op.execute("""
        CREATE FUNCTION app.auth_delete_user_sessions(p_organization_id TEXT, p_user_id TEXT)
        RETURNS INTEGER
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, app
        AS $$
        DECLARE deleted_count INTEGER;
        BEGIN
            IF p_organization_id IS DISTINCT FROM app.current_tenant_id() THEN
                RETURN 0;
            END IF;
            DELETE FROM app.sessions
             WHERE organization_id = p_organization_id
               AND user_id = p_user_id;
            GET DIAGNOSTICS deleted_count = ROW_COUNT;
            RETURN deleted_count;
        END;
        $$
    """)
    op.execute("ALTER FUNCTION app.auth_delete_user_sessions(TEXT,TEXT) OWNER TO nirantara_owner")
    op.execute("REVOKE ALL ON FUNCTION app.auth_delete_user_sessions(TEXT,TEXT) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION app.auth_delete_user_sessions(TEXT,TEXT) TO nirantara_app")

    # Runtime grants: least privilege by table and operation.
    op.execute("GRANT USAGE ON SCHEMA app TO nirantara_app")
    op.execute("GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA app TO nirantara_app")
    op.execute("REVOKE ALL ON app.tenant_context_secrets FROM PUBLIC, nirantara_app")
    # Password hashes are returned only by the narrowly-scoped login lookup function.
    op.execute("REVOKE SELECT, INSERT ON app.users FROM nirantara_app")
    op.execute("GRANT SELECT (id, organization_id, name, email, role, active, created_at) ON app.users TO nirantara_app")
    op.execute("GRANT INSERT (id, organization_id, name, email, password_hash, role, created_at) ON app.users TO nirantara_app")
    # Column-level UPDATE grants keep the runtime identity from changing tenant IDs,
    # ownership fields, reporter identity, coordinates, role membership, or audit payloads.
    op.execute("GRANT UPDATE (active) ON app.users TO nirantara_app")
    op.execute("GRANT UPDATE (team_id, primary_technician_id, status, version, updated_at, public_safety_validated, canonical_incident_id, closed_at) ON app.incidents TO nirantara_app")
    op.execute("GRANT UPDATE (status) ON app.assignments TO nirantara_app")
    op.execute("GRANT UPDATE (security_state) ON app.attachments TO nirantara_app")
    op.execute("GRANT UPDATE (acknowledged) ON app.notifications TO nirantara_app")
    op.execute("GRANT UPDATE (state, reviewed_by) ON app.duplicate_candidates TO nirantara_app")
    op.execute("GRANT UPDATE (state, reviewed_by, review_note) ON app.repair_submissions TO nirantara_app")
    op.execute("GRANT UPDATE (user_id, last_seen_at, reported_pending_count) ON app.device_checkins TO nirantara_app")
    op.execute("GRANT UPDATE (setting_value) ON app.app_settings TO nirantara_app")
    op.execute("GRANT DELETE ON app.team_members TO nirantara_app")
    op.execute("GRANT INSERT ON app.sessions TO nirantara_app")
    op.execute("REVOKE SELECT, UPDATE, DELETE, TRUNCATE ON app.sessions FROM nirantara_app")
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON app.incident_events FROM nirantara_app")
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON app.idempotency_records FROM nirantara_app")
    op.execute("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON app.organizations FROM nirantara_app")
    op.execute("REVOKE DELETE, TRUNCATE ON app.incidents, app.users, app.assets, app.teams, app.attachments, app.assignments, app.notifications, app.duplicate_candidates, app.repair_submissions, app.emergency_acknowledgements, app.device_checkins, app.app_settings FROM nirantara_app")

    # Ensure default privileges remain narrowly scoped for tables added by later migrations.
    op.execute("ALTER DEFAULT PRIVILEGES FOR ROLE nirantara_owner IN SCHEMA app GRANT SELECT, INSERT ON TABLES TO nirantara_app")
    op.execute("ALTER DEFAULT PRIVILEGES FOR ROLE nirantara_owner IN SCHEMA app GRANT USAGE, SELECT ON SEQUENCES TO nirantara_app")


def downgrade() -> None:
    raise RuntimeError(
        "Destructive downgrade is intentionally disabled for the production tenant schema. "
        "Use a reviewed forward migration and a verified backup/restore rehearsal instead."
    )
