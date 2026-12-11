# NIRANTARA — Production readiness boundary

## Portfolio release status — 11 December 2026

The repository includes a local demo launcher, current synthetic seed, Render Blueprint, Render startup/bootstrap script, GitHub push helper, CI workflow, security response headers, per-process login throttling, versioned offline synchronization for the defined operations, and local/S3-compatible private evidence storage adapters. The public preview uses a separate managed PostgreSQL database and fictional seed records; it does not read or upload a developer's private `.env.db` or local SQLite database. The exact cloud environment must still complete its first-time role bootstrap, Alembic migration, seed import and tenant-isolation checks in Render logs before it is considered deployed.

This release is intended for **portfolio evaluation and demonstration**. It is not a certified production service and is not approved for real emergency response or sensitive infrastructure/customer data. Read `DEPLOY_TO_RENDER.md` for the hosting plan's limits and `README.md` for local use.

## Database work implemented in this source package

- PostgreSQL 18 / PostGIS 3.7 local database configuration.
- SQLAlchemy 2.x / Psycopg 3 runtime connection adapter for the current FastAPI query layer.
- Versioned Alembic initial PostgreSQL schema.
- Organization keys added to tenant-owned child records.
- Same-tenant composite foreign keys for assignments, incident references, evidence, repairs, memberships and acknowledgements.
- PostGIS `geography(Point,4326)` fields and GIST indexes for assets, incidents and optional team locations.
- Forced PostgreSQL Row-Level Security on the 19 application tables after the offline journal/change-feed migration.
- Separate non-login schema owner, migration login and restricted runtime login.
- Column-level UPDATE grants for fields used by the current application; audit and idempotency records remain append-only to the runtime role.
- Narrow security-definer functions for login/session lookup and session revocation.
- HMAC-signed transaction-local tenant context. The HMAC secret is stored in a private database table inaccessible to the runtime role and supplied to the application from the private environment.
- Read-only SQLite schema inspection, transactional one-time data import and row-count/foreign-key/tenant validation.
- Two-tenant RLS and composite-FK test harness, including the device-to-sync journal tenant relationship.
- Versioned offline operation journal, cursor change feed, device enrollment/revocation, payload idempotency, version checks, conflict capture and retry/discard flow for incident creation/status/repair-submission operations.
- Per-user AES-GCM browser vault and persistent queue with emergency-first ordering; server delivery is shown only after explicit acknowledgement.
- Private local/S3-compatible evidence storage, quarantine-to-clean promotion, authenticated download and SHA-256 integrity verification.
- Role-scoped device monitoring and geographic coordination overlays for incidents, assets, teams and optional routes.
- Local logical backup and isolated restore-rehearsal scripts.
- Read-only retention audit tool. It does not delete records.

## Must be run and verified on the deployment host

The following actions cannot be performed by a source-code package. Run them against the actual deployment environment and preserve their reports:

1. Fresh, consistent SQLite pre-cutover backup and attachment/quarantine copy.
2. Alembic upgrade against PostgreSQL/PostGIS.
3. SQLite data import and source/target count validation.
4. Two-tenant RLS, composite-FK and least-privilege tests.
5. Application API tests while connected to PostgreSQL.
6. PostgreSQL logical backup and isolated restore rehearsal.
7. A retention dry-run after an authorized organization has supplied a written retention policy.

The migration script refuses to import into a non-empty `app.organizations` table. If the import transaction fails, PostgreSQL changes from that import transaction roll back. The SQLite database is not deleted or modified by the migration script.

## Managed backups and PITR

A local Docker PostgreSQL container cannot provide managed point-in-time recovery. Before real production use, deploy to an approved managed PostgreSQL service (the preferred future AWS RDS PostgreSQL region is `ap-south-1`, subject to budget and approval) and configure:

- Private networking; no public database endpoint.
- TLS-required database connections.
- Encryption at rest and encrypted automated backups.
- A formally approved backup retention period and PITR window.
- Deletion protection, restricted snapshot permissions and monitoring.
- A restore into an isolated instance to a selected recovery timestamp.
- Documented and organization-approved RPO/RTO.
- Separate backup and evidence-object storage recovery procedures.

Local `pg_dump` backups are logical backups, not managed PITR. Store them outside the project, encrypt the destination volume or backup object, restrict access, and verify the SHA-256 manifest. PostgreSQL database backups do not include NIRANTARA's evidence and quarantine files; those are copied separately by the backup script.

## Retention governance

No real organization has supplied approved legal, contractual or regulatory retention periods. Therefore, this package does not invent retention values and does not automatically delete operational records.

Configure a tenant-specific `retention_policy` in `app_settings` only after written approval. Run `scripts/retention_audit.py --organization-id <id>` to produce a read-only candidate report. It never deletes data. Incidents, incident events, repair submissions, emergency acknowledgements and attachments require coordinated legal-hold, audit and object-storage review before any future purge process can be authorized.

## Tenant isolation trust boundary

- Every tenant-owned table uses `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- The application role has no `BYPASSRLS` and no schema ownership.
- Child rows carry an organization ID and use composite foreign keys to prevent cross-organization references.
- Runtime connections set transaction-local `app.tenant_id` and `app.tenant_sig` values. The signature is an HMAC over the authenticated organization ID.
- PostgreSQL validates the HMAC through a narrowly scoped `SECURITY DEFINER` function. Its signing key is stored in `app.tenant_context_secrets`, a private table that the runtime role cannot read.
- Changing only `app.tenant_id` while retaining the original signature does not change tenant visibility; the tenant-isolation test verifies this.
- The runtime role cannot directly select user password hashes, global session rows or the tenant signing secret.

Important: this protects against missing tenant predicates and arbitrary SQL that only changes the tenant-ID setting. It does not protect against a fully compromised application server or theft of both the runtime database credential and HMAC key. Production still requires secure coding, parameterized queries, restricted database networking, a secrets manager, independent security review and potentially separate per-tenant database roles or databases for higher-assurance deployments.

## Remaining product-wide production requirements

These are still go-live blockers for real organizations. Passing the local suite or getting a public Render URL does not complete them.

This database workstream does not complete the other NIRANTARA production workstreams. Before real operational or public-safety use, complete and independently test:

- Offline synchronization is implemented for the defined version-1 operation scope: incident creation, permitted status transitions and repair submission, including cursor pull/acknowledgement, idempotency, version conflicts and device revocation. The rest of the application (asset/team administration, assignment, supervisor approvals, settings and user management) is online-only; multi-device browser/OS-level recovery and MDM/hardware-backed keys still require device testing and organizational controls.
- Durable emergency notification outbox, delivery providers, retry/dead-letter handling, duty-roster escalation and acknowledgement monitoring.
- Production deployment must supply and monitor a ClamAV-compatible malware scanner and a configured private S3-compatible bucket with public access blocked, encryption, lifecycle/retention and backup. When S3 storage is selected, application startup performs a bucket-access check and fails closed if the endpoint or credentials cannot access the bucket. Resumable chunk uploads and an orphan-object reconciliation worker are not included; upload size is bounded and upload retries use file hashes for duplicate detection.
- The role-based geographic coordination UI and MapLibre layers are implemented. Contracted map/tile/geocoding/routing provider or self-hosted services with suitable service levels and rights are still required; OSRM routing is opt-in and not configured by default.
- Verified email delivery, invitation lifecycle, password reset, MFA/SSO where required and account recovery.
- Shared/distributed rate limiting (the included login throttle is process-local), centralized logs, monitoring, alerting, vulnerability scanning and dependency governance.
- Browser E2E testing, load tests, penetration testing, privacy review, threat modelling and operational acceptance testing.
- Organization-approved SLA values, emergency contacts, duty rosters, retention, location sharing and incident procedures.

Do not deploy default development credentials or a local development secret to a public network. Do not claim emergency-response certification or direct control of physical infrastructure.
