# NIRANTARA production database runbook

## Current scope

This package adds a PostgreSQL/PostGIS runtime adapter, a versioned Alembic schema, a one-time SQLite import, composite tenant constraints, forced PostgreSQL Row-Level Security, least-privilege runtime grants, and two-tenant isolation tests.

The first cutover must be rehearsed with a verified SQLite backup. The original SQLite database is intentionally retained as a rollback source.

## Local migration

1. Confirm the PostgreSQL/PostGIS container is healthy.
2. Keep `.env.db` private; it must contain `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `NIRANTARA_MIGRATOR_PASSWORD`, and `NIRANTARA_APP_PASSWORD`.
3. Run `MIGRATE_DATABASE_TO_POSTGRES.bat` from the project folder.
4. Inspect `postgres_migration_report.json` in the selected backup folder.
5. Run the application with `RUN_NIRANTARA_POSTGRES_LOCAL.bat` only after migration and tenant-isolation tests pass.
6. Run all API and end-to-end tests before considering cutover complete.

The importer intentionally does not migrate authentication session rows. It reports their
count as `authentication_sessions_intentionally_invalidated`; all users must sign in again
against the PostgreSQL-backed application after cutover.

The migration refuses to import into a non-empty `app.organizations` table. If it fails, the import transaction rolls back. Do not drop the database volume or rerun role creation as a troubleshooting shortcut.

## Backup and restore rehearsal

Create a local logical backup:

```powershell
.\scripts\backup_postgres.ps1
```

Rehearse restoring it into a separate temporary database:

```powershell
.\scripts\restore_rehearsal.ps1 -BackupFile "C:\path\to\nirantara_YYYYMMDD_HHMMSS.dump"
```

The local backup script also copies `data/evidence` and `data/quarantine`, because file objects are not stored inside PostgreSQL. Store backups outside the project directory, protect access, and copy them to a separate encrypted storage location. Local `pg_dump` backups are not point-in-time recovery.

## Managed production database requirements

A local Docker container cannot provide managed backups or managed PITR. Before real production use, deploy to an approved managed PostgreSQL service (preferred AWS RDS PostgreSQL in `ap-south-1`, subject to cost approval) and configure:

- Private subnets; no public database endpoint.
- TLS required for application connections.
- KMS encryption at rest and encrypted automated backups.
- Automated backups and a formally approved retention period (14 days is a proposed starting setting, not a legal retention policy).
- Point-in-time recovery enabled and tested.
- Deletion protection and restricted snapshot permissions.
- Separate production credentials in a secret manager; never `.env.db` on a server or in Git.
- Monitoring for storage, connections, CPU, replication/backup health, failed logins and long-running queries.
- A tested restore into an isolated instance, with documented RPO/RTO approved by the operating organization.

Do not represent local Docker backups as PITR. PITR is only complete after the managed provider reports it enabled and a restore to a chosen recovery timestamp has been demonstrated.

## Retention policy

Do not automatically delete incidents, repairs, emergency acknowledgements, audit events, or evidence until the operating organization has approved retention, legal hold, privacy and regulatory requirements. Backup retention and business-record retention are separate policies. The current application schema intentionally preserves operational and audit records; implement scheduled retention only after written policy approval and a dry-run report.

The schema migration requires both PostGIS and `pgcrypto`. The local migration runner installs `pgcrypto` using the bootstrap identity before applying Alembic. For managed PostgreSQL, install/verify this extension through the approved database administrator path before migrating.

## Security boundaries

- `nirantara_app` is a runtime role, not an owner or superuser.
- `nirantara_migrator` can explicitly `SET ROLE nirantara_owner` for Alembic migrations; it does not inherit owner permissions automatically.
- All tenant-owned tables use `FORCE ROW LEVEL SECURITY`.
- Child rows carry `organization_id` and composite foreign keys to prevent cross-tenant relationships.
- Login/session lookup uses narrow `SECURITY DEFINER` functions; the runtime role cannot select the global sessions table directly.
- The app sets a transaction-local tenant ID plus HMAC signature for every authenticated database transaction. The signing key is held in a private table unavailable to the runtime role.
- The application role cannot directly select user password hashes or the tenant signing secret.
- Audit events and idempotency records are append-only for the runtime role.

## Go-live blockers

This migration workstream does not by itself certify the whole product as production-ready. Before real operational data is used, complete independent security review, application API and UI test suites, emergency escalation integration tests, malware-scanner deployment, object-storage encryption/backup/retention, secret management, TLS, monitoring/alerting, disaster recovery, and organization-approved operational procedures.
