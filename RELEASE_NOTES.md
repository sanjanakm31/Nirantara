# NIRANTARA Portfolio Release 1.2.0

Release date: 11 December 2026

This release consolidates the three portfolio pillars: offline synchronization, secure evidence handling, and multi-role geographic coordination. It also corrects the Alembic migration dependency so the PostgreSQL history resolves as `0001 -> 0002`, and changes the recommended cloud topology to Render web service + Neon PostgreSQL.

## Main portfolio capabilities

- Four role-based workspaces: field technician, dispatcher, supervisor and administrator.
- MapLibre geographic workspace with incident clusters, density, asset and team overlays; optional OSRM-compatible routing.
- Versioned offline operation protocol for incident creation, supported status transitions and repair submission.
- AES-GCM encrypted browser workspace/queue, per-user offline PIN, emergency-first ordering, idempotency keys, SHA-256 payload/file checks, server change cursors, post-refresh cursor acknowledgements, version conflicts, explicit retry/discard and administrator device revocation.
- Private evidence quarantine and authenticated download; file signature/size checks, SHA-256 integrity verification, optional ClamAV fail-closed scanning and S3-compatible object storage.
- PostgreSQL 18/PostGIS schema, 19 forced-RLS application tables, signed tenant context and same-tenant composite relationships.
- Render Blueprint for a web-only service connected to Neon PostgreSQL; Neon `neon_superuser` bootstrap detection; constrained owner/migrator/runtime role creation; bootstrap-secret removal before Uvicorn starts; synthetic seed import and tenant-isolation startup verification.
- Windows local launcher, GitHub push helper, CI and Render + Neon deployment documentation.
- PWA shell cache version bumped so installed browsers re-fetch the updated release assets.

## Automated verification in the build environment

- `pytest -q`: **22 passed** (2 FastAPI lifespan deprecation warnings).
- Python compilation for app/database/migrations/scripts: passed.
- Alembic graph resolution: `0001_postgres_tenant_schema -> 0002_offline_sync` (head) passed.
- `node --check static/app.js`: passed.
- Synthetic seed SQLite integrity check: `ok`; foreign-key check: 0 violations.
- Seed data: 1 fictional organization, 4 role identities, 3 teams, 5 assets, 4 incidents.
- Importer read/transform validation against the synthetic seed: passed (19 source tables).
- Fake S3 tests: private quarantine write, promotion and credential fail-closed checks passed.
- Static package scan: private `.env`, `.env.db`, local SQLite data and backup files excluded (only the fictional `seed/nirantara_demo.sqlite` is shipped).

## Not performed by this release process

- No connection to the user's Windows Docker daemon, private `.env.db`, private SQLite database or private backups was made.
- No live Neon role creation, PostGIS extension setup, Alembic migration, cloud seed import or two-tenant RLS test was run.
- No GitHub push or live Render deployment was performed; these require the owner's account actions.
- The build container could not run browser UI E2E navigation (Chromium navigation was blocked by the build environment). API integration tests cover the offline operations and evidence workflow; supported-browser/device testing remains required.
- No real S3 bucket/ClamAV scanner was configured; S3 behaviour uses a fake provider in unit tests.
- No independent penetration test, safety certification, privacy review or real-organization operational acceptance was performed.

## Safety boundary

The public deployment uses only fictional seed data and shared demo accounts. Do not enter personal, customer, location-sensitive or real infrastructure information. It is not certified for emergency response or physical infrastructure control. Read `PRODUCTION_READINESS.md`, `docs/OFFLINE_SYNC_PROTOCOL.md` and `docs/SECURE_EVIDENCE.md` before any real organizational use.
