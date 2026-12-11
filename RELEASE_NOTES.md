# NIRANTARA Portfolio Release 1.2.0 — hardening update

Release date: 11 December 2026

This release consolidates the three portfolio pillars: offline synchronization, secure evidence handling, and multi-role geographic coordination. The hardening update adds an explicit architecture/reviewer guide, documents private Cloudflare R2 setup, makes evidence quarantine precede malware scanning, strictly parses complete ClamAV verdicts, and modernizes CI/startup validation.

## Main portfolio capabilities

- Four role-based workspaces: field technician, dispatcher, supervisor and administrator.
- MapLibre geographic workspace with incident clusters, density, asset and team overlays; optional OSRM-compatible routing.
- Versioned offline operation protocol for incident creation, supported status transitions and repair submission.
- AES-GCM encrypted browser workspace/queue, per-user offline PIN, emergency-first ordering, idempotency keys, SHA-256 payload/file checks, server change cursors, post-refresh cursor acknowledgements, version conflicts, explicit retry/discard and administrator device revocation.
- Private evidence quarantine and authenticated download; file signature/size checks, SHA-256 integrity verification, optional ClamAV fail-closed scanning and S3-compatible object storage.
- PostgreSQL 18/PostGIS schema, 19 forced-RLS application tables, signed tenant context and same-tenant composite relationships.
- Render Blueprint for a web-only service connected to Neon PostgreSQL; Neon `neon_superuser` bootstrap detection; constrained owner/migrator/runtime role creation; bootstrap-secret removal before Uvicorn starts; synthetic seed import and tenant-isolation startup verification.
- Windows local launcher, GitHub push helper, CI and Render + Neon deployment documentation.
- System architecture diagram, reviewer-oriented portfolio walkthrough, and Cloudflare R2 configuration guide.
- Evidence is persisted in quarantine before the scanner is invoked; only an exact ClamAV `: OK` verdict is accepted, replies are read until the NUL terminator, and uncertain responses remain pending.
- Selecting S3-compatible evidence storage triggers a startup `HeadBucket` access check; unreachable buckets or denied credentials stop application startup.
- FastAPI initialization uses the lifespan interface; CI uses Node 24-compatible GitHub Actions, read-only repository token permissions, dependency consistency checks and Python test compilation.
- PWA shell cache version bumped so installed browsers re-fetch the updated release assets.

## Automated verification in the build environment

- `pytest -q`: **29 passed** (1 remaining Starlette/httpx TestClient deprecation warning); GitHub Actions run #30 passed.
- `python -m pip check`: passed.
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
- GitHub source updates were committed and CI-verified. A Render redeployment of the final hardening commits was not independently confirmed in this audit; inspect the service's latest deploy log before treating the updated preview as live.
- The build container could not run browser UI E2E navigation (Chromium navigation was blocked by the build environment). API integration tests cover the offline operations and evidence workflow; supported-browser/device testing remains required.
- No real R2 bucket or live ClamAV scanner was provisioned in the user's accounts. S3-compatible behaviour and scanner verdict handling are unit-tested with fakes; real provider permissions, encryption and scanner health remain deployment checks.
- No independent penetration test, safety certification, privacy review or real-organization operational acceptance was performed.

## Safety boundary

The public deployment uses only fictional seed data and shared demo accounts. Do not enter personal, customer, location-sensitive or real infrastructure information. It is not certified for emergency response or physical infrastructure control. Read `PRODUCTION_READINESS.md`, `docs/OFFLINE_SYNC_PROTOCOL.md` and `docs/SECURE_EVIDENCE.md` before any real organizational use.
