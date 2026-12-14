# NIRANTARA

**Offline-aware infrastructure incident reporting and field-operations coordination.**

[![NIRANTARA CI](https://github.com/sanjanakm31/Nirantara/actions/workflows/ci.yml/badge.svg)](https://github.com/sanjanakm31/Nirantara/actions/workflows/ci.yml) · **[Live portfolio preview](https://nirantara-portfolio.onrender.com)** · **[Architecture](docs/ARCHITECTURE.md)** · **[Demo walkthrough](docs/PORTFOLIO_DEMO.md)**

**[Watch the offline reporting walkthrough](https://nirantara-portfolio.onrender.com/static/demo/offline-walkthrough.mp4)** · From a technician’s offline report to server acknowledgement. Recorded in a local sandbox with fictional data.

To explore the live sandbox, select **Try technician demo** on the sign-in page.

Nirantara brings technicians, dispatchers, supervisors and administrators into one operational workspace. It is built as a FastAPI application with a responsive web/PWA frontend, a SQLite local demo, and a PostgreSQL/PostGIS deployment path with tenant-scoped row-level security.

> **Portfolio demo only:** the bundled Bengaluru map markers, organizations, assets, people and incidents are fictional demonstration records. Nirantara is not certified for emergency response, public-safety dispatch, water/electricity control, or other safety-critical operations. Never enter real personal, customer, location-sensitive or infrastructure data into the public demo.

## Run locally — Windows

1. Extract the ZIP to any folder.
2. Double-click **`START_NIRANTARA.bat`** (or `RUN_NIRANTARA.bat`).
3. The launcher creates `.venv` if needed, installs dependencies, starts the local SQLite demo and opens `http://127.0.0.1:8765`.
4. Keep the terminal window open while using the application. Press `Ctrl+C` in that window to stop it.

The local demo uses synthetic records and these demonstration identities:

| Role | Email |
|---|---|
| Technician | `asha.technician@nirantara.local` |
| Dispatcher | `rohan.dispatch@nirantara.local` |
| Supervisor | `meera.supervisor@nirantara.local` |
| Administrator | `admin@nirantara.local` |

**Local demo password (all roles):** `Nirantara!2026`

The local launcher binds to `127.0.0.1` only. It does not use Docker, PostgreSQL or `.env.db`.

## Public portfolio deployment — Render + Neon

The recommended portfolio deployment runs the FastAPI web service on Render and PostgreSQL 18 + PostGIS on Neon. The Render Blueprint creates only the web service and prompts for the Neon `DATABASE_URL` as a secret. The startup script uses the Neon project-owner connection for one-time role/extension/schema bootstrap, creates constrained owner/migrator/runtime roles, applies Alembic migrations, imports the synthetic demo seed once, runs tenant-isolation checks, and removes bootstrap/migrator credentials before the long-running web process starts.

See **[DEPLOY_TO_RENDER.md](DEPLOY_TO_RENDER.md)**. In brief:

1. Create a Neon project in Singapore (`AWS ap-southeast-1`) and copy its **direct, unpooled** project-owner connection string with SSL enabled.
2. Create an empty GitHub repository. Do not add a README, license or `.gitignore` there.
3. From this folder, double-click `PUSH_TO_GITHUB.bat` and paste the empty repository HTTPS URL.
4. In Render, choose **New → Blueprint**, connect that repository, and paste the Neon connection string into the `DATABASE_URL` secret prompt.
5. Wait for the service to report **Live**. Render assigns the final `onrender.com` URL; it cannot be known until the service is created.

Use the Neon project-owner role created by the Neon Console/API, which inherits Neon’s `neon_superuser` role membership. Do not use a SQL-created limited role as the bootstrap URL. The Render startup fails closed if role creation, PostGIS/pgcrypto installation, migrations or tenant-isolation verification fail.

Do not upload `.env`, `.env.db`, local SQLite databases, Docker volumes, private backups or real user data. The push helper checks for common private files before committing.

### Hosting limitations

The Render free web service can spin down after inactivity and its filesystem is ephemeral; a first request may be slow while it wakes. Neon quotas, compute autosuspend, retention and paid features depend on the current plan. Check the current provider dashboards before confirming any paid resource. Do not use ephemeral local evidence storage for persistent cloud uploads; configure a private S3-compatible bucket and a healthy malware scanner as described in `DEPLOY_TO_RENDER.md`.

## What is implemented

- Role-aware technician, dispatcher, supervisor and administrator workspaces.
- Authentication with password hashing, HttpOnly session cookies and CSRF validation.
- API security response headers and per-process login throttling.
- Incident reporting, lifecycle transitions, assignment and event history.
- Location-aware incident and asset map using MapLibre and OpenFreeMap.
- QR code generation and QR token resolution for registered assets.
- Supervisor review and repair approval workflow.
- Evidence file signature/type/dimension validation, SHA-256 integrity checks and a private quarantine lifecycle.
- Authenticated evidence downloads; quarantined, rejected or hash-mismatched evidence is blocked. S3-compatible private object storage is supported for durable cloud evidence.
- Approval fails closed while evidence is pending or not verified clean; optional ClamAV scanning promotes clean evidence only.
- Duplicate-incident candidate scoring with human review.
- Encrypted offline workspace and operation queue using Web Crypto AES-GCM with per-user PIN-derived keys.
- Versioned offline operation protocol for incident creation, permitted status changes and repair submission; emergency-first queue ordering; idempotency and payload-hash checks; cursor-based change feed; explicit server acknowledgements; version conflict detection and user-directed resolution; device enrollment and administrator revocation.
- PWA shell caching, role-specific sync monitoring, CSV export, audit and operational analytics.
- PostgreSQL/PostGIS schema migration, tenant-scoped RLS, signed tenant context and cross-tenant foreign-key constraints.
- Automated API/database-adapter tests and GitHub Actions CI.

## Architecture

- **API:** FastAPI + Uvicorn, Python 3.13.
- **Database:** SQLite for local single-user demonstration; Neon PostgreSQL 18 + PostGIS for the cloud portfolio environment.
- **Migrations:** Alembic; versioned schema lives in `migrations/`.
- **Persistence security:** migration/owner/runtime database roles; forced row-level security on tenant tables; signed transaction-local tenant context; least-privilege grants.
- **Frontend:** HTML, CSS and JavaScript PWA; MapLibre GL JS; browser IndexedDB for offline queue storage.
- **Evidence:** local private storage for development or S3-compatible private object storage for cloud hosting; quarantine and clean prefixes; SHA-256 checked on retrieval and before rescanning; ClamAV integration is optional and fail-closed.
- **Offline synchronization:** version-1 operation journal (`incident.create`, `incident.status`, `incident.repair.submit`), device registry/revocation, idempotent push, server change cursor, optimistic version checks, field-aware conflict handling and explicit cursor acknowledgements.
- **Geographic coordination:** Locally served MapLibre GL JS 6.21.0 for incident, asset, team, cluster and density layers, with a clickable incident list when the map is unavailable; OSRM-compatible driving directions are optional and require an approved routing endpoint.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the system architecture diagram and trust boundaries, [`docs/PORTFOLIO_DEMO.md`](docs/PORTFOLIO_DEMO.md) for a reviewer walkthrough, [`docs/OFFLINE_SYNC_PROTOCOL.md`](docs/OFFLINE_SYNC_PROTOCOL.md) for operation lifecycle and conflict semantics, and [`docs/SECURE_EVIDENCE.md`](docs/SECURE_EVIDENCE.md) for evidence quarantine, scanning and storage controls.

## Local PostgreSQL migration (existing developer installation)

The separate local migration scripts are for preserving and moving an existing local SQLite dataset into a PostgreSQL container. They are not needed to run the portfolio ZIP or deploy the synthetic public demo. Keep local `.env.db` private. The public Render service does not read `.env.db` and does not import your local SQLite database.

## Offline synchronization scope and limits

The versioned offline engine is implemented for the following operations: incident creation, supported incident status transitions, and technician repair submissions. Pending operations and attached evidence are encrypted in the browser vault; operations are ordered emergency-first; retries are idempotent; the server records payload hashes and operation outcomes; clients pull a cursor-based change feed; stale writes are checked against entity versions; overlapping changes become explicit conflicts; users can retry or discard conflicts; and administrators can revoke enrolled devices.

This is not a claim that every screen is fully editable offline. Asset/team administration, dispatcher assignment, supervisor approvals, organization settings, user management and external notification delivery remain online-only. The current change-feed client refreshes the authorized workspace snapshot before it acknowledges a received cursor. MapLibre's map tiles, geocoding and road routing need a network connection; map overlays and cached incident records can still be reviewed offline. Browser storage/PIN encryption is not equivalent to OS-managed profiles or hardware-backed key storage. A device revocation blocks future server synchronization but cannot remotely erase data already held by a device.

## Operational limits and real-organization go-live work

This is a portfolio engineering build, not a certified emergency communications product or a fully operated safety-critical production service. Before an organization uses it operationally, the following require provider configuration and independent validation:

- Configure a private S3-compatible bucket with public access blocked, encryption at rest, lifecycle/retention and backup policies; configure and monitor a real malware scanner such as ClamAV. Without a healthy scanner, evidence remains `PENDING_SCAN` and repair approval stays blocked.
- Configure a durable notification outbox, external delivery provider, retry/dead-letter handling, duty-roster escalation and end-to-end acknowledgement monitoring. In-app notifications are not emergency delivery.
- Select a contracted tile/geocoding/routing provider with quotas, service commitments and offline-data rights. The sample public map style is not an SLA-backed service; OSRM routing is disabled until configured.
- Add verified email/invitation/password-recovery and MFA/SSO according to the organization's identity policy.
- Configure managed database backups/PITR and restore drills, retention/legal-hold policy, centralized observability, shared/distributed rate limiting, alerting, dependency scanning and incident response.
- Complete supported-browser/device E2E testing, load testing, independent threat modelling and penetration testing, privacy review, and organization-specific operational acceptance.

The browser offline queue does not prove delivery to dispatch: an offline report is only received after the server acknowledges synchronization. Emergency procedures must still be followed independently while disconnected. Public demo local evidence storage is ephemeral unless a private object-storage provider is configured. Never enter real customer, personal, location-sensitive or infrastructure data into the public demo.

## Useful endpoints

- Health: `/api/health`
- OpenAPI: `/api/docs`
- API base: `/api`

## Quality checks

```bash
python -m compileall -q app.py database.py migrations scripts
node --check static/app.js
pytest -q
```

## License

No third-party map data, provider terms or external libraries are relicensed by this repository. Review all applicable provider and library licenses before public or commercial use.
