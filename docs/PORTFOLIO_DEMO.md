# NIRANTARA portfolio demo walkthrough

**Live preview:** https://nirantara-portfolio.onrender.com

This guide is for portfolio reviewers and interview demonstrations. The hosted environment uses fictional Bengaluru sample data and shared role-based demonstration accounts. It is a public sandbox: use only the supplied fictional records. Do not submit real names, contact details, infrastructure locations, incident evidence or operational data.

## 1. Sign in

Open the live preview and select **Try technician demo** for direct access. For another role, choose its shortcut and then select **Sign in**:

- Try technician demo — `asha.technician@nirantara.local`
- Dispatcher — `rohan.dispatch@nirantara.local`
- Supervisor — `meera.supervisor@nirantara.local`
- Administrator — `admin@nirantara.local`

The shared public-demo password is displayed on the sign-in page. These are shared demo identities, not personal accounts. Actions may change the shared sample workspace for other visitors.

## 2. Demonstration sequence

Use the roles in this order to explain how the operational workflow connects:

1. **Technician:** inspect the field workspace, incident list and QR asset-scanning experience. Show how a field report is linked to an asset and a location.
2. **Dispatcher:** inspect the incident queue and operations map, then demonstrate team assignment and dispatch visibility.
3. **Technician:** demonstrate an authorized incident status update and repair submission workflow.
4. **Supervisor:** inspect the repair-review queue and explain why approval remains blocked while required evidence is still pending or unverified.
5. **Administrator:** inspect organization-level asset/team/user management and device synchronization monitoring.

Some actions may be restricted by the current record state or role. The demo contains synthetic example records and should be treated as an exploration environment rather than a disposable test tenant.

## 3. Offline synchronization demonstration

Offline support is implemented for the defined version-1 operation set: incident creation, supported status changes and repair submission.

[Watch the recorded walkthrough](https://nirantara-portfolio.onrender.com/static/demo/offline-walkthrough.mp4). It was captured against a local instance with fictional records.

To repeat the flow locally, use your browser’s developer tools to simulate a network disconnect:

1. Sign in while online and open the technician workspace.
2. Open **My profile** and enable offline unlock using a demonstration-only PIN.
3. Disconnect the browser network.
4. Create a fictional incident or perform a supported offline action.
5. Open **Sync centre** and confirm that the report is pending.
6. Reconnect. Look for the server acknowledgement and confirm the local queue is empty.

Do not use the public shared demo for sensitive records. Browser storage can be cleared by the browser or operating system; PIN encryption is not a substitute for managed device security.

## 4. Engineering points to explain

- **Backend:** FastAPI endpoints, role authorization, session cookies and CSRF validation.
- **Database:** PostgreSQL/PostGIS schema migrations, separate database roles, forced Row-Level Security and signed tenant context.
- **Distributed systems:** versioned offline operations, payload-hash validation, idempotency, change cursors and explicit conflict resolution.
- **Evidence integrity:** file validation, quarantine, malware-scanner integration, SHA-256 verification and authenticated downloads.
- **Delivery discipline:** automated CI, database migrations, synthetic seed data and deployment bootstrap checks.

## 5. Known limitations

The live portfolio demo may sleep when idle because it uses a free Render web-service plan. Cloud evidence persistence and malware scanning are not considered active until the live deployment configuration confirms a private S3-compatible bucket and a healthy ClamAV-compatible scanner.

The demo is not certified for emergency communications or safety-critical work. No real emergency notification is delivered. Offline support is limited to the operations listed above. The map uses network-provided tiles and is not a fully offline map package.
