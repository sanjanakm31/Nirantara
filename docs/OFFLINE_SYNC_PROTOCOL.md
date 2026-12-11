# NIRANTARA offline synchronization protocol

Version: 1.0 operation schema (application release 1.2.0)

## Supported offline operations

The browser queue currently supports these versioned operations:

| Operation | Intended actor | Payload | Server behaviour |
|---|---|---|---|
| `incident.create` | Authenticated field user | Incident fields, optional asset, coordinates and provisional safety flag | Idempotently creates the incident, records the operation and emits a change-feed entry. Files are uploaded after the incident receives a server ID. |
| `incident.status` | Role-authorized user; field UI currently exposes technician accept/start-work actions | Incident ID, base version, target status and note | Validates role/assignment, checks the base version and either rebases a non-overlapping change or records a conflict. |
| `incident.repair.submit` | Assigned technician/reporter | Incident ID, base version, repair notes/checklist and evidence files | Requires the evidence upload to exist first, then stores an idempotent repair submission. Pending/unscanned evidence keeps the repair in `EVIDENCE_PENDING`. |

The operation envelope contains `schema_version`, UUID `operation_id`, `operation_type`, optional `entity_id`, `base_version`, payload and client creation time. The server hashes the canonical payload. Reusing an operation ID with different content is rejected with HTTP 409.

## Lifecycle

```mermaid
flowchart TD
  A[Technician creates or updates work offline] --> B[Encrypt operation and attachments in IndexedDB]
  B --> C[Emergency-first persistent queue]
  C --> D[Reconnect and authenticate]
  D --> E[Enroll/check device and verify revocation state]
  E --> F[Upload attachments with SHA-256 idempotency]
  F --> G[Push operation with base_version]
  G --> H{Server validation}
  H -->|Accepted| I[Persist server operation result]
  H -->|Overlapping update| J[Persist explicit conflict]
  J --> K[User retries or keeps server version]
  K --> G
  I --> L[Pull authorized change feed]
  L --> M[Refresh and save workspace snapshot]
  M --> N[Acknowledge cursor]
  N --> O[Remove local queue item]
```

A local queue row is removed only after the server acknowledges the operation and all related file uploads finish. Upload retries use SHA-256 duplicate detection; operation retries use the operation UUID and canonical payload hash. A response lost in transit can therefore be retried without intentionally duplicating an incident, repair submission or attachment.

## Change feed and conflicts

- The server assigns monotonically increasing change cursors in `sync_change_log`.
- Each enrolled device stores an acknowledged cursor. Cursor acknowledgements cannot move backwards or exceed the server's current cursor.
- Change-feed results are scoped to the authenticated organization; technicians only receive changes for incidents they reported or are assigned to.
- Before acknowledging a non-empty change page, the browser refreshes and persists its authorized workspace snapshot. If refresh fails, the cursor is not acknowledged and the page can be replayed.
- Status changes include the server entity version. If only unrelated fields changed, a status update can be rebased. If the same field changed, the operation is kept as a conflict for an explicit `retry` or `discard` decision.
- Repair submission conflicts are conservative: any version change requires the technician to review and explicitly retry against the latest incident version.

## Device lifecycle

- A device ID is UUID-based and scoped in browser storage per user identity.
- Device enrollment binds it to an organization and user. A different identity cannot reuse it.
- Administrators can revoke a device. Revocation blocks later check-ins, change pulls and operation pushes.
- Revocation cannot erase browser storage on a device that is offline or no longer controlled by the organization.

## Local protection

- The local workspace snapshot and pending operation payloads/files are encrypted with AES-GCM (256-bit key).
- A per-user random salt and PBKDF2-HMAC-SHA-256 (250,000 iterations) derive the local key from an offline unlock PIN.
- The offline PIN is not a server login credential. Online authentication is required before queued work can synchronize.
- A browser-only vault is not equivalent to operating-system account separation, MDM or hardware-backed keys. Do not use this build to hold sensitive real-world infrastructure records on unmanaged shared devices.

## Explicit limitations

Offline support does **not** currently cover asset/team/user administration, dispatch assignment, supervisor approval, organization settings or emergency notification delivery. Map tiles, geocoding and road routing require network/provider access; the cached workspace can show cached incident data and queued records, but the basemap is not an offline tile package. Browser data can be cleared by the user, the browser or the operating system. Local storage quota and device/browser behaviour must be tested on each supported device.

An offline public-safety flag is provisional. It is not delivered to dispatch until a server acknowledgement, and server acceptance is not the same as dispatcher acknowledgement. Follow the organization's independent emergency procedure while disconnected.
