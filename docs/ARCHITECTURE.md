# NIRANTARA system architecture

NIRANTARA is an offline-aware incident reporting and field-operations coordination portfolio application. This document describes the implemented portfolio architecture, its trust boundaries, and the areas that deliberately remain outside the demo's operational scope.

## 1. High-level architecture

```mermaid
flowchart TB
    subgraph Client["Browser / PWA"]
        UI["Role-aware web interface"]
        VAULT["IndexedDB encrypted vault\nAES-GCM + PIN-derived key"]
        QUEUE["Offline operation queue\npriority + idempotency IDs"]
        UI <--> VAULT
        VAULT <--> QUEUE
    end

    subgraph Service["Render web service"]
        API["FastAPI API"]
        AUTH["Session authentication\nCSRF + role authorization"]
        SYNC["Offline sync API\noperation journal + change cursor"]
        EVIDENCE["Evidence validation\nSHA-256 + quarantine"]
        API --> AUTH
        API --> SYNC
        API --> EVIDENCE
    end

    subgraph Data["Neon PostgreSQL + PostGIS"]
        RLS["Forced Row-Level Security\nHMAC-signed tenant context"]
        DB["Tenant-owned operational data"]
        JOURNAL["Sync operations + change feed"]
        DB --- RLS
        JOURNAL --- RLS
    end

    subgraph Storage["Private object storage (configured separately)"]
        Q["Quarantine prefix"]
        CLEAN["Verified evidence prefix"]
    end

    SCAN["ClamAV-compatible scanner\nconfigured separately"]

    UI <-->|HTTPS| API
    QUEUE <-->|Authenticated push / pull\nexplicit acknowledgement| SYNC
    AUTH <--> RLS
    SYNC <--> JOURNAL
    EVIDENCE --> Q
    Q --> SCAN
    SCAN -->|Clean only| CLEAN
    CLEAN -->|Authenticated API download\nSHA-256 re-check| EVIDENCE
```

The local development launcher uses SQLite and local private directories. The public portfolio deployment is designed for Render + Neon PostgreSQL/PostGIS. Durable cloud evidence storage and malware scanning are separate provider integrations; the diagram shows the target integration, not proof that those providers are active in a given deployment.

## 2. Request and authorization boundary

1. A user authenticates with an email and password.
2. The server creates a random session token and stores only its SHA-256 hash in the session table.
3. The browser receives an HttpOnly session cookie and a CSRF token.
4. Mutating requests must pass CSRF validation and route-level role checks.
5. Tenant-scoped database operations run with a transaction-local organization ID and HMAC signature.
6. PostgreSQL Row-Level Security checks the signed tenant context. Composite foreign keys prevent relationships between records from different organizations.

The PostgreSQL deployment uses separate identities for schema ownership, migrations and normal application queries. The runtime identity is not the schema owner and does not receive broad access to authentication tables or the tenant signing secret.

## 3. Offline operation lifecycle

The browser encrypts supported offline records before persisting them in IndexedDB. An offline PIN is used to derive a local AES-GCM key through PBKDF2-HMAC-SHA-256. The PIN is not the online account password.

When connectivity returns:

1. The client authenticates and checks the enrolled device state.
2. Evidence attachments are uploaded separately and associated with their server-side incident.
3. Versioned operations are submitted with UUID operation IDs and a canonical payload hash.
4. The server accepts an operation once, returns the prior result for an identical retry, and rejects reuse of an operation ID with different content.
5. Entity version checks identify overlapping updates. Conflicts are surfaced for an explicit retry or discard decision.
6. The client pulls authorized changes, persists the refreshed workspace snapshot, and acknowledges the server cursor.
7. Local queue entries are removed only after server acknowledgement and required attachment upload completion.

Offline synchronization in this release covers incident creation, supported incident status changes and repair submission. It does not make all administration, dispatch and supervisor screens available offline.

## 4. Evidence security lifecycle

```mermaid
flowchart TD
    A["Authenticated upload"] --> B["Extension, signature, size and content validation"]
    B --> C["Calculate SHA-256"]
    C --> D["Private quarantine storage"]
    D --> E{"Scanner configured and reachable?"}
    E -->|No| F["PENDING_SCAN"]
    E -->|Yes| G{"Scanner verdict"}
    G -->|Clean| H["Promote to private evidence storage"]
    G -->|Malware found| I["REJECTED"]
    G -->|Unavailable / unclear| F
    H --> J["VERIFIED_CLEAN"]
    J --> K["Authenticated, tenant-authorized download"]
    K --> L["Recalculate and compare SHA-256"]
    L --> M["Return bytes only if digest matches"]
```

If no scanner is configured or the scanner is unavailable, evidence remains pending and repair approval is blocked. Evidence downloads pass through the application API; the application does not make evidence objects public.

For cloud persistence, configure a private S3-compatible bucket such as Cloudflare R2. Render's local filesystem is ephemeral and must not be used as the only copy of evidence that needs to persist.

## 5. Deployment topology

- **Web/API:** Render Python web service, bound to the assigned port.
- **Database:** Neon PostgreSQL with PostGIS.
- **Database bootstrap:** one-time owner connection creates constrained roles, enables extensions, applies Alembic migrations, imports the synthetic seed once and runs tenant-isolation checks.
- **Runtime:** the startup script removes bootstrap and migrator credentials before launching the long-lived web process.
- **Evidence:** S3-compatible private object storage configured by environment variables.
- **Malware scanning:** a separately hosted ClamAV-compatible service reachable only through an appropriately restricted network path.

## 6. Security and operational boundaries

This repository is a portfolio evaluation environment. It is not certified for emergency response, public-safety dispatch, or direct control of physical infrastructure.

Not included as a completed production capability:

- Emergency notification delivery, duty-roster escalation or delivery acknowledgement monitoring.
- Full offline administration, dispatch assignment, approvals or settings.
- Offline map tile packages and guaranteed offline geocoding/routing.
- Verified email delivery, account recovery, MFA or SSO.
- Shared/distributed rate limiting, centralized observability and a managed security operations process.
- Managed point-in-time recovery, tested organization-specific RPO/RTO or evidence-object restore drills.
- Browser/device certification, load testing, independent penetration testing, privacy review or operational acceptance.

The architecture is designed to demonstrate practical backend, database security, offline-first synchronization and evidence-integrity engineering. Do not interpret a successful CI run or a responding health endpoint as production certification.
