# Deploy NIRANTARA with Render + Neon

This is a **public portfolio deployment**, not a certified safety-critical service. Render hosts the FastAPI application; Neon provides PostgreSQL 18 + PostGIS. The deployment imports only the included fictional demonstration dataset. It never reads your Windows `.env.db`, local SQLite database, or local Docker volume.

## 1. Create the Neon PostgreSQL database

1. Create/sign in to a Neon account at [Neon Console](https://console.neon.tech/).
2. Create a new project named `nirantara-portfolio`.
3. Select a Singapore region (`AWS ap-southeast-1`) where available; choose PostgreSQL 18 if the project setup offers a version selector.
4. Under **Connect**, select the default project-owner role and copy its **direct (not pooled)** connection string. It should be a PostgreSQL URL and include `sslmode=require` (the startup script also enforces TLS in its parsed URL).
5. Keep this connection string private. Do not paste it into GitHub, source files, screenshots or this chat.

**Important role requirement:** Use the project-owner role created by the Neon Console/API. Neon grants these roles membership in `neon_superuser`, which provides effective `CREATEROLE` and extension-management privileges. Roles created manually using SQL do not automatically receive this membership. See [Neon role management](https://neon.com/docs/manage/roles).

The release bootstrap creates three separate project roles: `nirantara_owner` (non-login schema owner), `nirantara_migrator` (migration identity with controlled `SET ROLE` membership), and `nirantara_app` (restricted runtime identity). The web process keeps only the runtime connection URL; it removes the project-owner and migrator secrets after startup verification.

## 2. Push the project to GitHub

1. Create a new, empty repository on GitHub. Do not add a README, license or `.gitignore` there; this folder already contains them.
2. Extract this release ZIP and open its `NIRANTARA` folder.
3. Double-click `PUSH_TO_GITHUB.bat`, paste the HTTPS URL of the empty repository, and press Enter.
4. Complete GitHub authentication in the browser/credential prompt if asked.

The helper stages the source, checks that private environment/database files are not staged, commits and pushes the `main` branch. Never force-push a repository containing work you need to preserve.

## 3. Create the Render web service

1. Sign in to [Render](https://dashboard.render.com/).
2. Choose **New → Blueprint**.
3. Connect the GitHub repository you just pushed.
4. Render reads `render.yaml` and creates the `nirantara-portfolio` web service. It does not create a second database; the database is the Neon project you created in Step 1.
5. When Render requests the `DATABASE_URL` secret (the Blueprint uses `sync: false`), paste the Neon project-owner **direct** connection string. Do not expose it in source control.
6. Apply the Blueprint. Render generates the application signing key, tenant-context key and role passwords.
7. Open the Render web service's **Logs** tab. The start log should show PostgreSQL bootstrap/extension checks, Alembic migrations, synthetic seed import (first boot only), `TENANT ISOLATION TESTS PASSED`, then Uvicorn listening on `0.0.0.0`.
8. When the service reports **Live**, open the `onrender.com` URL shown in the Render dashboard.

Render web services must bind to `0.0.0.0` and the assigned `PORT`; the included startup script does this. The app is configured for the Singapore Render region to reduce latency to a Singapore Neon project. Render's `sync: false` environment variable prompts for the database URL during Blueprint creation; see the [Blueprint YAML reference](https://render.com/docs/blueprint-spec).

## 4. Configure durable cloud evidence storage (Cloudflare R2)

The application defaults to local disk for a zero-configuration preview. Render's web filesystem is ephemeral, so evidence files saved only to local disk are not durable across restarts/redeployments. Configure Cloudflare R2 before collecting evidence that must persist.

### Create a private bucket and scoped credentials

1. Open the [Cloudflare Dashboard](https://dash.cloudflare.com/) and go to **Storage & databases → R2 object storage**.
2. Create a bucket named `nirantara-evidence` (or another unique lowercase bucket name).
3. Keep the bucket private. Do not enable public bucket access, an R2.dev public URL, or a public custom domain for this evidence bucket.
4. Open **Manage R2 API Tokens** and create an API token with **Object Read & Write** permissions, scoped to this bucket only.
5. Copy the Access Key ID and Secret Access Key when Cloudflare displays them. Keep the secret private; Cloudflare does not show it again.
6. Copy the account-level S3 API endpoint. Its form is `https://<ACCOUNT_ID>.r2.cloudflarestorage.com`. The account ID is available in the Cloudflare dashboard.
7. R2's S3-compatible region value is `auto`.

### Add environment variables to Render

Open the `nirantara-portfolio` web service → **Environment** and add the following values. Never commit credentials or paste them into GitHub, screenshots or chat.

- `NIRANTARA_EVIDENCE_STORAGE=s3`
- `EVIDENCE_S3_BUCKET=nirantara-evidence` (or your actual bucket name)
- `EVIDENCE_S3_ENDPOINT_URL=https://<ACCOUNT_ID>.r2.cloudflarestorage.com`
- `EVIDENCE_S3_REGION=auto`
- `EVIDENCE_S3_ACCESS_KEY_ID=<R2 Access Key ID>`
- `EVIDENCE_S3_SECRET_ACCESS_KEY=<R2 Secret Access Key>`
- `EVIDENCE_S3_PREFIX=nirantara`

Leave `EVIDENCE_S3_SERVER_SIDE_ENCRYPTION` unset for R2 unless Cloudflare's current S3 compatibility documentation explicitly requires a supported server-side-encryption header. Save the variables and redeploy the Render service. The application uses private object keys and authenticated API downloads; it does not issue public object URLs.

### Verify persistence before calling it complete

1. Upload a harmless synthetic image through a test incident.
2. Confirm that the object appears only under the `nirantara/quarantine/` prefix in the private R2 bucket.
3. Restart/redeploy the Render service and confirm the quarantined object still exists.
4. Configure the malware scanner described below, then confirm a clean test file moves to `nirantara/evidence/` and can be downloaded only by an authorized user.
5. Confirm that an unscanned, rejected or checksum-mismatched file cannot be downloaded or used to approve a repair.

R2's current Standard free allowance is 10 GB-month storage, 1 million Class A operations and 10 million Class B operations per month; Internet egress is free. Infrequent Access is not included in the free tier. Usage above the allowance can be billed. Cloudflare has announced that Standard storage for new pay-as-you-go subscriptions created on or after January 1, 2027 will be $0.0185/GB-month; existing pay-as-you-go subscriptions created before that date keep the $0.015 rate until March 15, 2027, then move to $0.0185. Check the [current R2 pricing](https://developers.cloudflare.com/r2/pricing/) and account billing settings before use. Free usage is not an unlimited zero-cost guarantee.

### Configure malware scanning separately

R2 stores objects; it does not provide the ClamAV scanning service used by this application. Deploy a private ClamAV-compatible scanner separately and set `CLAMAV_HOST` and `CLAMAV_PORT` on Render. Restrict scanner access to the application network and do not expose the ClamAV TCP port publicly.

Without a healthy scanner, accepted uploads remain `PENDING_SCAN`; repair approval is intentionally blocked. Do not describe the verified-evidence lifecycle as active until a real R2 bucket and scanner have passed the live upload, promotion, persistence and download checks.

## 5. Costs and free-tier limits — read before applying

The Blueprint selects a free Render web-service plan. Neon is a separate database provider; its free plan quotas, compute autosuspend, retention and backup/restore features depend on its current terms. Review both providers' pricing/limits before confirming any paid resource.

- A Render free web service can spin down after 15 minutes without inbound traffic and may take time to wake.
- The Render free web-service filesystem is ephemeral. Do not rely on local uploads persisting across restarts or deployments.
- For durable evidence, configure a private S3-compatible bucket and healthy malware scanner as described below.
- For a portfolio demo, use synthetic data only. Before relying on the service long-term, verify the Neon plan's backup/restore and retention features and schedule a restore rehearsal.

No paid resources should be provisioned without your approval.

Official details: [Render free plan limitations](https://render.com/docs/free), [Render Blueprint YAML reference](https://render.com/docs/blueprint-spec), [Neon role management](https://neon.com/docs/manage/roles), [Neon pricing](https://neon.com/pricing).

## 6. What a successful first deploy looks like

The startup log should show the following sequence:

1. PostgreSQL bootstrap and extension checks.
2. `alembic upgrade head` succeeds.
3. The fictional seed database imports once and a deployment marker is written.
4. The tenant verifier prints `TENANT ISOLATION TESTS PASSED`.
5. Bootstrap and migrator credentials are removed from the long-running app environment; Uvicorn starts on the Render-assigned port.
6. `GET /api/health` returns HTTP 200.

If bootstrap stops because the database role cannot create project roles or enable `postgis`/`pgcrypto`, the app intentionally fails closed rather than running without its database security roles. Confirm that `DATABASE_URL` is the Neon project-owner direct connection URL from the Neon Console, and review the Render logs. Do not paste database URLs, passwords or secret values into chat or GitHub issues.

## 7. Public demo boundaries

This is an evaluation environment. It is not an emergency communications service and it is not approved to direct field response or operate physical infrastructure. External emergency-notification delivery, verified account recovery, a private object-storage bucket, a healthy malware scanner, contracted map/routing services, managed backups/monitoring and independent security/operational tests remain required for a real organization's production use. The offline engine supports incident creation, permitted status changes and repair submission; it does not make every administration/dispatch screen offline-capable.
