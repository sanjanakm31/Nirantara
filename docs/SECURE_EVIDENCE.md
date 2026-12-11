# NIRANTARA evidence security workflow

## Upload and quarantine

1. The API authorizes the actor against the incident and organization.
2. File extension, declared type, signature bytes, image decoding/dimensions, PDF end marker and size limits are validated.
3. A SHA-256 digest is calculated before storage.
4. The file is stored in a private quarantine location. S3-compatible storage uses a `quarantine/` object prefix and does not set a public ACL.
5. If a configured ClamAV-compatible scanner reports clean, the object is promoted to the private `evidence/` prefix and marked `VERIFIED_CLEAN`.
6. When no scanner is configured or the scanner is unavailable, the upload remains `PENDING_SCAN`. Repair approval remains blocked. A detected malware result is rejected and cannot be downloaded.

## Download and integrity

- Evidence is never exposed by a public object URL. Downloads pass through the authenticated API.
- Organization ownership and technician incident access are checked before returning bytes.
- Only rows marked `VERIFIED_CLEAN` can be downloaded.
- The downloaded bytes are compared with the SHA-256 digest stored in the database. A mismatch blocks the download and returns an error.
- A quarantine rescan verifies the recorded SHA-256 before passing bytes to the scanner.

## Storage backends

- `local` is the default development backend. It stores local files under `data/quarantine` and `data/evidence` with restrictive local file permissions.
- `s3` supports AWS S3 and S3-compatible object stores. Configure the private bucket, endpoint (if applicable), region, credentials and prefix in environment variables. The bucket owner must block all public access and enable encryption at rest, lifecycle and backup policies. The application uses server-side credentials and private object keys; it does not create a public ACL or signed public download URL.
- The cloud storage configuration is checked at application startup with an S3 `HeadBucket` request. If the bucket is unreachable or the scoped credentials lack bucket access, startup fails closed rather than leaving a misconfigured storage adapter hidden until the first upload.
- Do not rely on Render's ephemeral filesystem for persistent evidence. Configure a private object bucket before collecting evidence that must survive restarts/redeployments.

## Deployment variables

```dotenv
NIRANTARA_EVIDENCE_STORAGE=s3
EVIDENCE_S3_BUCKET=your-private-bucket
EVIDENCE_S3_ENDPOINT_URL=https://your-s3-endpoint
EVIDENCE_S3_REGION=auto
EVIDENCE_S3_ACCESS_KEY_ID=private-bucket-access-key
EVIDENCE_S3_SECRET_ACCESS_KEY=private-bucket-secret
EVIDENCE_S3_PREFIX=nirantara
CLAMAV_HOST=your-private-scanner-host
CLAMAV_PORT=3310
```

Omit `EVIDENCE_S3_ENDPOINT_URL` for AWS S3. Use least-privilege credentials scoped only to the required bucket and prefix. Never commit credentials.

## Operational controls still required

A real organization must configure, monitor and test the object store and malware scanner, approve evidence retention/legal-hold rules, run object/database backup and restore drills, establish an orphan-object reconciliation process, and document incident response for suspected malicious or corrupted files. The local API tests and fake-S3 tests do not prove a real provider bucket or scanner is configured correctly.
