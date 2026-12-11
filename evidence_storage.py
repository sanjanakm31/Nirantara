"""Private evidence storage adapter for local demo and S3-compatible production buckets.

All uploads enter the quarantine prefix. Objects are never public and are only moved to
an evidence prefix after malware scanning returns VERIFIED_CLEAN. The API remains the
only download path so tenant and role authorization is enforced before bytes are served.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any


_SAFE_NAME = re.compile(r"^[0-9a-fA-F-]{36}\.[a-z0-9]{1,8}$")
_CLIENT = None


def storage_backend() -> str:
    value = os.getenv("NIRANTARA_EVIDENCE_STORAGE", "local").strip().lower()
    if value not in {"local", "s3"}:
        raise RuntimeError("NIRANTARA_EVIDENCE_STORAGE must be either 'local' or 's3'.")
    return value


def _safe_name(name: str) -> str:
    name = Path(name).name
    if not _SAFE_NAME.fullmatch(name):
        raise ValueError("Evidence storage key is invalid.")
    return name


def _prefix() -> str:
    return os.getenv("EVIDENCE_S3_PREFIX", "nirantara").strip("/ ") or "nirantara"


def _s3_client():
    global _CLIENT
    if _CLIENT is not None:
        return _CLIENT
    bucket = os.getenv("EVIDENCE_S3_BUCKET", "").strip()
    if not bucket:
        raise RuntimeError("EVIDENCE_S3_BUCKET is required when NIRANTARA_EVIDENCE_STORAGE=s3.")
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise RuntimeError("S3 evidence storage requires boto3. Install the project requirements.") from exc
    endpoint = os.getenv("EVIDENCE_S3_ENDPOINT_URL", "").strip() or None
    region = os.getenv("EVIDENCE_S3_REGION", os.getenv("AWS_REGION", "auto")).strip()
    _CLIENT = boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name=region,
        aws_access_key_id=os.getenv("EVIDENCE_S3_ACCESS_KEY_ID") or os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("EVIDENCE_S3_SECRET_ACCESS_KEY") or os.getenv("AWS_SECRET_ACCESS_KEY"),
        config=Config(signature_version="s3v4", s3={"addressing_style": "path" if endpoint else "auto"}, retries={"max_attempts": 4, "mode": "standard"}),
    )
    return _CLIENT


def _bucket() -> str:
    value = os.getenv("EVIDENCE_S3_BUCKET", "").strip()
    if not value:
        raise RuntimeError("EVIDENCE_S3_BUCKET is not configured.")
    return value


def _key(area: str, name: str) -> str:
    return f"{_prefix()}/{area}/{_safe_name(name)}"


def store_quarantine(name: str, data: bytes, content_type: str, sha256: str, quarantine_dir: Path) -> None:
    name = _safe_name(name)
    if storage_backend() == "local":
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        try:
            quarantine_dir.chmod(0o700)
        except OSError:
            pass
        target = quarantine_dir / name
        # UUID-based names plus exclusive creation avoid accidental overwrite.
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        return
    client = _s3_client()
    args: dict[str, Any] = {
        "Bucket": _bucket(),
        "Key": _key("quarantine", name),
        "Body": data,
        "ContentType": content_type,
        "Metadata": {"sha256": sha256, "security-state": "PENDING_SCAN"},
    }
    sse = os.getenv("EVIDENCE_S3_SERVER_SIDE_ENCRYPTION", "").strip()
    if sse:
        args["ServerSideEncryption"] = sse
    client.put_object(**args)


def promote_quarantine(name: str, quarantine_dir: Path, evidence_dir: Path) -> None:
    name = _safe_name(name)
    if storage_backend() == "local":
        source = quarantine_dir / name
        if not source.is_file():
            raise FileNotFoundError("Quarantined evidence is missing.")
        evidence_dir.mkdir(parents=True, exist_ok=True)
        source.replace(evidence_dir / name)
        return
    client = _s3_client()
    source_key = _key("quarantine", name)
    target_key = _key("evidence", name)
    client.copy_object(Bucket=_bucket(), Key=target_key, CopySource={"Bucket": _bucket(), "Key": source_key}, MetadataDirective="COPY")
    client.delete_object(Bucket=_bucket(), Key=source_key)


def read_quarantine(name: str, quarantine_dir: Path) -> bytes:
    name = _safe_name(name)
    if storage_backend() == "local":
        path = quarantine_dir / name
        if not path.is_file():
            raise FileNotFoundError("Quarantined evidence is missing.")
        return path.read_bytes()
    result = _s3_client().get_object(Bucket=_bucket(), Key=_key("quarantine", name))
    return result["Body"].read()


def read_verified(name: str, evidence_dir: Path) -> bytes:
    name = _safe_name(name)
    if storage_backend() == "local":
        path = evidence_dir / name
        if not path.is_file():
            raise FileNotFoundError("Verified evidence is missing.")
        return path.read_bytes()
    result = _s3_client().get_object(Bucket=_bucket(), Key=_key("evidence", name))
    return result["Body"].read()



def delete_stored(name: str, area: str, quarantine_dir: Path, evidence_dir: Path) -> None:
    """Best-effort cleanup for a file whose metadata transaction did not commit."""
    name = _safe_name(name)
    if area not in {"quarantine", "evidence"}:
        raise ValueError("Evidence storage area is invalid.")
    if storage_backend() == "local":
        base = quarantine_dir if area == "quarantine" else evidence_dir
        (base / name).unlink(missing_ok=True)
        return
    _s3_client().delete_object(Bucket=_bucket(), Key=_key(area, name))

def storage_description() -> dict[str, Any]:
    backend = storage_backend()
    return {
        "backend": backend,
        "private_bucket_configured": bool(os.getenv("EVIDENCE_S3_BUCKET")) if backend == "s3" else None,
        "note": "Evidence is private and served through authenticated API authorization." if backend == "s3" else "Local evidence storage is suitable only for local development; managed persistent storage is required on ephemeral hosts.",
    }


def validate_storage_config() -> dict[str, Any]:
    """Fail fast when production private object storage is selected but incomplete."""
    backend = storage_backend()
    if backend == "local":
        return {"backend": "local", "ready": True}
    _bucket()
    access_key = os.getenv("EVIDENCE_S3_ACCESS_KEY_ID") or os.getenv("AWS_ACCESS_KEY_ID")
    secret_key = os.getenv("EVIDENCE_S3_SECRET_ACCESS_KEY") or os.getenv("AWS_SECRET_ACCESS_KEY")
    if not access_key or not secret_key:
        raise RuntimeError("S3 evidence storage requires a private access key ID and secret access key.")
    try:
        # Validate that the configured endpoint, bucket and scoped credentials can
        # actually reach the bucket before the application starts accepting traffic.
        _s3_client().head_bucket(Bucket=_bucket())
    except Exception as exc:
        raise RuntimeError(
            "Configured evidence bucket is unreachable or the credentials lack bucket access."
        ) from exc
    return {"backend": "s3", "ready": True}


def reset_client_for_tests() -> None:
    global _CLIENT
    _CLIENT = None
