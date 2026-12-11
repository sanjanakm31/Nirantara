from __future__ import annotations

from io import BytesIO
from pathlib import Path

import evidence_storage as store


class FakeS3:
    def __init__(self):
        self.calls = []
        self.objects = {}

    def head_bucket(self, **kwargs):
        self.calls.append(("head_bucket", kwargs))
        return {}

    def put_object(self, **kwargs):
        self.calls.append(("put_object", kwargs))
        self.objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs["Body"]

    def copy_object(self, **kwargs):
        self.calls.append(("copy_object", kwargs))
        src = kwargs["CopySource"]
        self.objects[(kwargs["Bucket"], kwargs["Key"])] = self.objects[(src["Bucket"], src["Key"])]

    def delete_object(self, **kwargs):
        self.calls.append(("delete_object", kwargs))
        self.objects.pop((kwargs["Bucket"], kwargs["Key"]), None)

    def get_object(self, **kwargs):
        self.calls.append(("get_object", kwargs))
        return {"Body": BytesIO(self.objects[(kwargs["Bucket"], kwargs["Key"])])}


def test_s3_evidence_is_quarantined_promoted_and_never_public(monkeypatch, tmp_path):
    fake = FakeS3()
    monkeypatch.setenv("NIRANTARA_EVIDENCE_STORAGE", "s3")
    monkeypatch.setenv("EVIDENCE_S3_BUCKET", "nirantara-private-test")
    monkeypatch.setenv("EVIDENCE_S3_PREFIX", "private/nirantara")
    monkeypatch.setenv("EVIDENCE_S3_ACCESS_KEY_ID", "test-access-key")
    monkeypatch.setenv("EVIDENCE_S3_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.setenv("EVIDENCE_S3_ENDPOINT_URL", "https://s3.example.invalid")
    monkeypatch.setenv("EVIDENCE_S3_SERVER_SIDE_ENCRYPTION", "")
    monkeypatch.setattr(store, "_CLIENT", fake)

    name = "123e4567-e89b-12d3-a456-426614174000.png"
    data = b"synthetic-evidence-bytes"
    store.validate_storage_config()
    assert ("head_bucket", {"Bucket": "nirantara-private-test"}) in fake.calls
    store.store_quarantine(name, data, "image/png", "abc123", tmp_path / "quarantine")

    put = next(kwargs for action, kwargs in fake.calls if action == "put_object")
    assert put["Key"] == "private/nirantara/quarantine/" + name
    assert put["Metadata"]["security-state"] == "PENDING_SCAN"
    assert "ACL" not in put  # Never make evidence publicly readable.

    assert store.read_quarantine(name, tmp_path / "quarantine") == data
    store.promote_quarantine(name, tmp_path / "quarantine", tmp_path / "evidence")
    assert store.read_verified(name, tmp_path / "evidence") == data
    assert ("nirantara-private-test", "private/nirantara/quarantine/" + name) not in fake.objects
    assert ("nirantara-private-test", "private/nirantara/evidence/" + name) in fake.objects


def test_s3_storage_requires_private_bucket_credentials(monkeypatch):
    monkeypatch.setenv("NIRANTARA_EVIDENCE_STORAGE", "s3")
    monkeypatch.setenv("EVIDENCE_S3_BUCKET", "private-bucket")
    monkeypatch.delenv("EVIDENCE_S3_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("EVIDENCE_S3_SECRET_ACCESS_KEY", raising=False)
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    try:
        store.validate_storage_config()
    except RuntimeError as exc:
        assert "private access key ID" in str(exc)
    else:
        raise AssertionError("Misconfigured S3 evidence storage did not fail closed.")



def test_s3_storage_fails_startup_when_bucket_access_is_denied(monkeypatch):
    class DeniedS3(FakeS3):
        def head_bucket(self, **kwargs):
            raise PermissionError("access denied")

    monkeypatch.setenv("NIRANTARA_EVIDENCE_STORAGE", "s3")
    monkeypatch.setenv("EVIDENCE_S3_BUCKET", "private-bucket")
    monkeypatch.setenv("EVIDENCE_S3_ACCESS_KEY_ID", "test-access-key")
    monkeypatch.setenv("EVIDENCE_S3_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.setattr(store, "_CLIENT", DeniedS3())

    try:
        store.validate_storage_config()
    except RuntimeError as exc:
        assert "bucket is unreachable" in str(exc)
    else:
        raise AssertionError("Bucket access denial did not stop startup.")
