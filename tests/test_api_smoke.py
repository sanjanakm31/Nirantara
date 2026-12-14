"""Repeatable API smoke test for the local NIRANTARA engineering build.

Run with: pip install -r requirements-dev.txt && pytest -q
"""

import io
import uuid
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from PIL import Image

import app as nirantara
import evidence_storage


@pytest.fixture
def clients(tmp_path, monkeypatch):
    # CI/deploy environments may define production S3 credentials. API smoke tests
    # intentionally exercise the isolated local adapter and must not touch the
    # real private bucket or depend on network access.
    monkeypatch.setenv("NIRANTARA_EVIDENCE_STORAGE", "local")
    evidence_storage.reset_client_for_tests()
    monkeypatch.setattr(nirantara, "DB_PATH", tmp_path / "nirantara-test.db")
    monkeypatch.setattr(nirantara, "DEMO_MODE", True)
    monkeypatch.setattr(nirantara, "SECRET_KEY", "qa-secret-key-" * 5)
    monkeypatch.setattr(nirantara, "CLAMAV_HOST", "")
    quarantine = tmp_path / "quarantine"
    evidence = tmp_path / "evidence"
    quarantine.mkdir()
    evidence.mkdir()
    monkeypatch.setattr(nirantara, "QUARANTINE", quarantine)
    monkeypatch.setattr(nirantara, "EVIDENCE", evidence)

    instances = [TestClient(nirantara.app) for _ in range(4)]
    for client in instances:
        client.__enter__()
    try:
        yield instances
    finally:
        for client in instances:
            client.__exit__(None, None, None)


def sign_in(client, email):
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": "Nirantara!2026"},
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}, response.json()["user"]


def test_overview_shows_assignments_and_prioritizes_active_incidents(clients):
    _, dispatcher, _, _ = clients
    sign_in(dispatcher, "rohan.dispatch@nirantara.local")

    response = dispatcher.get("/api/overview")
    assert response.status_code == 200, response.text
    overview = response.json()
    incident_register = dispatcher.get("/api/incidents").json()
    assert overview["incidents"]
    assert overview["incidents"] == sorted(
        overview["incidents"], key=lambda incident: incident["created_at"], reverse=True
    )
    assigned = next(incident for incident in incident_register if incident["team_id"])
    recent_by_id = {incident["id"]: incident for incident in overview["incidents"]}
    assert recent_by_id[assigned["id"]]["team_name"] == assigned["team_name"]

    queue = overview["priority_incidents"]
    assert queue[0]["priority"] == "critical"
    expected_ids = [
        incident["id"]
        for incident in incident_register
        if incident["status"] not in {"closed", "cancelled", "duplicate"}
    ][:5]
    assert [incident["id"] for incident in queue] == expected_ids


def test_core_operational_workflows(clients, monkeypatch):
    admin_client, dispatcher_client, technician_client, supervisor_client = clients

    assert admin_client.get("/api/health").status_code == 200

    admin_headers, admin = sign_in(admin_client, "admin@nirantara.local")
    dispatcher_headers, _ = sign_in(dispatcher_client, "rohan.dispatch@nirantara.local")
    technician_headers, technician = sign_in(technician_client, "asha.technician@nirantara.local")
    supervisor_headers, _ = sign_in(supervisor_client, "meera.supervisor@nirantara.local")

    # Role enforcement.
    denied = technician_client.post(
        "/api/teams",
        headers=technician_headers,
        json={"name": "Unauthorized team", "skills": ["water"], "availability": "available"},
    )
    assert denied.status_code == 403

    # Asset registration and QR generation.
    asset_response = admin_client.post(
        "/api/assets",
        headers=admin_headers,
        json={
            "asset_code": "QA-WTR-001",
            "name": "QA pipeline asset",
            "category": "water",
            "latitude": 12.970,
            "longitude": 77.590,
            "description": "Synthetic QA asset",
        },
    )
    assert asset_response.status_code == 200, asset_response.text
    asset_id = asset_response.json()["id"]
    qr_response = admin_client.get(f"/api/assets/{asset_id}/qr")
    assert qr_response.status_code == 200
    assert qr_response.headers["content-type"].startswith("image/png")

    # Incident creation and idempotency.
    operation_id = str(uuid.uuid4())
    incident_body = {
        "title": "QA pipeline leakage",
        "description": "Pipeline water leakage near a valve chamber and roadway.",
        "category": "water",
        "severity": "high",
        "latitude": 12.97001,
        "longitude": 77.59001,
        "asset_id": asset_id,
        "client_operation_id": operation_id,
    }
    created = technician_client.post(
        "/api/incidents", headers=technician_headers, json=incident_body
    )
    assert created.status_code == 200, created.text
    incident_id = created.json()["id"]

    repeated = technician_client.post(
        "/api/incidents", headers=technician_headers, json=incident_body
    )
    assert repeated.status_code == 200
    assert repeated.json()["id"] == incident_id

    changed_replay = technician_client.post(
        "/api/incidents",
        headers=technician_headers,
        json={**incident_body, "title": "Changed payload with the same operation ID"},
    )
    assert changed_replay.status_code == 409

    # Dispatcher assignment and technician state transition.
    teams = dispatcher_client.get("/api/teams", headers=dispatcher_headers).json()
    assert teams
    assigned = dispatcher_client.post(
        f"/api/incidents/{incident_id}/assign",
        headers=dispatcher_headers,
        json={
            "team_id": teams[0]["id"],
            "primary_technician_id": technician["id"],
            "reason": "Automated QA assignment",
        },
    )
    assert assigned.status_code == 200, assigned.text

    status = technician_client.post(
        f"/api/incidents/{incident_id}/status",
        headers=technician_headers,
        json={"status": "in_progress", "note": "QA work started"},
    )
    assert status.status_code == 200, status.text

    # Evidence must be persisted in private quarantine before the scanner is called.
    original_scanner = nirantara.clamav_scan

    def assert_quarantined_before_scan(data):
        assert any(nirantara.QUARANTINE.iterdir()), "Evidence was scanned before quarantine storage."
        return original_scanner(data)

    monkeypatch.setattr(nirantara, "clamav_scan", assert_quarantined_before_scan)

    # Valid image is accepted into quarantine when no scanner is configured.
    image = Image.new("RGB", (4, 4), (21, 156, 145))
    image_buffer = io.BytesIO()
    image.save(image_buffer, format="PNG")
    attachment = technician_client.post(
        f"/api/incidents/{incident_id}/attachments",
        headers=technician_headers,
        files={"file": ("qa.png", image_buffer.getvalue(), "image/png")},
    )
    assert attachment.status_code == 200, attachment.text
    assert attachment.json()["security_state"] == "PENDING_SCAN"

    repair = technician_client.post(
        f"/api/incidents/{incident_id}/repair",
        headers=technician_headers,
        data={"notes": "Repair performed for automated quality assurance.", "checklist": "{}"},
    )
    assert repair.status_code == 200, repair.text
    assert repair.json()["state"] == "EVIDENCE_PENDING"

    approval = supervisor_client.post(
        f"/api/incidents/{incident_id}/review",
        headers=supervisor_headers,
        json={"action": "approve", "reason": "Attempted QA approval"},
    )
    assert approval.status_code == 409

    # Organization settings are administrator-only.
    current_settings = admin_client.get("/api/organization/settings", headers=admin_headers)
    assert current_settings.status_code == 200
    updated = admin_client.put(
        "/api/organization/settings",
        headers=admin_headers,
        json={
            "emergency_contacts": [
                {"label": "Duty supervisor", "phone": "+919000000000", "instructions": "Follow approved site procedure."}
            ],
            "sla_policy": current_settings.json()["sla_policy"],
        },
    )
    assert updated.status_code == 200, updated.text

    forbidden_settings = technician_client.put(
        "/api/organization/settings",
        headers=technician_headers,
        json={
            "emergency_contacts": [],
            "sla_policy": current_settings.json()["sla_policy"],
        },
    )
    assert forbidden_settings.status_code == 403

    # Administrative audit and health screens have data behind them.
    assert admin_client.get("/api/admin/audit", headers=admin_headers).status_code == 200
    assert admin_client.get("/api/admin/system", headers=admin_headers).status_code == 200


def test_security_headers_and_login_rate_limit(clients, monkeypatch):
    client = clients[0]
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert health.headers["cache-control"] == "no-store"

    monkeypatch.setattr(nirantara, "LOGIN_RATE_LIMIT", 3)
    email = f"rate-limit-{uuid.uuid4()}@example.invalid"
    key = nirantara._login_rate_key(
        type("RequestStub", (), {"client": type("ClientStub", (), {"host": "qa-test"})()})(), email
    )
    nirantara._clear_login_failures(key)
    try:
        for _ in range(3):
            response = client.post("/api/auth/login", json={"email": email, "password": "not-the-password"})
            assert response.status_code == 401
        blocked = client.post("/api/auth/login", json={"email": email, "password": "not-the-password"})
        assert blocked.status_code == 429
        assert int(blocked.headers["retry-after"]) > 0
    finally:
        nirantara._clear_login_failures(nirantara._login_rate_key(
            type("RequestStub", (), {"client": type("ClientStub", (), {"host": "testclient"})()})(), email
        ))


def test_public_demo_configuration_flag():
    original_demo = nirantara.DEMO_MODE
    original_public = nirantara.PUBLIC_DEMO
    try:
        nirantara.DEMO_MODE = False
        nirantara.PUBLIC_DEMO = True
        response = nirantara.config()
        assert response["demo_mode"] is False
        assert response["public_demo"] is True
        assert response["deployment_mode"] == "public-demo"
    finally:
        nirantara.DEMO_MODE = original_demo
        nirantara.PUBLIC_DEMO = original_public


def _sync_headers(client, email):
    headers, user = sign_in(client, email)
    return headers, user



def test_versioned_offline_sync_change_feed_idempotency_and_conflict_resolution(clients):
    technician_client, dispatcher_client, supervisor_client, admin_client = clients
    tech_headers, technician = _sync_headers(technician_client, "asha.technician@nirantara.local")
    dispatcher_headers, _ = _sync_headers(dispatcher_client, "rohan.dispatch@nirantara.local")
    supervisor_headers, _ = _sync_headers(supervisor_client, "meera.supervisor@nirantara.local")
    admin_headers, _ = _sync_headers(admin_client, "admin@nirantara.local")

    device_id = str(uuid.uuid4())
    checkin = technician_client.post(
        "/api/sync/checkin", headers=tech_headers,
        json={"device_id": device_id, "pending_count": 1, "device_label": "QA Android", "client_platform": "android"},
    )
    assert checkin.status_code == 200, checkin.text

    operation_id = str(uuid.uuid4())
    payload = {
        "title": f"Offline sync report {operation_id[:8]}",
        "description": "Synthetic field report created for offline synchronization QA.",
        "category": "water", "severity": "high", "latitude": 12.9716, "longitude": 77.5946,
        "location_label": "Synthetic QA location, Bengaluru", "public_safety_flag": True,
    }
    body = {
        "device_id": device_id,
        "operations": [{"schema_version": 1, "operation_id": operation_id, "operation_type": "incident.create", "payload": payload}],
    }
    first = technician_client.post("/api/sync/operations", headers=tech_headers, json=body)
    assert first.status_code == 200, first.text
    result = first.json()["results"][0]
    assert result["state"] == "accepted"
    incident_id = result["entity_id"]
    assert result["server_cursor"] >= 1

    replay = technician_client.post("/api/sync/operations", headers=tech_headers, json=body)
    assert replay.status_code == 200, replay.text
    assert replay.json()["results"][0]["idempotent"] is True
    assert replay.json()["results"][0]["entity_id"] == incident_id

    tampered = {**body, "operations": [{**body["operations"][0], "payload": {**payload, "title": "Tampered operation payload"}}]}
    tampered_response = technician_client.post("/api/sync/operations", headers=tech_headers, json=tampered)
    assert tampered_response.status_code == 409

    # A safety-review field change does not overlap a technician's status intent;
    # the engine safely rebases the local status onto the latest server version.
    safety = supervisor_client.post(
        f"/api/incidents/{incident_id}/validate-safety", headers=supervisor_headers,
        json={"action": "validate", "reason": "QA safety review with documented rationale."},
    )
    assert safety.status_code == 200, safety.text
    current = technician_client.get(f"/api/incidents/{incident_id}", headers=tech_headers).json()
    assert current["version"] == 2

    status_op_id = str(uuid.uuid4())
    status_body = {"device_id": device_id, "operations": [{
        "schema_version": 1, "operation_id": status_op_id, "operation_type": "incident.status",
        "entity_id": incident_id, "base_version": 1,
        "payload": {"status": "accepted", "note": "Accepted from offline QA device."},
    }]}
    rebased = technician_client.post("/api/sync/operations", headers=tech_headers, json=status_body)
    assert rebased.status_code == 200, rebased.text
    assert rebased.json()["results"][0]["state"] == "accepted"
    assert rebased.json()["results"][0]["result"]["rebased_from_version"] == 1

    # A concurrent status change touches the same field and must be surfaced.
    conflicting_op_id = str(uuid.uuid4())
    conflicting = {"device_id": device_id, "operations": [{
        "schema_version": 1, "operation_id": conflicting_op_id, "operation_type": "incident.status",
        "entity_id": incident_id, "base_version": 2,
        "payload": {"status": "in_progress", "note": "Started while another update existed."},
    }]}
    conflict_response = technician_client.post("/api/sync/operations", headers=tech_headers, json=conflicting)
    assert conflict_response.status_code == 200, conflict_response.text
    conflict_result = conflict_response.json()["results"][0]
    assert conflict_result["state"] == "conflict"
    assert "status" in conflict_result["conflict"]["conflicting_fields"]

    listed = technician_client.get("/api/sync/conflicts", headers=tech_headers)
    assert listed.status_code == 200
    assert any(x["operation_id"] == conflicting_op_id for x in listed.json())

    resolved = technician_client.post(
        f"/api/sync/conflicts/{conflicting_op_id}/resolve", headers=tech_headers,
        json={"device_id": device_id, "resolution": "retry"},
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["state"] == "accepted"
    assert technician_client.get(f"/api/incidents/{incident_id}", headers=tech_headers).json()["status"] == "in_progress"

    changes = technician_client.get(
        f"/api/sync/changes?device_id={device_id}&since_cursor=0&limit=250", headers=tech_headers,
    )
    assert changes.status_code == 200, changes.text
    assert len(changes.json()["changes"]) >= 4
    cursor = changes.json()["next_cursor"]
    ack = technician_client.post(
        "/api/sync/ack-cursor", headers=tech_headers,
        json={"device_id": device_id, "cursor": cursor},
    )
    assert ack.status_code == 200, ack.text
    assert ack.json()["acknowledged_cursor"] == cursor

    # Reusing an enrolled device ID under another identity is prohibited.
    other_user_checkin = admin_client.post(
        "/api/sync/checkin", headers=admin_headers,
        json={"device_id": device_id, "pending_count": 0},
    )
    assert other_user_checkin.status_code == 409


def test_offline_repair_sync_is_idempotent_and_requires_uploaded_quarantined_evidence(clients):
    technician_client, dispatcher_client, supervisor_client, _ = clients
    tech_headers, technician = _sync_headers(technician_client, "asha.technician@nirantara.local")
    dispatcher_headers, _ = _sync_headers(dispatcher_client, "rohan.dispatch@nirantara.local")
    supervisor_headers, _ = _sync_headers(supervisor_client, "meera.supervisor@nirantara.local")
    device_id = str(uuid.uuid4())
    enrolled = technician_client.post("/api/sync/checkin", headers=tech_headers, json={"device_id": device_id})
    assert enrolled.status_code == 200

    incident_body = {
        "title": "Offline repair synchronization QA",
        "description": "Synthetic incident for testing offline repair submissions and evidence order.",
        "category": "water", "severity": "high", "latitude": 12.9716, "longitude": 77.5946,
        "location_label": "Synthetic QA location", "public_safety_flag": True,
    }
    created = technician_client.post("/api/incidents", headers=tech_headers, json=incident_body)
    assert created.status_code == 200, created.text
    incident_id = created.json()["id"]
    teams = dispatcher_client.get("/api/teams", headers=dispatcher_headers).json()
    assigned = dispatcher_client.post(
        f"/api/incidents/{incident_id}/assign", headers=dispatcher_headers,
        json={"team_id": teams[0]["id"], "primary_technician_id": technician["id"], "reason": "Offline repair QA"},
    )
    assert assigned.status_code == 200, assigned.text
    for status in ("accepted", "in_progress"):
        r = technician_client.post(f"/api/incidents/{incident_id}/status", headers=tech_headers, json={"status": status})
        assert r.status_code == 200, r.text

    image = Image.new("RGB", (4, 4), (18, 120, 130))
    buf = io.BytesIO(); image.save(buf, format="PNG")
    evidence = technician_client.post(
        f"/api/incidents/{incident_id}/attachments", headers=tech_headers,
        files={"file": ("offline-repair.png", buf.getvalue(), "image/png")},
    )
    assert evidence.status_code == 200, evidence.text
    assert evidence.json()["security_state"] == "PENDING_SCAN"

    current = technician_client.get(f"/api/incidents/{incident_id}", headers=tech_headers).json()
    # Server-side safety validation changes a different field while the technician is offline.
    # Repair submissions conservatively surface this as a context conflict for explicit review.
    safety = supervisor_client.post(
        f"/api/incidents/{incident_id}/validate-safety", headers=supervisor_headers,
        json={"action": "validate", "reason": "QA safety validation before repair sync."},
    )
    assert safety.status_code == 200, safety.text
    repair_operation_id = str(uuid.uuid4())
    repair_body = {"device_id": device_id, "operations": [{
        "schema_version": 1, "operation_id": repair_operation_id, "operation_type": "incident.repair.submit",
        "entity_id": incident_id, "base_version": current["version"],
        "payload": {"notes": "Valve seal replaced and pressure test documented." , "checklist": {"pressure_test": "recorded"}},
    }]}
    submitted = technician_client.post("/api/sync/operations", headers=tech_headers, json=repair_body)
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["results"][0]["state"] == "conflict"

    resolved = technician_client.post(
        f"/api/sync/conflicts/{repair_operation_id}/resolve", headers=tech_headers,
        json={"device_id": device_id, "resolution": "retry"},
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["state"] == "accepted"
    assert resolved.json()["result"]["state"] == "EVIDENCE_PENDING"

    replay = technician_client.post("/api/sync/operations", headers=tech_headers, json=repair_body)
    assert replay.status_code == 200, replay.text
    assert replay.json()["results"][0]["idempotent"] is True
    con = nirantara.db()
    count = con.execute("SELECT COUNT(*) FROM repair_submissions WHERE incident_id=?", (incident_id,)).fetchone()[0]
    con.close()
    assert count == 1


def test_sync_device_revocation_blocks_future_operations(clients):
    technician_client, _, _, admin_client = clients
    tech_headers, _ = _sync_headers(technician_client, "asha.technician@nirantara.local")
    admin_headers, _ = _sync_headers(admin_client, "admin@nirantara.local")
    device_id = str(uuid.uuid4())
    enrolled = technician_client.post("/api/sync/checkin", headers=tech_headers, json={"device_id": device_id})
    assert enrolled.status_code == 200, enrolled.text
    revoked = admin_client.post(f"/api/sync/devices/{device_id}/revoke", headers=admin_headers)
    assert revoked.status_code == 200, revoked.text
    status = technician_client.post("/api/sync/checkin", headers=tech_headers, json={"device_id": device_id})
    assert status.status_code == 403


def test_sync_monitoring_is_role_scoped_and_acknowledgement_is_monotonic(clients):
    technician_client, _, _, admin_client = clients
    tech_headers, _ = _sync_headers(technician_client, "asha.technician@nirantara.local")
    admin_headers, _ = _sync_headers(admin_client, "admin@nirantara.local")
    tech_device = str(uuid.uuid4())
    admin_device = str(uuid.uuid4())
    assert technician_client.post("/api/sync/checkin", headers=tech_headers, json={"device_id": tech_device}).status_code == 200
    assert admin_client.post("/api/sync/checkin", headers=admin_headers, json={"device_id": admin_device}).status_code == 200
    tech_status = technician_client.get("/api/sync/status", headers=tech_headers)
    admin_status = admin_client.get("/api/sync/status", headers=admin_headers)
    assert tech_status.status_code == 200 and admin_status.status_code == 200
    assert {d["device_id"] for d in tech_status.json()["devices"]} == {tech_device}
    assert {d["device_id"] for d in admin_status.json()["devices"]} >= {tech_device, admin_device}
    # Generate a visible change, acknowledge it, and prove the acknowledgement cannot move backwards.
    created = technician_client.post("/api/incidents", headers=tech_headers, json={
        "title": "Cursor monotonicity QA", "description": "Synthetic incident to verify sync cursor advancement and acknowledgement.",
        "category": "water", "severity": "low", "latitude": 12.9716, "longitude": 77.5946,
    })
    assert created.status_code == 200, created.text
    feed = technician_client.get(f"/api/sync/changes?device_id={tech_device}&since_cursor=0", headers=tech_headers)
    cursor = feed.json()["next_cursor"]
    assert cursor > 0
    ack = technician_client.post("/api/sync/ack-cursor", headers=tech_headers, json={"device_id": tech_device, "cursor": cursor})
    assert ack.status_code == 200
    backwards = technician_client.post("/api/sync/ack-cursor", headers=tech_headers, json={"device_id": tech_device, "cursor": cursor - 1})
    assert backwards.status_code == 409
    # A client cannot claim a cursor that the server has not generated.
    ahead = technician_client.post("/api/sync/checkin", headers=tech_headers, json={"device_id": tech_device, "last_cursor": 999999})
    assert ahead.status_code == 422



def test_verified_evidence_download_is_integrity_checked_and_quarantine_is_blocked(clients):
    technician_client, _, _, _ = clients
    tech_headers, _ = sign_in(technician_client, "asha.technician@nirantara.local")
    created = technician_client.post("/api/incidents", headers=tech_headers, json={
        "title": "Evidence integrity verification QA",
        "description": "Synthetic incident used to verify quarantined evidence and recorded file hashes.",
        "category": "water", "severity": "medium", "latitude": 12.9716, "longitude": 77.5946,
        "location_label": "Synthetic QA location",
    })
    assert created.status_code == 200, created.text
    image = Image.new("RGB", (4, 4), (22, 88, 144))
    buf = io.BytesIO(); image.save(buf, format="PNG")
    uploaded = technician_client.post(
        f"/api/incidents/{created.json()['id']}/attachments",
        headers=tech_headers,
        files={"file": ("integrity.png", buf.getvalue(), "image/png")},
    )
    assert uploaded.status_code == 200, uploaded.text
    attachment_id = uploaded.json()["id"]
    blocked = technician_client.get(f"/api/attachments/{attachment_id}", headers=tech_headers)
    assert blocked.status_code == 423

    con = nirantara.db()
    row = con.execute("SELECT stored_name FROM attachments WHERE id=?", (attachment_id,)).fetchone()
    con.execute("UPDATE attachments SET security_state='VERIFIED_CLEAN' WHERE id=?", (attachment_id,))
    con.commit(); con.close()
    nirantara.promote_quarantine(row["stored_name"], nirantara.QUARANTINE, nirantara.EVIDENCE)

    allowed = technician_client.get(f"/api/attachments/{attachment_id}", headers=tech_headers)
    assert allowed.status_code == 200
    assert allowed.content.startswith(b"\x89PNG\r\n\x1a\n")

    (nirantara.EVIDENCE / row["stored_name"]).write_bytes(b"tampered evidence")
    tampered = technician_client.get(f"/api/attachments/{attachment_id}", headers=tech_headers)
    assert tampered.status_code == 503
    assert "integrity" in tampered.json()["detail"].lower()
