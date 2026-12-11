from __future__ import annotations

from datetime import datetime, timezone

from database import CompatRow, _adapt_parameter, _replace_qmarks, _translate_sql, _tenant_context_signature


def test_compat_row_supports_mapping_and_positional_access():
    row = CompatRow({"id": "incident-1", "count": 3})
    assert row["id"] == "incident-1"
    assert row[0] == "incident-1"
    assert row[1] == 3
    assert dict(row) == {"id": "incident-1", "count": 3}


def test_qmark_translation_ignores_question_marks_inside_literals():
    sql = "SELECT * FROM incidents WHERE id=? AND description='why?' AND category=?"
    assert _replace_qmarks(sql) == "SELECT * FROM incidents WHERE id=%s AND description='why?' AND category=%s"


def test_insert_or_ignore_translates_to_postgres_conflict_handling():
    sql = "INSERT OR IGNORE INTO team_members(team_id,user_id) VALUES(?,?)"
    assert _translate_sql(sql) == "INSERT INTO team_members(team_id,user_id) VALUES(%s,%s) ON CONFLICT DO NOTHING"


def test_iso_timestamp_parameters_become_aware_utc_datetimes():
    value = _adapt_parameter("2026-12-10T09:30:00Z")
    assert isinstance(value, datetime)
    assert value.tzinfo == timezone.utc
    assert value.isoformat() == "2026-12-10T09:30:00+00:00"


def test_non_timestamp_strings_are_preserved():
    assert _adapt_parameter("incident-123") == "incident-123"


def test_signed_tenant_context_is_hmac_sha256(monkeypatch):
    import hashlib
    import hmac

    secret = "x" * 64
    tenant_id = "org-123"
    monkeypatch.setenv("NIRANTARA_TENANT_CONTEXT_SECRET", secret)
    expected = hmac.new(secret.encode(), tenant_id.encode(), hashlib.sha256).hexdigest()
    assert _tenant_context_signature(tenant_id) == expected
