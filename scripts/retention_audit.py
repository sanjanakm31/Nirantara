#!/usr/bin/env python3
"""Read-only retention-policy audit for one NIRANTARA tenant.

This tool never deletes data. It reports candidates only after an organization has
configured an explicit retention_policy object in app_settings. Legal holds and
business-record categories are always surfaced for human approval.
"""
from __future__ import annotations

import argparse
import json
import os
import hmac
import hashlib
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from dotenv import load_dotenv
from sqlalchemy.engine import URL

BASE = Path(__file__).resolve().parents[1]
load_dotenv(BASE / ".env", override=False)
load_dotenv(BASE / ".env.db", override=False)

CATEGORIES = {
    "expired_sessions": (
        "SELECT count(*) FROM app.sessions WHERE organization_id=%s AND expires_at < now() - (%s * interval '1 day')",
        "sessions.expires_at",
        "short-lived authentication data; deleting sessions signs users out",
    ),
    "old_device_checkins": (
        "SELECT count(*) FROM app.device_checkins WHERE organization_id=%s AND last_seen_at < now() - (%s * interval '1 day')",
        "device_checkins.last_seen_at",
        "device presence metadata; coordinate with device inventory",
    ),
    "old_notifications": (
        "SELECT count(*) FROM app.notifications WHERE organization_id=%s AND acknowledged=1 AND created_at < now() - (%s * interval '1 day')",
        "notifications.created_at",
        "acknowledged notifications only; preserve critical notifications per policy",
    ),
    "old_idempotency_records": (
        "SELECT count(*) FROM app.idempotency_records WHERE organization_id=%s AND created_at < now() - (%s * interval '1 day')",
        "idempotency_records.created_at",
        "requires confirmation that retry/replay windows have expired",
    ),
    "closed_incidents": (
        "SELECT count(*) FROM app.incidents WHERE organization_id=%s AND status IN ('closed','duplicate','cancelled') AND closed_at IS NOT NULL AND closed_at < now() - (%s * interval '1 day')",
        "incidents.closed_at",
        "business and regulatory record; requires approved retention and legal-hold review",
    ),
    "incident_events_for_closed_incidents": (
        "SELECT count(*) FROM app.incident_events e JOIN app.incidents i ON i.organization_id=e.organization_id AND i.id=e.incident_id WHERE e.organization_id=%s AND i.status IN ('closed','duplicate','cancelled') AND i.closed_at IS NOT NULL AND i.closed_at < now() - (%s * interval '1 day')",
        "incident_events via incidents.closed_at",
        "audit history; never purge independently of approved parent-record policy",
    ),
    "repair_submissions_for_closed_incidents": (
        "SELECT count(*) FROM app.repair_submissions r JOIN app.incidents i ON i.organization_id=r.organization_id AND i.id=r.incident_id WHERE r.organization_id=%s AND i.status IN ('closed','duplicate','cancelled') AND i.closed_at IS NOT NULL AND i.closed_at < now() - (%s * interval '1 day')",
        "repair_submissions via incidents.closed_at",
        "repair evidence and approvals; requires approved record policy",
    ),
    "attachments_for_closed_incidents": (
        "SELECT count(*) FROM app.attachments a JOIN app.incidents i ON i.organization_id=a.organization_id AND i.id=a.incident_id WHERE a.organization_id=%s AND i.status IN ('closed','duplicate','cancelled') AND i.closed_at IS NOT NULL AND i.closed_at < now() - (%s * interval '1 day')",
        "attachments via incidents.closed_at",
        "requires coordinated object-storage deletion, legal hold and evidence policy",
    ),
}


def tenant_signature(tenant_id: str) -> str:
    secret = os.getenv("NIRANTARA_TENANT_CONTEXT_SECRET", "")
    if len(secret) < 64:
        raise RuntimeError("NIRANTARA_TENANT_CONTEXT_SECRET is missing or too short.")
    return hmac.new(secret.encode("utf-8"), tenant_id.encode("utf-8"), hashlib.sha256).hexdigest()


def connection_url() -> str:
    explicit = os.getenv("NIRANTARA_DATABASE_URL", "").strip()
    if explicit:
        return explicit.replace("postgresql+psycopg://", "postgresql://", 1)
    password = os.getenv("NIRANTARA_APP_PASSWORD", "")
    if not password:
        raise RuntimeError("NIRANTARA_APP_PASSWORD is missing from .env.db")
    url = URL.create(
        "postgresql+psycopg",
        username=os.getenv("NIRANTARA_APP_USER", "nirantara_app"),
        password=password,
        host=os.getenv("NIRANTARA_DB_HOST", "127.0.0.1"),
        port=int(os.getenv("NIRANTARA_DB_PORT", "5433")),
        database=os.getenv("POSTGRES_DB", "nirantara"),
    )
    return url.render_as_string(hide_password=False).replace("postgresql+psycopg://", "postgresql://", 1)


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only tenant retention audit; never deletes records.")
    parser.add_argument("--organization-id", required=True)
    parser.add_argument("--output", default="")
    args = parser.parse_args()

    report = {
        "organization_id": args.organization_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "READ_ONLY_DRY_RUN",
        "deletions_performed": 0,
        "policy_configured": False,
        "categories": [],
    }

    with psycopg.connect(connection_url(), connect_timeout=8) as conn:
        with conn.transaction():
            conn.execute(
                "SELECT set_config('app.tenant_id', %s, true), set_config('app.tenant_sig', %s, true)",
                (args.organization_id, tenant_signature(args.organization_id)),
            )
            org = conn.execute(
                "SELECT id FROM app.organizations WHERE id=%s",
                (args.organization_id,),
            ).fetchone()
            if not org:
                raise RuntimeError("Organization not found or not accessible to this runtime identity.")
            row = conn.execute(
                "SELECT setting_value FROM app.app_settings WHERE organization_id=%s AND setting_key='retention_policy'",
                (args.organization_id,),
            ).fetchone()
            if not row:
                print("NO RETENTION POLICY CONFIGURED")
                print("No records were evaluated for deletion; no data was changed.")
                report["result"] = "policy_not_configured"
            else:
                try:
                    policy = json.loads(row[0])
                except Exception as exc:
                    raise RuntimeError(f"Configured retention_policy is invalid JSON: {exc}") from exc
                if not isinstance(policy, dict):
                    raise RuntimeError("retention_policy must be a JSON object.")
                report["policy_configured"] = True
                for category, spec in policy.items():
                    if category not in CATEGORIES:
                        raise RuntimeError(f"Unsupported retention category: {category}")
                    if not isinstance(spec, dict):
                        raise RuntimeError(f"Policy for {category} must be an object.")
                    days = spec.get("retention_days")
                    legal_hold = spec.get("legal_hold", True)
                    if not isinstance(days, int) or days < 1 or days > 36500:
                        raise RuntimeError(f"{category}.retention_days must be between 1 and 36500.")
                    if not isinstance(legal_hold, bool):
                        raise RuntimeError(f"{category}.legal_hold must be boolean.")
                    sql, basis, note = CATEGORIES[category]
                    candidate_count = conn.execute(sql, (args.organization_id, days)).fetchone()[0]
                    report["categories"].append({
                        "category": category,
                        "retention_days": days,
                        "legal_hold": legal_hold,
                        "candidate_count": candidate_count,
                        "age_basis": basis,
                        "review_note": note,
                        "eligible_for_automated_deletion": False,
                    })
                report["result"] = "dry_run_completed_manual_approval_required"

    text = json.dumps(report, indent=2)
    print(text)
    if args.output:
        Path(args.output).expanduser().resolve().write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
