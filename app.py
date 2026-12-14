from __future__ import annotations

import os
import re
import json
import hmac
import uuid
import time
import math
import threading
import socket
import hashlib
import secrets
import sqlite3
import mimetypes
from pathlib import Path
from datetime import datetime, timezone, timedelta
from contextlib import asynccontextmanager
from difflib import SequenceMatcher
from typing import Any

import qrcode
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
    load_dotenv(Path(__file__).resolve().parent / ".env.db", override=False)
except Exception:
    pass
from database import DB_BACKEND, postgres_connection, verify_postgres_schema
from sqlalchemy.exc import IntegrityError as SQLAlchemyIntegrityError
from fastapi import FastAPI, Request, HTTPException, UploadFile, File, Form, Depends
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from io import BytesIO
from PIL import Image, UnidentifiedImageError
from evidence_storage import store_quarantine, promote_quarantine, read_quarantine, read_verified, delete_stored, storage_description, validate_storage_config

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
DATA.mkdir(exist_ok=True)
QUARANTINE = DATA / "quarantine"
EVIDENCE = DATA / "evidence"
QUARANTINE.mkdir(exist_ok=True)
EVIDENCE.mkdir(exist_ok=True)
DB_PATH = Path(os.getenv("NIRANTARA_DATABASE", str(DATA / "nirantara.db")))
if not DB_PATH.is_absolute():
    DB_PATH = BASE / DB_PATH
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

SECRET_KEY = os.getenv("NIRANTARA_SECRET_KEY", "local-development-only-change-before-deployment")
DEMO_MODE = os.getenv("NIRANTARA_DEMO_MODE", "true").lower() in ("1", "true", "yes")
COOKIE_SECURE = os.getenv("NIRANTARA_COOKIE_SECURE", "false").lower() in ("1", "true", "yes")
PUBLIC_DEMO = os.getenv("NIRANTARA_PUBLIC_DEMO", "false").lower() in ("1", "true", "yes")
LOGIN_RATE_LIMIT = max(3, int(os.getenv("NIRANTARA_LOGIN_RATE_LIMIT", "5")))
LOGIN_RATE_WINDOW_SECONDS = max(60, int(os.getenv("NIRANTARA_LOGIN_RATE_WINDOW_SECONDS", "300")))
SESSION_HOURS = int(os.getenv("NIRANTARA_SESSION_HOURS", "12"))
MAP_STYLE = os.getenv("NIRANTARA_MAP_STYLE", "https://tiles.openfreemap.org/styles/positron")
CLAMAV_HOST = os.getenv("CLAMAV_HOST", "").strip()
CLAMAV_PORT = int(os.getenv("CLAMAV_PORT", "3310"))
MAX_IMAGE = int(os.getenv("NIRANTARA_MAX_UPLOAD_MB", "15")) * 1024 * 1024
MAX_PDF = int(os.getenv("NIRANTARA_MAX_PDF_MB", "20")) * 1024 * 1024

@asynccontextmanager
async def app_lifespan(_: FastAPI):
    """Validate deployment prerequisites and initialize the selected database backend."""
    validate_storage_config()
    if not DEMO_MODE and (SECRET_KEY == "local-development-only-change-before-deployment" or len(SECRET_KEY) < 32):
        raise RuntimeError("Production requires a strong NIRANTARA_SECRET_KEY of at least 32 characters.")
    if DB_BACKEND == "postgresql":
        verify_postgres_schema()
    else:
        init_db()
        seed_data()
    yield


app = FastAPI(
    title="Nirantara Infrastructure Operations",
    version="1.2.0",
    docs_url="/api/docs",
    redoc_url=None,
    lifespan=app_lifespan,
)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")

# Lightweight per-process login throttling. For multi-instance production deployments,
# replace this with a shared Redis-backed limiter so limits are consistent across workers.
_LOGIN_ATTEMPTS: dict[str, list[float]] = {}
_LOGIN_ATTEMPTS_LOCK = threading.Lock()


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(self), geolocation=(self), microphone=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    if COOKIE_SECURE:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


def _login_rate_key(request: Request, email: str) -> str:
    host = request.client.host if request.client else "unknown"
    return f"{host}:{email.strip().lower()}"


def _check_login_rate_limit(key: str) -> None:
    now = time.monotonic()
    cutoff = now - LOGIN_RATE_WINDOW_SECONDS
    with _LOGIN_ATTEMPTS_LOCK:
        recent = [stamp for stamp in _LOGIN_ATTEMPTS.get(key, []) if stamp > cutoff]
        _LOGIN_ATTEMPTS[key] = recent
        if len(recent) >= LOGIN_RATE_LIMIT:
            retry_after = max(1, int(LOGIN_RATE_WINDOW_SECONDS - (now - recent[0])))
            raise HTTPException(
                status_code=429,
                detail="Too many unsuccessful sign-in attempts. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )
        # Bound memory use if an internet-facing demo receives many unique identifiers.
        if len(_LOGIN_ATTEMPTS) > 5000:
            stale = [k for k, stamps in _LOGIN_ATTEMPTS.items() if not stamps or stamps[-1] <= cutoff]
            for stale_key in stale[:2500]:
                _LOGIN_ATTEMPTS.pop(stale_key, None)


def _record_login_failure(key: str) -> None:
    now = time.monotonic()
    cutoff = now - LOGIN_RATE_WINDOW_SECONDS
    with _LOGIN_ATTEMPTS_LOCK:
        recent = [stamp for stamp in _LOGIN_ATTEMPTS.get(key, []) if stamp > cutoff]
        recent.append(now)
        _LOGIN_ATTEMPTS[key] = recent


def _clear_login_failures(key: str) -> None:
    with _LOGIN_ATTEMPTS_LOCK:
        _LOGIN_ATTEMPTS.pop(key, None)


ROLES = {"technician", "dispatcher", "supervisor", "admin"}
PRIORITIES = {"low", "medium", "high", "critical"}
STATUSES = {"reported", "triaged", "assigned", "accepted", "in_progress", "repair_submitted", "awaiting_verification", "rework_required", "closed", "duplicate", "cancelled"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_time(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def db(tenant_id: str | None = None):
    if DB_BACKEND == "postgresql":
        return postgres_connection(tenant_id=tenant_id)
    con = sqlite3.connect(DB_PATH, timeout=20, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=20000")
    return con


def init_db() -> None:
    con = db()
    con.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS organizations (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, timezone TEXT NOT NULL DEFAULT 'Asia/Kolkata', created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations(id), name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY, csrf_token TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id),
      expires_at TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS teams (
      id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations(id), name TEXT NOT NULL,
      skills TEXT NOT NULL DEFAULT '[]', availability TEXT NOT NULL DEFAULT 'available',
      latitude REAL, longitude REAL, last_location_at TEXT, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS team_members (
      team_id TEXT NOT NULL REFERENCES teams(id), user_id TEXT NOT NULL REFERENCES users(id),
      PRIMARY KEY(team_id,user_id)
    );
    CREATE TABLE IF NOT EXISTS assets (
      id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations(id), asset_code TEXT NOT NULL,
      name TEXT NOT NULL, category TEXT NOT NULL, description TEXT DEFAULT '', latitude REAL NOT NULL, longitude REAL NOT NULL,
      status TEXT NOT NULL DEFAULT 'active', qr_token TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
      UNIQUE(organization_id,asset_code)
    );
    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations(id), reporter_id TEXT NOT NULL REFERENCES users(id),
      title TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL, reported_severity TEXT NOT NULL,
      priority TEXT NOT NULL, status TEXT NOT NULL, latitude REAL NOT NULL, longitude REAL NOT NULL,
      location_label TEXT NOT NULL DEFAULT '', asset_id TEXT REFERENCES assets(id), team_id TEXT REFERENCES teams(id),
      primary_technician_id TEXT REFERENCES users(id), version INTEGER NOT NULL DEFAULT 1,
      client_operation_id TEXT, public_safety_flag INTEGER NOT NULL DEFAULT 0, public_safety_validated INTEGER NOT NULL DEFAULT 0,
      sla_ack_due TEXT, sla_assign_due TEXT, sla_resolve_due TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      closed_at TEXT, canonical_incident_id TEXT REFERENCES incidents(id),
      UNIQUE(organization_id,client_operation_id)
    );
    CREATE INDEX IF NOT EXISTS idx_incidents_org_status ON incidents(organization_id,status);
    CREATE INDEX IF NOT EXISTS idx_incidents_org_priority ON incidents(organization_id,priority);
    CREATE TABLE IF NOT EXISTS incident_events (
      id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id), actor_id TEXT,
      event_type TEXT NOT NULL, details TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_events_incident ON incident_events(incident_id,created_at);
    CREATE TABLE IF NOT EXISTS assignments (
      id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id), team_id TEXT NOT NULL REFERENCES teams(id),
      primary_technician_id TEXT REFERENCES users(id), assigned_by TEXT NOT NULL REFERENCES users(id),
      reason TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS attachments (
      id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id), uploader_id TEXT NOT NULL REFERENCES users(id),
      original_name TEXT NOT NULL, stored_name TEXT NOT NULL, content_type TEXT NOT NULL, size_bytes INTEGER NOT NULL,
      sha256 TEXT NOT NULL, security_state TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS idempotency_records (
      organization_id TEXT NOT NULL, operation_id TEXT NOT NULL, request_hash TEXT NOT NULL,
      response_json TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(organization_id,operation_id)
    );
    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY, organization_id TEXT NOT NULL, user_id TEXT, role_target TEXT,
      title TEXT NOT NULL, body TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info',
      entity_type TEXT, entity_id TEXT, acknowledged INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS duplicate_candidates (
      id TEXT PRIMARY KEY, organization_id TEXT NOT NULL, incident_id TEXT NOT NULL REFERENCES incidents(id),
      candidate_id TEXT NOT NULL REFERENCES incidents(id), score REAL NOT NULL, signals TEXT NOT NULL,
      state TEXT NOT NULL DEFAULT 'pending', reviewed_by TEXT, created_at TEXT NOT NULL,
      UNIQUE(incident_id,candidate_id)
    );
    CREATE TABLE IF NOT EXISTS repair_submissions (
      id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id), technician_id TEXT NOT NULL REFERENCES users(id),
      notes TEXT NOT NULL, checklist_json TEXT NOT NULL DEFAULT '{}', state TEXT NOT NULL,
      attempt_number INTEGER NOT NULL, submitted_at TEXT NOT NULL, reviewed_by TEXT, review_note TEXT,
      client_operation_id TEXT UNIQUE
    );
    CREATE TABLE IF NOT EXISTS emergency_acknowledgements (
      id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id), dispatcher_id TEXT NOT NULL REFERENCES users(id),
      acknowledged_at TEXT NOT NULL, note TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS device_checkins (
      device_id TEXT PRIMARY KEY, organization_id TEXT NOT NULL, user_id TEXT NOT NULL,
      last_seen_at TEXT NOT NULL, reported_pending_count INTEGER NOT NULL DEFAULT 0,
      device_label TEXT NOT NULL DEFAULT 'Field device', client_platform TEXT NOT NULL DEFAULT 'web',
      last_cursor INTEGER NOT NULL DEFAULT 0, revoked_at TEXT, created_at TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS sync_operations (
      organization_id TEXT NOT NULL, device_id TEXT NOT NULL, operation_id TEXT NOT NULL,
      user_id TEXT NOT NULL, operation_type TEXT NOT NULL, entity_id TEXT,
      base_version INTEGER, payload_hash TEXT NOT NULL, state TEXT NOT NULL,
      response_json TEXT NOT NULL DEFAULT '{}', conflict_json TEXT NOT NULL DEFAULT '{}',
      server_cursor INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, processed_at TEXT NOT NULL,
      PRIMARY KEY (organization_id,device_id,operation_id)
    );
    CREATE INDEX IF NOT EXISTS idx_sync_operations_state ON sync_operations(organization_id,user_id,state,created_at);
    CREATE TABLE IF NOT EXISTS sync_change_log (
      cursor INTEGER PRIMARY KEY AUTOINCREMENT, organization_id TEXT NOT NULL,
      entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, entity_version INTEGER NOT NULL DEFAULT 1,
      change_type TEXT NOT NULL, changed_fields TEXT NOT NULL DEFAULT '[]',
      details_json TEXT NOT NULL DEFAULT '{}', actor_id TEXT, created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sync_change_tenant_cursor ON sync_change_log(organization_id,cursor);
    CREATE INDEX IF NOT EXISTS idx_sync_change_entity_version ON sync_change_log(organization_id,entity_type,entity_id,entity_version);
    CREATE TABLE IF NOT EXISTS app_settings (
      organization_id TEXT NOT NULL, setting_key TEXT NOT NULL, setting_value TEXT NOT NULL,
      PRIMARY KEY(organization_id,setting_key)
    );
    """)
    # Forward-compatible additions for existing local SQLite installations.
    def ensure_column(table: str, column: str, declaration: str) -> None:
        present = {row[1] for row in con.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in present:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
    for column, declaration in (
        ("device_label", "TEXT NOT NULL DEFAULT 'Field device'"),
        ("client_platform", "TEXT NOT NULL DEFAULT 'web'"),
        ("last_cursor", "INTEGER NOT NULL DEFAULT 0"),
        ("revoked_at", "TEXT"),
        ("created_at", "TEXT NOT NULL DEFAULT ''"),
    ):
        ensure_column("device_checkins", column, declaration)
    ensure_column("repair_submissions", "client_operation_id", "TEXT")
    con.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_repair_client_operation ON repair_submissions(client_operation_id) WHERE client_operation_id IS NOT NULL")
    con.commit()
    con.close()


def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return salt.hex() + "$" + digest.hex()


def password_verify(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        candidate = password_hash(password, bytes.fromhex(salt_hex)).split("$", 1)[1]
        return hmac.compare_digest(candidate, digest_hex)
    except Exception:
        return False


def seed_data() -> None:
    con = db()
    count = con.execute("SELECT COUNT(*) FROM organizations").fetchone()[0]
    if count:
        con.close()
        return
    org = str(uuid.uuid4())
    org_name = os.getenv("NIRANTARA_ORG_NAME", "Nirantara Infrastructure Services")
    con.execute("INSERT INTO organizations(id,name,timezone,created_at) VALUES(?,?,?,?)", (org, org_name, "Asia/Kolkata", now_iso()))
    default_sla={"critical":{"ack_minutes":5,"assign_minutes":15,"resolve_hours":4},"high":{"ack_minutes":15,"assign_minutes":30,"resolve_hours":24},"medium":{"ack_minutes":240,"assign_minutes":480,"resolve_hours":120},"low":{"ack_minutes":1440,"assign_minutes":2880,"resolve_hours":240}}
    con.execute("INSERT INTO app_settings(organization_id,setting_key,setting_value) VALUES(?,?,?)",(org,"sla_policy",json.dumps(default_sla)))
    con.execute("INSERT INTO app_settings(organization_id,setting_key,setting_value) VALUES(?,?,?)",(org,"emergency_contacts",json.dumps([])))
    if DEMO_MODE:
        password = os.getenv("NIRANTARA_BOOTSTRAP_PASSWORD", "Nirantara!2026")
        users = [
          ("Asha Menon", "asha.technician@nirantara.local", "technician"),
          ("Rohan Iyer", "rohan.dispatch@nirantara.local", "dispatcher"),
          ("Meera Rao", "meera.supervisor@nirantara.local", "supervisor"),
          ("Dev Admin", "admin@nirantara.local", "admin"),
        ]
    else:
        bootstrap_email = os.getenv("NIRANTARA_BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
        password = os.getenv("NIRANTARA_BOOTSTRAP_PASSWORD", "")
        if not bootstrap_email or len(password) < 16:
            con.close()
            raise RuntimeError("Production bootstrap requires NIRANTARA_BOOTSTRAP_ADMIN_EMAIL and a NIRANTARA_BOOTSTRAP_PASSWORD of at least 16 characters.")
        users = [(os.getenv("NIRANTARA_BOOTSTRAP_ADMIN_NAME", "Organization Administrator"), bootstrap_email, "admin")]
    ids = {}
    for name,email,role in users:
        uid = str(uuid.uuid4()); ids[role] = uid
        con.execute("INSERT INTO users(id,organization_id,name,email,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,1,?)", (uid,org,name,email,password_hash(password),role,now_iso()))
    if not DEMO_MODE:
        con.commit(); con.close(); return
    team_ids=[]
    for name,skills,lat,lon in [
      ("North Utility Response",["water","pipeline","road"],13.0358,77.5970),
      ("Central Electrical Team",["electrical","power","safety"],12.9762,77.6033),
      ("South Field Services",["water","road","civil"],12.9141,77.6000),
    ]:
        tid=str(uuid.uuid4()); team_ids.append(tid)
        con.execute("INSERT INTO teams(id,organization_id,name,skills,availability,latitude,longitude,last_location_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)", (tid,org,name,json.dumps(skills),"available",lat,lon,now_iso(),now_iso()))
    con.execute("INSERT INTO team_members(team_id,user_id) VALUES(?,?)",(team_ids[0],ids['technician']))
    assets=[]
    for code,name,cat,lat,lon,desc in [
      ("WTR-BLR-00128","Indiranagar feeder pipeline","water",12.9784,77.6408,"Simulated water distribution asset"),
      ("ELE-BLR-00341","MG Road distribution cabinet","electrical",12.9756,77.6066,"Simulated electrical infrastructure asset"),
      ("RD-BLR-00089","Koramangala road drainage point","road",12.9345,77.6220,"Simulated road and drainage asset"),
      ("WTR-BLR-00202","Whitefield trunk pipeline","water",12.9698,77.7500,"Simulated water distribution asset"),
      ("ELE-BLR-00410","Hebbal power distribution point","electrical",13.0350,77.5970,"Simulated electrical infrastructure asset"),
    ]:
        aid=str(uuid.uuid4()); token=secrets.token_urlsafe(18); assets.append((aid,code,token))
        con.execute("INSERT INTO assets(id,organization_id,asset_code,name,category,description,latitude,longitude,status,qr_token,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(aid,org,code,name,cat,desc,lat,lon,"active",token,now_iso()))
    sample = [
      ("Water seepage near feeder line", "Visible water seepage near a road-side valve chamber. Verify isolation and public access risk.", "water", "high", "high", 12.9788,77.6413,"Indiranagar, Bengaluru",assets[0][0],"reported",1),
      ("Distribution cabinet inspection", "Door reported unsecured. Electrical isolation status needs qualified inspection.", "electrical", "critical", "critical",12.9752,77.6072,"MG Road, Bengaluru",assets[1][0],"assigned",1),
      ("Drainage grate damage", "Damaged drainage cover reported by a field worker.","road","medium","medium",12.9342,77.6211,"Koramangala, Bengaluru",assets[2][0],"in_progress",0),
      ("Pipeline pressure complaint", "Multiple nearby service complaints; field verification required.","water","low","low",12.9705,77.7488,"Whitefield, Bengaluru",assets[3][0],"triaged",0),
    ]
    for idx,item in enumerate(sample):
        title,desc,cat,sev,priority,lat,lon,label,asset,status,safety=item
        iid=str(uuid.uuid4())
        con.execute("INSERT INTO incidents(id,organization_id,reporter_id,title,description,category,reported_severity,priority,status,latitude,longitude,location_label,asset_id,team_id,primary_technician_id,version,public_safety_flag,public_safety_validated,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(iid,org,ids['technician'],title,desc,cat,sev,priority,status,lat,lon,label,asset,team_ids[idx%3] if status in ('assigned','in_progress') else None,ids['technician'] if status in ('assigned','in_progress') else None,1,safety,1 if idx==1 else 0,now_iso(),now_iso()))
        con.execute("INSERT INTO incident_events(id,incident_id,actor_id,event_type,details,created_at) VALUES(?,?,?,?,?,?)",(str(uuid.uuid4()),iid,ids['technician'],"incident.created",json.dumps({"source":"seeded synthetic data"}),now_iso()))
    for role,uid in ids.items():
        con.execute("INSERT INTO notifications(id,organization_id,user_id,role_target,title,body,severity,created_at) VALUES(?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),org,uid,None,"Welcome to Nirantara",f"Your {role} workspace is ready. This local environment contains synthetic demonstration records.","info",now_iso()))
    con.commit(); con.close()



def get_user(request: Request, required: bool = True) -> dict[str, Any] | None:
    token = request.cookies.get("nr_session")
    if not token:
        if required: raise HTTPException(401, "Authentication required")
        return None
    con=db()
    row=con.execute("SELECT * FROM app.auth_session_lookup(?)",(hashlib.sha256(token.encode()).hexdigest(),)).fetchone() if DB_BACKEND == "postgresql" else con.execute("SELECT s.csrf_token,s.expires_at,u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",(hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
    if not row:
        con.close()
        if required: raise HTTPException(401,"Session is invalid")
        return None
    if parse_time(row["expires_at"]) < datetime.now(timezone.utc) or not row["active"]:
        con.close()
        con=db(row["organization_id"])
        if DB_BACKEND == "postgresql":
            con.execute("SELECT app.auth_delete_session(?,?,?)",(row["organization_id"],hashlib.sha256(token.encode()).hexdigest(),row["id"]))
        else:
            con.execute("DELETE FROM sessions WHERE token_hash=?",(hashlib.sha256(token.encode()).hexdigest(),))
        con.commit(); con.close()
        if required: raise HTTPException(401,"Session expired or account disabled")
        return None
    user={"id":row["id"],"organization_id":row["organization_id"],"name":row["name"],"email":row["email"],"role":row["role"],"csrf_token":row["csrf_token"]}
    con.close()
    return user


def require_csrf(request: Request, user: dict[str, Any]) -> None:
    header=request.headers.get("x-csrf-token","")
    cookie=request.cookies.get("nr_csrf","")
    if not header or not cookie or not hmac.compare_digest(header,cookie) or not hmac.compare_digest(header,user["csrf_token"]):
        raise HTTPException(403,"CSRF validation failed")


def current_user(request: Request) -> dict[str, Any]:
    return get_user(request, True)  # type: ignore


def require_role(user: dict[str, Any], *roles: str) -> None:
    if user["role"] not in roles:
        raise HTTPException(403,"You do not have permission to perform this action")


def user_public(row: sqlite3.Row | dict) -> dict:
    return {"id":row["id"],"name":row["name"],"email":row["email"],"role":row["role"],"active":bool(row["active"])}


def event(con, incident_id: str, actor_id: str | None, event_type: str, details: dict | None=None) -> None:
    details = details or {}
    owner = con.execute("SELECT organization_id,version FROM incidents WHERE id=?",(incident_id,)).fetchone()
    if not owner:
        raise RuntimeError("Cannot append an event for an unavailable incident.")
    created = now_iso()
    if DB_BACKEND == "postgresql":
        con.execute("INSERT INTO incident_events(id,organization_id,incident_id,actor_id,event_type,details,created_at) VALUES(?,?,?,?,?,?,?)",(str(uuid.uuid4()),owner['organization_id'],incident_id,actor_id,event_type,json.dumps(details),created))
    else:
        con.execute("INSERT INTO incident_events(id,incident_id,actor_id,event_type,details,created_at) VALUES(?,?,?,?,?,?)",(str(uuid.uuid4()),incident_id,actor_id,event_type,json.dumps(details),created))
    field_map = {
        "incident.created": ["title","description","category","severity","priority","status","location","asset_id","public_safety_flag"],
        "incident.assigned": ["team_id","primary_technician_id","status"],
        "incident.status_changed": ["status"],
        "repair.submitted": ["repair_submissions","status"],
        "repair.reviewed": ["repair_submissions","status"],
        "public_safety.reviewed": ["public_safety_validated"],
        "emergency.acknowledged": ["emergency_acknowledgements"],
        "attachment.uploaded": ["attachments"],
        "evidence.verified_all": ["attachments","status"],
        "duplicate.linked": ["canonical_incident_id","status"],
        "duplicate.marked": ["canonical_incident_id","status"],
    }
    changed_fields = sorted(set(field_map.get(event_type, list(details.keys()) or ["event"])))
    con.execute(
        "INSERT INTO sync_change_log(organization_id,entity_type,entity_id,entity_version,change_type,changed_fields,details_json,actor_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
        (owner['organization_id'],"incident",incident_id,int(owner['version'] or 1),event_type,json.dumps(changed_fields),json.dumps(details),actor_id,created),
    )


def notify(con: sqlite3.Connection, organization_id: str, title: str, body: str, severity: str="info", entity_type: str|None=None, entity_id: str|None=None, roles: tuple[str,...]=(), user_id: str|None=None) -> None:
    if user_id:
        con.execute("INSERT INTO notifications(id,organization_id,user_id,title,body,severity,entity_type,entity_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),organization_id,user_id,title,body,severity,entity_type,entity_id,now_iso()))
    else:
        for role in roles:
            con.execute("INSERT INTO notifications(id,organization_id,role_target,title,body,severity,entity_type,entity_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),organization_id,role,title,body,severity,entity_type,entity_id,now_iso()))


def haversine(a_lat: float,a_lon: float,b_lat: float,b_lon: float) -> float:
    r=6371000
    p1=math.radians(a_lat); p2=math.radians(b_lat)
    dp=math.radians(b_lat-a_lat); dl=math.radians(b_lon-a_lon)
    x=math.sin(dp/2)**2+math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
    return 2*r*math.asin(math.sqrt(x))


def duplicate_score(con: sqlite3.Connection, org: str, incident: dict) -> list[dict]:
    candidates=con.execute("SELECT * FROM incidents WHERE organization_id=? AND status NOT IN ('closed','cancelled','duplicate') AND created_at>=?",(org,(datetime.now(timezone.utc)-timedelta(hours=72)).isoformat())).fetchall()
    out=[]
    for c in candidates:
        if c["id"] == incident.get("id"):
            continue
        dist=haversine(incident['latitude'],incident['longitude'],c['latitude'],c['longitude'])
        geo=max(0.0,1-dist/250.0)
        age=abs((parse_time(incident['created_at'])-parse_time(c['created_at'])).total_seconds())/3600
        temporal=max(0.0,1-age/72.0)
        cat=1.0 if incident['category']==c['category'] else 0.0
        asset=1.0 if incident.get('asset_id') and incident.get('asset_id')==c['asset_id'] else 0.0
        desc=SequenceMatcher(None,re.sub(r'\W+',' ',incident['description'].lower()),re.sub(r'\W+',' ',c['description'].lower())).ratio()
        weights=[("geography",geo,.25),("time",temporal,.15),("category",cat,.15),("asset",asset,.25),("description",desc,.20)]
        available=[(n,v,w) for n,v,w in weights if not (n=="asset" and (not incident.get('asset_id') or not c['asset_id']))]
        score=sum(v*w for _,v,w in available)/sum(w for _,_,w in available)
        if score>=.55:
            out.append({"candidate_id":c['id'],"score":round(score,4),"signals":{n:round(v,3) for n,v,_ in weights}})
    return sorted(out,key=lambda x:x['score'],reverse=True)[:5]


def incident_public(row: sqlite3.Row, con: sqlite3.Connection, include_events: bool=False) -> dict:
    item=dict(row)
    item["public_safety_flag"]=bool(item["public_safety_flag"])
    item["public_safety_validated"]=bool(item["public_safety_validated"])
    team=con.execute("SELECT name FROM teams WHERE id=?",(item.get("team_id"),)).fetchone() if item.get("team_id") else None
    tech=con.execute("SELECT name FROM users WHERE id=?",(item.get("primary_technician_id"),)).fetchone() if item.get("primary_technician_id") else None
    reporter=con.execute("SELECT name FROM users WHERE id=?",(item.get("reporter_id"),)).fetchone()
    asset=con.execute("SELECT asset_code,name FROM assets WHERE id=?",(item.get("asset_id"),)).fetchone() if item.get("asset_id") else None
    item["team_name"]=team["name"] if team else None
    item["technician_name"]=tech["name"] if tech else None
    item["reporter_name"]=reporter["name"] if reporter else "Unknown"
    item["asset_code"]=asset["asset_code"] if asset else None
    item["asset_name"]=asset["name"] if asset else None
    item["attachments"]=[dict(a) for a in con.execute("SELECT id,original_name,content_type,size_bytes,sha256,security_state,created_at FROM attachments WHERE incident_id=? ORDER BY created_at",(item['id'],)).fetchall()]
    if include_events:
        item["events"]=[dict(e) for e in con.execute("SELECT e.*,u.name AS actor_name FROM incident_events e LEFT JOIN users u ON u.id=e.actor_id WHERE incident_id=? ORDER BY created_at",(item['id'],)).fetchall()]
        item["duplicate_candidates"]=[dict(d) for d in con.execute("SELECT id,candidate_id,score,signals,state FROM duplicate_candidates WHERE incident_id=? OR candidate_id=? ORDER BY score DESC",(item['id'],item['id'])).fetchall()]
        item["repair_submissions"]=[dict(r) for r in con.execute("SELECT id,technician_id,notes,state,attempt_number,submitted_at,reviewed_by,review_note FROM repair_submissions WHERE incident_id=? ORDER BY attempt_number",(item['id'],)).fetchall()]
        item["emergency_acknowledgements"]=[dict(r) for r in con.execute("SELECT a.*,u.name AS dispatcher_name FROM emergency_acknowledgements a JOIN users u ON u.id=a.dispatcher_id WHERE a.incident_id=? ORDER BY acknowledged_at",(item['id'],)).fetchall()]
    return item


@app.get("/", response_class=HTMLResponse)
def home() -> FileResponse:
    return FileResponse(BASE / "static" / "index.html")

@app.get("/manifest.webmanifest")
def manifest() -> FileResponse:
    return FileResponse(BASE / "static" / "manifest.webmanifest", media_type="application/manifest+json")

@app.get("/sw.js")
def service_worker() -> FileResponse:
    return FileResponse(BASE / "static" / "sw.js", media_type="application/javascript", headers={"Service-Worker-Allowed":"/"})

@app.get("/api/routes/route")
def route_between(from_lat: float, from_lon: float, to_lat: float, to_lon: float, user=Depends(current_user)):
    base=os.getenv("NIRANTARA_OSRM_BASE_URL", "").strip().rstrip("/")
    if not base:
        raise HTTPException(503,"Driving route provider is not configured. Configure NIRANTARA_OSRM_BASE_URL with an approved OSRM-compatible service.")
    for lat,lon in ((from_lat,from_lon),(to_lat,to_lon)):
        if not -90<=lat<=90 or not -180<=lon<=180: raise HTTPException(422,"Invalid route coordinates")
    # Only use an administrator-configured provider; clients cannot supply arbitrary URLs.
    import urllib.request
    url=f"{base}/route/v1/driving/{from_lon},{from_lat};{to_lon},{to_lat}?overview=full&geometries=geojson&steps=false"
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"Nirantara-Operations/1.0"})
        with urllib.request.urlopen(req,timeout=12) as response:
            data=json.loads(response.read().decode())
        if data.get("code")!="Ok" or not data.get("routes"): raise HTTPException(502,"Routing provider returned no route")
        best=data["routes"][0]
        return {"distance_m":best.get("distance"),"duration_s":best.get("duration"),"geometry":best.get("geometry"),"provider":"configured OSRM-compatible service"}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502,f"Routing provider unavailable: {type(exc).__name__}")

@app.get("/api/health")
def health():
    con=db(); con.execute("SELECT 1"); con.close()
    return {"status":"ok","product":"NIRANTARA","version":"1.2.0","time":now_iso(),"map_style":MAP_STYLE,"scanner_configured":bool(CLAMAV_HOST)}

class LoginBody(BaseModel):
    email: str
    password: str

@app.post("/api/auth/login")
def login(body: LoginBody, request: Request):
    rate_key = _login_rate_key(request, body.email)
    _check_login_rate_limit(rate_key)
    con=db()
    row=(con.execute("SELECT * FROM app.auth_login_lookup(?)",(body.email.strip().lower(),)).fetchone()
         if DB_BACKEND == "postgresql" else con.execute("SELECT * FROM users WHERE email=? AND active=1",(body.email.strip().lower(),)).fetchone())
    if not row or not password_verify(body.password,row['password_hash']):
        con.close()
        _record_login_failure(rate_key)
        raise HTTPException(401,"Invalid email or password")
    _clear_login_failures(rate_key)
    token=secrets.token_urlsafe(36); csrf=secrets.token_urlsafe(24)
    expires=(datetime.now(timezone.utc)+timedelta(hours=SESSION_HOURS)).isoformat()
    if DB_BACKEND == "postgresql":
        con.close()
        con=db(row['organization_id'])
        con.execute("INSERT INTO sessions(token_hash,organization_id,csrf_token,user_id,expires_at,created_at) VALUES(?,?,?,?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),row['organization_id'],csrf,row['id'],expires,now_iso()))
    else:
        con.execute("INSERT INTO sessions(token_hash,csrf_token,user_id,expires_at,created_at) VALUES(?,?,?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),csrf,row['id'],expires,now_iso()))
    con.commit(); con.close()
    res=JSONResponse({"user":user_public(row),"csrf_token":csrf,"expires_at":expires})
    res.set_cookie("nr_session",token,httponly=True,secure=COOKIE_SECURE,samesite="strict",max_age=SESSION_HOURS*3600,path="/")
    res.set_cookie("nr_csrf",csrf,httponly=False,secure=COOKIE_SECURE,samesite="strict",max_age=SESSION_HOURS*3600,path="/")
    return res

@app.get("/api/auth/me")
def me(request: Request):
    user=get_user(request,True)
    return {"user":{k:v for k,v in user.items() if k!="csrf_token"},"csrf_token":user['csrf_token']}

@app.post("/api/auth/logout")
def logout(request: Request):
    user=get_user(request,False)
    if user:
        require_csrf(request,user)
        con=db(user['organization_id'])
        if DB_BACKEND == "postgresql":
            con.execute("SELECT app.auth_delete_session(?,?,?)",(user['organization_id'],hashlib.sha256(request.cookies.get('nr_session','').encode()).hexdigest(),user['id']))
        else:
            con.execute("DELETE FROM sessions WHERE user_id=? AND token_hash=?",(user['id'],hashlib.sha256(request.cookies.get('nr_session','').encode()).hexdigest()))
        con.commit(); con.close()
    res=JSONResponse({"ok":True}); res.delete_cookie("nr_session",path="/"); res.delete_cookie("nr_csrf",path="/")
    return res

@app.get("/api/config")
def config():
    return {"map_style":MAP_STYLE,"demo_mode":DEMO_MODE,"public_demo":PUBLIC_DEMO,"timezone":"Asia/Kolkata","scanner_configured":bool(CLAMAV_HOST),"evidence_storage":storage_description(),"routing_configured":bool(os.getenv("NIRANTARA_OSRM_BASE_URL")),"geocoding_configured":bool(os.getenv("NIRANTARA_GEOCODING_URL")),"deployment_mode":"public-demo" if PUBLIC_DEMO else ("local-development" if DEMO_MODE else "organization")}

@app.get("/api/overview")
def overview(user=Depends(current_user)):
    con=db(user['organization_id']); org=user['organization_id']
    scope="organization_id=?"; params=[org]
    if user['role']=="technician":
        scope += " AND (reporter_id=? OR primary_technician_id=?)"; params += [user['id'],user['id']]
    rows=con.execute(f"SELECT * FROM incidents WHERE {scope} ORDER BY created_at DESC, id",params).fetchall()
    incidents=[dict(r) for r in rows]
    count=lambda fn:sum(1 for i in incidents if fn(i))
    teams=con.execute("SELECT * FROM teams WHERE organization_id=?",(org,)).fetchall()
    team_names = {team["id"]: team["name"] for team in teams}
    for incident in incidents:
        incident["team_name"] = team_names.get(incident["team_id"])
    priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    active_incidents = (i for i in incidents if i["status"] not in ("closed", "cancelled", "duplicate"))
    priority_incidents = sorted(active_incidents, key=lambda i: priority_order.get(i["priority"], 4))[:5]
    notifs=con.execute("SELECT COUNT(*) FROM notifications WHERE organization_id=? AND acknowledged=0 AND (user_id=? OR role_target=? OR (user_id IS NULL AND role_target IS NULL))",(org,user['id'],user['role'])).fetchone()[0]
    out={"active":count(lambda i:i['status'] not in ('closed','cancelled','duplicate')),"critical":count(lambda i:i['priority']=='critical' and i['status'] not in ('closed','cancelled','duplicate')),"awaiting_assignment":count(lambda i:not i['team_id'] and i['status'] not in ('closed','cancelled','duplicate')),"resolved_today":count(lambda i:i['status']=='closed' and i['updated_at'][:10]==now_iso()[:10]),"teams_available":sum(1 for t in teams if t['availability']=='available'),"incidents":incidents[:100],"priority_incidents":priority_incidents,"teams":[dict(t) for t in teams],"unread_notifications":notifs,"server_known_pending":0,"offline_devices":0}
    con.close(); return out

@app.get("/api/incidents")
def list_incidents(request: Request, status: str|None=None, priority: str|None=None, category: str|None=None, q: str|None=None, user=Depends(current_user)):
    con=db(user['organization_id']); sql="SELECT * FROM incidents WHERE organization_id=?"; args=[user['organization_id']]
    if user['role']=="technician":
        sql+=" AND (reporter_id=? OR primary_technician_id=?)"; args += [user['id'],user['id']]
    if status: sql+=" AND status=?"; args.append(status)
    if priority: sql+=" AND priority=?"; args.append(priority)
    if category: sql+=" AND category=?"; args.append(category)
    if q: sql+=" AND (title LIKE ? OR description LIKE ? OR id LIKE ? OR location_label LIKE ?)"; args += [f"%{q}%"]*4
    sql+=" ORDER BY CASE priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, created_at DESC, id LIMIT 500"
    rows=con.execute(sql,args).fetchall(); result=[incident_public(r,con) for r in rows]; con.close(); return result

class IncidentBody(BaseModel):
    title: str = Field(min_length=4,max_length=200)
    description: str = Field(min_length=8,max_length=5000)
    category: str
    severity: str
    latitude: float
    longitude: float
    location_label: str = ""
    asset_id: str|None = None
    public_safety_flag: bool = False
    client_operation_id: str|None = None

@app.post("/api/incidents")
def create_incident(body: IncidentBody, request: Request, user=Depends(current_user)):
    require_csrf(request,user)
    if body.severity not in PRIORITIES: raise HTTPException(422,"Invalid severity")
    if not -90<=body.latitude<=90 or not -180<=body.longitude<=180: raise HTTPException(422,"Invalid coordinates")
    if body.category not in {"water","electrical","road","telecom","structural","other"}: raise HTTPException(422,"Invalid category")
    if body.asset_id:
        con=db(user['organization_id']); asset=con.execute("SELECT id FROM assets WHERE id=? AND organization_id=?",(body.asset_id,user['organization_id'])).fetchone(); con.close()
        if not asset: raise HTTPException(404,"Asset not found in your organization")
    op=body.client_operation_id or str(uuid.uuid4())
    payload=body.model_dump(); req_hash=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()
    con=db(user['organization_id']); existing=con.execute("SELECT response_json,request_hash FROM idempotency_records WHERE organization_id=? AND operation_id=?",(user['organization_id'],op)).fetchone()
    if existing:
        if existing['request_hash']!=req_hash: con.close(); raise HTTPException(409,"Operation ID reused with different content")
        result=json.loads(existing['response_json']); con.close(); return result
    iid=str(uuid.uuid4()); created=now_iso(); priority="critical" if body.public_safety_flag else body.severity
    severity=body.severity
    policy_row=con.execute("SELECT setting_value FROM app_settings WHERE organization_id=? AND setting_key='sla_policy'",(user['organization_id'],)).fetchone()
    policy=json.loads(policy_row['setting_value']) if policy_row else {}
    defaults={"critical":{"ack_minutes":5,"assign_minutes":15,"resolve_hours":4},"high":{"ack_minutes":15,"assign_minutes":30,"resolve_hours":24},"medium":{"ack_minutes":240,"assign_minutes":480,"resolve_hours":120},"low":{"ack_minutes":1440,"assign_minutes":2880,"resolve_hours":240}}
    target=policy.get(priority,defaults[priority])
    ack_minutes=int(target.get("ack_minutes",defaults[priority]["ack_minutes"]))
    assign_minutes=int(target.get("assign_minutes",defaults[priority]["assign_minutes"]))
    resolve_hours=int(target.get("resolve_hours",defaults[priority]["resolve_hours"]))
    dt=parse_time(created)
    con.execute("INSERT INTO incidents(id,organization_id,reporter_id,title,description,category,reported_severity,priority,status,latitude,longitude,location_label,asset_id,version,client_operation_id,public_safety_flag,public_safety_validated,sla_ack_due,sla_assign_due,sla_resolve_due,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(iid,user['organization_id'],user['id'],body.title,body.description,body.category,severity,priority,"reported",body.latitude,body.longitude,body.location_label,body.asset_id,1,op,int(body.public_safety_flag),0,(dt+timedelta(minutes=ack_minutes)).isoformat(),(dt+timedelta(minutes=assign_minutes)).isoformat(),(dt+timedelta(hours=resolve_hours)).isoformat(),created,created))
    event(con,iid,user['id'],"incident.created",{"priority":priority,"public_safety_flag":body.public_safety_flag,"client_operation_id":op})
    if body.public_safety_flag:
        notify(con,user['organization_id'],"PROVISIONAL PUBLIC-SAFETY ALERT",f"A potential public-safety incident was received: {body.title}","critical","incident",iid,("dispatcher","supervisor","admin"))
    else:
        notify(con,user['organization_id'],"New incident reported",body.title,"info","incident",iid,("dispatcher",))
    incident={"id":iid,"status":"reported","priority":priority,"version":1,"server_received_at":created,"notification_state":"queued"}
    con.execute("INSERT INTO idempotency_records(organization_id,operation_id,request_hash,response_json,created_at) VALUES(?,?,?,?,?)",(user['organization_id'],op,req_hash,json.dumps(incident),created))
    matches=duplicate_score(con,user['organization_id'],{"id":iid,"latitude":body.latitude,"longitude":body.longitude,"category":body.category,"asset_id":body.asset_id,"description":body.description,"created_at":created})
    for m in matches:
        con.execute("INSERT OR IGNORE INTO duplicate_candidates(id,organization_id,incident_id,candidate_id,score,signals,state,created_at) VALUES(?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),user['organization_id'],iid,m['candidate_id'],m['score'],json.dumps(m['signals']),"pending",created))
        notify(con,user['organization_id'],"Potential duplicate incident",f"A possible duplicate was detected for incident {iid[:8]}","warning","incident",iid,("dispatcher",))
    con.commit(); con.close(); return incident

@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str,user=Depends(current_user)):
    con=db(user['organization_id']); row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(incident_id,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Incident not found")
    if user['role']=="technician" and row['reporter_id']!=user['id'] and row['primary_technician_id']!=user['id']:
        con.close(); raise HTTPException(403,"Incident not assigned to you")
    result=incident_public(row,con,True); con.close(); return result

class AssignBody(BaseModel):
    team_id: str
    primary_technician_id: str|None=None
    reason: str = ""

@app.post("/api/incidents/{incident_id}/assign")
def assign_incident(incident_id: str, body: AssignBody, request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"dispatcher","supervisor","admin")
    con=db(user['organization_id']); row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(incident_id,user['organization_id'])).fetchone()
    team=con.execute("SELECT * FROM teams WHERE id=? AND organization_id=?",(body.team_id,user['organization_id'])).fetchone()
    if not row or not team: con.close(); raise HTTPException(404,"Incident or team not found")
    if body.primary_technician_id:
        tech=con.execute("SELECT id FROM users WHERE id=? AND organization_id=? AND role='technician' AND active=1",(body.primary_technician_id,user['organization_id'])).fetchone()
        if not tech: con.close(); raise HTTPException(422,"Primary technician is invalid")
    if body.primary_technician_id:
        if DB_BACKEND == "postgresql":
            con.execute("INSERT OR IGNORE INTO team_members(organization_id,team_id,user_id) VALUES(?,?,?)",(user['organization_id'],body.team_id,body.primary_technician_id))
        else:
            con.execute("INSERT OR IGNORE INTO team_members(team_id,user_id) VALUES(?,?)",(body.team_id,body.primary_technician_id))
    con.execute("UPDATE assignments SET status='superseded' WHERE incident_id=? AND status='active'",(incident_id,))
    aid=str(uuid.uuid4())
    if DB_BACKEND == "postgresql":
        con.execute("INSERT INTO assignments(id,organization_id,incident_id,team_id,primary_technician_id,assigned_by,reason,created_at) VALUES(?,?,?,?,?,?,?,?)",(aid,user['organization_id'],incident_id,body.team_id,body.primary_technician_id,user['id'],body.reason,now_iso()))
    else:
        con.execute("INSERT INTO assignments(id,incident_id,team_id,primary_technician_id,assigned_by,reason,created_at) VALUES(?,?,?,?,?,?,?)",(aid,incident_id,body.team_id,body.primary_technician_id,user['id'],body.reason,now_iso()))
    con.execute("UPDATE incidents SET team_id=?,primary_technician_id=?,status='assigned',version=version+1,updated_at=? WHERE id=?",(body.team_id,body.primary_technician_id,now_iso(),incident_id))
    event(con,incident_id,user['id'],"incident.assigned",{"team_id":body.team_id,"team_name":team['name'],"technician_id":body.primary_technician_id,"reason":body.reason})
    notify(con,user['organization_id'],"Incident assigned",f"You have an assignment for {row['title']}","info","incident",incident_id,user_id=body.primary_technician_id) if body.primary_technician_id else None
    con.commit(); con.close(); return {"ok":True,"assignment_id":aid}

class StatusBody(BaseModel):
    status: str
    note: str=""
    expected_version: int | None = Field(default=None, ge=1)

@app.post("/api/incidents/{incident_id}/status")
def change_status(incident_id: str,body: StatusBody,request: Request,user=Depends(current_user)):
    require_csrf(request,user)
    allowed={"technician":{"accepted","in_progress"},"dispatcher":{"triaged","assigned","cancelled"},"supervisor":{"triaged","cancelled"},"admin":{"triaged","cancelled"}}
    if body.status not in allowed.get(user['role'],set()): raise HTTPException(403,"Role cannot perform this state transition")
    con=db(user['organization_id']); row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(incident_id,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Incident not found")
    if user['role']=="technician" and row['primary_technician_id']!=user['id'] and row['reporter_id']!=user['id']:
        con.close(); raise HTTPException(403,"Incident is not assigned to you")
    if body.status not in STATUSES: con.close(); raise HTTPException(422,"Invalid status")
    if body.expected_version is not None and int(row['version']) != body.expected_version:
        con.close(); raise HTTPException(409, {"message":"Incident changed on the server. Refresh before applying this update.","server_version":int(row['version']),"server_status":row['status'],"conflicting_fields":["status"]})
    con.execute("UPDATE incidents SET status=?,version=version+1,updated_at=? WHERE id=?",(body.status,now_iso(),incident_id))
    event(con,incident_id,user['id'],"incident.status_changed",{"from":row['status'],"to":body.status,"note":body.note})
    con.commit(); con.close(); return {"ok":True,"status":body.status}

@app.post("/api/incidents/{incident_id}/repair")
def submit_repair(incident_id: str,request: Request,notes: str=Form(...),checklist: str=Form("{}"),user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"technician")
    con=db(user['organization_id']); row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(incident_id,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Incident not found")
    if row['primary_technician_id']!=user['id'] and row['reporter_id']!=user['id']: con.close(); raise HTTPException(403,"Incident not assigned to you")
    if row['status'] not in ('in_progress','rework_required'): con.close(); raise HTTPException(409,"Incident is not ready for repair submission")
    count=con.execute("SELECT COUNT(*) FROM attachments WHERE incident_id=? AND uploader_id=?",(incident_id,user['id'])).fetchone()[0]
    if count<1: con.close(); raise HTTPException(409,"At least one evidence attachment is required")
    unverified=con.execute("SELECT COUNT(*) FROM attachments WHERE incident_id=? AND security_state!='VERIFIED_CLEAN'",(incident_id,)).fetchone()[0]
    attempt=con.execute("SELECT COALESCE(MAX(attempt_number),0)+1 FROM repair_submissions WHERE incident_id=?",(incident_id,)).fetchone()[0]
    rid=str(uuid.uuid4()); state="AWAITING_VERIFICATION" if unverified==0 else "EVIDENCE_PENDING"
    if DB_BACKEND == "postgresql":
        con.execute("INSERT INTO repair_submissions(id,organization_id,incident_id,technician_id,notes,checklist_json,state,attempt_number,submitted_at) VALUES(?,?,?,?,?,?,?,?,?)",(rid,user['organization_id'],incident_id,user['id'],notes,checklist,state,attempt,now_iso()))
    else:
        con.execute("INSERT INTO repair_submissions(id,incident_id,technician_id,notes,checklist_json,state,attempt_number,submitted_at) VALUES(?,?,?,?,?,?,?,?)",(rid,incident_id,user['id'],notes,checklist,state,attempt,now_iso()))
    if state=="AWAITING_VERIFICATION": new_status="awaiting_verification"
    else: new_status="repair_submitted"
    con.execute("UPDATE incidents SET status=?,version=version+1,updated_at=? WHERE id=?",(new_status,now_iso(),incident_id))
    event(con,incident_id,user['id'],"repair.submitted",{"repair_id":rid,"state":state,"unverified_attachments":unverified})
    if state=="AWAITING_VERIFICATION": notify(con,user['organization_id'],"Repair ready for review",f"Incident {incident_id[:8]} is ready for supervisor verification","info","incident",incident_id,("supervisor",))
    con.commit(); con.close(); return {"repair_id":rid,"state":state,"incident_status":new_status,"message":"Repair received. Supervisor approval remains blocked until all required evidence is verified." if unverified else "Repair is ready for supervisor review."}

class ReviewBody(BaseModel):
    action: str
    reason: str = ""

@app.post("/api/incidents/{incident_id}/review")
def review_repair(incident_id: str,body: ReviewBody,request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"supervisor","admin")
    con=db(user['organization_id']); row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(incident_id,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Incident not found")
    repair=con.execute("SELECT * FROM repair_submissions WHERE incident_id=? ORDER BY attempt_number DESC LIMIT 1",(incident_id,)).fetchone()
    if not repair or row['status']!="awaiting_verification" or repair['state']!="AWAITING_VERIFICATION": con.close(); raise HTTPException(409,"Repair is not eligible for approval")
    pending=con.execute("SELECT COUNT(*) FROM attachments WHERE incident_id=? AND security_state!='VERIFIED_CLEAN'",(incident_id,)).fetchone()[0]
    if pending: con.close(); raise HTTPException(409,"Approval blocked: required evidence is not fully security-verified")
    if body.action not in ("approve","reject"): con.close(); raise HTTPException(422,"Invalid review action")
    if body.action=="reject" and len(body.reason.strip())<8: con.close(); raise HTTPException(422,"A detailed rejection reason is required")
    state="APPROVED" if body.action=="approve" else "REWORK_REQUIRED"
    status="closed" if body.action=="approve" else "rework_required"
    con.execute("UPDATE repair_submissions SET state=?,reviewed_by=?,review_note=? WHERE id=?",(state,user['id'],body.reason,repair['id']))
    con.execute("UPDATE incidents SET status=?,closed_at=?,version=version+1,updated_at=? WHERE id=?",(status,now_iso() if status=="closed" else None,now_iso(),incident_id))
    event(con,incident_id,user['id'],"repair.reviewed",{"decision":body.action,"reason":body.reason,"repair_id":repair['id']})
    notify(con,user['organization_id'],"Repair review updated",f"Incident {incident_id[:8]}: {status}","success" if body.action=="approve" else "warning","incident",incident_id,("technician",))
    con.commit(); con.close(); return {"ok":True,"status":status}

@app.post("/api/incidents/{incident_id}/validate-safety")
def validate_safety(incident_id: str,body: ReviewBody,request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"supervisor","admin")
    if body.action not in ("validate","dismiss"): raise HTTPException(422,"Invalid action")
    if len(body.reason.strip())<8: raise HTTPException(422,"A documented rationale of at least 8 characters is required")
    con=db(user['organization_id']); row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(incident_id,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Incident not found")
    validated=1 if body.action=="validate" else 0
    con.execute("UPDATE incidents SET public_safety_validated=?,version=version+1,updated_at=? WHERE id=?",(validated,now_iso(),incident_id))
    event(con,incident_id,user['id'],"public_safety.reviewed",{"decision":body.action,"reason":body.reason})
    con.commit(); con.close(); return {"ok":True,"public_safety_validated":bool(validated)}

class EmergencyAckBody(BaseModel):
    note: str = ""

@app.post("/api/incidents/{incident_id}/acknowledge-emergency")
def acknowledge_emergency(incident_id: str, body: EmergencyAckBody, request: Request, user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"dispatcher","supervisor","admin")
    con=db(user['organization_id']); row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(incident_id,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Incident not found")
    if not row['public_safety_flag']: con.close(); raise HTTPException(409,"Incident is not marked as a public-safety risk")
    ack_id=str(uuid.uuid4()); ts=now_iso()
    if DB_BACKEND == "postgresql":
        con.execute("INSERT INTO emergency_acknowledgements(id,organization_id,incident_id,dispatcher_id,acknowledged_at,note) VALUES(?,?,?,?,?,?)",(ack_id,user['organization_id'],incident_id,user['id'],ts,body.note))
    else:
        con.execute("INSERT INTO emergency_acknowledgements(id,incident_id,dispatcher_id,acknowledged_at,note) VALUES(?,?,?,?,?)",(ack_id,incident_id,user['id'],ts,body.note))
    event(con,incident_id,user['id'],"emergency.acknowledged",{"acknowledged_at":ts,"note":body.note})
    con.commit(); con.close(); return {"ok":True,"acknowledged_at":ts}

@app.get("/api/teams")
def list_teams(user=Depends(current_user)):
    con=db(user['organization_id']); rows=con.execute("SELECT * FROM teams WHERE organization_id=?",(user['organization_id'],)).fetchall(); result=[]
    for r in rows:
        item=dict(r); item['skills']=json.loads(item['skills']); item['member_count']=con.execute("SELECT COUNT(*) FROM team_members WHERE team_id=?",(r['id'],)).fetchone()[0]; result.append(item)
    con.close(); return result

class TeamBody(BaseModel):
    name: str
    skills: list[str] = []
    availability: str = "available"
    latitude: float | None = None
    longitude: float | None = None
    member_ids: list[str] = []

@app.post("/api/teams")
def create_team(body: TeamBody, request: Request, user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"admin")
    if body.availability not in ("available","busy","offline"): raise HTTPException(422,"Invalid availability")
    if (body.latitude is None) != (body.longitude is None): raise HTTPException(422,"Provide both latitude and longitude")
    if body.latitude is not None and (not -90<=body.latitude<=90 or not -180<=body.longitude<=180): raise HTTPException(422,"Invalid team coordinates")
    con=db(user['organization_id'])
    if body.member_ids:
        placeholders=','.join('?' for _ in body.member_ids)
        valid=con.execute(f"SELECT id FROM users WHERE organization_id=? AND role='technician' AND active=1 AND id IN ({placeholders})",[user['organization_id'],*body.member_ids]).fetchall()
        if len(valid)!=len(set(body.member_ids)): con.close(); raise HTTPException(422,"Every team member must be an active technician in this organization")
    tid=str(uuid.uuid4()); con.execute("INSERT INTO teams(id,organization_id,name,skills,availability,latitude,longitude,last_location_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)",(tid,user['organization_id'],body.name,json.dumps(body.skills),body.availability,body.latitude,body.longitude,now_iso() if body.latitude is not None else None,now_iso()))
    for uid in body.member_ids:
        if DB_BACKEND == "postgresql":
            con.execute("INSERT OR IGNORE INTO team_members(organization_id,team_id,user_id) VALUES(?,?,?)",(user['organization_id'],tid,uid))
        else:
            con.execute("INSERT OR IGNORE INTO team_members(team_id,user_id) VALUES(?,?)",(tid,uid))
    con.commit(); con.close(); return {"id":tid,"name":body.name}

@app.put("/api/teams/{team_id}/members")
def update_team_members(team_id: str, body: dict, request: Request, user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"admin")
    member_ids=body.get("member_ids",[])
    if not isinstance(member_ids,list): raise HTTPException(422,"member_ids must be an array")
    con=db(user['organization_id']); team=con.execute("SELECT id FROM teams WHERE id=? AND organization_id=?",(team_id,user['organization_id'])).fetchone()
    if not team: con.close(); raise HTTPException(404,"Team not found")
    if member_ids:
        placeholders=','.join('?' for _ in member_ids)
        valid=con.execute(f"SELECT id FROM users WHERE organization_id=? AND role='technician' AND active=1 AND id IN ({placeholders})",[user['organization_id'],*member_ids]).fetchall()
        if len(valid)!=len(set(member_ids)): con.close(); raise HTTPException(422,"Invalid team member")
    con.execute("DELETE FROM team_members WHERE team_id=?",(team_id,))
    for uid in member_ids:
        if DB_BACKEND == "postgresql":
            con.execute("INSERT INTO team_members(organization_id,team_id,user_id) VALUES(?,?,?)",(user['organization_id'],team_id,uid))
        else:
            con.execute("INSERT INTO team_members(team_id,user_id) VALUES(?,?)",(team_id,uid))
    con.commit(); con.close(); return {"ok":True}

@app.get("/api/users")
def list_users(user=Depends(current_user)):
    require_role(user,"dispatcher","supervisor","admin")
    con=db(user['organization_id']); rows=con.execute("SELECT id,name,email,role,active,created_at FROM users WHERE organization_id=? AND active=1 ORDER BY role,name",(user['organization_id'],)).fetchall(); out=[user_public(r) for r in rows]; con.close(); return out

@app.get("/api/assets")
def list_assets(q: str|None=None,user=Depends(current_user)):
    con=db(user['organization_id']); sql="SELECT * FROM assets WHERE organization_id=?"; args=[user['organization_id']]
    if q: sql+=" AND (asset_code LIKE ? OR name LIKE ? OR category LIKE ?)"; args += [f"%{q}%"]*3
    rows=con.execute(sql+" ORDER BY asset_code",args).fetchall(); result=[dict(r) for r in rows]
    for a in result: a.pop('qr_token',None)
    con.close(); return result

class AssetBody(BaseModel):
    asset_code: str
    name: str
    category: str
    description: str=""
    latitude: float
    longitude: float

@app.post("/api/assets")
def create_asset(body: AssetBody,request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"admin")
    if not -90<=body.latitude<=90 or not -180<=body.longitude<=180: raise HTTPException(422,"Invalid coordinates")
    aid=str(uuid.uuid4()); token=secrets.token_urlsafe(24); con=db(user['organization_id'])
    try:
        con.execute("INSERT INTO assets(id,organization_id,asset_code,name,category,description,latitude,longitude,qr_token,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",(aid,user['organization_id'],body.asset_code,body.name,body.category,body.description,body.latitude,body.longitude,token,now_iso()))
        con.commit()
    except (sqlite3.IntegrityError, SQLAlchemyIntegrityError): con.close(); raise HTTPException(409,"Asset code already exists")
    con.close(); return {"id":aid,"asset_code":body.asset_code,"qr_token":token}

@app.get("/api/assets/{asset_id}/qr")
def asset_qr(asset_id: str,user=Depends(current_user)):
    con=db(user['organization_id']); row=con.execute("SELECT id,asset_code,name,qr_token FROM assets WHERE id=? AND organization_id=?",(asset_id,user['organization_id'])).fetchone(); con.close()
    if not row: raise HTTPException(404,"Asset not found")
    qr=qrcode.QRCode(version=None,error_correction=qrcode.constants.ERROR_CORRECT_M,box_size=8,border=3)
    qr.add_data(f"NIRANTARA:ASSET:{row['qr_token']}"); qr.make(fit=True)
    image=qr.make_image(fill_color="#112D43",back_color="white"); buffer=BytesIO(); image.save(buffer,format="PNG"); buffer.seek(0)
    return StreamingResponse(buffer,media_type="image/png",headers={"Content-Disposition":f"inline; filename={row['asset_code']}.png"})

@app.get("/api/assets/resolve/{token}")
def resolve_qr(token: str,user=Depends(current_user)):
    con=db(user['organization_id']); row=con.execute("SELECT * FROM assets WHERE qr_token=? AND organization_id=?",(token,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Asset QR is invalid or not available to this organization")
    item=dict(row); item.pop('qr_token',None); con.close(); return item


def clamav_scan(data: bytes) -> tuple[str,str]:
    if not CLAMAV_HOST:
        return "PENDING_SCAN", "No antivirus scanner configured; file remains in quarantine."
    try:
        with socket.create_connection((CLAMAV_HOST,CLAMAV_PORT),timeout=15) as sock:
            sock.sendall(b"zINSTREAM\0")
            for i in range(0,len(data),1024*1024):
                chunk=data[i:i+1024*1024]; sock.sendall(len(chunk).to_bytes(4,"big")+chunk)
            sock.sendall((0).to_bytes(4,"big"))
            reply = bytearray()
            while len(reply) < 4096:
                chunk = sock.recv(min(512, 4096 - len(reply)))
                if not chunk:
                    break
                reply.extend(chunk)
                if b"\x00" in chunk:
                    break
            result = reply.decode(errors="replace").strip()
        verdict = result.rstrip("\x00").strip()
        if verdict.endswith(": OK"):
            return "VERIFIED_CLEAN", verdict
        if verdict.endswith(" FOUND"):
            return "REJECTED", verdict
        return "PENDING_SCAN", verdict
    except Exception as exc:
        return "PENDING_SCAN", f"Scanner unavailable: {type(exc).__name__}"

@app.post("/api/incidents/{incident_id}/attachments")
def upload_attachment(incident_id: str,request: Request,file: UploadFile=File(...),user=Depends(current_user)):
    require_csrf(request,user)
    con=db(user['organization_id']); row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(incident_id,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Incident not found")
    if user['role']=="technician" and row['reporter_id']!=user['id'] and row['primary_technician_id']!=user['id']:
        con.close(); raise HTTPException(403,"Not authorized for this incident")
    data=file.file.read(MAX_PDF+1)
    if len(data)>MAX_PDF: con.close(); raise HTTPException(413,"File exceeds configured upload limit")
    name=Path(file.filename or "upload").name[:180]
    suffix=Path(name).suffix.lower()
    signatures={".jpg":data.startswith(b"\xff\xd8\xff"),".jpeg":data.startswith(b"\xff\xd8\xff"),".png":data.startswith(b"\x89PNG\r\n\x1a\n"),".webp":len(data)>12 and data[:4]==b"RIFF" and data[8:12]==b"WEBP",".pdf":data.startswith(b"%PDF-")}
    if suffix not in signatures or not signatures[suffix]: con.close(); raise HTTPException(415,"Only valid JPEG, PNG, WebP and PDF files are accepted")
    if suffix in (".jpg", ".jpeg", ".png", ".webp"):
        try:
            image=Image.open(BytesIO(data)); image.verify()
            if image.width>16000 or image.height>16000: con.close(); raise HTTPException(413,"Image dimensions exceed the allowed limit")
        except HTTPException:
            raise
        except (UnidentifiedImageError, OSError, ValueError):
            con.close(); raise HTTPException(415,"Image content is malformed or unsupported")
    if suffix==".pdf" and b"%%EOF" not in data[-2048:]:
        con.close(); raise HTTPException(415,"PDF appears incomplete or malformed")
    limit=MAX_PDF if suffix==".pdf" else MAX_IMAGE
    if len(data)>limit: con.close(); raise HTTPException(413,"File exceeds the limit for this file type")
    sha=hashlib.sha256(data).hexdigest()
    prior=con.execute("SELECT id,original_name,security_state,sha256,size_bytes FROM attachments WHERE incident_id=? AND sha256=?",(incident_id,sha)).fetchone()
    if prior:
        con.close(); return {"id":prior['id'],"original_name":prior['original_name'],"security_state":prior['security_state'],"sha256":prior['sha256'],"size_bytes":prior['size_bytes'],"idempotent":True}
    aid=str(uuid.uuid4()); stored=f"{aid}{suffix}"
    ctype=mimetypes.guess_type(name)[0] or "application/octet-stream"
    try:
        # Persist the untrusted object in private quarantine before scanning it.
        store_quarantine(stored,data,ctype,sha,QUARANTINE)
        security_state,scan_note=clamav_scan(data)
        if security_state=="VERIFIED_CLEAN":
            promote_quarantine(stored,QUARANTINE,EVIDENCE)
    except Exception as exc:
        con.close()
        raise HTTPException(503,f"Private evidence storage is unavailable: {type(exc).__name__}")
    try:
        if DB_BACKEND == "postgresql":
            con.execute("INSERT INTO attachments(id,organization_id,incident_id,uploader_id,original_name,stored_name,content_type,size_bytes,sha256,security_state,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(aid,user['organization_id'],incident_id,user['id'],name,stored,ctype,len(data),sha,security_state,now_iso()))
        else:
            con.execute("INSERT INTO attachments(id,incident_id,uploader_id,original_name,stored_name,content_type,size_bytes,sha256,security_state,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",(aid,incident_id,user['id'],name,stored,ctype,len(data),sha,security_state,now_iso()))
        event(con,incident_id,user['id'],"attachment.uploaded",{"attachment_id":aid,"security_state":security_state,"sha256":sha})
        con.commit()
    except Exception as exc:
        con.rollback(); con.close()
        try:
            delete_stored(stored,"evidence" if security_state=="VERIFIED_CLEAN" else "quarantine",QUARANTINE,EVIDENCE)
        except Exception:
            pass
        raise HTTPException(500,"Evidence metadata could not be committed; the unreferenced object was scheduled for cleanup.") from exc
    con.close()
    return {"id":aid,"original_name":name,"security_state":security_state,"scan_note":scan_note,"sha256":sha,"size_bytes":len(data)}

@app.get("/api/attachments/{attachment_id}")
def get_attachment(attachment_id: str,user=Depends(current_user)):
    con=db(user['organization_id']); row=con.execute("SELECT a.*,i.organization_id,i.reporter_id,i.primary_technician_id FROM attachments a JOIN incidents i ON i.id=a.incident_id WHERE a.id=? AND i.organization_id=?",(attachment_id,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Attachment not found")
    if row['security_state']!="VERIFIED_CLEAN": con.close(); raise HTTPException(423,"Attachment is quarantined or has not passed security verification")
    if user['role']=="technician" and row['reporter_id']!=user['id'] and row['primary_technician_id']!=user['id']: con.close(); raise HTTPException(403,"Not authorized")
    stored_name=row['stored_name']; original_name=Path(row['original_name']).name; content_type=row['content_type']; con.close()
    try:
        data=read_verified(stored_name,EVIDENCE)
    except FileNotFoundError:
        raise HTTPException(404,"Evidence unavailable")
    except Exception as exc:
        raise HTTPException(503,f"Private evidence storage is unavailable: {type(exc).__name__}")
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), str(row['sha256'])):
        raise HTTPException(503,"Evidence integrity verification failed. The file has been blocked from download.")
    safe_name=original_name.replace('"','').replace('\\','_').replace('\r','').replace('\n','')
    return Response(content=data,media_type=content_type,headers={"Content-Disposition":f'attachment; filename="{safe_name}"',"X-Content-Type-Options":"nosniff","Cache-Control":"private, no-store"})

@app.post("/api/attachments/{attachment_id}/rescan")
def rescan_attachment(attachment_id: str,request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"admin","supervisor")
    if not CLAMAV_HOST: raise HTTPException(503,"No malware scanner is configured. Configure ClamAV before scanning attachments.")
    con=db(user['organization_id']); row=con.execute("SELECT * FROM attachments WHERE id=?",(attachment_id,)).fetchone()
    if not row: con.close(); raise HTTPException(404,"Attachment not found")
    try:
        quarantined=read_quarantine(row['stored_name'],QUARANTINE)
    except FileNotFoundError:
        con.close(); raise HTTPException(404,"Quarantined file unavailable")
    except Exception as exc:
        con.close(); raise HTTPException(503,f"Private evidence storage is unavailable: {type(exc).__name__}")
    if not hmac.compare_digest(hashlib.sha256(quarantined).hexdigest(), str(row['sha256'])):
        con.close(); raise HTTPException(503,"Quarantined evidence integrity verification failed. Malware scanning was blocked.")
    state,note=clamav_scan(quarantined)
    if state=="VERIFIED_CLEAN":
        try:
            promote_quarantine(row['stored_name'],QUARANTINE,EVIDENCE)
        except Exception as exc:
            con.close(); raise HTTPException(503,f"Could not promote verified evidence: {type(exc).__name__}")
    con.execute("UPDATE attachments SET security_state=? WHERE id=?",(state,attachment_id))
    if state == "VERIFIED_CLEAN":
        incident_id=row['incident_id']
        remaining=con.execute("SELECT COUNT(*) FROM attachments WHERE incident_id=? AND security_state!='VERIFIED_CLEAN'",(incident_id,)).fetchone()[0]
        repair=con.execute("SELECT * FROM repair_submissions WHERE incident_id=? ORDER BY attempt_number DESC LIMIT 1",(incident_id,)).fetchone()
        incident=con.execute("SELECT * FROM incidents WHERE id=?",(incident_id,)).fetchone()
        if remaining==0 and repair and repair['state']=="EVIDENCE_PENDING" and incident['status']=="repair_submitted":
            con.execute("UPDATE repair_submissions SET state='AWAITING_VERIFICATION' WHERE id=?",(repair['id'],))
            con.execute("UPDATE incidents SET status='awaiting_verification',version=version+1,updated_at=? WHERE id=?",(now_iso(),incident_id))
            event(con,incident_id,user['id'],"evidence.verified_all",{"repair_id":repair['id']})
            notify(con,user['organization_id'],"Repair ready for review",f"Incident {incident_id[:8]} has complete verified evidence.","info","incident",incident_id,("supervisor",))
    con.commit(); con.close()
    return {"security_state":state,"scan_note":note}

@app.get("/api/notifications")
def notifications(user=Depends(current_user)):
    con=db(user['organization_id']); rows=con.execute("SELECT * FROM notifications WHERE organization_id=? AND (user_id=? OR role_target=? OR (user_id IS NULL AND role_target IS NULL)) ORDER BY created_at DESC LIMIT 100",(user['organization_id'],user['id'],user['role'])).fetchall(); con.close(); return [dict(r) for r in rows]

@app.post("/api/notifications/{notification_id}/acknowledge")
def acknowledge_notification(notification_id: str,request: Request,user=Depends(current_user)):
    require_csrf(request,user); con=db(user['organization_id']); cur=con.execute("UPDATE notifications SET acknowledged=1 WHERE id=? AND organization_id=? AND (user_id=? OR role_target=? OR (user_id IS NULL AND role_target IS NULL))",(notification_id,user['organization_id'],user['id'],user['role'])); con.commit(); con.close(); return {"ok":cur.rowcount>0}

@app.get("/api/duplicates")
def duplicate_list(user=Depends(current_user)):
    require_role(user,"dispatcher","supervisor","admin")
    con=db(user['organization_id']); rows=con.execute("SELECT d.*,i.title AS incident_title,i.latitude,i.longitude,c.title AS candidate_title FROM duplicate_candidates d JOIN incidents i ON i.id=d.incident_id JOIN incidents c ON c.id=d.candidate_id WHERE d.organization_id=? AND d.state='pending' ORDER BY d.score DESC",(user['organization_id'],)).fetchall()
    out=[]
    for r in rows:
        x=dict(r); x['signals']=json.loads(x['signals']); out.append(x)
    con.close(); return out

class DuplicateReview(BaseModel):
    decision: str
    canonical_incident_id: str|None=None

@app.post("/api/duplicates/{candidate_id}/review")
def review_duplicate(candidate_id: str,body: DuplicateReview,request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"dispatcher","supervisor","admin")
    if body.decision not in ("confirm","not_duplicate"): raise HTTPException(422,"Invalid decision")
    con=db(user['organization_id']); d=con.execute("SELECT * FROM duplicate_candidates WHERE id=? AND organization_id=?",(candidate_id,user['organization_id'])).fetchone()
    if not d: con.close(); raise HTTPException(404,"Candidate not found")
    if body.decision=="confirm":
        canonical=body.canonical_incident_id or d['candidate_id']; secondary=d['incident_id'] if canonical==d['candidate_id'] else d['candidate_id']
        a=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(canonical,user['organization_id'])).fetchone(); b=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(secondary,user['organization_id'])).fetchone()
        if not a or not b: con.close(); raise HTTPException(404,"Incident not found")
        if a['team_id'] and b['team_id'] and a['team_id']!=b['team_id']:
            con.close(); raise HTTPException(409,"Both reports have active team assignments. Review assignments before confirming the merge.")
        con.execute("UPDATE incidents SET status='duplicate',canonical_incident_id=?,version=version+1,updated_at=? WHERE id=?",(canonical,now_iso(),secondary))
        event(con,canonical,user['id'],"duplicate.linked",{"secondary_incident_id":secondary})
        event(con,secondary,user['id'],"duplicate.marked",{"canonical_incident_id":canonical})
        con.execute("UPDATE duplicate_candidates SET state='confirmed',reviewed_by=? WHERE id=?",(user['id'],candidate_id))
    else:
        con.execute("UPDATE duplicate_candidates SET state='not_duplicate',reviewed_by=? WHERE id=?",(user['id'],candidate_id))
    con.commit(); con.close(); return {"ok":True}

class DeviceCheckin(BaseModel):
    device_id: str = Field(min_length=16, max_length=64)
    pending_count: int = Field(default=0, ge=0, le=100000)
    device_label: str = Field(default="Field device", max_length=120)
    client_platform: str = Field(default="web", max_length=40)
    last_cursor: int = Field(default=0, ge=0)

class SyncOperation(BaseModel):
    schema_version: int = Field(default=1, ge=1, le=1)
    operation_id: str = Field(min_length=16, max_length=64)
    operation_type: str = Field(min_length=1, max_length=80)
    entity_id: str | None = Field(default=None, max_length=64)
    base_version: int | None = Field(default=None, ge=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    client_created_at: str | None = None

class SyncBatch(BaseModel):
    device_id: str = Field(min_length=16, max_length=64)
    operations: list[SyncOperation] = Field(min_length=1, max_length=50)

class SyncCursorAck(BaseModel):
    device_id: str = Field(min_length=16, max_length=64)
    cursor: int = Field(ge=0)

class SyncConflictResolution(BaseModel):
    device_id: str = Field(min_length=16, max_length=64)
    resolution: str


def _sync_device(con, device_id: str, user: dict[str, Any]):
    device = con.execute(
        "SELECT * FROM device_checkins WHERE device_id=? AND organization_id=?",
        (device_id, user["organization_id"]),
    ).fetchone()
    if not device:
        raise HTTPException(403, "This device is not enrolled. Reconnect and sign in to enroll it.")
    if device["user_id"] != user["id"]:
        raise HTTPException(403, "This device is enrolled to a different user identity.")
    if device["revoked_at"]:
        raise HTTPException(403, "This device has been revoked. Pending local work is preserved but cannot synchronize.")
    return device


def _sync_cursor(con, organization_id: str) -> int:
    row = con.execute("SELECT COALESCE(MAX(cursor),0) AS cursor FROM sync_change_log WHERE organization_id=?", (organization_id,)).fetchone()
    return int(row["cursor"] or 0)


def _sync_operation_row(con, user, device_id, op, payload_hash, state, entity_id=None, response=None, conflict=None, cursor=0):
    stamp = now_iso()
    con.execute(
        "INSERT INTO sync_operations(organization_id,device_id,operation_id,user_id,operation_type,entity_id,base_version,payload_hash,state,response_json,conflict_json,server_cursor,created_at,processed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (user["organization_id"], device_id, op.operation_id, user["id"], op.operation_type, entity_id,
         op.base_version, payload_hash, state, json.dumps(response or {}), json.dumps(conflict or {}), int(cursor), stamp, stamp),
    )


def _changed_fields_since(con, organization_id: str, incident_id: str, base_version: int) -> tuple[list[str], list[dict]]:
    rows = con.execute(
        "SELECT cursor,entity_version,change_type,changed_fields,details_json,created_at FROM sync_change_log WHERE organization_id=? AND entity_type='incident' AND entity_id=? AND entity_version>? ORDER BY cursor",
        (organization_id, incident_id, base_version),
    ).fetchall()
    fields: set[str] = set()
    events = []
    for row in rows:
        try: fields.update(json.loads(row["changed_fields"] or "[]"))
        except Exception: pass
        try: details = json.loads(row["details_json"] or "{}")
        except Exception: details = {}
        events.append({"cursor": row["cursor"], "version": row["entity_version"], "type": row["change_type"], "details": details, "created_at": row["created_at"]})
    return sorted(fields), events


@app.get("/api/sync/status")
def sync_status(user=Depends(current_user)):
    con=db(user['organization_id'])
    if user['role'] != 'technician':
        devices=con.execute("SELECT device_id,user_id,device_label,client_platform,last_seen_at,reported_pending_count,last_cursor,revoked_at,created_at FROM device_checkins WHERE organization_id=? ORDER BY last_seen_at DESC",(user['organization_id'],)).fetchall()
        pending=con.execute("SELECT COUNT(*) FROM sync_operations WHERE organization_id=? AND state IN ('conflict','rejected')",(user['organization_id'],)).fetchone()[0]
    else:
        devices=con.execute("SELECT device_id,user_id,device_label,client_platform,last_seen_at,reported_pending_count,last_cursor,revoked_at,created_at FROM device_checkins WHERE organization_id=? AND user_id=? ORDER BY last_seen_at DESC",(user['organization_id'],user['id'])).fetchall()
        pending=con.execute("SELECT COUNT(*) FROM sync_operations WHERE organization_id=? AND user_id=? AND state IN ('conflict','rejected')",(user['organization_id'],user['id'])).fetchone()[0]
    offline=sum(1 for d in devices if not d['revoked_at'] and (datetime.now(timezone.utc)-parse_time(d['last_seen_at'])).total_seconds()>900)
    cursor=_sync_cursor(con,user['organization_id'])
    con.close()
    return {"server_cursor":cursor,"server_known_pending":int(pending),"devices":[dict(d) for d in devices],"offline_devices":offline,"note":"Local queue counts are device-reported estimates until a device reconnects. A report is delivered only after explicit server acknowledgement."}


@app.post("/api/sync/checkin")
def sync_checkin(body: DeviceCheckin,request: Request,user=Depends(current_user)):
    require_csrf(request,user)
    try: uuid.UUID(body.device_id)
    except ValueError: raise HTTPException(422,"Device ID must be a UUID.")
    con=db(user['organization_id'])
    current_cursor=_sync_cursor(con,user['organization_id'])
    if body.last_cursor > current_cursor:
        con.close(); raise HTTPException(422,"Device cursor is ahead of the server change feed.")
    existing=con.execute("SELECT * FROM device_checkins WHERE device_id=?",(body.device_id,)).fetchone()
    if existing:
        if existing['organization_id'] != user['organization_id'] or existing['user_id'] != user['id']:
            con.close(); raise HTTPException(409,"Device ID is already registered to another identity.")
        if existing['revoked_at']:
            con.close(); raise HTTPException(403,"This device has been revoked. Use a newly enrolled device after administrator review.")
        con.execute("UPDATE device_checkins SET last_seen_at=?,reported_pending_count=?,device_label=?,client_platform=?,last_cursor=CASE WHEN last_cursor>? THEN last_cursor ELSE ? END WHERE device_id=? AND organization_id=? AND user_id=?",
                    (now_iso(),body.pending_count,body.device_label,body.client_platform,body.last_cursor,body.last_cursor,body.device_id,user['organization_id'],user['id']))
    else:
        con.execute("INSERT INTO device_checkins(device_id,organization_id,user_id,last_seen_at,reported_pending_count,device_label,client_platform,last_cursor,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    (body.device_id,user['organization_id'],user['id'],now_iso(),body.pending_count,body.device_label,body.client_platform,body.last_cursor,now_iso()))
    con.commit(); cursor=_sync_cursor(con,user['organization_id'])
    stored=con.execute("SELECT last_cursor FROM device_checkins WHERE device_id=? AND organization_id=?",(body.device_id,user['organization_id'])).fetchone()
    con.close()
    return {"ok":True,"device_id":body.device_id,"server_cursor":cursor,"last_cursor":int(stored['last_cursor'] or 0),"last_seen_at":now_iso()}


@app.post("/api/sync/ack-cursor")
def sync_ack_cursor(body: SyncCursorAck,request: Request,user=Depends(current_user)):
    require_csrf(request,user)
    con=db(user['organization_id']); device=_sync_device(con,body.device_id,user); high=_sync_cursor(con,user['organization_id'])
    if body.cursor>high:
        con.close(); raise HTTPException(422,"Cannot acknowledge a cursor the server has not issued.")
    if body.cursor < int(device['last_cursor'] or 0):
        con.close(); raise HTTPException(409,"Acknowledged sync cursors cannot move backwards.")
    con.execute("UPDATE device_checkins SET last_cursor=? WHERE device_id=? AND organization_id=?",(body.cursor,body.device_id,user['organization_id']))
    con.commit(); con.close(); return {"ok":True,"acknowledged_cursor":body.cursor}


@app.get("/api/sync/changes")
def sync_changes(since_cursor: int = 0, limit: int = 100, device_id: str = "", user=Depends(current_user)):
    if since_cursor < 0: raise HTTPException(422,"since_cursor must be non-negative")
    limit=max(1,min(limit,250))
    con=db(user['organization_id']); _sync_device(con,device_id,user)
    if user['role'] == 'technician':
        rows=con.execute("SELECT cursor,entity_type,entity_id,entity_version,change_type,changed_fields,details_json,actor_id,created_at FROM sync_change_log WHERE organization_id=? AND cursor>? AND entity_type='incident' AND entity_id IN (SELECT id FROM incidents WHERE organization_id=? AND (reporter_id=? OR primary_technician_id=?)) ORDER BY cursor LIMIT ?",(user['organization_id'],since_cursor,user['organization_id'],user['id'],user['id'],limit)).fetchall()
    else:
        rows=con.execute("SELECT cursor,entity_type,entity_id,entity_version,change_type,changed_fields,details_json,actor_id,created_at FROM sync_change_log WHERE organization_id=? AND cursor>? ORDER BY cursor LIMIT ?",(user['organization_id'],since_cursor,limit)).fetchall()
    changes=[]
    for row in rows:
        try: fields=json.loads(row['changed_fields'] or '[]')
        except Exception: fields=[]
        try: details=json.loads(row['details_json'] or '{}')
        except Exception: details={}
        changes.append({"cursor":row['cursor'],"entity_type":row['entity_type'],"entity_id":row['entity_id'],"entity_version":row['entity_version'],"change_type":row['change_type'],"changed_fields":fields,"details":details,"actor_id":row['actor_id'],"created_at":row['created_at']})
    high=_sync_cursor(con,user['organization_id']); con.close()
    has_more=len(rows)==limit
    next_cursor=int(changes[-1]['cursor']) if has_more and changes else (int(changes[-1]['cursor']) if changes else high)
    return {"changes":changes,"next_cursor":next_cursor,"server_cursor":high,"has_more":has_more}


@app.get("/api/sync/conflicts")
def sync_conflicts(user=Depends(current_user)):
    con=db(user['organization_id'])
    rows=con.execute("SELECT operation_id,device_id,operation_type,entity_id,base_version,state,conflict_json,created_at FROM sync_operations WHERE organization_id=? AND user_id=? AND state='conflict' ORDER BY created_at DESC",(user['organization_id'],user['id'])).fetchall()
    out=[]
    for row in rows:
        try: detail=json.loads(row['conflict_json'] or '{}')
        except Exception: detail={}
        out.append({"operation_id":row['operation_id'],"device_id":row['device_id'],"operation_type":row['operation_type'],"entity_id":row['entity_id'],"base_version":row['base_version'],"state":row['state'],"conflict":detail,"created_at":row['created_at']})
    con.close(); return out


def _apply_sync_status(con, user, op, device_id, payload_hash):
    allowed={"technician":{"accepted","in_progress"},"dispatcher":{"triaged","assigned","cancelled"},"supervisor":{"triaged","cancelled"},"admin":{"triaged","cancelled"}}
    target=op.payload.get("status"); note=str(op.payload.get("note", ""))[:2000]
    if target not in allowed.get(user['role'],set()) or target not in STATUSES:
        raise HTTPException(403,"Role cannot perform this offline status transition.")
    if not op.entity_id or not op.base_version:
        raise HTTPException(422,"Status operations require an incident ID and base_version.")
    row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(op.entity_id,user['organization_id'])).fetchone()
    if not row: raise HTTPException(404,"Incident not found in this organization.")
    if user['role']=="technician" and row['primary_technician_id']!=user['id'] and row['reporter_id']!=user['id']:
        raise HTTPException(403,"Incident is not assigned to this technician.")
    server_fields,events=_changed_fields_since(con,user['organization_id'],op.entity_id,op.base_version)
    overlap=sorted(set(server_fields).intersection({"status"}))
    if int(row['version']) != int(op.base_version) and overlap:
        conflict={"reason":"overlapping_field_changes","base_version":op.base_version,"server_version":int(row['version']),"server_changed_fields":server_fields,"conflicting_fields":overlap,"server_values":{"status":row['status'],"priority":row['priority'],"team_id":row['team_id'],"updated_at":row['updated_at']},"history":events[-20:],"local_intent":{"status":target,"note":note}}
        _sync_operation_row(con,user,device_id,op,payload_hash,"conflict",op.entity_id,{},conflict,_sync_cursor(con,user['organization_id']))
        con.commit(); return {"operation_id":op.operation_id,"state":"conflict","entity_id":op.entity_id,"conflict":conflict}
    # Non-overlapping server changes are automatically rebased onto the latest version.
    before=row['status']; stamp=now_iso()
    con.execute("UPDATE incidents SET status=?,version=version+1,updated_at=? WHERE id=? AND organization_id=?",(target,stamp,op.entity_id,user['organization_id']))
    event(con,op.entity_id,user['id'],"incident.status_changed",{"from":before,"to":target,"note":note,"sync_operation_id":op.operation_id,"auto_rebased":int(row['version'])!=int(op.base_version)})
    new_row=con.execute("SELECT version FROM incidents WHERE id=? AND organization_id=?",(op.entity_id,user['organization_id'])).fetchone()
    cursor=_sync_cursor(con,user['organization_id'])
    response={"ok":True,"status":target,"entity_id":op.entity_id,"entity_version":int(new_row['version']),"rebased_from_version":op.base_version if int(row['version'])!=int(op.base_version) else None}
    _sync_operation_row(con,user,device_id,op,payload_hash,"accepted",op.entity_id,response,{},cursor)
    con.commit(); return {"operation_id":op.operation_id,"state":"accepted","entity_id":op.entity_id,"entity_version":response['entity_version'],"server_cursor":cursor,"result":response}


def _apply_sync_repair(con, user, op, device_id, payload_hash):
    if user['role'] != 'technician': raise HTTPException(403,"Only technicians can submit repair evidence.")
    if not op.entity_id or not op.base_version: raise HTTPException(422,"Repair submission requires incident ID and base_version.")
    row=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(op.entity_id,user['organization_id'])).fetchone()
    if not row: raise HTTPException(404,"Incident not found in this organization.")
    if row['primary_technician_id']!=user['id'] and row['reporter_id']!=user['id']:
        raise HTTPException(403,"Incident is not assigned to this technician.")
    notes=str(op.payload.get('notes','')).strip()
    if len(notes)<8 or len(notes)>5000: raise HTTPException(422,"Repair notes must contain 8–5000 characters.")
    try: checklist=json.dumps(op.payload.get('checklist',{}))
    except Exception: raise HTTPException(422,"Repair checklist must be valid JSON.")
    if int(row['version']) != int(op.base_version):
        server_fields,events=_changed_fields_since(con,user['organization_id'],op.entity_id,op.base_version)
        conflict={"reason":"repair_context_changed","base_version":op.base_version,"server_version":int(row['version']),"server_changed_fields":server_fields,"conflicting_fields":["status"],"server_values":{"status":row['status'],"updated_at":row['updated_at']},"history":events[-20:],"local_intent":{"notes":notes,"checklist":op.payload.get("checklist",{})}}
        _sync_operation_row(con,user,device_id,op,payload_hash,"conflict",op.entity_id,{},conflict,_sync_cursor(con,user['organization_id']))
        con.commit(); return {"operation_id":op.operation_id,"state":"conflict","entity_id":op.entity_id,"conflict":conflict}
    existing=con.execute("SELECT id,state FROM repair_submissions WHERE client_operation_id=?",(op.operation_id,)).fetchone()
    if existing:
        response={"repair_id":existing['id'],"state":existing['state'],"entity_id":op.entity_id,"idempotent":True}
        cursor=_sync_cursor(con,user['organization_id']); _sync_operation_row(con,user,device_id,op,payload_hash,"accepted",op.entity_id,response,{},cursor)
        con.commit(); return {"operation_id":op.operation_id,"state":"accepted","entity_id":op.entity_id,"server_cursor":cursor,"result":response}
    if row['status'] not in ('in_progress','rework_required'):
        raise HTTPException(409,"Incident is not ready for repair submission.")
    count=con.execute("SELECT COUNT(*) FROM attachments WHERE incident_id=? AND uploader_id=?",(op.entity_id,user['id'])).fetchone()[0]
    if count<1: raise HTTPException(409,"Upload at least one evidence attachment before submitting the repair.")
    unverified=con.execute("SELECT COUNT(*) FROM attachments WHERE incident_id=? AND security_state!='VERIFIED_CLEAN'",(op.entity_id,)).fetchone()[0]
    attempt=con.execute("SELECT COALESCE(MAX(attempt_number),0)+1 FROM repair_submissions WHERE incident_id=?",(op.entity_id,)).fetchone()[0]
    rid=str(uuid.uuid4()); repair_state="AWAITING_VERIFICATION" if unverified==0 else "EVIDENCE_PENDING"
    new_status="awaiting_verification" if unverified==0 else "repair_submitted"
    if DB_BACKEND == 'postgresql':
        con.execute("INSERT INTO repair_submissions(id,organization_id,incident_id,technician_id,notes,checklist_json,state,attempt_number,submitted_at,client_operation_id) VALUES(?,?,?,?,?,?,?,?,?,?)",(rid,user['organization_id'],op.entity_id,user['id'],notes,checklist,repair_state,attempt,now_iso(),op.operation_id))
    else:
        con.execute("INSERT INTO repair_submissions(id,incident_id,technician_id,notes,checklist_json,state,attempt_number,submitted_at,client_operation_id) VALUES(?,?,?,?,?,?,?,?,?)",(rid,op.entity_id,user['id'],notes,checklist,repair_state,attempt,now_iso(),op.operation_id))
    con.execute("UPDATE incidents SET status=?,version=version+1,updated_at=? WHERE id=? AND organization_id=?",(new_status,now_iso(),op.entity_id,user['organization_id']))
    event(con,op.entity_id,user['id'],"repair.submitted",{"repair_id":rid,"state":repair_state,"unverified_attachments":unverified,"sync_operation_id":op.operation_id})
    if unverified==0: notify(con,user['organization_id'],"Repair ready for review",f"Incident {op.entity_id[:8]} is ready for supervisor verification","info","incident",op.entity_id,("supervisor",))
    final=con.execute("SELECT version FROM incidents WHERE id=?",(op.entity_id,)).fetchone()
    cursor=_sync_cursor(con,user['organization_id'])
    response={"repair_id":rid,"state":repair_state,"incident_status":new_status,"entity_version":int(final['version']),"message":"Repair received. Supervisor approval remains blocked until all required evidence is verified." if unverified else "Repair is ready for supervisor review."}
    prior=con.execute("SELECT state FROM sync_operations WHERE organization_id=? AND device_id=? AND operation_id=?",(user['organization_id'],device_id,op.operation_id)).fetchone()
    if prior and prior['state'] == 'conflict':
        con.execute("UPDATE sync_operations SET base_version=?,state='accepted',response_json=?,conflict_json='{}',server_cursor=?,processed_at=? WHERE organization_id=? AND device_id=? AND operation_id=?",(int(row['version']),json.dumps(response),cursor,now_iso(),user['organization_id'],device_id,op.operation_id))
    else:
        _sync_operation_row(con,user,device_id,op,payload_hash,"accepted",op.entity_id,response,{},cursor)
    con.commit(); return {"operation_id":op.operation_id,"state":"accepted","entity_id":op.entity_id,"entity_version":response['entity_version'],"server_cursor":cursor,"result":response}


@app.post("/api/sync/operations")
def sync_push(body: SyncBatch,request: Request,user=Depends(current_user)):
    require_csrf(request,user)
    con=db(user['organization_id']); _sync_device(con,body.device_id,user); con.close()
    results=[]
    for op in body.operations:
        try: uuid.UUID(op.operation_id)
        except ValueError: raise HTTPException(422,"Every operation_id must be a UUID.")
        if len(json.dumps(op.model_dump(),default=str).encode('utf-8')) > 1024*1024:
            raise HTTPException(413,"A sync operation exceeds the 1 MiB metadata limit. Upload evidence separately.")
        raw=json.dumps({"schema_version":op.schema_version,"operation_type":op.operation_type,"entity_id":op.entity_id,"base_version":op.base_version,"payload":op.payload},sort_keys=True,separators=(",",":"),default=str)
        digest=hashlib.sha256(raw.encode()).hexdigest()
        con=db(user['organization_id']); device=_sync_device(con,body.device_id,user)
        prior=con.execute("SELECT * FROM sync_operations WHERE organization_id=? AND device_id=? AND operation_id=?",(user['organization_id'],body.device_id,op.operation_id)).fetchone()
        if prior:
            if not hmac.compare_digest(prior['payload_hash'],digest):
                con.close(); raise HTTPException(409,"An operation ID was reused with different content.")
            result={"operation_id":op.operation_id,"state":prior['state'],"entity_id":prior['entity_id'],"server_cursor":prior['server_cursor'],"result":json.loads(prior['response_json'] or '{}'),"conflict":json.loads(prior['conflict_json'] or '{}'),"idempotent":True}
            con.close(); results.append(result); continue
        con.close()
        if op.operation_type == "incident.create":
            if op.entity_id is not None: raise HTTPException(422,"incident.create must not include entity_id.")
            forced={**op.payload,"client_operation_id":op.operation_id}
            incident_body=IncidentBody.model_validate(forced)
            created=create_incident(incident_body,request,user)
            entity_id=created['id']
            con=db(user['organization_id']); cursor=_sync_cursor(con,user['organization_id'])
            response={**created,"entity_id":entity_id,"entity_version":int(created.get('version',1))}
            _sync_operation_row(con,user,body.device_id,op,digest,"accepted",entity_id,response,{},cursor)
            con.commit(); con.close()
            results.append({"operation_id":op.operation_id,"state":"accepted","entity_id":entity_id,"entity_version":1,"server_cursor":cursor,"result":response})
        elif op.operation_type == "incident.status":
            con=db(user['organization_id'])
            try: results.append(_apply_sync_status(con,user,op,body.device_id,digest))
            except Exception:
                con.rollback(); con.close(); raise
            con.close()
        elif op.operation_type == "incident.repair.submit":
            con=db(user['organization_id'])
            try: results.append(_apply_sync_repair(con,user,op,body.device_id,digest))
            except Exception:
                con.rollback(); con.close(); raise
            con.close()
        else:
            raise HTTPException(422,f"Unsupported offline operation type: {op.operation_type}")
    return {"results":results,"accepted":sum(1 for x in results if x['state']=='accepted'),"conflicts":sum(1 for x in results if x['state']=='conflict')}


@app.post("/api/sync/conflicts/{operation_id}/resolve")
def sync_resolve_conflict(operation_id: str,body: SyncConflictResolution,request: Request,user=Depends(current_user)):
    require_csrf(request,user)
    if body.resolution not in {"discard","retry"}: raise HTTPException(422,"Resolution must be 'discard' or 'retry'.")
    con=db(user['organization_id']); _sync_device(con,body.device_id,user)
    row=con.execute("SELECT * FROM sync_operations WHERE organization_id=? AND device_id=? AND operation_id=? AND user_id=? AND state='conflict'",(user['organization_id'],body.device_id,operation_id,user['id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Conflict not found for this device and user.")
    if body.resolution == "discard":
        response={"discarded":True,"operation_id":operation_id}
        con.execute("UPDATE sync_operations SET state='discarded',response_json=?,processed_at=? WHERE organization_id=? AND device_id=? AND operation_id=?",(json.dumps(response),now_iso(),user['organization_id'],body.device_id,operation_id))
        con.commit(); con.close(); return {"state":"discarded",**response}
    if row['operation_type'] not in {'incident.status','incident.repair.submit'}:
        con.close(); raise HTTPException(409,"This conflict type must be reviewed and resubmitted from the field workspace; automatic retry is disabled.")
    conflict=json.loads(row['conflict_json'] or '{}'); local=conflict.get('local_intent') or {}
    incident=con.execute("SELECT * FROM incidents WHERE id=? AND organization_id=?",(row['entity_id'],user['organization_id'])).fetchone()
    if not incident: con.close(); raise HTTPException(404,"Incident no longer exists.")
    if row['operation_type'] == 'incident.repair.submit':
        retry_op=SyncOperation(schema_version=1,operation_id=operation_id,operation_type='incident.repair.submit',entity_id=row['entity_id'],base_version=int(incident['version']),payload=local)
        try:
            result=_apply_sync_repair(con,user,retry_op,body.device_id,row['payload_hash'])
        except Exception:
            con.rollback(); con.close(); raise
        con.close()
        return {"state":result['state'],"server_cursor":result.get('server_cursor'),"result":result.get('result', {}),"operation_id":operation_id}
    target=local.get('status')
    allowed={"technician":{"accepted","in_progress"},"dispatcher":{"triaged","assigned","cancelled"},"supervisor":{"triaged","cancelled"},"admin":{"triaged","cancelled"}}
    if target not in allowed.get(user['role'],set()): con.close(); raise HTTPException(403,"Current role cannot reapply this status change.")
    if user['role']=="technician" and incident['primary_technician_id']!=user['id'] and incident['reporter_id']!=user['id']:
        con.close(); raise HTTPException(403,"Incident is no longer assigned to this technician.")
    before=incident['status']; stamp=now_iso()
    con.execute("UPDATE incidents SET status=?,version=version+1,updated_at=? WHERE id=? AND organization_id=?",(target,stamp,row['entity_id'],user['organization_id']))
    event(con,row['entity_id'],user['id'],"incident.status_changed",{"from":before,"to":target,"note":local.get('note',''),"sync_operation_id":operation_id,"conflict_resolution":"user_reapplied"})
    current=con.execute("SELECT version FROM incidents WHERE id=?",(row['entity_id'],)).fetchone()
    cursor=_sync_cursor(con,user['organization_id'])
    response={"ok":True,"status":target,"entity_id":row['entity_id'],"entity_version":int(current['version']),"conflict_resolution":"user_reapplied"}
    con.execute("UPDATE sync_operations SET state='accepted',base_version=?,response_json=?,conflict_json='{}',server_cursor=?,processed_at=? WHERE organization_id=? AND device_id=? AND operation_id=?",(int(incident['version']),json.dumps(response),cursor,now_iso(),user['organization_id'],body.device_id,operation_id))
    con.commit(); con.close(); return {"state":"accepted","server_cursor":cursor,"result":response}


@app.post("/api/sync/devices/{device_id}/revoke")
def sync_revoke_device(device_id: str,request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"admin")
    con=db(user['organization_id']); row=con.execute("SELECT * FROM device_checkins WHERE device_id=? AND organization_id=?",(device_id,user['organization_id'])).fetchone()
    if not row: con.close(); raise HTTPException(404,"Device not found in this organization.")
    if row['revoked_at']:
        con.close(); return {"ok":True,"already_revoked":True,"device_id":device_id}
    con.execute("UPDATE device_checkins SET revoked_at=? WHERE device_id=? AND organization_id=?",(now_iso(),device_id,user['organization_id']))
    con.commit(); con.close(); return {"ok":True,"device_id":device_id,"revoked_at":now_iso(),"note":"The device cannot check in, pull changes or submit queued operations. Existing local encrypted work is not remotely erased."}

@app.get("/api/analytics")
def analytics(user=Depends(current_user)):
    con=db(user['organization_id']); rows=con.execute("SELECT priority,status,category,created_at,closed_at FROM incidents WHERE organization_id=?",(user['organization_id'],)).fetchall()
    priority={p:sum(1 for r in rows if r['priority']==p) for p in PRIORITIES}
    status={s:sum(1 for r in rows if r['status']==s) for s in STATUSES}
    category={}
    for r in rows: category[r['category']]=category.get(r['category'],0)+1
    con.close(); return {"total":len(rows),"priority":priority,"status":status,"category":category}

@app.get("/api/organization/settings")
def get_org_settings(user=Depends(current_user)):
    con=db(user['organization_id']); rows=con.execute("SELECT setting_key,setting_value FROM app_settings WHERE organization_id=?",(user['organization_id'],)).fetchall(); settings={r['setting_key']:json.loads(r['setting_value']) for r in rows}
    org=con.execute("SELECT name,timezone FROM organizations WHERE id=?",(user['organization_id'],)).fetchone(); con.close()
    result={"organization":dict(org) if org else {},"emergency_contacts":settings.get("emergency_contacts",[])}
    if user['role'] in ("dispatcher","supervisor","admin"): result["sla_policy"]=settings.get("sla_policy",{})
    return result

class OrgSettingsBody(BaseModel):
    emergency_contacts: list[dict] = Field(default_factory=list)
    sla_policy: dict

@app.put("/api/organization/settings")
def update_org_settings(body: OrgSettingsBody,request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"admin")
    expected={"critical","high","medium","low"}
    if set(body.sla_policy.keys())!=expected: raise HTTPException(422,"SLA policy must define critical, high, medium and low")
    for priority,values in body.sla_policy.items():
        for key in ("ack_minutes","assign_minutes","resolve_hours"):
            val=values.get(key)
            if not isinstance(val,int) or val<1 or val>525600: raise HTTPException(422,f"Invalid {priority} {key}")
    contacts=[]
    for item in body.emergency_contacts:
        label=str(item.get("label","")).strip()[:80]; phone=str(item.get("phone","")).strip()[:40]; instructions=str(item.get("instructions","")).strip()[:300]
        if not label or not phone: raise HTTPException(422,"Emergency contact label and phone are required")
        contacts.append({"label":label,"phone":phone,"instructions":instructions})
    con=db(user['organization_id']); con.execute("INSERT INTO app_settings(organization_id,setting_key,setting_value) VALUES(?,?,?) ON CONFLICT(organization_id,setting_key) DO UPDATE SET setting_value=excluded.setting_value",(user['organization_id'],"sla_policy",json.dumps(body.sla_policy)))
    con.execute("INSERT INTO app_settings(organization_id,setting_key,setting_value) VALUES(?,?,?) ON CONFLICT(organization_id,setting_key) DO UPDATE SET setting_value=excluded.setting_value",(user['organization_id'],"emergency_contacts",json.dumps(contacts)))
    event_row=con.execute("SELECT id FROM incidents WHERE organization_id=? ORDER BY created_at DESC LIMIT 1",(user['organization_id'],)).fetchone()
    if event_row: event(con,event_row['id'],user['id'],"organization.settings_updated",{"setting_groups":["sla_policy","emergency_contacts"]})
    con.commit(); con.close(); return {"ok":True}

@app.get("/api/admin/system")
def system_health(user=Depends(current_user)):
    require_role(user,"admin")
    con=db(user['organization_id']); user_count=con.execute("SELECT COUNT(id) FROM users WHERE organization_id=?",(user['organization_id'],)).fetchone()[0]
    incident_count=con.execute("SELECT COUNT(*) FROM incidents WHERE organization_id=?",(user['organization_id'],)).fetchone()[0]
    attach_count=con.execute("SELECT COUNT(*) FROM attachments a JOIN incidents i ON i.id=a.incident_id WHERE i.organization_id=?",(user['organization_id'],)).fetchone()[0]
    con.close(); return {"database":"connected","users":user_count,"incidents":incident_count,"attachments":attach_count,"clamav_configured":bool(CLAMAV_HOST),"clamav_policy":"Fail closed: unscanned files remain quarantined and cannot be approved."}

@app.get("/api/admin/audit")
def audit_logs(user=Depends(current_user)):
    require_role(user,"admin","supervisor")
    con=db(user['organization_id']); rows=con.execute("SELECT e.*,u.name AS actor_name,i.title AS incident_title FROM incident_events e JOIN incidents i ON i.id=e.incident_id LEFT JOIN users u ON u.id=e.actor_id WHERE i.organization_id=? ORDER BY e.created_at DESC LIMIT 300",(user['organization_id'],)).fetchall(); result=[]
    for r in rows:
        x=dict(r); x['details']=json.loads(x['details']); result.append(x)
    con.close(); return result

@app.get("/api/admin/users")
def admin_users(user=Depends(current_user)):
    require_role(user,"admin")
    con=db(user['organization_id']); rows=con.execute("SELECT id,name,email,role,active,created_at FROM users WHERE organization_id=? ORDER BY name",(user['organization_id'],)).fetchall(); con.close(); return [dict(r) for r in rows]

class CreateUser(BaseModel):
    name: str
    email: str
    role: str
    temporary_password: str

@app.post("/api/admin/users")
def create_user(body: CreateUser,request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"admin")
    if body.role not in ROLES: raise HTTPException(422,"Invalid role")
    if len(body.temporary_password)<12: raise HTTPException(422,"Temporary password must be at least 12 characters")
    uid=str(uuid.uuid4()); con=db(user['organization_id'])
    try:
        con.execute("INSERT INTO users(id,organization_id,name,email,password_hash,role,created_at) VALUES(?,?,?,?,?,?,?)",(uid,user['organization_id'],body.name,body.email.lower(),password_hash(body.temporary_password),body.role,now_iso())); con.commit()
    except (sqlite3.IntegrityError, SQLAlchemyIntegrityError): con.close(); raise HTTPException(409,"Email already exists")
    con.close(); return {"id":uid,"name":body.name,"email":body.email,"role":body.role}

@app.post("/api/admin/users/{user_id}/deactivate")
def deactivate_user(user_id: str,request: Request,user=Depends(current_user)):
    require_csrf(request,user); require_role(user,"admin")
    if user_id==user['id']: raise HTTPException(409,"You cannot deactivate your own active administrator account")
    con=db(user['organization_id'])
    con.execute("UPDATE users SET active=0 WHERE id=? AND organization_id=?",(user_id,user['organization_id']))
    if DB_BACKEND == "postgresql":
        con.execute("SELECT app.auth_delete_user_sessions(?,?)",(user['organization_id'],user_id))
    else:
        con.execute("DELETE FROM sessions WHERE user_id=?",(user_id,))
    con.commit(); con.close(); return {"ok":True}

@app.get("/api/export/incidents")
def export_incidents(user=Depends(current_user)):
    require_role(user,"dispatcher","supervisor","admin")
    con=db(user['organization_id']); rows=con.execute("SELECT id,title,category,reported_severity,priority,status,latitude,longitude,location_label,created_at,updated_at FROM incidents WHERE organization_id=? ORDER BY created_at DESC",(user['organization_id'],)).fetchall(); con.close()
    import csv
    buf=BytesIO(); import io; text=io.StringIO(); writer=csv.DictWriter(text,fieldnames=rows[0].keys() if rows else ["id","title","category","priority","status"]); writer.writeheader(); writer.writerows([dict(r) for r in rows]); return StreamingResponse(iter([text.getvalue().encode()]),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=nirantara-incidents.csv"})

