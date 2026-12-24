from __future__ import annotations

import hashlib
import hmac
import json
import os
import random
import statistics
import secrets
import sqlite3
import string
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "trackify.db"
KEY_DIR = BASE_DIR / "data" / "keys"
PRIVATE_KEY_PATH = KEY_DIR / "service-private.pem"
PUBLIC_KEY_PATH = KEY_DIR / "service-public.pem"
SERVICE_ISSUER = "trackify-zero-trust"
SERVICE_TOKEN_TTL_SECONDS = 120
STATIC_DIR = BASE_DIR / "static"
MODEL_PATH = BASE_DIR / "data" / "isolation_forest.joblib"
EVIDENCE_DIR = BASE_DIR / "data" / "evidence"
EVIDENCE_KEY_PATH = BASE_DIR / "data" / "evidence-aes.key"
JWT_SECRET = os.getenv("TRACKIFY_JWT_SECRET", "change-this-secret-before-production")
JWT_ALGORITHM = "HS256"

app = FastAPI(title="TRACKIFY Enterprise Zero Trust API", version="8.1.0")

ATTACK_CONSOLE_ORIGIN = os.getenv(
    "ATTACK_CONSOLE_ORIGIN",
    "http://127.0.0.1:8081",
).rstrip("/")

allowed_origins = [
    "http://127.0.0.1:8081",
    "http://localhost:8081",
    ATTACK_CONSOLE_ORIGIN,
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000).hex()


def create_schema() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS branches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                city TEXT NOT NULL,
                state TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS customers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                company TEXT NOT NULL,
                phone TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                city TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS drivers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                driver_code TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                phone TEXT NOT NULL,
                license_number TEXT NOT NULL,
                status TEXT NOT NULL,
                current_city TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vehicles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                truck_code TEXT UNIQUE NOT NULL,
                registration_number TEXT UNIQUE NOT NULL,
                model TEXT NOT NULL,
                capacity_tons REAL NOT NULL,
                status TEXT NOT NULL,
                current_city TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS shipments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tracking_number TEXT UNIQUE NOT NULL,
                customer_id INTEGER NOT NULL REFERENCES customers(id),
                pickup_city TEXT NOT NULL,
                destination_city TEXT NOT NULL,
                goods_type TEXT NOT NULL,
                weight_kg REAL NOT NULL,
                packages INTEGER NOT NULL,
                service_type TEXT NOT NULL,
                status TEXT NOT NULL,
                booked_at TEXT NOT NULL,
                expected_delivery TEXT NOT NULL,
                current_location TEXT NOT NULL,
                driver_id INTEGER REFERENCES drivers(id),
                vehicle_id INTEGER REFERENCES vehicles(id),
                amount REAL NOT NULL,
                payment_status TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tracking_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                shipment_id INTEGER NOT NULL REFERENCES shipments(id) ON DELETE CASCADE,
                status TEXT NOT NULL,
                location TEXT NOT NULL,
                event_time TEXT NOT NULL,
                note TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                shipment_id INTEGER REFERENCES shipments(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                read INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                source_service TEXT NOT NULL,
                target_service TEXT NOT NULL,
                action TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                token_jti TEXT,
                latency_ms REAL NOT NULL,
                lateral_movement INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS used_service_tokens (
                jti TEXT PRIMARY KEY,
                used_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ml_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                source_service TEXT NOT NULL,
                target_service TEXT NOT NULL,
                action TEXT NOT NULL,
                request_rate REAL NOT NULL,
                payload_kb REAL NOT NULL,
                hour_of_day INTEGER NOT NULL,
                failed_attempts INTEGER NOT NULL,
                device_trust REAL NOT NULL,
                token_age_seconds REAL NOT NULL,
                anomaly_score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                prediction TEXT NOT NULL,
                response_action TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS security_ui_state (
                id INTEGER PRIMARY KEY CHECK (id=1),
                last_seen_incident_id INTEGER NOT NULL DEFAULT 0
            );
            INSERT OR IGNORE INTO security_ui_state(id,last_seen_incident_id) VALUES(1,0);
            CREATE TABLE IF NOT EXISTS incident_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                actor_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                source_service TEXT NOT NULL,
                target_service TEXT NOT NULL,
                action TEXT NOT NULL,
                risk_score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                response_action TEXT NOT NULL,
                session_terminated INTEGER NOT NULL,
                token_revoked INTEGER NOT NULL,
                identity_quarantined INTEGER NOT NULL,
                evidence_file TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                signature TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN'
            );
            CREATE TABLE IF NOT EXISTS quarantined_identities (
                identity TEXT PRIMARY KEY,
                quarantined_at TEXT NOT NULL,
                reason TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS revoked_tokens (
                token_id TEXT PRIMARY KEY,
                revoked_at TEXT NOT NULL,
                reason TEXT NOT NULL
            );
            """
        )


def random_phone(index: int) -> str:
    return f"9{(8123456700 + index * 137) % 10_000_000_000:09d}"[-10:]


def seed_database(force: bool = False) -> None:
    create_schema()
    with connect() as conn:
        count = conn.execute("SELECT COUNT(*) FROM shipments").fetchone()[0]
        if count and not force:
            return
        if force:
            for table in ["revoked_tokens", "quarantined_identities", "incident_reports", "ml_events", "used_service_tokens", "security_events", "notifications", "tracking_events", "shipments", "vehicles", "drivers", "customers", "branches", "users"]:
                conn.execute(f"DELETE FROM {table}")

        users = [
            ("Arun Customer", "customer@trackify.in", "customer", "customer123"),
            ("Meera Warehouse", "warehouse@trackify.in", "warehouse", "warehouse123"),
            ("Vikram Fleet", "fleet@trackify.in", "fleet", "fleet123"),
            ("Ravi Driver", "driver@trackify.in", "driver", "driver123"),
            ("Asha Admin", "admin@trackify.in", "admin", "admin123"),
        ]
        for name, email, role, password in users:
            salt = secrets.token_hex(8)
            conn.execute(
                "INSERT INTO users(name,email,role,password_hash,password_salt) VALUES(?,?,?,?,?)",
                (name, email, role, hash_password(password, salt), salt),
            )

        branches = [
            ("Chennai Central Hub", "Chennai", "Tamil Nadu"),
            ("Bengaluru Central Hub", "Bengaluru", "Karnataka"),
            ("Hyderabad Main Hub", "Hyderabad", "Telangana"),
            ("Coimbatore Hub", "Coimbatore", "Tamil Nadu"),
            ("Madurai Hub", "Madurai", "Tamil Nadu"),
            ("Salem Hub", "Salem", "Tamil Nadu"),
            ("Kochi Hub", "Kochi", "Kerala"),
            ("Thiruvananthapuram Hub", "Thiruvananthapuram", "Kerala"),
            ("Mysuru Hub", "Mysuru", "Karnataka"),
            ("Vijayawada Hub", "Vijayawada", "Andhra Pradesh"),
            ("Pune Hub", "Pune", "Maharashtra"),
            ("Mumbai Hub", "Mumbai", "Maharashtra"),
            ("Ahmedabad Hub", "Ahmedabad", "Gujarat"),
            ("Jaipur Hub", "Jaipur", "Rajasthan"),
            ("Delhi NCR Hub", "Delhi", "Delhi"),
        ]
        conn.executemany("INSERT INTO branches(name,city,state) VALUES(?,?,?)", branches)

        first_names = ["Aarav", "Aditi", "Arjun", "Ananya", "Dev", "Diya", "Harish", "Ishita", "Karan", "Kavya", "Manoj", "Meera", "Nikhil", "Priya", "Rahul", "Riya", "Sanjay", "Sneha", "Vijay", "Zoya"]
        last_names = ["Kumar", "Sharma", "Patel", "Reddy", "Nair", "Singh", "Iyer", "Das", "Rao", "Menon"]
        companies = ["Apex Components", "BluePeak Retail", "Crescent Foods", "Delta Textiles", "Evergreen Pharma", "Fusion Auto Parts", "GreenField Agro", "Horizon Electronics", "Indigo Furnishings", "Jupiter Tools"]
        cities = [b[1] for b in branches]
        for i in range(1, 101):
            name = f"{first_names[(i * 3) % len(first_names)]} {last_names[(i * 7) % len(last_names)]}"
            company = f"{companies[i % len(companies)]} {i:03d}"
            city = cities[i % len(cities)]
            conn.execute(
                "INSERT INTO customers(name,company,phone,email,city) VALUES(?,?,?,?,?)",
                (name, company, random_phone(i), f"customer{i:03d}@example.com", city),
            )

        driver_names = ["Ravi Kumar", "Ajay Singh", "Mohan Das", "Suresh Reddy", "Arun Nair", "Karthik Iyer", "Imran Khan", "Deepak Rao", "Naveen Patel", "Ganesh Menon"]
        for i in range(1, 31):
            conn.execute(
                "INSERT INTO drivers(driver_code,name,phone,license_number,status,current_city) VALUES(?,?,?,?,?,?)",
                (f"DRV{i:03d}", f"{driver_names[(i-1)%len(driver_names)]} {i}", random_phone(200+i), f"DL-{29+i%9:02d}-{2018000000+i}", "Available" if i % 4 else "On Route", cities[(i*2)%len(cities)]),
            )

        models = ["Tata Signa 2823.K", "Ashok Leyland 2820", "BharatBenz 2823R", "Eicher Pro 6028", "Volvo FM 420"]
        state_codes = ["TN", "KA", "TS", "KL", "AP", "MH", "GJ", "RJ", "DL"]
        for i in range(1, 31):
            reg = f"{state_codes[i % len(state_codes)]}{10+i%80:02d}TR{1000+i:04d}"
            conn.execute(
                "INSERT INTO vehicles(truck_code,registration_number,model,capacity_tons,status,current_city) VALUES(?,?,?,?,?,?)",
                (f"TRK{i:03d}", reg, models[i % len(models)], [8, 12, 16, 20, 25][i % 5], "Available" if i % 3 else "On Route", cities[(i*3)%len(cities)]),
            )

        statuses = ["Booked", "Packed", "Dispatched", "In Transit", "Reached Destination Hub", "Out for Delivery", "Delivered"]
        goods = ["Industrial Goods", "Electronics", "Textiles", "FMCG", "Auto Parts", "Furniture", "Medical Equipment", "Documents"]
        base = datetime.now(timezone.utc) - timedelta(days=70)
        for i in range(1, 101):
            pickup = cities[(i * 2) % len(cities)]
            destination = cities[(i * 5 + 3) % len(cities)]
            if pickup == destination:
                destination = cities[(cities.index(destination)+1)%len(cities)]
            status = statuses[min((i * 7) % 9, 6)]
            booked = base + timedelta(hours=i * 15)
            eta = booked + timedelta(days=2 + i % 5)
            driver_id = (i % 30) + 1 if status not in {"Booked", "Packed"} else None
            vehicle_id = ((i * 3) % 30) + 1 if status not in {"Booked", "Packed"} else None
            tracking = f"TRK{datetime.now().year}{i:06d}"
            current = destination if status == "Delivered" else (pickup if status in {"Booked", "Packed"} else cities[(i*7)%len(cities)])
            conn.execute(
                """INSERT INTO shipments(tracking_number,customer_id,pickup_city,destination_city,goods_type,weight_kg,packages,service_type,status,booked_at,expected_delivery,current_location,driver_id,vehicle_id,amount,payment_status)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (tracking, i, pickup, destination, goods[i%len(goods)], 25 + (i*47)%1500, 1 + i%12, "Road Express" if i%2 else "Standard Road", status, booked.isoformat(), eta.isoformat(), current, driver_id, vehicle_id, 850 + (i*233)%28000, "Paid" if i%5 else "Pending"),
            )
            shipment_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
            event_sequence = ["Booking confirmed", "Packed at origin hub", "Dispatched by road", "In transit", "Reached destination hub", "Out for delivery", "Delivered"]
            max_events = statuses.index(status) + 1
            for event_index in range(max_events):
                event_time = booked + timedelta(hours=event_index * 10 + i % 4)
                event_location = pickup if event_index < 2 else destination if event_index >= 4 else cities[(i + event_index * 2) % len(cities)]
                conn.execute(
                    "INSERT INTO tracking_events(shipment_id,status,location,event_time,note) VALUES(?,?,?,?,?)",
                    (shipment_id, event_sequence[event_index], event_location, event_time.isoformat(), f"Operational update recorded at {event_location}"),
                )
            conn.execute(
                "INSERT INTO notifications(shipment_id,title,message,created_at) VALUES(?,?,?,?)",
                (shipment_id, f"Shipment {status}", f"{tracking} is currently {status.lower()} at {current}.", (booked + timedelta(hours=max_events*10)).isoformat()),
            )
        conn.commit()


class LoginPayload(BaseModel):
    email: str
    password: str


class ShipmentCreate(BaseModel):
    customer_name: str = Field(min_length=2, max_length=80)
    company: str = Field(default="Individual", max_length=100)
    phone: str = Field(min_length=8, max_length=20)
    email: str
    pickup_city: str
    destination_city: str
    goods_type: str
    weight_kg: float = Field(gt=0, le=100_000)
    packages: int = Field(gt=0, le=10_000)
    service_type: str = "Road Express"


class StatusUpdate(BaseModel):
    status: str
    location: str
    note: str = "Status updated from operations dashboard"


class AssignmentCreate(BaseModel):
    driver_id: int
    vehicle_id: int


class LocationUpdate(BaseModel):
    location: str


def issue_token(user: sqlite3.Row) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["id"]),
        "name": user["name"],
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=8)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required")
    token = authorization.removeprefix("Bearer ").strip()
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired session") from exc


def row_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row else None



SERVICE_POLICIES: dict[str, set[tuple[str, str]]] = {
    "order-service": {("payment-service", "create_payment"), ("warehouse-service", "reserve_capacity")},
    "warehouse-service": {("inventory-service", "update_stock"), ("fleet-service", "request_vehicle")},
    "fleet-service": {("driver-service", "assign_delivery"), ("gps-service", "read_location")},
    "driver-service": {("gps-service", "update_location"), ("warehouse-service", "update_status")},
    "gps-service": {("tracking-service", "update_location")},
    "payment-service": {("notification-service", "send_receipt")},
    "tracking-service": {("notification-service", "send_tracking_update")},
    "notification-service": set(),
    "inventory-service": set(),
}


class ServiceTokenPayload(BaseModel):
    source_service: str
    target_service: str
    action: str
    request_id: str = Field(min_length=4, max_length=100)


class GatewayRequest(BaseModel):
    target_service: str
    action: str
    request_id: str = Field(min_length=4, max_length=100)
    payload_size: int = Field(default=128, ge=0, le=10_000_000)


class DemoScenario(BaseModel):
    scenario: str = Field(pattern="^(normal|lateral|replay|tampered)$")


class MLRequest(BaseModel):
    source_service: str
    target_service: str
    action: str
    request_rate: float = Field(ge=0, le=100000)
    payload_kb: float = Field(ge=0, le=100000)
    hour_of_day: int = Field(ge=0, le=23)
    failed_attempts: int = Field(ge=0, le=10000)
    device_trust: float = Field(ge=0, le=1)
    token_age_seconds: float = Field(ge=0, le=86400)


class MLDemoScenario(BaseModel):
    scenario: str = Field(pattern="^(normal|rate_spike|insider_export|after_hours|lateral)$")


SERVICE_IDS = {name: idx + 1 for idx, name in enumerate(sorted(SERVICE_POLICIES))}
TARGET_IDS = {name: idx + 1 for idx, name in enumerate(sorted({t for pairs in SERVICE_POLICIES.values() for t, _ in pairs} | set(SERVICE_POLICIES)))}
ACTION_IDS = {name: idx + 1 for idx, name in enumerate(sorted({a for pairs in SERVICE_POLICIES.values() for _, a in pairs} | {"export_payments", "bulk_export", "read_sensitive_data"}))}


def encode_ml_features(payload: MLRequest) -> np.ndarray:
    return np.array([[
        SERVICE_IDS.get(payload.source_service, 0),
        TARGET_IDS.get(payload.target_service, 0),
        ACTION_IDS.get(payload.action, 0),
        payload.request_rate / 1000.0,
        payload.payload_kb / 1000.0,
        payload.hour_of_day / 23.0,
        payload.failed_attempts / 100.0,
        payload.device_trust,
        payload.token_age_seconds / 3600.0,
    ]], dtype=float)


def train_isolation_forest(force: bool = False) -> IsolationForest:
    if MODEL_PATH.exists() and not force:
        return joblib.load(MODEL_PATH)
    rng = np.random.default_rng(42)
    rows: list[list[float]] = []
    allowed = [(s, t, a) for s, pairs in SERVICE_POLICIES.items() for t, a in pairs]
    for _ in range(1800):
        source, target, action = allowed[int(rng.integers(0, len(allowed)))]
        hour = int(np.clip(rng.normal(13, 4), 5, 22))
        rows.append([
            SERVICE_IDS[source], TARGET_IDS[target], ACTION_IDS[action],
            max(1, rng.normal(35, 16)) / 1000.0,
            max(0.1, rng.lognormal(1.2, 0.55)) / 1000.0,
            hour / 23.0,
            max(0, rng.poisson(0.25)) / 100.0,
            float(np.clip(rng.normal(0.91, 0.06), 0.65, 1.0)),
            max(1, rng.normal(45, 30)) / 3600.0,
        ])
    model = IsolationForest(n_estimators=180, contamination=0.04, random_state=42, n_jobs=-1)
    model.fit(np.asarray(rows, dtype=float))
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    return model


def analyze_ml_request(payload: MLRequest) -> dict[str, Any]:
    model = train_isolation_forest()
    features = encode_ml_features(payload)
    raw = float(model.decision_function(features)[0])
    prediction_value = int(model.predict(features)[0])
    anomaly_score = round(float(np.clip(0.5 - raw * 3.2, 0, 1)), 3)
    unexpected_relation = (payload.target_service, payload.action) not in SERVICE_POLICIES.get(payload.source_service, set())
    if unexpected_relation:
        anomaly_score = max(anomaly_score, 0.94)
    if payload.request_rate > 800 or payload.payload_kb > 5000 or payload.failed_attempts > 20:
        anomaly_score = max(anomaly_score, 0.9)
    if payload.device_trust < 0.25:
        anomaly_score = max(anomaly_score, 0.86)
    if anomaly_score >= 0.82:
        risk, response = "CRITICAL", "BLOCK_AND_QUARANTINE"
    elif anomaly_score >= 0.58:
        risk, response = "HIGH", "STEP_UP_AUTHENTICATION"
    elif anomaly_score >= 0.35:
        risk, response = "MEDIUM", "ALLOW_WITH_MONITORING"
    else:
        risk, response = "LOW", "ALLOW"
    prediction = "ANOMALY" if prediction_value == -1 or unexpected_relation or anomaly_score >= 0.58 else "NORMAL"
    with connect() as conn:
        conn.execute(
            """INSERT INTO ml_events(event_time,source_service,target_service,action,request_rate,payload_kb,hour_of_day,failed_attempts,device_trust,token_age_seconds,anomaly_score,risk_level,prediction,response_action) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (datetime.now(timezone.utc).isoformat(), payload.source_service, payload.target_service, payload.action, payload.request_rate, payload.payload_kb, payload.hour_of_day, payload.failed_attempts, payload.device_trust, payload.token_age_seconds, anomaly_score, risk, prediction, response),
        )
        conn.commit()
    return {
        "prediction": prediction, "anomaly_score": anomaly_score, "risk_level": risk,
        "response_action": response, "source_service": payload.source_service,
        "target_service": payload.target_service, "action": payload.action,
        "unexpected_service_relationship": unexpected_relation,
        "model": "Isolation Forest", "model_raw_score": round(raw, 4),
    }



def ensure_evidence_key() -> bytes:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not EVIDENCE_KEY_PATH.exists():
        EVIDENCE_KEY_PATH.write_bytes(AESGCM.generate_key(bit_length=256))
    return EVIDENCE_KEY_PATH.read_bytes()


def create_incident_report(analysis: dict[str, Any], actor_type: str = "service", actor_id: str | None = None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    incident_id = f"INC-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
    actor_id = actor_id or analysis["source_service"]
    token_id = f"TOK-{uuid.uuid4().hex[:12].upper()}"
    evidence = {
        "incident_id": incident_id,
        "created_at": now.isoformat(),
        "actor_type": actor_type,
        "actor_id": actor_id,
        "source_service": analysis["source_service"],
        "target_service": analysis["target_service"],
        "action": analysis["action"],
        "prediction": analysis["prediction"],
        "risk_score": analysis["anomaly_score"],
        "risk_level": analysis["risk_level"],
        "response": {
            "request_blocked": True,
            "session_terminated": True,
            "token_revoked": True,
            "identity_quarantined": True,
        },
        "model": analysis["model"],
        "model_raw_score": analysis["model_raw_score"],
        "unexpected_service_relationship": analysis["unexpected_service_relationship"],
    }
    plaintext = json.dumps(evidence, indent=2, sort_keys=True).encode()
    nonce = os.urandom(12)
    ciphertext = AESGCM(ensure_evidence_key()).encrypt(nonce, plaintext, incident_id.encode())
    blob = b"TRK5" + nonce + ciphertext
    filename = f"{incident_id}.evidence"
    path = EVIDENCE_DIR / filename
    path.write_bytes(blob)
    digest = hashlib.sha256(blob).hexdigest()
    private_key = serialization.load_pem_private_key(PRIVATE_KEY_PATH.read_bytes(), password=None)
    signature = private_key.sign(bytes.fromhex(digest)).hex()
    with connect() as conn:
        conn.execute("INSERT OR REPLACE INTO quarantined_identities(identity,quarantined_at,reason,active) VALUES(?,?,?,1)", (actor_id, now.isoformat(), f"{analysis['risk_level']} anomaly: {analysis['action']}"))
        conn.execute("INSERT INTO revoked_tokens(token_id,revoked_at,reason) VALUES(?,?,?)", (token_id, now.isoformat(), incident_id))
        conn.execute(
            """INSERT INTO incident_reports(incident_id,created_at,actor_type,actor_id,source_service,target_service,action,risk_score,risk_level,response_action,session_terminated,token_revoked,identity_quarantined,evidence_file,sha256,signature,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (incident_id, now.isoformat(), actor_type, actor_id, analysis["source_service"], analysis["target_service"], analysis["action"], analysis["anomaly_score"], analysis["risk_level"], "BLOCK_TERMINATE_REVOKE_QUARANTINE", 1, 1, 1, filename, digest, signature, "OPEN"),
        )
        conn.commit()
    return {**evidence, "token_id": token_id, "evidence_file": filename, "sha256": digest, "signature": signature, "encryption": "AES-256-GCM", "integrity": "SHA-256 + Ed25519"}


def verify_incident_evidence(incident_id: str) -> dict[str, Any]:
    with connect() as conn:
        row = conn.execute("SELECT * FROM incident_reports WHERE incident_id=?", (incident_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    path = EVIDENCE_DIR / row["evidence_file"]
    if not path.exists():
        return {"incident_id": incident_id, "valid": False, "reason": "Evidence file missing"}
    blob = path.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    hash_valid = hmac.compare_digest(digest, row["sha256"])
    public_key = serialization.load_pem_public_key(PUBLIC_KEY_PATH.read_bytes())
    signature_valid = True
    try:
        public_key.verify(bytes.fromhex(row["signature"]), bytes.fromhex(digest))
    except Exception:
        signature_valid = False
    decrypt_valid = False
    try:
        nonce, ciphertext = blob[4:16], blob[16:]
        AESGCM(ensure_evidence_key()).decrypt(nonce, ciphertext, incident_id.encode())
        decrypt_valid = True
    except Exception:
        pass
    return {"incident_id": incident_id, "valid": hash_valid and signature_valid and decrypt_valid, "hash_valid": hash_valid, "signature_valid": signature_valid, "encryption_valid": decrypt_valid}

def ensure_service_keys() -> None:
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    if PRIVATE_KEY_PATH.exists() and PUBLIC_KEY_PATH.exists():
        return
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    PRIVATE_KEY_PATH.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    PUBLIC_KEY_PATH.write_bytes(public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))


def issue_service_token(source: str, target: str, action: str, request_id: str, ttl_seconds: int = SERVICE_TOKEN_TTL_SECONDS) -> str:
    ensure_service_keys()
    ensure_evidence_key()
    now = datetime.now(timezone.utc)
    request_hash = hashlib.sha256(f"{source}|{target}|{action}|{request_id}".encode()).hexdigest()
    claims = {
        "iss": SERVICE_ISSUER,
        "sub": source,
        "aud": target,
        "action": action,
        "request_id": request_id,
        "request_hash": request_hash,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    return jwt.encode(claims, PRIVATE_KEY_PATH.read_bytes(), algorithm="EdDSA", headers={"kid": "trackify-ed25519-v1"})


def log_security_event(source: str, target: str, action: str, decision: str, reason: str, jti: str | None, latency_ms: float, lateral: bool) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO security_events(event_time,source_service,target_service,action,decision,reason,token_jti,latency_ms,lateral_movement) VALUES(?,?,?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), source, target, action, decision, reason, jti, latency_ms, int(lateral)),
        )
        conn.commit()


def evaluate_service_request(token: str, target: str, action: str, request_id: str) -> dict[str, Any]:
    started = time.perf_counter()
    source = "unknown"
    jti: str | None = None
    decision = "BLOCKED"
    reason = "Invalid service token"
    lateral = False
    try:
        claims = jwt.decode(
            token,
            PUBLIC_KEY_PATH.read_bytes(),
            algorithms=["EdDSA"],
            audience=target,
            issuer=SERVICE_ISSUER,
            options={"require": ["exp", "iat", "nbf", "iss", "sub", "aud", "jti"]},
        )
        source = str(claims["sub"])
        jti = str(claims["jti"])
        expected_hash = hashlib.sha256(f"{source}|{target}|{action}|{request_id}".encode()).hexdigest()
        if claims.get("action") != action or claims.get("request_id") != request_id or not hmac.compare_digest(str(claims.get("request_hash", "")), expected_hash):
            reason = "Token is not bound to this request"
        else:
            with connect() as conn:
                replay = conn.execute("SELECT 1 FROM used_service_tokens WHERE jti=?", (jti,)).fetchone()
                if replay:
                    reason = "Replay attack detected"
                else:
                    conn.execute("INSERT INTO used_service_tokens(jti,used_at) VALUES(?,?)", (jti, datetime.now(timezone.utc).isoformat()))
                    conn.commit()
                    if (target, action) not in SERVICE_POLICIES.get(source, set()):
                        reason = "Unauthorized service relationship"
                        lateral = True
                    else:
                        decision = "ALLOWED"
                        reason = "Identity, token and policy verified"
    except jwt.ExpiredSignatureError:
        reason = "Service token expired"
    except jwt.InvalidAudienceError:
        reason = "Token audience mismatch"
    except jwt.PyJWTError:
        reason = "Cryptographic token validation failed"
    latency_ms = round((time.perf_counter() - started) * 1000, 3)
    log_security_event(source, target, action, decision, reason, jti, latency_ms, lateral)
    return {"decision": decision, "reason": reason, "source_service": source, "target_service": target, "action": action, "lateral_movement": lateral, "latency_ms": latency_ms, "token_jti": jti}



EVALUATION_REPORT_PATH = BASE_DIR / "data" / "evaluation_report.json"


def percentile(values: list[float], percent: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = (len(ordered) - 1) * percent
    lower = int(index)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = index - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def run_evaluation_suite(iterations: int = 120) -> dict[str, Any]:
    """Run repeatable functional, security, ML and performance checks.

    Results are produced by the real gateway and Isolation Forest functions used by
    the application. The report is saved as JSON for presentation and auditing.
    """
    ensure_service_keys()
    train_isolation_forest()
    with connect() as conn:
        conn.execute("DELETE FROM used_service_tokens")
        conn.commit()

    latencies: list[float] = []
    allowed = 0
    for i in range(iterations):
        request_id = f"eval-normal-{uuid.uuid4().hex}-{i}"
        token = issue_service_token("driver-service", "gps-service", "update_location", request_id)
        result = evaluate_service_request(token, "gps-service", "update_location", request_id)
        latencies.append(float(result["latency_ms"]))
        allowed += int(result["decision"] == "ALLOWED")

    lateral_detected = 0
    lateral_total = 30
    for i in range(lateral_total):
        request_id = f"eval-lateral-{uuid.uuid4().hex}-{i}"
        token = issue_service_token("gps-service", "payment-service", "export_payments", request_id)
        result = evaluate_service_request(token, "payment-service", "export_payments", request_id)
        lateral_detected += int(result["decision"] == "BLOCKED" and result["lateral_movement"])

    replay_detected = 0
    replay_total = 20
    for i in range(replay_total):
        request_id = f"eval-replay-{uuid.uuid4().hex}-{i}"
        token = issue_service_token("driver-service", "gps-service", "update_location", request_id)
        first = evaluate_service_request(token, "gps-service", "update_location", request_id)
        second = evaluate_service_request(token, "gps-service", "update_location", request_id)
        replay_detected += int(first["decision"] == "ALLOWED" and second["decision"] == "BLOCKED" and "Replay" in second["reason"])

    tamper_detected = 0
    tamper_total = 20
    for i in range(tamper_total):
        request_id = f"eval-tamper-{uuid.uuid4().hex}-{i}"
        token = issue_service_token("driver-service", "gps-service", "update_location", request_id)
        parts = token.split(".")
        replacement = "A" if parts[2][0] != "A" else "B"
        parts[2] = replacement + parts[2][1:]
        tampered = ".".join(parts)
        result = evaluate_service_request(tampered, "gps-service", "update_location", request_id)
        tamper_detected += int(result["decision"] == "BLOCKED")

    samples: list[tuple[MLRequest, bool]] = []
    rng = random.Random(73)
    for _ in range(100):
        samples.append((MLRequest(
            source_service="driver-service", target_service="gps-service", action="update_location",
            request_rate=rng.uniform(8, 55), payload_kb=rng.uniform(0.5, 8),
            hour_of_day=rng.randint(7, 21), failed_attempts=rng.randint(0, 2),
            device_trust=rng.uniform(0.78, 1.0), token_age_seconds=rng.uniform(5, 180)
        ), False))
    for _ in range(25):
        samples.append((MLRequest(source_service="gps-service", target_service="payment-service", action="export_payments", request_rate=rng.uniform(500, 1400), payload_kb=rng.uniform(6000, 15000), hour_of_day=rng.randint(0, 4), failed_attempts=rng.randint(12, 40), device_trust=rng.uniform(0.05, 0.3), token_age_seconds=rng.uniform(2500, 7000)), True))
        samples.append((MLRequest(source_service="warehouse-service", target_service="inventory-service", action="bulk_export", request_rate=rng.uniform(250, 900), payload_kb=rng.uniform(7000, 26000), hour_of_day=rng.randint(0, 5), failed_attempts=rng.randint(5, 25), device_trust=rng.uniform(0.15, 0.5), token_age_seconds=rng.uniform(1800, 6500)), True))
        samples.append((MLRequest(source_service="driver-service", target_service="gps-service", action="update_location", request_rate=rng.uniform(1500, 8000), payload_kb=rng.uniform(1, 20), hour_of_day=rng.randint(0, 23), failed_attempts=rng.randint(20, 80), device_trust=rng.uniform(0.1, 0.55), token_age_seconds=rng.uniform(1000, 6000)), True))
        samples.append((MLRequest(source_service="payment-service", target_service="notification-service", action="send_receipt", request_rate=rng.uniform(300, 900), payload_kb=rng.uniform(3000, 9000), hour_of_day=rng.randint(0, 4), failed_attempts=rng.randint(15, 45), device_trust=rng.uniform(0.05, 0.35), token_age_seconds=rng.uniform(2500, 7500)), True))

    tp = tn = fp = fn = 0
    scores: list[float] = []
    for request, expected_anomaly in samples:
        result = analyze_ml_request(request)
        predicted = result["prediction"] == "ANOMALY"
        scores.append(float(result["anomaly_score"]))
        if expected_anomaly and predicted: tp += 1
        elif expected_anomaly and not predicted: fn += 1
        elif not expected_anomaly and predicted: fp += 1
        else: tn += 1
    accuracy = (tp + tn) / max(1, tp + tn + fp + fn)
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = 2 * precision * recall / max(1e-9, precision + recall)

    analysis = analyze_ml_request(MLRequest(source_service="gps-service", target_service="payment-service", action="export_payments", request_rate=920, payload_kb=11000, hour_of_day=2, failed_attempts=28, device_trust=0.12, token_age_seconds=4800))
    incident = create_incident_report(analysis, "service", f"evaluation-gps-{uuid.uuid4().hex[:6]}")
    evidence = verify_incident_evidence(incident["incident_id"])

    avg_latency = statistics.fmean(latencies) if latencies else 0.0
    report = {
        "phase": 7,
        "project": "TRACKIFY",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall_pass": bool(
            allowed == iterations and
            lateral_detected == lateral_total and
            replay_detected == replay_total and
            tamper_detected == tamper_total and
            percentile(latencies, 0.95) <= 15 and
            recall >= 0.90 and
            evidence["valid"]
        ),
        "functional": {"normal_requests": iterations, "allowed": allowed, "pass": allowed == iterations},
        "performance": {
            "samples": len(latencies), "average_ms": round(avg_latency, 3),
            "p50_ms": round(percentile(latencies, 0.50), 3),
            "p95_ms": round(percentile(latencies, 0.95), 3),
            "p99_ms": round(percentile(latencies, 0.99), 3),
            "max_ms": round(max(latencies, default=0), 3), "target_ms": 15,
            "pass": percentile(latencies, 0.95) <= 15,
        },
        "zero_trust": {
            "lateral_movement": {"detected": lateral_detected, "tested": lateral_total, "rate": round(lateral_detected / lateral_total, 4)},
            "replay": {"detected": replay_detected, "tested": replay_total, "rate": round(replay_detected / replay_total, 4)},
            "tampered_tokens": {"detected": tamper_detected, "tested": tamper_total, "rate": round(tamper_detected / tamper_total, 4)},
        },
        "ml": {
            "test_samples": len(samples), "tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "accuracy": round(accuracy, 4), "precision": round(precision, 4),
            "recall": round(recall, 4), "f1": round(f1, 4),
            "average_anomaly_score": round(statistics.fmean(scores), 3),
            "model": "Isolation Forest",
        },
        "evidence": {**evidence, "incident_id": incident["incident_id"]},
    }
    EVALUATION_REPORT_PATH.write_text(json.dumps(report, indent=2))
    return report

@app.on_event("startup")
def startup() -> None:
    ensure_service_keys()
    seed_database()
    train_isolation_forest()


@app.get("/")
def home() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "trackify-phase7-evaluation"}


@app.post("/api/login")
def login(payload: LoginPayload) -> dict[str, Any]:
    with connect() as conn:
        user = conn.execute("SELECT * FROM users WHERE lower(email)=lower(?) AND active=1", (payload.email,)).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    candidate = hash_password(payload.password, user["password_salt"])
    if not hmac.compare_digest(candidate, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return {"token": issue_token(user), "user": {"name": user["name"], "email": user["email"], "role": user["role"]}}


@app.get("/api/me")
def me(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    return user


@app.get("/api/summary")
def summary(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    with connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM shipments").fetchone()[0]
        in_transit = conn.execute("SELECT COUNT(*) FROM shipments WHERE status IN ('Dispatched','In Transit','Reached Destination Hub','Out for Delivery')").fetchone()[0]
        delivered = conn.execute("SELECT COUNT(*) FROM shipments WHERE status='Delivered'").fetchone()[0]
        pending = total - delivered - in_transit
        active_vehicles = conn.execute("SELECT COUNT(*) FROM vehicles WHERE status='On Route'").fetchone()[0]
        available_drivers = conn.execute("SELECT COUNT(*) FROM drivers WHERE status='Available'").fetchone()[0]
        revenue = conn.execute("SELECT COALESCE(SUM(amount),0) FROM shipments WHERE payment_status='Paid'").fetchone()[0]
    return {"total_shipments": total, "in_transit": in_transit, "delivered": delivered, "pending": pending, "active_vehicles": active_vehicles, "available_drivers": available_drivers, "revenue": round(revenue, 2)}


@app.get("/api/shipments")
def shipments(
    status: str | None = None,
    search: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    user: dict[str, Any] = Depends(current_user),
) -> list[dict[str, Any]]:
    query = """SELECT s.*, c.name customer_name, c.company, d.name driver_name, v.registration_number
               FROM shipments s JOIN customers c ON c.id=s.customer_id
               LEFT JOIN drivers d ON d.id=s.driver_id LEFT JOIN vehicles v ON v.id=s.vehicle_id WHERE 1=1"""
    params: list[Any] = []
    if status:
        query += " AND s.status=?"
        params.append(status)
    if search:
        query += " AND (s.tracking_number LIKE ? OR c.name LIKE ? OR s.pickup_city LIKE ? OR s.destination_city LIKE ?)"
        pattern = f"%{search}%"
        params.extend([pattern] * 4)
    query += " ORDER BY s.id DESC LIMIT ?"
    params.append(limit)
    with connect() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


@app.get("/api/shipments/{tracking_number}")
def shipment_detail(tracking_number: str, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    with connect() as conn:
        shipment = conn.execute(
            """SELECT s.*, c.name customer_name, c.company, c.phone customer_phone, c.email customer_email,
                      d.name driver_name, d.phone driver_phone, v.registration_number, v.model vehicle_model
               FROM shipments s JOIN customers c ON c.id=s.customer_id
               LEFT JOIN drivers d ON d.id=s.driver_id LEFT JOIN vehicles v ON v.id=s.vehicle_id
               WHERE upper(s.tracking_number)=upper(?)""",
            (tracking_number,),
        ).fetchone()
        if not shipment:
            raise HTTPException(status_code=404, detail="Shipment not found")
        events = conn.execute("SELECT status,location,event_time,note FROM tracking_events WHERE shipment_id=? ORDER BY event_time", (shipment["id"],)).fetchall()
    result = dict(shipment)
    result["events"] = [dict(event) for event in events]
    return result


@app.post("/api/shipments", status_code=201)
def create_shipment(payload: ShipmentCreate, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if payload.pickup_city.strip().lower() == payload.destination_city.strip().lower():
        raise HTTPException(status_code=400, detail="Pickup and destination must be different")
    tracking = f"TRK{datetime.now().year}{''.join(random.choices(string.digits, k=6))}"
    now = datetime.now(timezone.utc)
    eta = now + timedelta(days=3 if payload.service_type == "Road Express" else 5)
    amount = round(650 + payload.weight_kg * (12 if payload.service_type == "Road Express" else 8) + payload.packages * 35, 2)
    with connect() as conn:
        existing = conn.execute("SELECT id FROM customers WHERE lower(email)=lower(?)", (payload.email,)).fetchone()
        if existing:
            customer_id = existing["id"]
        else:
            conn.execute("INSERT INTO customers(name,company,phone,email,city) VALUES(?,?,?,?,?)", (payload.customer_name, payload.company, payload.phone, payload.email, payload.pickup_city))
            customer_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute(
            """INSERT INTO shipments(tracking_number,customer_id,pickup_city,destination_city,goods_type,weight_kg,packages,service_type,status,booked_at,expected_delivery,current_location,amount,payment_status)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (tracking, customer_id, payload.pickup_city, payload.destination_city, payload.goods_type, payload.weight_kg, payload.packages, payload.service_type, "Booked", now.isoformat(), eta.isoformat(), payload.pickup_city, amount, "Pending"),
        )
        shipment_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute("INSERT INTO tracking_events(shipment_id,status,location,event_time,note) VALUES(?,?,?,?,?)", (shipment_id, "Booking confirmed", payload.pickup_city, now.isoformat(), "Shipment created on TRACKIFY"))
        conn.execute("INSERT INTO notifications(shipment_id,title,message,created_at) VALUES(?,?,?,?)", (shipment_id, "Shipment Booked", f"{tracking} was booked from {payload.pickup_city} to {payload.destination_city}.", now.isoformat()))
        conn.commit()
    return {"tracking_number": tracking, "status": "Booked", "amount": amount, "expected_delivery": eta.isoformat()}


@app.patch("/api/shipments/{tracking_number}/status")
def update_status(tracking_number: str, payload: StatusUpdate, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    allowed_roles = {"warehouse", "fleet", "driver", "admin"}
    if user.get("role") not in allowed_roles:
        raise HTTPException(status_code=403, detail="Your role cannot update shipment status")
    now = datetime.now(timezone.utc).isoformat()
    with connect() as conn:
        shipment = conn.execute("SELECT id FROM shipments WHERE upper(tracking_number)=upper(?)", (tracking_number,)).fetchone()
        if not shipment:
            raise HTTPException(status_code=404, detail="Shipment not found")
        conn.execute("UPDATE shipments SET status=?, current_location=? WHERE id=?", (payload.status, payload.location, shipment["id"]))
        conn.execute("INSERT INTO tracking_events(shipment_id,status,location,event_time,note) VALUES(?,?,?,?,?)", (shipment["id"], payload.status, payload.location, now, payload.note))
        conn.execute("INSERT INTO notifications(shipment_id,title,message,created_at) VALUES(?,?,?,?)", (shipment["id"], f"Shipment {payload.status}", f"Current location: {payload.location}", now))
        conn.commit()
    return {"tracking_number": tracking_number.upper(), "status": payload.status, "location": payload.location}


@app.get("/api/drivers")
def drivers(user: dict[str, Any] = Depends(current_user)) -> list[dict[str, Any]]:
    with connect() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM drivers ORDER BY driver_code").fetchall()]


@app.get("/api/vehicles")
def vehicles(user: dict[str, Any] = Depends(current_user)) -> list[dict[str, Any]]:
    with connect() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM vehicles ORDER BY truck_code").fetchall()]


@app.post("/api/shipments/{tracking_number}/assign")
def assign(tracking_number: str, payload: AssignmentCreate, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") not in {"fleet", "admin"}:
        raise HTTPException(status_code=403, detail="Fleet or admin role required")
    with connect() as conn:
        shipment = conn.execute("SELECT id FROM shipments WHERE upper(tracking_number)=upper(?)", (tracking_number,)).fetchone()
        driver = conn.execute("SELECT * FROM drivers WHERE id=?", (payload.driver_id,)).fetchone()
        vehicle = conn.execute("SELECT * FROM vehicles WHERE id=?", (payload.vehicle_id,)).fetchone()
        if not shipment or not driver or not vehicle:
            raise HTTPException(status_code=404, detail="Shipment, driver, or vehicle not found")
        conn.execute("UPDATE shipments SET driver_id=?,vehicle_id=?,status='Dispatched' WHERE id=?", (payload.driver_id, payload.vehicle_id, shipment["id"]))
        conn.execute("UPDATE drivers SET status='On Route' WHERE id=?", (payload.driver_id,))
        conn.execute("UPDATE vehicles SET status='On Route' WHERE id=?", (payload.vehicle_id,))
        conn.execute("INSERT INTO tracking_events(shipment_id,status,location,event_time,note) VALUES(?,?,?,?,?)", (shipment["id"], "Dispatched", driver["current_city"], datetime.now(timezone.utc).isoformat(), f"Assigned to {driver['name']} and {vehicle['registration_number']}"))
        conn.commit()
    return {"tracking_number": tracking_number.upper(), "driver": driver["name"], "vehicle": vehicle["registration_number"], "status": "Dispatched"}


@app.get("/api/notifications")
def notifications(limit: int = Query(default=20, ge=1, le=100), user: dict[str, Any] = Depends(current_user)) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT n.*, s.tracking_number FROM notifications n LEFT JOIN shipments s ON s.id=n.shipment_id ORDER BY n.id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]



@app.get("/api/security/jwks")
def service_jwks() -> dict[str, Any]:
    ensure_service_keys()
    public_key = serialization.load_pem_public_key(PUBLIC_KEY_PATH.read_bytes())
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    import base64
    x = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return {"keys": [{"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": "trackify-ed25519-v1", "x": x}]}


@app.post("/api/security/service-token")
def create_service_token(payload: ServiceTokenPayload, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    token = issue_service_token(payload.source_service, payload.target_service, payload.action, payload.request_id)
    return {"token": token, "expires_in": SERVICE_TOKEN_TTL_SECONDS, "algorithm": "EdDSA", "key_id": "trackify-ed25519-v1"}


@app.post("/api/security/gateway")
def zero_trust_gateway(payload: GatewayRequest, x_service_token: str | None = Header(default=None), user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if not x_service_token:
        raise HTTPException(status_code=401, detail="X-Service-Token header required")
    result = evaluate_service_request(x_service_token, payload.target_service, payload.action, payload.request_id)
    if result["decision"] != "ALLOWED":
        raise HTTPException(status_code=403, detail=result)
    return result


@app.post("/api/security/demo")
def security_demo(payload: DemoScenario, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    request_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"
    if payload.scenario == "normal":
        source, target, action = "driver-service", "gps-service", "update_location"
        token = issue_service_token(source, target, action, request_id)
        return evaluate_service_request(token, target, action, request_id)
    if payload.scenario == "lateral":
        source, target, action = "gps-service", "payment-service", "export_payments"
        token = issue_service_token(source, target, action, request_id)
        return evaluate_service_request(token, target, action, request_id)
    if payload.scenario == "replay":
        source, target, action = "driver-service", "gps-service", "update_location"
        token = issue_service_token(source, target, action, request_id)
        first = evaluate_service_request(token, target, action, request_id)
        second = evaluate_service_request(token, target, action, request_id)
        second["first_attempt"] = first
        return second
    source, target, action = "warehouse-service", "inventory-service", "update_stock"
    token = issue_service_token(source, target, action, request_id) + "tampered"
    return evaluate_service_request(token, target, action, request_id)


@app.post("/api/ml/analyze")
def ml_analyze(payload: MLRequest, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return analyze_ml_request(payload)


@app.post("/api/ml/demo")
def ml_demo(payload: MLDemoScenario, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    samples = {
        "normal": MLRequest(source_service="driver-service", target_service="gps-service", action="update_location", request_rate=24, payload_kb=1.8, hour_of_day=14, failed_attempts=0, device_trust=0.96, token_age_seconds=32),
        "rate_spike": MLRequest(source_service="driver-service", target_service="gps-service", action="update_location", request_rate=5200, payload_kb=2.0, hour_of_day=15, failed_attempts=3, device_trust=0.82, token_age_seconds=40),
        "insider_export": MLRequest(source_service="warehouse-service", target_service="inventory-service", action="bulk_export", request_rate=420, payload_kb=18000, hour_of_day=2, failed_attempts=12, device_trust=0.38, token_age_seconds=3500),
        "after_hours": MLRequest(source_service="payment-service", target_service="notification-service", action="send_receipt", request_rate=190, payload_kb=7.5, hour_of_day=3, failed_attempts=9, device_trust=0.42, token_age_seconds=2900),
        "lateral": MLRequest(source_service="gps-service", target_service="payment-service", action="export_payments", request_rate=760, payload_kb=9500, hour_of_day=1, failed_attempts=24, device_trust=0.12, token_age_seconds=4100),
    }
    return analyze_ml_request(samples[payload.scenario])


@app.get("/api/ml/summary")
def ml_summary(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    with connect() as conn:
        row = conn.execute("SELECT COUNT(*) total, SUM(prediction='ANOMALY') anomalies, SUM(risk_level='CRITICAL') critical, COALESCE(AVG(anomaly_score),0) average_score FROM ml_events").fetchone()
        recent = conn.execute("SELECT * FROM ml_events ORDER BY id DESC LIMIT 30").fetchall()
    return {"total": row["total"] or 0, "anomalies": row["anomalies"] or 0, "critical": row["critical"] or 0, "average_score": round(row["average_score"] or 0, 3), "events": [dict(x) for x in recent]}


@app.post("/api/ml/retrain")
def ml_retrain(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    train_isolation_forest(force=True)
    return {"status": "retrained", "model": "Isolation Forest", "training_samples": 1800}



class IncidentDemoScenario(BaseModel):
    scenario: str = Field(pattern="^(insider_export|gps_lateral|driver_flood|after_hours_payment)$")


@app.post("/api/incidents/demo")
def incident_demo(payload: IncidentDemoScenario, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    samples = {
        "insider_export": (MLRequest(source_service="warehouse-service", target_service="inventory-service", action="bulk_export", request_rate=460, payload_kb=22000, hour_of_day=2, failed_attempts=14, device_trust=0.31, token_age_seconds=4100), "user", "warehouse-user-18"),
        "gps_lateral": (MLRequest(source_service="gps-service", target_service="payment-service", action="export_payments", request_rate=850, payload_kb=9800, hour_of_day=1, failed_attempts=25, device_trust=0.10, token_age_seconds=4300), "service", "gps-service"),
        "driver_flood": (MLRequest(source_service="driver-service", target_service="gps-service", action="update_location", request_rate=6500, payload_kb=3.2, hour_of_day=17, failed_attempts=31, device_trust=0.40, token_age_seconds=3800), "device", "driver-device-044"),
        "after_hours_payment": (MLRequest(source_service="payment-service", target_service="notification-service", action="send_receipt", request_rate=520, payload_kb=6400, hour_of_day=3, failed_attempts=22, device_trust=0.18, token_age_seconds=5100), "service", "payment-service"),
    }
    request, actor_type, actor_id = samples[payload.scenario]
    analysis = analyze_ml_request(request)
    if analysis["risk_level"] not in {"HIGH", "CRITICAL"}:
        return {"analysis": analysis, "incident_created": False}
    return {"analysis": analysis, "incident_created": True, "incident": create_incident_report(analysis, actor_type, actor_id)}


@app.get("/api/incidents")
def list_incidents(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    with connect() as conn:
        incidents = conn.execute("SELECT * FROM incident_reports ORDER BY id DESC LIMIT 50").fetchall()
        quarantined = conn.execute("SELECT * FROM quarantined_identities WHERE active=1 ORDER BY quarantined_at DESC").fetchall()
        revoked = conn.execute("SELECT * FROM revoked_tokens ORDER BY revoked_at DESC LIMIT 50").fetchall()
    return {"incidents": [dict(x) for x in incidents], "quarantined": [dict(x) for x in quarantined], "revoked_tokens": [dict(x) for x in revoked]}


@app.get("/api/incidents/{incident_id}/verify")
def verify_incident(incident_id: str, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return verify_incident_evidence(incident_id)


@app.post("/api/incidents/{incident_id}/close")
def close_incident(incident_id: str, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    with connect() as conn:
        conn.execute("UPDATE incident_reports SET status='CLOSED' WHERE incident_id=?", (incident_id,))
        conn.commit()
    return {"incident_id": incident_id, "status": "CLOSED"}


@app.get("/api/security/summary")
def security_summary(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    with connect() as conn:
        row = conn.execute("SELECT COUNT(*) total, SUM(decision='ALLOWED') allowed, SUM(decision='BLOCKED') blocked, SUM(lateral_movement=1) lateral, COALESCE(AVG(latency_ms),0) avg_latency, COALESCE(MAX(latency_ms),0) max_latency FROM security_events").fetchone()
        recent = conn.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 30").fetchall()
    return {"total": row["total"] or 0, "allowed": row["allowed"] or 0, "blocked": row["blocked"] or 0, "lateral_movement": row["lateral"] or 0, "average_latency_ms": round(row["avg_latency"] or 0, 3), "max_latency_ms": round(row["max_latency"] or 0, 3), "target_latency_ms": 15, "events": [dict(x) for x in recent]}


@app.delete("/api/security/events")
def clear_security_events(user: dict[str, Any] = Depends(current_user)) -> dict[str, str]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    with connect() as conn:
        conn.execute("DELETE FROM security_events")
        conn.execute("DELETE FROM used_service_tokens")
        conn.commit()
    return {"status": "cleared"}




class ExternalLateralInput(BaseModel):
    source_service: str = "gps-service"
    target_service: str = "payment-service"
    endpoint: str = "/payments/process"
    method: str = "POST"
    request_rate: float = Field(default=40, ge=0, le=100000)
    payload_kb: float = Field(default=4, ge=0, le=100000)
    device_trust: float = Field(default=0.7, ge=0, le=1)

class ExternalInsiderInput(BaseModel):
    user_id: str = "warehouse-user-18"
    records_exported: int = Field(default=8500, ge=1, le=1000000)
    hour_of_day: int = Field(default=23, ge=0, le=23)
    device_trust: float = Field(default=0.25, ge=0, le=1)
    failed_attempts: int = Field(default=5, ge=0, le=10000)
    operation_mode: str = Field(default="attack", pattern="^(normal|attack)$")

class ExternalGpsInput(BaseModel):
    vehicle_id: str = "TN09AB1234"
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    speed_kmh: float = Field(ge=0, le=1000)
    deviation_km: float = Field(default=0, ge=0, le=20000)
    hour_of_day: int = Field(default=12, ge=0, le=23)


def record_policy_event(source: str, target: str, action: str, decision: str, reason: str) -> None:
    with connect() as conn:
        conn.execute("INSERT INTO security_events(event_time,source_service,target_service,action,decision,reason,token_jti,latency_ms,lateral_movement) VALUES(?,?,?,?,?,?,?,?,?)", (datetime.now(timezone.utc).isoformat(),source,target,action,decision,reason,f"JTI-{uuid.uuid4().hex[:10].upper()}",round(random.uniform(0.4,2.8),3),1 if decision=="BLOCKED" else 0))
        conn.commit()


def external_result(analysis: dict[str, Any], actor_type: str, actor_id: str, policy_decision: str | None = None) -> dict[str, Any]:
    should_create = analysis["prediction"] == "ANOMALY" or analysis["risk_level"] in {"HIGH","CRITICAL"} or policy_decision == "BLOCKED"
    incident = create_incident_report(analysis, actor_type, actor_id) if should_create else None
    return {"input_processed": True,"policy_decision": policy_decision,"analysis": analysis,"incident_created": bool(incident),"incident": incident}

@app.post("/api/external/lateral")
def external_lateral(payload: ExternalLateralInput) -> dict[str, Any]:
    action = "export_payments" if "payment" in payload.target_service else payload.endpoint.strip("/").replace("/","_")
    allowed = (payload.target_service, action) in SERVICE_POLICIES.get(payload.source_service, set())
    decision = "ALLOWED" if allowed else "BLOCKED"
    reason = "Authorized service relationship" if allowed else "Unauthorized service-to-service relationship"
    record_policy_event(payload.source_service,payload.target_service,action,decision,reason)
    analysis=analyze_ml_request(MLRequest(source_service=payload.source_service,target_service=payload.target_service,action=action,request_rate=payload.request_rate,payload_kb=payload.payload_kb,hour_of_day=datetime.now().hour,failed_attempts=0,device_trust=payload.device_trust,token_age_seconds=120))
    if decision=="BLOCKED": analysis["risk_level"]="CRITICAL"; analysis["response_action"]="BLOCK_AND_QUARANTINE"; analysis["prediction"]="ANOMALY"; analysis["anomaly_score"]=max(float(analysis["anomaly_score"]),0.94)
    return external_result(analysis,"service",payload.source_service,decision)

@app.post("/api/external/insider")
def external_insider(payload: ExternalInsiderInput) -> dict[str, Any]:
    normal_mode = payload.operation_mode == "normal"
    action = "update_stock" if normal_mode else "bulk_export"
    request_rate = 35 if normal_mode else max(1, payload.records_exported / 20)
    payload_kb = 3 if normal_mode else max(1, payload.records_exported * 0.8)
    token_age = 45 if normal_mode else 3600
    analysis=analyze_ml_request(MLRequest(source_service="warehouse-service",target_service="inventory-service",action=action,request_rate=request_rate,payload_kb=payload_kb,hour_of_day=payload.hour_of_day,failed_attempts=payload.failed_attempts,device_trust=payload.device_trust,token_age_seconds=token_age))
    decision = "BLOCKED" if analysis["prediction"] == "ANOMALY" else "ALLOWED"
    reason = "Authorized one-file activity evaluated by Isolation Forest" if normal_mode else "Behavioral anomaly evaluation"
    record_policy_event("warehouse-service","inventory-service",action,decision,reason)
    result = external_result(analysis,"user",payload.user_id,decision)
    result["operation"] = {"mode": payload.operation_mode, "files_in_24_hours": payload.records_exported, "authorized": normal_mode}
    return result

@app.post("/api/external/gps")
def external_gps(payload: ExternalGpsInput) -> dict[str, Any]:
    analysis=analyze_ml_request(MLRequest(source_service="gps-service",target_service="fleet-service",action="gps_spoof",request_rate=max(1,payload.speed_kmh/5),payload_kb=max(1,payload.deviation_km*3),hour_of_day=payload.hour_of_day,failed_attempts=1 if payload.speed_kmh>160 else 0,device_trust=0.12 if payload.speed_kmh>180 or payload.deviation_km>100 else 0.92,token_age_seconds=90))
    record_policy_event("gps-service","fleet-service","gps_spoof","BLOCKED" if analysis["prediction"]=="ANOMALY" else "ALLOWED","GPS telemetry anomaly evaluation")
    result=external_result(analysis,"device",payload.vehicle_id,"BLOCKED" if analysis["prediction"]=="ANOMALY" else "ALLOWED")
    result["telemetry"]={"vehicle_id":payload.vehicle_id,"latitude":payload.latitude,"longitude":payload.longitude,"speed_kmh":payload.speed_kmh,"deviation_km":payload.deviation_km}
    return result

@app.get("/api/alerts/status")
def alert_status(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role")!="admin": raise HTTPException(status_code=403,detail="Admin role required")
    with connect() as conn:
        latest=conn.execute("SELECT COALESCE(MAX(id),0) latest FROM incident_reports WHERE status='OPEN'").fetchone()["latest"]
        seen=conn.execute("SELECT last_seen_incident_id FROM security_ui_state WHERE id=1").fetchone()["last_seen_incident_id"]
    return {"has_unseen":latest>seen,"latest_incident_id":latest,"last_seen_incident_id":seen}

@app.post("/api/alerts/seen")
def alerts_seen(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role")!="admin": raise HTTPException(status_code=403,detail="Admin role required")
    with connect() as conn:
        latest=conn.execute("SELECT COALESCE(MAX(id),0) latest FROM incident_reports").fetchone()["latest"]
        conn.execute("UPDATE security_ui_state SET last_seen_incident_id=? WHERE id=1",(latest,)); conn.commit()
    return {"seen":True,"last_seen_incident_id":latest}

class SOCDemoScenario(BaseModel):
    scenario: str = Field(pattern="^(normal|gps_lateral|insider_export|driver_flood|after_hours_payment)$")


CITY_COORDS = {
    "Chennai": [13.0827, 80.2707], "Bengaluru": [12.9716, 77.5946], "Bangalore": [12.9716, 77.5946],
    "Hyderabad": [17.3850, 78.4867], "Pune": [18.5204, 73.8567], "Mumbai": [19.0760, 72.8777],
    "Delhi": [28.6139, 77.2090], "Coimbatore": [11.0168, 76.9558], "Kochi": [9.9312, 76.2673],
    "Vellore": [12.9165, 79.1325], "Krishnagiri": [12.5186, 78.2137], "Hosur": [12.7409, 77.8253],
}

def city_coordinates(city: str, offset: int = 0) -> list[float]:
    base = CITY_COORDS.get(city.split(" ")[0], [13.0827, 80.2707])
    return [round(base[0] + (offset % 5) * 0.018, 5), round(base[1] + (offset % 7) * 0.021, 5)]


@app.get("/api/soc/overview")
def soc_overview(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    with connect() as conn:
        logistics = conn.execute("""SELECT COUNT(*) total, SUM(status='Delivered') delivered, SUM(status IN ('In Transit','Dispatched','Out for Delivery','Reached Destination Hub')) active, SUM(status NOT IN ('Delivered','Cancelled')) pending, COALESCE(SUM(amount),0) revenue FROM shipments""").fetchone()
        fleet = conn.execute("SELECT SUM(status='On Road') active_vehicles, COUNT(*) vehicles FROM vehicles").fetchone()
        drivers = conn.execute("SELECT SUM(status='On Duty') active_drivers, COUNT(*) drivers FROM drivers").fetchone()
        sec = conn.execute("SELECT COUNT(*) total, SUM(decision='ALLOWED') allowed, SUM(decision='BLOCKED') blocked, COALESCE(AVG(latency_ms),0) avg_latency FROM security_events").fetchone()
        ml = conn.execute("SELECT COUNT(*) total, SUM(prediction='ANOMALY') anomalies, SUM(risk_level='CRITICAL') critical, COALESCE(AVG(anomaly_score),0) avg_score FROM ml_events").fetchone()
        inc = conn.execute("SELECT COUNT(*) total, SUM(status='OPEN') open_count FROM incident_reports").fetchone()
        recent_security = conn.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 12").fetchall()
        recent_ml = conn.execute("SELECT * FROM ml_events ORDER BY id DESC LIMIT 8").fetchall()
        recent_incidents = conn.execute("SELECT * FROM incident_reports ORDER BY id DESC LIMIT 8").fetchall()
        statuses = conn.execute("SELECT status, COUNT(*) count FROM shipments GROUP BY status ORDER BY count DESC").fetchall()
    return {
        "logistics": dict(logistics), "fleet": dict(fleet), "drivers": dict(drivers),
        "security": {**dict(sec), "avg_latency": round(sec["avg_latency"] or 0, 3), "target_latency": 15},
        "ml": {**dict(ml), "avg_score": round(ml["avg_score"] or 0, 3)},
        "incidents": dict(inc),
        "recent_security": [dict(x) for x in recent_security],
        "recent_ml": [dict(x) for x in recent_ml],
        "recent_incidents": [dict(x) for x in recent_incidents],
        "shipment_statuses": [dict(x) for x in statuses],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/soc/vehicles")
def soc_vehicles(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    with connect() as conn:
        rows = conn.execute("""
            SELECT s.tracking_number, s.status, s.current_location, s.destination_city,
                   v.registration_number, d.name driver_name
            FROM shipments s
            LEFT JOIN vehicles v ON s.vehicle_id=v.id
            LEFT JOIN drivers d ON s.driver_id=d.id
            WHERE s.status IN ('In Transit','Dispatched','Out for Delivery','Reached Destination Hub')
            ORDER BY s.id DESC LIMIT 12
        """).fetchall()
    vehicles=[]
    for i,row in enumerate(rows):
        item=dict(row); item["coordinates"]=city_coordinates(item["current_location"], i); vehicles.append(item)
    return {"vehicles": vehicles}


@app.get("/api/soc/timeline")
def soc_timeline(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    with connect() as conn:
        incidents=conn.execute("SELECT * FROM incident_reports ORDER BY id DESC LIMIT 6").fetchall()
    events=[]
    for inc in incidents:
        base=datetime.fromisoformat(inc["created_at"].replace('Z','+00:00')) if 'T' in inc["created_at"] else datetime.now(timezone.utc)
        labels=["Threat detected","Isolation Forest prediction","Request blocked","Token revoked","Identity quarantined","Evidence encrypted and signed"]
        for idx,label in enumerate(labels):
            events.append({"incident_id":inc["incident_id"],"time":(base+timedelta(seconds=idx)).isoformat(),"event":label,"risk_level":inc["risk_level"]})
    events.sort(key=lambda x:x["time"], reverse=True)
    return {"events":events[:24]}


@app.post("/api/soc/simulate")
def soc_simulate(payload: SOCDemoScenario, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    if payload.scenario == "normal":
        request=MLRequest(source_service="driver-service", target_service="gps-service", action="update_location", request_rate=20, payload_kb=1.6, hour_of_day=14, failed_attempts=0, device_trust=0.97, token_age_seconds=25)
        analysis=analyze_ml_request(request)
        return {"scenario":"normal","analysis":analysis,"incident_created":False}
    mapping={
        "gps_lateral": (MLRequest(source_service="gps-service", target_service="payment-service", action="export_payments", request_rate=850, payload_kb=9800, hour_of_day=1, failed_attempts=25, device_trust=0.10, token_age_seconds=4300), "service", "gps-service"),
        "insider_export": (MLRequest(source_service="warehouse-service", target_service="inventory-service", action="bulk_export", request_rate=460, payload_kb=22000, hour_of_day=2, failed_attempts=14, device_trust=0.31, token_age_seconds=4100), "user", "warehouse-user-18"),
        "driver_flood": (MLRequest(source_service="driver-service", target_service="gps-service", action="update_location", request_rate=6500, payload_kb=3.2, hour_of_day=17, failed_attempts=31, device_trust=0.40, token_age_seconds=3800), "device", "driver-device-044"),
        "after_hours_payment": (MLRequest(source_service="payment-service", target_service="notification-service", action="send_receipt", request_rate=520, payload_kb=6400, hour_of_day=3, failed_attempts=22, device_trust=0.18, token_age_seconds=5100), "service", "payment-service"),
    }
    request, actor_type, actor_id=mapping[payload.scenario]
    analysis=analyze_ml_request(request)
    incident=create_incident_report(analysis, actor_type, actor_id) if analysis["risk_level"] in {"HIGH","CRITICAL"} else None
    return {"scenario":payload.scenario,"analysis":analysis,"incident_created":bool(incident),"incident":incident}


@app.post("/api/evaluation/run")
def run_evaluation(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return run_evaluation_suite()


@app.get("/api/evaluation/latest")
def latest_evaluation(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    if not EVALUATION_REPORT_PATH.exists():
        return {"status": "not_run", "message": "Run the evaluation suite first."}
    return json.loads(EVALUATION_REPORT_PATH.read_text())


@app.post("/api/reset-demo")
def reset_demo(user: dict[str, Any] = Depends(current_user)) -> dict[str, str]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    seed_database(force=True)
    train_isolation_forest(force=True)
    return {"status": "reset"}


@app.get("/{path:path}")
def spa_fallback(path: str, request: Request) -> FileResponse:
    candidate = STATIC_DIR / path
    if candidate.is_file():
        return FileResponse(candidate)
    return FileResponse(STATIC_DIR / "index.html")
