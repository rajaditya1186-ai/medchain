import time
import uuid
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.database import connect_to_mongo, close_mongo_connection
from app.routes import health, auth, records, users, access, ai, zkp

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s")
logger = logging.getLogger("medchain")

def seed_demo_accounts():
    try:
        from app.database import get_database
        from app.utils.security import hash_password
        from datetime import datetime, timezone
        db = get_database()
        now_iso = datetime.now(timezone.utc).isoformat()
        patient_email = "jane.patient@demo.medchain"
        if not db.users.find_one({"email": patient_email}):
            db.users.insert_one({
                "_id": "demo-patient-uuid-0001",
                "name": "Jane Patient",
                "email": patient_email,
                "password_hash": hash_password("PatientSecure#2026"),
                "role": "patient",
                "specialization": None,
                "license_number": None,
                "hospital_affiliation": None,
                "date_of_birth": "1992-04-18",
                "blood_group": "O+",
                "phone": "+1-555-0199",
                "gender": "Female",
                "public_key": None,
                "public_key_fingerprint": None,
                "public_key_registered_at": None,
                "failed_login_count": 0,
                "locked_until": None,
                "created_at": now_iso
            })
        doctor_email = "dr.clinician@demo.medchain"
        if not db.users.find_one({"email": doctor_email}):
            db.users.insert_one({
                "_id": "demo-doctor-uuid-0001",
                "name": "Dr. Sarah Clinician",
                "email": doctor_email,
                "password_hash": hash_password("DoctorSecure#2026"),
                "role": "doctor",
                "specialization": "Cardiology & Internal Medicine",
                "license_number": "MED-928104",
                "hospital_affiliation": "Metropolitan Medical Center",
                "date_of_birth": "1980-09-22",
                "blood_group": "A+",
                "phone": "+1-555-0144",
                "gender": "Female",
                "public_key": None,
                "public_key_fingerprint": None,
                "public_key_registered_at": None,
                "failed_login_count": 0,
                "locked_until": None,
                "created_at": now_iso
            })
    except Exception as e:
        logger.warning("Could not seed demo accounts: %s", e)

@asynccontextmanager
async def lifespan(app: FastAPI):
    connect_to_mongo()
    seed_demo_accounts()
    yield
    close_mongo_connection()

app = FastAPI(title="MedChain API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token", "X-Request-ID"],
    expose_headers=["X-Request-ID", "X-Response-Time-Ms"],
)

@app.middleware("http")
async def security_and_telemetry_middleware(request: Request, call_next):
    raw_req_id = request.headers.get("X-Request-ID")
    if raw_req_id:
        try:
            req_uuid = uuid.UUID(raw_req_id)
            request_id = str(req_uuid)
        except (ValueError, TypeError):
            request_id = str(uuid.uuid4())
    else:
        request_id = str(uuid.uuid4())

    t0 = time.perf_counter()
    response = await call_next(request)
    duration_ms = (time.perf_counter() - t0) * 1000

    response.headers["X-Request-ID"] = request_id
    response.headers["X-Response-Time-Ms"] = f"{duration_ms:.2f}"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Cache-Control"] = "no-store"

    logger.info("%s %s %s - %s - %.2fms", request.method, request.url.path, response.status_code, request_id, duration_ms)
    return response

app.include_router(health.router)
app.include_router(auth.router)
app.include_router(records.router)
app.include_router(users.router)
app.include_router(access.router)
app.include_router(ai.router)
app.include_router(zkp.router)

app.include_router(health.router, prefix="/api")
app.include_router(auth.router, prefix="/api")
app.include_router(records.router, prefix="/api")
app.include_router(users.router, prefix="/api")
app.include_router(access.router, prefix="/api")
app.include_router(ai.router, prefix="/api")
app.include_router(zkp.router, prefix="/api")
