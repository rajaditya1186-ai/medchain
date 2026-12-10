import time
import uuid
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app.config import settings
from app.database import connect_to_mongo, close_mongo_connection
from app.routes import health, auth, records, users, access, ai, zkp
from app.utils.logging_utils import configure_logging, correlation_id_var, get_logger

configure_logging()
logger = get_logger("medchain")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "X-XSS-Protection": "0",
    "Cache-Control": "no-store",
}

def seed_demo_accounts():
    if not settings.ALLOW_DEMO_ACCOUNTS or (settings.ENVIRONMENT or "").lower() == "production":
        return
    try:
        from app.database import get_database
        from app.utils.security import hash_password
        from datetime import datetime, timezone
        db = get_database()
        now_iso = datetime.now(timezone.utc).isoformat()
        patient_email = (settings.DEMO_PATIENT_EMAIL or "").strip().lower()
        patient_password = settings.DEMO_PATIENT_PASSWORD or ""
        if patient_email and patient_password and not db.users.find_one({"email": patient_email}):
            db.users.insert_one({
                "_id": "demo-patient-uuid-0001",
                "name": "Jane Patient",
                "email": patient_email,
                "password_hash": hash_password(patient_password),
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
                "token_version": 0,
                "created_at": now_iso
            })
        doctor_email = (settings.DEMO_DOCTOR_EMAIL or "").strip().lower()
        doctor_password = settings.DEMO_DOCTOR_PASSWORD or ""
        if doctor_email and doctor_password and not db.users.find_one({"email": doctor_email}):
            db.users.insert_one({
                "_id": "demo-doctor-uuid-0001",
                "name": "Dr. Sarah Clinician",
                "email": doctor_email,
                "password_hash": hash_password(doctor_password),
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
                "token_version": 0,
                "created_at": now_iso
            })
    except Exception as exc:
        logger.warning("Could not seed demo accounts: %s", exc)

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

    token = correlation_id_var.set(request_id)
    t0 = time.perf_counter()
    try:
        response = await call_next(request)
    finally:
        duration_ms = (time.perf_counter() - t0) * 1000
        correlation_id_var.reset(token)

    response.headers["X-Request-ID"] = request_id
    response.headers["X-Response-Time-Ms"] = f"{duration_ms:.2f}"
    for h_key, h_val in SECURITY_HEADERS.items():
        response.headers[h_key] = h_val

    logger.info("%s %s %s - %s - %.2fms", request.method, request.url.path, response.status_code, request_id, duration_ms)
    return response

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    req_id = correlation_id_var.get()
    sanitized_errors = []
    for err in exc.errors():
        sanitized_errors.append({
            "loc": err.get("loc", []),
            "msg": err.get("msg", "Invalid request input."),
            "type": err.get("type", "value_error"),
        })
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT if hasattr(status, "HTTP_422_UNPROCESSABLE_CONTENT") else 422,
        content={"detail": sanitized_errors},
        headers={"X-Request-ID": req_id, **SECURITY_HEADERS}
    )

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    req_id = correlation_id_var.get()
    logger.exception("Unhandled exception during %s %s (request_id=%s)", request.method, request.url.path, req_id)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error.", "request_id": req_id},
        headers={"X-Request-ID": req_id, **SECURITY_HEADERS}
    )

app.include_router(health.router)
app.include_router(auth.router)
app.include_router(records.router)
app.include_router(users.router)
app.include_router(access.router)
app.include_router(ai.router)
app.include_router(zkp.router)
