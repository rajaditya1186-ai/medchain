import uuid
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database import db_connection, ResilientInMemoryDB, InMemoryClient

client = TestClient(app)

def test_p1_t02_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["database"] in ["mongodb", "in-memory-fallback"]
    assert data["ipfs"] in ["not_configured", "local", "pinata"]
    assert data["ledger"] in ["not_configured", "operational", "down", "hardhat", "polygon_amoy", "sepolia"]

def test_p1_t03_health_system_endpoint():
    res_unauth = client.get("/health/system")
    assert res_unauth.status_code == 401

    reg_payload = {
        "name": "System Health Tester",
        "email": f"syshealth_{uuid.uuid4().hex[:8]}@hospital.org",
        "password": "SecureHealthSysPass123!",
        "role": "doctor"
    }
    res_reg = client.post("/auth/register", json=reg_payload)
    assert res_reg.status_code == 201

    response = client.get("/health/system", cookies=res_reg.cookies)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "operational"
    assert "server_time" in data
    assert "runtime" in data
    assert "python_version" in data["runtime"]
    assert "platform" in data["runtime"]
    assert "memory" in data
    assert "rss_mb" in data["memory"]
    assert "cpu" in data
    assert "percent" in data["cpu"]
    assert "security_posture" in data

def test_p1_t04_in_memory_fallback():
    prev_client = db_connection.client
    prev_db = db_connection.db
    prev_flag = db_connection.is_in_memory

    try:
        db_connection.client = InMemoryClient()
        db_connection.db = ResilientInMemoryDB()
        db_connection.is_in_memory = True

        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["database"] == "in-memory-fallback"
    finally:
        db_connection.client = prev_client
        db_connection.db = prev_db
        db_connection.is_in_memory = prev_flag

def test_p1_t05_response_headers():
    custom_req_id = str(uuid.uuid4())
    headers = {"X-Request-ID": custom_req_id}
    res_health = client.get("/health", headers=headers)
    assert res_health.status_code == 200
    assert res_health.headers.get("X-Request-ID") == custom_req_id
    assert "X-Response-Time-Ms" in res_health.headers
    assert res_health.headers.get("X-Content-Type-Options") == "nosniff"
    assert res_health.headers.get("X-Frame-Options") == "DENY"
    assert res_health.headers.get("Content-Security-Policy") == "default-src 'none'; frame-ancestors 'none'"
    assert res_health.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert res_health.headers.get("Permissions-Policy") == "camera=(), microphone=(), geolocation=()"
    assert res_health.headers.get("X-XSS-Protection") == "0"
    assert res_health.headers.get("Cache-Control") == "no-store"

    res_404 = client.get("/non-existent-route")
    assert res_404.status_code == 404
    assert "X-Request-ID" in res_404.headers
    assert "X-Response-Time-Ms" in res_404.headers
    assert res_404.headers.get("X-Content-Type-Options") == "nosniff"
    assert res_404.headers.get("X-Frame-Options") == "DENY"
    assert res_404.headers.get("X-XSS-Protection") == "0"

    res_bad_id = client.get("/health", headers={"X-Request-ID": "invalid-non-uuid-string"})
    assert res_bad_id.status_code == 200
    returned_id = res_bad_id.headers.get("X-Request-ID")
    assert returned_id != "invalid-non-uuid-string"
    uuid.UUID(returned_id)

def test_p1_t06_cors_allowed_and_blocked():
    origin_header = {"Origin": "http://localhost:5173"}
    res_allowed = client.options(
        "/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Content-Type"
        }
    )
    assert res_allowed.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"
    assert res_allowed.headers.get("Access-Control-Allow-Credentials") == "true"

    res_get = client.get("/health", headers=origin_header)
    assert res_get.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"

    res_blocked = client.options(
        "/health",
        headers={
            "Origin": "http://evil-unlisted-origin.com",
            "Access-Control-Request-Method": "GET"
        }
    )
    assert res_blocked.headers.get("Access-Control-Allow-Origin") is None
