import asyncio
import base64
import hashlib
import json
import os
import time
import uuid
import fastapi
import pytest
from fastapi.testclient import TestClient
from pymongo.errors import DuplicateKeyError
from starlette.requests import Request
from app.config import Settings, settings
from app.database import InMemoryCollection, get_database
from app.main import app, global_exception_handler

def test_p10_config_production_validation():
    with pytest.raises(Exception):
        Settings(
            ENVIRONMENT="production",
            JWT_SECRET_KEY="",
            COOKIE_SECURE=True,
            ALLOW_DEMO_ACCOUNTS=False,
            ALLOW_INMEMORY_DB_FALLBACK=False,
        )

    with pytest.raises(Exception):
        Settings(
            ENVIRONMENT="production",
            JWT_SECRET_KEY="x" * 40,
            COOKIE_SECURE=False,
            ALLOW_DEMO_ACCOUNTS=False,
            ALLOW_INMEMORY_DB_FALLBACK=False,
        )

    valid_prod = Settings(
        ENVIRONMENT="production",
        JWT_SECRET_KEY="p" * 48,
        COOKIE_SECURE=True,
        ALLOW_DEMO_ACCOUNTS=False,
        ALLOW_INMEMORY_DB_FALLBACK=False,
        RELAYER_PRIVATE_KEY="0x" + "12" * 32,
        PINATA_JWT="test-pinata-jwt",
    )
    assert valid_prod.ENVIRONMENT == "production"

def test_p10_cookie_only_jwt_and_no_api_prefix():
    client = TestClient(app)
    assert client.get("/api/health").status_code == 404

    email = f"sec_p10_{uuid.uuid4().hex[:8]}@example.com"
    pwd = "StrongPassword#2026"
    reg = client.post("/auth/register", json={
        "name": "Cookie Hygiene Patient",
        "email": email,
        "password": pwd,
        "role": "patient",
    })
    assert reg.status_code == 201
    reg_body = reg.json()
    assert "access_token" not in reg_body
    assert "csrf_token" in reg_body
    assert "access_token" in reg.cookies

    login = client.post("/auth/login", json={"email": email, "password": pwd})
    assert login.status_code == 200
    login_body = login.json()
    assert "access_token" not in login_body
    assert "csrf_token" in login_body
    assert "access_token" in login.cookies

def test_p10_password_change_revokes_prior_jwt():
    client = TestClient(app)
    email = f"revoke_p10_{uuid.uuid4().hex[:8]}@example.com"
    old_pwd = "InitialStrong#2026"
    new_pwd = "RotatedStrong#2026"

    reg = client.post("/auth/register", json={
        "name": "Token Rotation User",
        "email": email,
        "password": old_pwd,
        "role": "patient",
    })
    assert reg.status_code == 201
    old_jwt = reg.cookies.get("access_token")
    csrf = reg.json()["csrf_token"]
    assert old_jwt

    assert client.get("/users/me").status_code == 200

    res_pwd = client.put(
        "/users/me/password",
        json={"current_password": old_pwd, "new_password": new_pwd},
        headers={"X-CSRF-Token": csrf},
    )
    assert res_pwd.status_code == 200

    replay_client = TestClient(app)
    replay_client.cookies.set("access_token", old_jwt)
    replay_res = replay_client.get("/users/me")
    assert replay_res.status_code == 401
    assert "invalidated" in replay_res.json()["detail"].lower()

def test_p10_dynamic_security_posture_and_runtime_version():
    client = TestClient(app)
    email = f"posture_{uuid.uuid4().hex[:8]}@example.com"
    reg = client.post("/auth/register", json={
        "name": "Posture Tester",
        "email": email,
        "password": "PostureStrong#2026",
        "role": "doctor",
    })
    assert reg.status_code == 201

    posture = client.get("/auth/security-posture", cookies=reg.cookies)
    assert posture.status_code == 200
    pdata = posture.json()
    assert pdata["lockout_policy"]["max_failed_attempts"] == settings.LOGIN_MAX_FAILURES
    assert pdata["session_policy"]["jwt_algorithm"] == settings.JWT_ALGORITHM

    sys_health = client.get("/health/system", cookies=reg.cookies)
    assert sys_health.status_code == 200
    assert sys_health.json()["runtime"]["fastapi_version"] == fastapi.__version__

def test_p10_global_exception_handler_sanitizes_internal_errors():
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/internal-error-test",
        "headers": [],
    }
    mock_request = Request(scope)
    response = asyncio.run(global_exception_handler(mock_request, RuntimeError("/secret/path/leak")))
    assert response.status_code == 500
    body = json.loads(response.body.decode("utf-8"))
    assert body["detail"] == "Internal server error."
    assert "/secret/path/leak" not in json.dumps(body)
    assert "request_id" in body
    assert response.headers.get("X-Content-Type-Options") == "nosniff"

def test_p10_records_list_excludes_package_and_rejects_nonint_filesize():
    client = TestClient(app)
    email = f"rec_{uuid.uuid4().hex[:8]}@example.com"
    reg = client.post("/auth/register", json={
        "name": "List Opt Tester",
        "email": email,
        "password": "RecordsStrong#2026",
        "role": "patient",
    })
    assert reg.status_code == 201
    csrf = reg.json()["csrf_token"]

    rec_id = str(uuid.uuid4())
    bad_payload = {
        "record_id": rec_id,
        "filename": "report.pdf",
        "file_type": "application/pdf",
        "file_size": "not-an-integer",
        "package": {
            "version": 1,
            "record_id": rec_id,
            "algorithm": "AES-256-GCM",
            "iv": base64.b64encode(os.urandom(12)).decode("ascii"),
            "ciphertext": base64.b64encode(os.urandom(1040)).decode("ascii"),
        },
    }
    bad_res = client.post("/records/upload", json=bad_payload, headers={"X-CSRF-Token": csrf})
    assert bad_res.status_code == 400

    ct_raw = os.urandom(1040)
    pkg = {
        "version": 1,
        "record_id": rec_id,
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(os.urandom(12)).decode("ascii"),
        "ciphertext": base64.b64encode(ct_raw).decode("ascii"),
    }
    canon = json.dumps(pkg, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    good_payload = {
        "record_id": rec_id,
        "filename": "report.pdf",
        "file_type": "application/pdf",
        "file_size": len(ct_raw) - 16,
        "package": pkg,
        "package_hash": hashlib.sha256(canon).hexdigest(),
    }
    good_res = client.post("/records/upload", json=good_payload, headers={"X-CSRF-Token": csrf})
    assert good_res.status_code == 201

    list_res = client.get("/records")
    assert list_res.status_code == 200
    items = [r for r in list_res.json() if r["id"] == rec_id]
    assert len(items) == 1
    assert items[0]["package"] is None

    pkg_res = client.get(f"/records/{rec_id}/package")
    assert pkg_res.status_code == 200
    assert pkg_res.json()["package"]["ciphertext"] == pkg["ciphertext"]

def test_p10_inmemory_query_operators_and_unique_constraint():
    col = InMemoryCollection("test_nullifiers")
    col.create_index("nullifier", unique=True)
    col.insert_one({"_id": "1", "nullifier": "n1", "score": 10, "tags": ["a"]})
    col.insert_one({"_id": "2", "nullifier": "n2", "score": 25})

    with pytest.raises(DuplicateKeyError):
        col.insert_one({"_id": "3", "nullifier": "n1", "score": 30})

    assert len(list(col.find({"tags": {"$exists": True}}))) == 1
    assert len(list(col.find({"score": {"$gte": 10, "$lte": 25}}))) == 2
    assert len(list(col.find({"score": {"$ne": 10}}))) == 1
    assert col.find_one({"nullifier": "n2"}, {"nullifier": 1}) == {"_id": "2", "nullifier": "n2"}

def test_p10_zkp_atomic_nullifier_collision_returns_403(monkeypatch):
    from fastapi import HTTPException
    from app.database import ResilientInMemoryDB
    from app.services import zkp_service

    monkeypatch.setattr(zkp_service, "validate_curve_and_subgroup", lambda proof, sigs: None)
    monkeypatch.setattr(zkp_service, "verify_groth16_snarkjs", lambda proof, sigs: None)
    monkeypatch.setattr(zkp_service, "get_active_merkle_root", lambda: "99999")

    record_id = str(uuid.uuid4())
    doctor_id = str(uuid.uuid4())
    nullifier = "7777777777777"
    issued_at = str(int(time.time()))
    public_signals = [
        nullifier,
        "99999",
        zkp_service.compute_field_hash(record_id),
        zkp_service.compute_field_hash(doctor_id),
        issued_at,
    ]

    db = ResilientInMemoryDB()
    db.zkp_nullifiers.create_index("nullifier", unique=True)

    first = zkp_service.execute_emergency_verification({}, public_signals, record_id, doctor_id, db)
    assert first["status"] == "granted"
    assert first["nullifier"] == nullifier

    with pytest.raises(HTTPException) as exc_info:
        zkp_service.execute_emergency_verification({}, public_signals, record_id, doctor_id, db)
    assert exc_info.value.status_code == 403
    assert "Nullifier reused" in exc_info.value.detail


def test_p10_zkp_noncanonical_public_signals_rejected():
    """ZKP verifier rejects leading-zero, hex, out-of-field, and wrong-arity public signals."""
    import json
    from pathlib import Path
    from fastapi import HTTPException
    from app.services import zkp_service

    fixture = json.loads(
        (Path(__file__).resolve().parent / "fixtures" / "v1_zkp_proof_fixture.json").read_text(encoding="utf-8")
    )
    base_signals = list(fixture["public_signals"])
    proof = fixture["proof"]

    leading_zero = list(base_signals)
    leading_zero[0] = "0" + leading_zero[0]
    hex_signal = list(base_signals)
    hex_signal[0] = hex(int(hex_signal[0]))
    out_of_field = list(base_signals)
    out_of_field[0] = "21888242871839275222246405745257275088548364400416034343698204186575808495617"
    wrong_arity = list(base_signals) + ["1"]

    for bad_signals in (leading_zero, hex_signal, out_of_field, wrong_arity):
        with pytest.raises(HTTPException) as exc_info:
            zkp_service.verify_groth16_snarkjs(proof, bad_signals)
        assert exc_info.value.status_code == 403


def test_p10_ai_multipart_file_before_record_id_rejected():
    """AI summarize rejects multipart payloads when file precedes record_id without buffering."""
    import uuid
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    reg = client.post("/auth/register", json={
        "name": "AI Order Patient",
        "email": f"ai_order_{uuid.uuid4().hex[:8]}@example.com",
        "password": "AiOrderPass#2026",
        "role": "patient",
    })
    assert reg.status_code == 201
    csrf = reg.json()["csrf_token"]

    boundary = "----MedChainOrderBoundary123"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="report.pdf"\r\n'
        f"Content-Type: application/pdf\r\n\r\n"
        f"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\r\n"
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="record_id"\r\n\r\n'
        f"{uuid.uuid4()}\r\n"
        f"--{boundary}--\r\n"
    ).encode("utf-8")

    res = client.post(
        "/ai/summarize",
        content=body,
        headers={
            "X-CSRF-Token": csrf,
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
    )
    assert res.status_code == 400
    assert "record_id" in res.json()["detail"].lower()

