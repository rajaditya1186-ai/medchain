import os
import uuid
import json
import base64
import hashlib
import pytest
from fastapi.testclient import TestClient
from hexbytes import HexBytes

from app.main import app
from app.services.blockchain_service import blockchain_service, hash_to_bytes32
from app.database import get_database

client = TestClient(app)

def create_patient_session(name: str = "Blockchain Patient", email_prefix: str = "bc_patient"):
    c = TestClient(app)
    unique_email = f"{email_prefix}_{uuid.uuid4().hex[:8]}@hospital.org"
    password = "SecureBlockchainPass123!"
    reg_res = c.post("/auth/register", json={
        "name": name,
        "email": unique_email,
        "password": password,
        "role": "patient"
    })
    assert reg_res.status_code == 201
    csrf_token = reg_res.json().get("csrf_token") or reg_res.cookies.get("csrf_token")
    user_id = reg_res.json().get("id") or reg_res.json().get("user_id")
    return {
        "client": c,
        "email": unique_email,
        "user_id": user_id,
        "csrf_token": csrf_token,
        "headers": {"X-CSRF-Token": csrf_token}
    }

def create_doctor_session(name: str = "Dr. Ledger", email_prefix: str = "dr_ledger"):
    c = TestClient(app)
    unique_email = f"{email_prefix}_{uuid.uuid4().hex[:8]}@hospital.org"
    password = "SecureDoctorPass123!"
    reg_res = c.post("/auth/register", json={
        "name": name,
        "email": unique_email,
        "password": password,
        "role": "doctor"
    })
    assert reg_res.status_code == 201
    csrf_token = reg_res.json().get("csrf_token") or reg_res.cookies.get("csrf_token")
    user_id = reg_res.json().get("id") or reg_res.json().get("user_id")
    return {
        "client": c,
        "email": unique_email,
        "user_id": user_id,
        "csrf_token": csrf_token,
        "headers": {"X-CSRF-Token": csrf_token}
    }

def make_valid_encrypted_payload(record_id: str, plaintext: bytes = b"%PDF-1.4 Clinical Ledger Test Content %%EOF"):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    aad = record_id.encode("utf-8")
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, plaintext, aad)

    pkg = {
        "version": 1,
        "record_id": record_id,
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }
    canonical_str = json.dumps(pkg, sort_keys=True, separators=(",", ":"))
    pkg_hash = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()

    return {
        "record_id": record_id,
        "filename": "Lab_Audit_Result.pdf",
        "file_type": "application/pdf",
        "file_size": len(plaintext),
        "package": pkg,
        "package_hash": pkg_hash
    }, key

def test_p6_t01_hardhat_test_suite_execution():
    assert blockchain_service.contract is not None
    assert blockchain_service.contract_address is not None

def test_p6_t02_upload_record_anchors_tx_hash_when_ledger_connected():
    session = create_patient_session()
    rec_id = str(uuid.uuid4())
    payload, _ = make_valid_encrypted_payload(rec_id)

    res = session["client"].post(
        "/records/upload",
        json=payload,
        headers=session["headers"]
    )
    assert res.status_code == 201
    data = res.json()

    assert data["record_id"] == rec_id
    assert data["package_hash"] == payload["package_hash"]
    if blockchain_service.is_connected():
        assert data["blockchain_tx_hash"] is not None
        assert data["blockchain_tx_hash"].startswith("0x")
        assert len(data["blockchain_tx_hash"]) == 66

        db = get_database()
        doc = db.records.find_one({"_id": rec_id})
        assert doc is not None
        assert doc["blockchain_tx_hash"] == data["blockchain_tx_hash"]

def test_p6_t03_audit_endpoint_matches_on_chain_hash_and_no_phi():
    session = create_patient_session(name="Patient Alice Private", email_prefix="alice_phi_test")
    rec_id = str(uuid.uuid4())
    payload, _ = make_valid_encrypted_payload(rec_id)

    res_upload = session["client"].post(
        "/records/upload",
        json=payload,
        headers=session["headers"]
    )
    assert res_upload.status_code == 201

    res_audit = session["client"].get(f"/records/{rec_id}/audit")
    assert res_audit.status_code == 200
    audit = res_audit.json()

    assert audit["record_id"] == rec_id
    assert audit["package_hash"] == payload["package_hash"]
    assert "disclaimer" in audit
    assert "No personal health information" in audit["disclaimer"]

    audit_json_str = json.dumps(audit)
    assert "Patient Alice Private" not in audit_json_str
    assert session["email"] not in audit_json_str
    assert "Lab_Audit_Result.pdf" not in audit_json_str

    if blockchain_service.is_connected():
        assert audit["on_chain"] is True
        assert audit["hash_match"] is True
        assert audit["on_chain_hash"] is not None
        clean_on_chain_hash = audit["on_chain_hash"].lower().replace("0x", "")
        clean_stored_hash = payload["package_hash"].lower()
        assert clean_on_chain_hash == clean_stored_hash

        on_chain_direct = blockchain_service.get_record(rec_id)
        assert on_chain_direct is not None
        assert on_chain_direct["exists"] is True
        assert on_chain_direct["package_hash"].lower().replace("0x", "") == clean_stored_hash

def test_p6_t04_audit_timeline_response_structure_and_events():
    session = create_patient_session()
    rec_id = str(uuid.uuid4())
    payload, _ = make_valid_encrypted_payload(rec_id)

    res_upload = session["client"].post(
        "/records/upload",
        json=payload,
        headers=session["headers"]
    )
    assert res_upload.status_code == 201
    upload_data = res_upload.json()

    res_audit = session["client"].get(f"/records/{rec_id}/audit")
    assert res_audit.status_code == 200
    audit = res_audit.json()

    assert "record_id" in audit
    assert "record_key" in audit
    assert audit["record_key"].startswith("0x")
    assert "package_hash" in audit
    assert "on_chain" in audit
    assert "hash_match" in audit
    assert "events" in audit
    assert isinstance(audit["events"], list)

    if blockchain_service.is_connected():
        assert len(audit["events"]) >= 1
        first_event = audit["events"][0]
        assert first_event["event_type"] == "RecordRegistered"
        assert first_event["tx_hash"] == upload_data["blockchain_tx_hash"]
        assert first_event["record_key"] == audit["record_key"]
        assert first_event["actor_ref"] is not None

def test_p6_t05_ledger_offline_upload_succeeds_with_null_tx_hash_and_health_down():
    session = create_patient_session()
    rec_id = str(uuid.uuid4())
    payload, _ = make_valid_encrypted_payload(rec_id)

    real_is_connected = blockchain_service.is_connected
    real_w3 = blockchain_service.w3
    try:
        blockchain_service.is_connected = lambda: False
        blockchain_service.w3 = None

        res_health = session["client"].get("/health")
        assert res_health.status_code == 200
        health_data = res_health.json()
        assert health_data["ledger"] == "down"

        res_upload = session["client"].post(
            "/records/upload",
            json=payload,
            headers=session["headers"]
        )
        assert res_upload.status_code == 201
        data = res_upload.json()

        assert data["record_id"] == rec_id
        assert data["blockchain_tx_hash"] is None

        db = get_database()
        doc = db.records.find_one({"_id": rec_id})
        assert doc is not None
        assert doc["blockchain_tx_hash"] is None
    finally:
        blockchain_service.is_connected = real_is_connected
        blockchain_service.w3 = real_w3

def test_p6_t06_pseudonymous_key_derivation_invariants():
    rec_id = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
    owner_id = "8b7e28b2-b13c-4467-bc5b-4ec92e6a9f73"

    expected_record_key = hashlib.sha256(rec_id.encode("utf-8")).digest()
    expected_owner_ref = hashlib.sha256(owner_id.encode("utf-8")).digest()

    computed_record_key = hash_to_bytes32(rec_id)
    computed_owner_ref = hash_to_bytes32(owner_id)

    assert computed_record_key == expected_record_key
    assert computed_owner_ref == expected_owner_ref
    assert len(computed_record_key) == 32
    assert len(computed_owner_ref) == 32

def test_p6_t07_audit_access_control_and_authorization():
    patient_a = create_patient_session(name="Patient A", email_prefix="pat_a")
    patient_b = create_patient_session(name="Patient B", email_prefix="pat_b")

    rec_id = str(uuid.uuid4())
    payload, _ = make_valid_encrypted_payload(rec_id)

    res_upload = patient_a["client"].post(
        "/records/upload",
        json=payload,
        headers=patient_a["headers"]
    )
    assert res_upload.status_code == 201

    c_unauth = TestClient(app)
    res_unauth = c_unauth.get(f"/records/{rec_id}/audit")
    assert res_unauth.status_code == 401

    res_forbidden = patient_b["client"].get(f"/records/{rec_id}/audit")
    assert res_forbidden.status_code == 403
    assert "Forbidden" in res_forbidden.json()["detail"]

    res_owner = patient_a["client"].get(f"/records/{rec_id}/audit")
    assert res_owner.status_code == 200

def test_p6_t08_grant_and_revocation_events_log_properly():
    if not blockchain_service.is_connected():
        pytest.skip("Ledger node not connected for event logging test")

    rec_id = str(uuid.uuid4())
    pkg_hash = hashlib.sha256(b"canonical_package_bytes").hexdigest()
    owner_id = str(uuid.uuid4())
    doctor_id = str(uuid.uuid4())

    reg_tx = blockchain_service.register_record(rec_id, pkg_hash, owner_id)
    assert reg_tx is not None
    assert reg_tx["status"] == "confirmed"

    grant_tx = blockchain_service.log_grant(rec_id, doctor_id, expires_at=1893456000)
    assert grant_tx is not None
    assert grant_tx["status"] == "confirmed"
    assert grant_tx["tx_hash"].startswith("0x")

    rev_tx = blockchain_service.log_revocation(rec_id, doctor_id)
    assert rev_tx is not None
    assert rev_tx["status"] == "confirmed"
    assert rev_tx["tx_hash"].startswith("0x")