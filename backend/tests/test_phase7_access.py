import os
import uuid
import json
import base64
import hashlib
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.main import app
from app.database import get_database
from app.services.blockchain_service import blockchain_service

def make_doctor_rsa_keypair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    spki_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    spki_b64 = base64.b64encode(spki_der).decode("utf-8")
    fingerprint = hashlib.sha256(spki_der).hexdigest()
    return priv, pub, spki_b64, fingerprint

def create_patient_session(name: str = "Access Patient", email_prefix: str = "acc_pat"):
    c = TestClient(app)
    unique_email = f"{email_prefix}_{uuid.uuid4().hex[:8]}@hospital.org"
    password = "SecurePatientPass123!"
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
        "name": name,
        "csrf_token": csrf_token,
        "headers": {"X-CSRF-Token": csrf_token}
    }

def create_doctor_session(name: str = "Dr. Access Specialist", email_prefix: str = "dr_acc"):
    c = TestClient(app)
    unique_email = f"{email_prefix}_{uuid.uuid4().hex[:8]}@hospital.org"
    password = "SecureDoctorPass123!"
    reg_res = c.post("/auth/register", json={
        "name": name,
        "email": unique_email,
        "password": password,
        "role": "doctor",
        "specialization": "Cardiology",
        "hospital_affiliation": "St. Jude Hospital"
    })
    assert reg_res.status_code == 201
    csrf_token = reg_res.json().get("csrf_token") or reg_res.cookies.get("csrf_token")
    user_id = reg_res.json().get("id") or reg_res.json().get("user_id")

    priv, pub, spki_b64, fingerprint = make_doctor_rsa_keypair()
    return {
        "client": c,
        "email": unique_email,
        "user_id": user_id,
        "name": name,
        "csrf_token": csrf_token,
        "headers": {"X-CSRF-Token": csrf_token},
        "priv_key": priv,
        "pub_key": pub,
        "spki_b64": spki_b64,
        "fingerprint": fingerprint
    }

def make_valid_encrypted_payload(record_id: str, plaintext: bytes = b"%PDF-1.4 Confidential Clinical Test Report %%EOF"):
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
        "filename": "Clinical_Record_Report.pdf",
        "file_type": "application/pdf",
        "file_size": len(plaintext),
        "package": pkg,
        "package_hash": pkg_hash
    }, key, plaintext

def wrap_aes_key_for_doctor(raw_aes_key: bytes, rsa_pub_key) -> str:
    wrapped_bytes = rsa_pub_key.encrypt(
        raw_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(wrapped_bytes).decode("utf-8")

def test_p7_t01_doctor_registers_key():
    doctor = create_doctor_session()
    reg_key_res = doctor["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor["spki_b64"]},
        headers=doctor["headers"]
    )
    assert reg_key_res.status_code == 200
    res_data = reg_key_res.json()
    assert res_data["public_key_fingerprint"] == doctor["fingerprint"]
    assert "registered_at" in res_data

    db = get_database()
    doc_in_db = db.users.find_one({"_id": doctor["user_id"]})
    assert doc_in_db is not None
    assert doc_in_db["public_key"] == doctor["spki_b64"]
    assert doc_in_db["public_key_fingerprint"] == doctor["fingerprint"]
    assert "private_key" not in doc_in_db
    assert "priv_key" not in doc_in_db

    get_pub_res = doctor["client"].get(f"/users/{doctor['user_id']}/public-key")
    assert get_pub_res.status_code == 200
    pub_data = get_pub_res.json()
    assert pub_data["doctor_id"] == doctor["user_id"]
    assert pub_data["public_key"] == doctor["spki_b64"]
    assert pub_data["public_key_fingerprint"] == doctor["fingerprint"]

def test_p7_t02_patient_opens_share_card_and_doctor_requests_access():
    patient = create_patient_session()
    doctor = create_doctor_session()

    doctor["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor["spki_b64"]},
        headers=doctor["headers"]
    )

    rec_id = str(uuid.uuid4())
    payload, raw_key, plaintext = make_valid_encrypted_payload(rec_id)
    res_up = patient["client"].post(
        "/records/upload",
        json=payload,
        headers=patient["headers"]
    )
    assert res_up.status_code == 201

    req_res = doctor["client"].post(
        "/access/request",
        json={
            "record_id": rec_id,
            "reason": "Consultation on cardiac diagnostics"
        },
        headers=doctor["headers"]
    )
    assert req_res.status_code == 201
    req_data = req_res.json()
    assert req_data["record_id"] == rec_id
    assert req_data["doctor_id"] == doctor["user_id"]
    assert req_data["status"] == "pending"

    dup_res = doctor["client"].post(
        "/access/request",
        json={
            "record_id": rec_id,
            "reason": "Duplicate consultation request"
        },
        headers=doctor["headers"]
    )
    assert dup_res.status_code == 409

    pat_requests_res = patient["client"].get("/access/requests")
    assert pat_requests_res.status_code == 200
    incoming_list = pat_requests_res.json()
    assert any(
        r["record_id"] == rec_id and r["doctor_id"] == doctor["user_id"] and r["status"] == "pending"
        for r in incoming_list
    )

def test_p7_t03_patient_approves_access_with_wrapped_envelope():
    patient = create_patient_session()
    doctor = create_doctor_session()

    doctor["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor["spki_b64"]},
        headers=doctor["headers"]
    )

    rec_id = str(uuid.uuid4())
    payload, raw_key, plaintext = make_valid_encrypted_payload(rec_id)
    patient["client"].post(
        "/records/upload",
        json=payload,
        headers=patient["headers"]
    )

    wrapped_key_b64 = wrap_aes_key_for_doctor(raw_key, doctor["pub_key"])
    decoded_wrapped = base64.b64decode(wrapped_key_b64)
    assert len(decoded_wrapped) == 256

    exp_dt = datetime.now(timezone.utc) + timedelta(minutes=60)
    exp_iso = exp_dt.isoformat()

    approve_res = patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor["user_id"],
            "wrapped_key": wrapped_key_b64,
            "expires_at": exp_iso
        },
        headers=patient["headers"]
    )
    assert approve_res.status_code == 200
    app_data = approve_res.json()
    assert app_data["status"] == "approved"
    assert app_data["doctor_id"] == doctor["user_id"]
    assert app_data["recipient_key_fingerprint"] == doctor["fingerprint"]
    assert app_data["expires_at"] == exp_iso

    db = get_database()
    rec_in_db = db.records.find_one({"_id": rec_id})
    assert len(rec_in_db["key_envelopes"]) == 1
    stored_env = rec_in_db["key_envelopes"][0]
    assert stored_env["recipient_user_id"] == doctor["user_id"]
    assert stored_env["recipient_key_fingerprint"] == doctor["fingerprint"]
    assert stored_env["wrapped_key"] == wrapped_key_b64
    assert len(base64.b64decode(stored_env["wrapped_key"])) == 256
    assert stored_env["expires_at"] == exp_iso
    assert stored_env["status"] == "active"

def test_p7_t04_doctor_fetches_package_unwraps_and_decrypts():
    patient = create_patient_session()
    doctor = create_doctor_session()

    doctor["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor["spki_b64"]},
        headers=doctor["headers"]
    )

    rec_id = str(uuid.uuid4())
    expected_secret_text = b"%PDF-1.4 Clinical Diagnostic Results: Cardiac rhythm normal. %%EOF"
    payload, raw_key, _ = make_valid_encrypted_payload(rec_id, plaintext=expected_secret_text)
    patient["client"].post(
        "/records/upload",
        json=payload,
        headers=patient["headers"]
    )

    wrapped_key_b64 = wrap_aes_key_for_doctor(raw_key, doctor["pub_key"])
    exp_iso = (datetime.now(timezone.utc) + timedelta(minutes=60)).isoformat()

    patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor["user_id"],
            "wrapped_key": wrapped_key_b64,
            "expires_at": exp_iso
        },
        headers=patient["headers"]
    )

    doc_pkg_res = doctor["client"].get(f"/records/{rec_id}/package")
    assert doc_pkg_res.status_code == 200
    pkg_data = doc_pkg_res.json()

    assert pkg_data["record_id"] == rec_id
    assert "package" in pkg_data
    assert "envelope" in pkg_data
    env = pkg_data["envelope"]
    assert env["recipient_user_id"] == doctor["user_id"]
    assert env["wrapped_key"] == wrapped_key_b64

    retrieved_wrapped_bytes = base64.b64decode(env["wrapped_key"])
    unwrapped_raw_key = doctor["priv_key"].decrypt(
        retrieved_wrapped_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    assert unwrapped_raw_key == raw_key

    pkg = pkg_data["package"]
    iv_bytes = base64.b64decode(pkg["iv"])
    ciphertext_bytes = base64.b64decode(pkg["ciphertext"])
    aad_bytes = rec_id.encode("utf-8")

    aesgcm = AESGCM(unwrapped_raw_key)
    decrypted_bytes = aesgcm.decrypt(iv_bytes, ciphertext_bytes, aad_bytes)
    assert decrypted_bytes == expected_secret_text

def test_p7_t05_patient_revokes_and_doctor_access_is_forbidden():
    patient = create_patient_session()
    doctor = create_doctor_session()

    doctor["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor["spki_b64"]},
        headers=doctor["headers"]
    )

    rec_id = str(uuid.uuid4())
    payload, raw_key, _ = make_valid_encrypted_payload(rec_id)
    patient["client"].post(
        "/records/upload",
        json=payload,
        headers=patient["headers"]
    )

    wrapped_key_b64 = wrap_aes_key_for_doctor(raw_key, doctor["pub_key"])
    exp_iso = (datetime.now(timezone.utc) + timedelta(minutes=60)).isoformat()

    patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor["user_id"],
            "wrapped_key": wrapped_key_b64,
            "expires_at": exp_iso
        },
        headers=patient["headers"]
    )

    pre_check = doctor["client"].get(f"/records/{rec_id}/package")
    assert pre_check.status_code == 200

    rev_res = patient["client"].post(
        "/access/revoke",
        json={
            "record_id": rec_id,
            "doctor_id": doctor["user_id"]
        },
        headers=patient["headers"]
    )
    assert rev_res.status_code == 200
    assert rev_res.json()["status"] == "revoked"

    post_check = doctor["client"].get(f"/records/{rec_id}/package")
    assert post_check.status_code == 403
    assert "revoked" in post_check.json()["detail"].lower()

    audit_res = patient["client"].get(f"/records/{rec_id}/audit")
    assert audit_res.status_code == 200
    audit_data = audit_res.json()
    if blockchain_service.is_connected():
        event_types = [e["event_type"] for e in audit_data.get("events", [])]
        assert "AccessRevoked" in event_types

def test_p7_t06_expired_access_grant_returns_403_server_time():
    patient = create_patient_session()
    doctor = create_doctor_session()

    doctor["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor["spki_b64"]},
        headers=doctor["headers"]
    )

    rec_id = str(uuid.uuid4())
    payload, raw_key, _ = make_valid_encrypted_payload(rec_id)
    patient["client"].post(
        "/records/upload",
        json=payload,
        headers=patient["headers"]
    )

    wrapped_key_b64 = wrap_aes_key_for_doctor(raw_key, doctor["pub_key"])
    short_exp_iso = (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat()

    patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor["user_id"],
            "wrapped_key": wrapped_key_b64,
            "expires_at": short_exp_iso
        },
        headers=patient["headers"]
    )

    db = get_database()
    past_exp_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    db.records.update_one(
        {"_id": rec_id, "key_envelopes.recipient_user_id": doctor["user_id"]},
        {"$set": {"key_envelopes.$.expires_at": past_exp_iso}}
    )

    exp_check = doctor["client"].get(f"/records/{rec_id}/package")
    assert exp_check.status_code == 403
    assert "expired" in exp_check.json()["detail"].lower()

def test_p7_t07_second_doctor_and_mismatched_private_key_rejections():
    patient = create_patient_session()
    doctor_a = create_doctor_session(name="Dr. Alpha", email_prefix="dr_alpha")
    doctor_b = create_doctor_session(name="Dr. Beta", email_prefix="dr_beta")

    doctor_a["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor_a["spki_b64"]},
        headers=doctor_a["headers"]
    )
    doctor_b["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor_b["spki_b64"]},
        headers=doctor_b["headers"]
    )

    rec_id = str(uuid.uuid4())
    payload, raw_key, _ = make_valid_encrypted_payload(rec_id)
    patient["client"].post(
        "/records/upload",
        json=payload,
        headers=patient["headers"]
    )

    wrapped_key_b64 = wrap_aes_key_for_doctor(raw_key, doctor_a["pub_key"])
    exp_iso = (datetime.now(timezone.utc) + timedelta(minutes=60)).isoformat()

    patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor_a["user_id"],
            "wrapped_key": wrapped_key_b64,
            "expires_at": exp_iso
        },
        headers=patient["headers"]
    )

    doc_b_fetch = doctor_b["client"].get(f"/records/{rec_id}/package")
    assert doc_b_fetch.status_code == 403

    doc_a_fetch = doctor_a["client"].get(f"/records/{rec_id}/package")
    assert doc_a_fetch.status_code == 200
    doc_a_envelope = doc_a_fetch.json()["envelope"]

    different_priv, _, _, _ = make_doctor_rsa_keypair()
    with pytest.raises(ValueError):
        different_priv.decrypt(
            base64.b64decode(doc_a_envelope["wrapped_key"]),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

def test_p7_t08_approval_expiry_bounds_validation():
    patient = create_patient_session()
    doctor = create_doctor_session()

    doctor["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor["spki_b64"]},
        headers=doctor["headers"]
    )

    rec_id = str(uuid.uuid4())
    payload, raw_key, _ = make_valid_encrypted_payload(rec_id)
    patient["client"].post(
        "/records/upload",
        json=payload,
        headers=patient["headers"]
    )

    wrapped_key_b64 = wrap_aes_key_for_doctor(raw_key, doctor["pub_key"])

    past_iso = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    res_past = patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor["user_id"],
            "wrapped_key": wrapped_key_b64,
            "expires_at": past_iso
        },
        headers=patient["headers"]
    )
    assert res_past.status_code == 400
    assert "future" in res_past.json()["detail"].lower()

    far_future_iso = (datetime.now(timezone.utc) + timedelta(minutes=61)).isoformat()
    res_far = patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor["user_id"],
            "wrapped_key": wrapped_key_b64,
            "expires_at": far_future_iso
        },
        headers=patient["headers"]
    )
    assert res_far.status_code == 400
    assert "60 minutes" in res_far.json()["detail"].lower()

def test_p7_t09_doctor_package_response_envelope_isolation():
    patient = create_patient_session()
    doctor_a = create_doctor_session(name="Dr. First", email_prefix="dr_first")
    doctor_b = create_doctor_session(name="Dr. Second", email_prefix="dr_second")

    doctor_a["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor_a["spki_b64"]},
        headers=doctor_a["headers"]
    )
    doctor_b["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor_b["spki_b64"]},
        headers=doctor_b["headers"]
    )

    rec_id = str(uuid.uuid4())
    payload, raw_key, _ = make_valid_encrypted_payload(rec_id)
    patient["client"].post(
        "/records/upload",
        json=payload,
        headers=patient["headers"]
    )

    wrapped_a = wrap_aes_key_for_doctor(raw_key, doctor_a["pub_key"])
    wrapped_b = wrap_aes_key_for_doctor(raw_key, doctor_b["pub_key"])
    exp_iso = (datetime.now(timezone.utc) + timedelta(minutes=60)).isoformat()

    patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor_a["user_id"],
            "wrapped_key": wrapped_a,
            "expires_at": exp_iso
        },
        headers=patient["headers"]
    )
    patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor_b["user_id"],
            "wrapped_key": wrapped_b,
            "expires_at": exp_iso
        },
        headers=patient["headers"]
    )

    res_a = doctor_a["client"].get(f"/records/{rec_id}/package")
    assert res_a.status_code == 200
    data_a = res_a.json()
    assert "envelope" in data_a
    assert data_a["envelope"]["recipient_user_id"] == doctor_a["user_id"]
    assert data_a["envelope"]["wrapped_key"] == wrapped_a
    raw_str_a = json.dumps(data_a)
    assert doctor_b["user_id"] not in raw_str_a
    assert wrapped_b not in raw_str_a

    res_b = doctor_b["client"].get(f"/records/{rec_id}/package")
    assert res_b.status_code == 200
    data_b = res_b.json()
    assert "envelope" in data_b
    assert data_b["envelope"]["recipient_user_id"] == doctor_b["user_id"]
    assert data_b["envelope"]["wrapped_key"] == wrapped_b
    raw_str_b = json.dumps(data_b)
    assert doctor_a["user_id"] not in raw_str_b
    assert wrapped_a not in raw_str_b


def test_p7_strict_base64_and_oracle_403_and_duplicate_guard():
    import base64
    import uuid
    from fastapi.testclient import TestClient
    from app.main import app
    from app.database import get_database

    patient = TestClient(app)
    p_reg = patient.post("/auth/register", json={
        "name": "Phase7 Concurrency Patient",
        "email": f"p7c_pat_{uuid.uuid4().hex[:8]}@example.com",
        "password": "P7PatPass#2026",
        "role": "patient",
    })
    assert p_reg.status_code == 201
    p_headers = {"X-CSRF-Token": patient.cookies.get("csrf_token")}

    doctor = TestClient(app)
    d_reg = doctor.post("/auth/register", json={
        "name": "Phase7 Concurrency Doctor",
        "email": f"p7c_doc_{uuid.uuid4().hex[:8]}@example.com",
        "password": "P7DocPass#2026",
        "role": "doctor",
    })
    assert d_reg.status_code == 201
    d_id = d_reg.json()["id"]
    d_headers = {"X-CSRF-Token": doctor.cookies.get("csrf_token")}

    from datetime import datetime, timedelta, timezone
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from app.services.crypto_service import compute_canonical_package_hash

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki_b64 = base64.b64encode(
        priv.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode("ascii")
    pk_res = doctor.post("/users/me/public-key", json={"public_key": spki_b64}, headers=d_headers)
    assert pk_res.status_code == 200

    rec_id = str(uuid.uuid4())
    pkg = {
        "version": 1,
        "record_id": rec_id,
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(b"123456789012").decode("ascii"),
        "ciphertext": base64.b64encode(b"secret-payload-content-bytes").decode("ascii"),
    }
    up = patient.post("/records/upload", json={
        "record_id": rec_id,
        "filename": "cas_guard_record.pdf",
        "file_type": "application/pdf",
        "file_size": 12,
        "package": pkg,
        "package_hash": compute_canonical_package_hash(pkg),
    }, headers=p_headers)
    assert up.status_code == 201

    assert patient.get(f"/records/{uuid.uuid4()}/package").status_code == 403

    req1 = doctor.post("/access/request", json={"record_id": rec_id}, headers=d_headers)
    assert req1.status_code in (200, 201)

    req2 = doctor.post("/access/request", json={"record_id": rec_id}, headers=d_headers)
    assert req2.status_code == 409

    exp_iso = (datetime.now(timezone.utc) + timedelta(minutes=60)).isoformat()

    bad_b64 = patient.post("/access/approve", json={
        "record_id": rec_id,
        "doctor_id": d_id,
        "wrapped_key": "not!valid!base64!",
        "expires_at": exp_iso,
    }, headers=p_headers)
    assert bad_b64.status_code == 400

    good_approve = patient.post("/access/approve", json={
        "record_id": rec_id,
        "doctor_id": d_id,
        "wrapped_key": base64.b64encode(b"w" * 256).decode("ascii"),
        "expires_at": exp_iso,
    }, headers=p_headers)
    assert good_approve.status_code == 200


def test_p7_dsa_rejected_fingerprint_toctou_and_rotation_revokes():
    """Rejects non-RSA public keys, detects fingerprint mismatch, and revokes stale envelopes on rotation."""
    import hashlib
    import os
    import uuid
    from datetime import datetime, timedelta, timezone
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dsa, rsa
    from fastapi.testclient import TestClient
    from app.main import app
    from app.services.crypto_service import compute_canonical_package_hash

    patient = TestClient(app)
    p_reg = patient.post("/auth/register", json={
        "name": "Rotation Patient",
        "email": f"rot_pat_{uuid.uuid4().hex[:8]}@example.com",
        "password": "RotPatPass#2026",
        "role": "patient",
    })
    assert p_reg.status_code == 201
    p_csrf = p_reg.json()["csrf_token"]
    p_headers = {"X-CSRF-Token": p_csrf}

    doctor = TestClient(app)
    d_reg = doctor.post("/auth/register", json={
        "name": "Rotation Doctor",
        "email": f"rot_doc_{uuid.uuid4().hex[:8]}@example.com",
        "password": "RotDocPass#2026",
        "role": "doctor",
    })
    assert d_reg.status_code == 201
    d_id = d_reg.json().get("id") or doctor.get("/auth/me").json()["id"]
    d_csrf = d_reg.json()["csrf_token"]
    d_headers = {"X-CSRF-Token": d_csrf}

    dsa_key = dsa.generate_private_key(key_size=2048)
    dsa_spki_b64 = base64.b64encode(
        dsa_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode("ascii")
    bad_key_res = doctor.post("/users/me/public-key", json={"public_key": dsa_spki_b64}, headers=d_headers)
    assert bad_key_res.status_code == 400

    rsa_a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki_a_der = rsa_a.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp_a = hashlib.sha256(spki_a_der).hexdigest()
    good_a_res = doctor.post(
        "/users/me/public-key",
        json={"public_key": base64.b64encode(spki_a_der).decode("ascii")},
        headers=d_headers,
    )
    assert good_a_res.status_code == 200

    rec_id = str(uuid.uuid4())
    pkg = {
        "version": 1,
        "record_id": rec_id,
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(os.urandom(12)).decode("ascii"),
        "ciphertext": base64.b64encode(os.urandom(1040)).decode("ascii"),
    }
    up_res = patient.post("/records/upload", json={
        "record_id": rec_id,
        "filename": "cardiac_panel.pdf",
        "file_type": "application/pdf",
        "file_size": 1024,
        "package": pkg,
        "package_hash": compute_canonical_package_hash(pkg),
    }, headers=p_headers)
    assert up_res.status_code == 201

    req_res = doctor.post("/access/request", json={"record_id": rec_id, "reason": "Consultation"}, headers=d_headers)
    assert req_res.status_code == 201

    exp_iso = (datetime.now(timezone.utc) + timedelta(minutes=60)).isoformat()
    toctou_res = patient.post("/access/approve", json={
        "record_id": rec_id,
        "doctor_id": d_id,
        "wrapped_key": base64.b64encode(b"w" * 256).decode("ascii"),
        "expires_at": exp_iso,
        "expected_fingerprint": "0" * 64,
    }, headers=p_headers)
    assert toctou_res.status_code == 409

    ok_res = patient.post("/access/approve", json={
        "record_id": rec_id,
        "doctor_id": d_id,
        "wrapped_key": base64.b64encode(b"w" * 256).decode("ascii"),
        "expires_at": exp_iso,
        "expected_fingerprint": fp_a,
    }, headers=p_headers)
    assert ok_res.status_code == 200
    assert doctor.get(f"/records/{rec_id}/package").status_code == 200

    rsa_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki_b_der = rsa_b.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    rot_res = doctor.post(
        "/users/me/public-key",
        json={"public_key": base64.b64encode(spki_b_der).decode("ascii")},
        headers=d_headers,
    )
    assert rot_res.status_code == 200
    assert rot_res.json().get("revoked_stale_envelopes", 0) >= 1
    assert doctor.get(f"/records/{rec_id}/package").status_code == 403

    db = get_database()
    stored = db["records"].find_one({"_id": rec_id})
    assert stored is not None
    assert stored.get("grant_version", 0) >= 1



def test_p7_t10_patient_access_activity_and_60min_auto_disable():
    patient = create_patient_session(name="Activity Audit Patient", email_prefix="act_pat")
    other_patient = create_patient_session(name="Other Patient", email_prefix="other_pat")
    doctor = create_doctor_session(name="Dr. Elena Activity", email_prefix="dr_act")

    doctor["client"].post(
        "/users/me/public-key",
        json={"public_key": doctor["spki_b64"]},
        headers=doctor["headers"]
    )

    rec_id = str(uuid.uuid4())
    payload, raw_key, _ = make_valid_encrypted_payload(rec_id)
    up_res = patient["client"].post("/records/upload", json=payload, headers=patient["headers"])
    assert up_res.status_code == 201
    cid = up_res.json()["ipfs_cid"]

    req_res = doctor["client"].post(
        "/access/request",
        json={"record_id": rec_id, "reason": "60m audit check"},
        headers=doctor["headers"]
    )
    assert req_res.status_code == 201

    wrapped_key_b64 = wrap_aes_key_for_doctor(raw_key, doctor["pub_key"])
    too_long_iso = (datetime.now(timezone.utc) + timedelta(minutes=61)).isoformat()
    over_res = patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor["user_id"],
            "wrapped_key": wrapped_key_b64,
            "expires_at": too_long_iso
        },
        headers=patient["headers"]
    )
    assert over_res.status_code == 400
    assert "60 minutes" in over_res.json()["detail"].lower()

    valid_exp_iso = (datetime.now(timezone.utc) + timedelta(minutes=59)).isoformat()
    app_res = patient["client"].post(
        "/access/approve",
        json={
            "record_id": rec_id,
            "doctor_id": doctor["user_id"],
            "wrapped_key": wrapped_key_b64,
            "expires_at": valid_exp_iso
        },
        headers=patient["headers"]
    )
    assert app_res.status_code == 200

    pre_act = patient["client"].get("/access/activity")
    assert pre_act.status_code == 200
    pre_body = pre_act.json()
    assert len(pre_body["grants"]) == 1
    assert pre_body["grants"][0]["doctor_name"] == doctor["name"]
    assert pre_body["grants"][0]["doctor_email"] == doctor["email"]
    assert pre_body["grants"][0]["status"] == "active"
    assert pre_body["grants"][0]["access_count"] == 0
    assert pre_body["access_logs"] == []

    doc_list = doctor["client"].get("/records")
    assert doc_list.status_code == 200
    assert len(doc_list.json()) == 1
    assert doc_list.json()[0]["access_type"] == "standard"
    assert doc_list.json()[0]["grant_expires_at"] is not None

    assert doctor["client"].get(f"/records/{rec_id}/package").status_code == 200
    assert doctor["client"].get(f"/records/ipfs/{cid}").status_code == 200

    post_act = patient["client"].get("/access/activity")
    assert post_act.status_code == 200
    post_body = post_act.json()
    assert post_body["grants"][0]["access_count"] == 2
    assert post_body["grants"][0]["last_accessed_at"] is not None
    ops = [item["operation"] for item in post_body["access_logs"]]
    assert "package_fetch" in ops
    assert "ipfs_fetch" in ops
    for log_item in post_body["access_logs"]:
        assert log_item["record_id"] == rec_id
        assert log_item["record_filename"] == "Clinical_Record_Report.pdf"
        assert log_item["doctor_name"] == doctor["name"]
        assert log_item["doctor_email"] == doctor["email"]
        assert log_item["access_type"] == "standard"
        assert log_item["grant_status"] == "active"

    pat_records = patient["client"].get("/records")
    assert pat_records.status_code == 200
    rec_item = pat_records.json()[0]
    assert rec_item["key_envelopes"][0]["recipient_name"] == doctor["name"]
    assert rec_item["key_envelopes"][0]["access_count"] == 2
    assert rec_item["key_envelopes"][0]["effective_status"] == "active"

    assert doctor["client"].get("/access/activity").status_code == 403
    other_act = other_patient["client"].get("/access/activity")
    assert other_act.status_code == 200
    assert other_act.json()["grants"] == []
    assert other_act.json()["access_logs"] == []

    db = get_database()
    expired_iso = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    db.records.update_one(
        {"_id": rec_id, "key_envelopes.recipient_user_id": doctor["user_id"]},
        {"$set": {"key_envelopes.$.expires_at": expired_iso}}
    )

    assert doctor["client"].get("/records").json() == []
    assert doctor["client"].get(f"/records/{rec_id}/package").status_code == 403
    exp_act = patient["client"].get("/access/activity").json()
    assert exp_act["grants"][0]["status"] == "expired"
    assert all(l["grant_status"] == "expired" for l in exp_act["access_logs"])


def test_p7_t11_emergency_grant_visible_in_patient_activity_and_revocable():
    import time
    patient = create_patient_session(name="ER Activity Patient", email_prefix="er_pat")
    doctor = create_doctor_session(name="Dr. Emergency Visibility", email_prefix="dr_er")

    rec_id = str(uuid.uuid4())
    payload, raw_key, _ = make_valid_encrypted_payload(rec_id)
    payload["emergency_envelope"] = {
        "recipient_user_id": "emergency_triage",
        "wrapped_key": base64.b64encode(b"e" * 256).decode("ascii"),
        "algorithm": "RSA-OAEP-SHA-256",
        "status": "active"
    }
    assert patient["client"].post("/records/upload", json=payload, headers=patient["headers"]).status_code == 201

    db = get_database()
    now_epoch = int(time.time())
    db.emergency_grants.insert_one({
        "_id": str(uuid.uuid4()),
        "record_id": rec_id,
        "doctor_id": doctor["user_id"],
        "nullifier": str(now_epoch),
        "scope": "single_record",
        "reason": "Acute ER triage",
        "created_at": now_epoch,
        "expires_at": now_epoch + 3600,
        "active": True
    })

    assert doctor["client"].get(f"/records/{rec_id}/package").status_code == 200

    act_res = patient["client"].get("/access/activity")
    assert act_res.status_code == 200
    act_data = act_res.json()
    assert len(act_data["grants"]) == 1
    em_grant = act_data["grants"][0]
    assert em_grant["access_type"] == "emergency"
    assert em_grant["doctor_name"] == doctor["name"]
    assert em_grant["status"] == "active"
    assert em_grant["access_count"] == 1
    assert len(act_data["access_logs"]) == 1
    assert act_data["access_logs"][0]["access_type"] == "emergency"

    rev_res = patient["client"].post(
        "/access/revoke",
        json={"record_id": rec_id, "doctor_id": doctor["user_id"], "access_type": "emergency"},
        headers=patient["headers"]
    )
    assert rev_res.status_code == 200
    assert doctor["client"].get(f"/records/{rec_id}/package").status_code == 403
    post_rev = patient["client"].get("/access/activity").json()
    assert post_rev["grants"][0]["status"] == "revoked"
