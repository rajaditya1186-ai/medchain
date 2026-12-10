import base64
import json
import os
import subprocess
import time
import uuid
from typing import Dict, Any, Tuple
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_database
from app.config import settings

def run_proof_generator(record_id: str, doctor_id: str, cred_idx: int = 0, out_path: str = None) -> Dict[str, Any]:
    import tempfile
    if not out_path:
        out_path = os.path.join(tempfile.gettempdir(), f"temp_proof_{uuid.uuid4().hex[:8]}.json")
    cmd = ["node", "zkp/scripts/prove.js", record_id, doctor_id, str(cred_idx), out_path]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if res.returncode != 0:
        raise RuntimeError(f"Proof generation failed: {res.stderr or res.stdout}")
    with open(out_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if os.path.exists(out_path):
        try:
            os.remove(out_path)
        except OSError:
            pass
    return data

def create_client_and_user(role: str, email: str = None) -> Tuple[TestClient, str, str]:
    c = TestClient(app)
    if not email:
        email = f"{role}_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBatteryStaple123!"
    payload = {
        "email": email,
        "password": password,
        "name": f"Test {role.capitalize()}",
        "role": role
    }
    if role == "doctor":
        payload["medical_license_number"] = f"LIC-{uuid.uuid4().hex[:6].upper()}"
        payload["specialty"] = "Emergency Medicine"

    res = c.post("/auth/register", json=payload)
    assert res.status_code == 201, res.text
    data = res.json()
    csrf_token = data["csrf_token"]
    user_id = data["id"]
    return c, csrf_token, user_id

def create_encrypted_record_with_eta(client: TestClient, csrf_token: str, record_id: str, plain_bytes: bytes) -> Tuple[str, bytes]:
    aes_key = os.urandom(32)
    iv = os.urandom(12)
    aad = record_id.encode("utf-8")
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(iv, plain_bytes, aad)

    package = {
        "version": 1,
        "record_id": record_id,
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii")
    }

    eta_res = client.get("/zkp/eta-public-key")
    assert eta_res.status_code == 200, eta_res.text
    eta_spki_b64 = eta_res.json()["eta_public_key"]
    eta_pub = serialization.load_der_public_key(base64.b64decode(eta_spki_b64))

    wrapped_aes = eta_pub.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    wrapped_b64 = base64.b64encode(wrapped_aes).decode("ascii")

    upload_payload = {
        "record_id": record_id,
        "filename": "clinical_emergency_record.pdf",
        "file_type": "application/pdf",
        "file_size": len(plain_bytes),
        "package": package,
        "emergency_envelope": {
            "recipient_user_id": "emergency_triage",
            "recipient_key_fingerprint": eta_res.json()["fingerprint"],
            "wrapped_key": wrapped_b64,
            "algorithm": "RSA-OAEP-SHA-256",
            "status": "active"
        }
    }

    res = client.post(
        "/records/upload",
        json=upload_payload,
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 201, res.text
    return record_id, aes_key

def test_p9_t01_valid_merkle_membership_proof_grants_access_and_decrypts():
    p_client, p_csrf, p_id = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")

    rec_id = str(uuid.uuid4())
    plain_content = b"%PDF-1.4 Emergency Trauma Resuscitation Protocol Patient 10492"
    _, original_aes_key = create_encrypted_record_with_eta(p_client, p_csrf, rec_id, plain_content)

    proof_data = run_proof_generator(rec_id, d_id, cred_idx=0)

    req_payload = {
        "record_id": rec_id,
        "proof": proof_data["proof"],
        "public_signals": proof_data["publicSignals"],
        "reason": "Trauma team emergency activation"
    }

    res = d_client.post(
        "/zkp/emergency-access",
        json=req_payload,
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["status"] == "granted"
    assert data["record_id"] == rec_id
    assert data["grant_minutes"] == 60
    assert "Emergency break-glass access granted" in data["disclaimer"]

    pkg_res = d_client.get(f"/records/{rec_id}/package")
    assert pkg_res.status_code == 200, pkg_res.text
    pkg_data = pkg_res.json()
    assert pkg_data["envelope"] is not None
    wrapped_key_b64 = pkg_data["envelope"]["wrapped_key"]

    with open("zkp/build/eta_private_key.pem", "rb") as f:
        priv_pem = f.read()
    eta_priv = serialization.load_pem_private_key(priv_pem, password=None)

    unwrapped_key = eta_priv.decrypt(
        base64.b64decode(wrapped_key_b64),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    assert unwrapped_key == original_aes_key

    iv = base64.b64decode(pkg_data["package"]["iv"])
    ciphertext = base64.b64decode(pkg_data["package"]["ciphertext"])
    aesgcm = AESGCM(unwrapped_key)
    decrypted = aesgcm.decrypt(iv, ciphertext, rec_id.encode("utf-8"))
    assert decrypted == plain_content

def test_p9_t02_inspect_audit_and_ledger_emergency_event():
    p_client, p_csrf, p_id = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")

    rec_id = str(uuid.uuid4())
    create_encrypted_record_with_eta(p_client, p_csrf, rec_id, b"%PDF-1.4 Audit Inspection Content")

    proof_data = run_proof_generator(rec_id, d_id, cred_idx=0)

    res_access = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": proof_data["proof"],
            "public_signals": proof_data["publicSignals"],
            "reason": "Audit verification break-glass"
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res_access.status_code == 200, res_access.text

    audit_res = p_client.get(f"/records/{rec_id}/audit")
    assert audit_res.status_code == 200, audit_res.text
    audit_data = audit_res.json()
    events = audit_data.get("events", [])

    emergency_events = [ev for ev in events if ev.get("event_type") == "EmergencyAccess"]
    assert len(emergency_events) >= 1
    event = emergency_events[0]
    assert "details" in event
    assert "nullifier_hash" in event["details"]
    assert "expires_at" in event["details"]

    raw_event_str = json.dumps(event)
    assert "secret" not in raw_event_str
    assert "salt" not in raw_event_str
    assert "leaf_index" not in raw_event_str

    db = get_database()
    db_audit = db.audit_logs.find_one({"action": "emergency_access_granted", "record_id": rec_id})
    assert db_audit is not None
    assert db_audit["nullifier"] == proof_data["publicSignals"][0]
    raw_db_str = json.dumps(db_audit, default=str)
    assert "secret" not in raw_db_str
    assert "salt" not in raw_db_str
    assert "leaf_index" not in raw_db_str

def test_p9_t03_tamper_with_merkle_root_or_public_signals_returns_403():
    p_client, p_csrf, p_id = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")

    rec_id = str(uuid.uuid4())
    create_encrypted_record_with_eta(p_client, p_csrf, rec_id, b"%PDF-1.4 Tamper Signal Content")

    proof_data = run_proof_generator(rec_id, d_id, cred_idx=0)

    tampered_signals_root = list(proof_data["publicSignals"])
    tampered_signals_root[1] = "9999999999999999999999999999999999999999"

    res = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": proof_data["proof"],
            "public_signals": tampered_signals_root
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res.status_code == 403

    tampered_signals_nullifier = list(proof_data["publicSignals"])
    tampered_signals_nullifier[0] = "8888888888888888888888888888888888888888"
    res2 = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": proof_data["proof"],
            "public_signals": tampered_signals_nullifier
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res2.status_code == 403

def test_p9_t04_point_at_infinity_or_off_curve_rejected_403():
    p_client, p_csrf, p_id = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")

    rec_id = str(uuid.uuid4())
    create_encrypted_record_with_eta(p_client, p_csrf, rec_id, b"%PDF-1.4 Curve Check Content")

    proof_data = run_proof_generator(rec_id, d_id, cred_idx=0)

    tampered_proof_inf = dict(proof_data["proof"])
    tampered_proof_inf["pi_a"] = ["0", "0", "1"]
    res1 = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": tampered_proof_inf,
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res1.status_code == 403

    tampered_proof_off = dict(proof_data["proof"])
    tampered_proof_off["pi_a"] = ["1", "1", "1"]
    res2 = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": tampered_proof_off,
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res2.status_code == 403

    tampered_proof_b = dict(proof_data["proof"])
    tampered_proof_b["pi_b"] = [["0", "0"], ["0", "0"], ["1", "0"]]
    res3 = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": tampered_proof_b,
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res3.status_code == 403

def test_p9_t05_expired_proof_timestamp_and_expired_grant_returns_403():
    p_client, p_csrf, p_id = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")

    rec_id = str(uuid.uuid4())
    create_encrypted_record_with_eta(p_client, p_csrf, rec_id, b"%PDF-1.4 Freshness Test Content")

    proof_data = run_proof_generator(rec_id, d_id, cred_idx=0)

    expired_signals = list(proof_data["publicSignals"])
    expired_signals[4] = str(int(time.time()) - 350)

    res_expired = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": proof_data["proof"],
            "public_signals": expired_signals
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res_expired.status_code == 403

    fresh_res = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": proof_data["proof"],
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert fresh_res.status_code == 200

    db = get_database()
    db.emergency_grants.update_one(
        {"record_id": rec_id, "doctor_id": d_id},
        {"$set": {"expires_at": int(time.time()) - 10}}
    )

    pkg_res = d_client.get(f"/records/{rec_id}/package")
    assert pkg_res.status_code == 403

def test_p9_t06_nullifier_replay_protection_returns_403():
    p_client, p_csrf, p_id = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")

    rec_id = str(uuid.uuid4())
    create_encrypted_record_with_eta(p_client, p_csrf, rec_id, b"%PDF-1.4 Replay Check Content")

    proof_data = run_proof_generator(rec_id, d_id, cred_idx=0)

    res1 = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": proof_data["proof"],
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res1.status_code == 200

    res2 = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id,
            "proof": proof_data["proof"],
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res2.status_code == 403
    assert "Nullifier reused" in res2.text

def test_p9_t07_binding_mismatch_record_or_doctor_id_returns_403():
    p_client, p_csrf, p_id = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")
    _, _, other_doc_id = create_client_and_user("doctor")

    rec_id_a = str(uuid.uuid4())
    rec_id_b = str(uuid.uuid4())
    create_encrypted_record_with_eta(p_client, p_csrf, rec_id_a, b"%PDF-1.4 Binding Record A")
    create_encrypted_record_with_eta(p_client, p_csrf, rec_id_b, b"%PDF-1.4 Binding Record B")

    proof_data = run_proof_generator(rec_id_a, d_id, cred_idx=0)

    res_wrong_rec = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id_b,
            "proof": proof_data["proof"],
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res_wrong_rec.status_code == 403
    assert "Target binding mismatch" in res_wrong_rec.text

    proof_for_other_doc = run_proof_generator(rec_id_a, other_doc_id, cred_idx=0)
    res_wrong_doc = d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": rec_id_a,
            "proof": proof_for_other_doc["proof"],
            "public_signals": proof_for_other_doc["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res_wrong_doc.status_code == 403
    assert "Doctor ID binding mismatch" in res_wrong_doc.text

def test_p9_t08_unregistered_leaf_proof_rejected_403():
    p_client, p_csrf, p_id = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")

    rec_id = str(uuid.uuid4())
    create_encrypted_record_with_eta(p_client, p_csrf, rec_id, b"%PDF-1.4 Unregistered Leaf Content")

    fake_tree_root = "1234567890123456789012345678901234567890123456789012345678901234"
    cmd = [
        "node",
        "-e",
        f"""
        const {{ generateProof }} = require('./zkp/scripts/prove.js');
        generateProof({{
          recordId: '{rec_id}',
          doctorId: '{d_id}',
          credentialIndex: 0,
          customMerkleRoot: '{fake_tree_root}'
        }}).then(res => process.stdout.write(JSON.stringify(res)))
        .catch(err => {{ process.stderr.write(err.message); process.exit(1); }});
        """
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode == 0:
        data = json.loads(res.stdout)
        api_res = d_client.post(
            "/zkp/emergency-access",
            json={
                "record_id": rec_id,
                "proof": data["proof"],
                "public_signals": data["publicSignals"]
            },
            headers={"X-CSRF-Token": d_csrf}
        )
        assert api_res.status_code == 403
    else:
        assert "Assert Failed" in res.stderr or "Error" in res.stderr

def test_p9_t09_nonexistent_record_returns_403_not_404():
    _, d_csrf, d_id = create_client_and_user("doctor")
    d_client = TestClient(app)
    d_client.post("/auth/login", json={
        "email": f"doc_{uuid.uuid4().hex[:8]}@example.com",
        "password": "CorrectHorseBatteryStaple123!"
    })
    fresh_d_client, fresh_d_csrf, _ = create_client_and_user("doctor")

    nonexistent_record_id = str(uuid.uuid4())

    fake_proof = {
        "pi_a": ["1", "2", "1"],
        "pi_b": [["1", "2"], ["3", "4"], ["1", "0"]],
        "pi_c": ["1", "2", "1"],
        "protocol": "groth16"
    }
    fake_signals = ["111", "222", "333", "444", str(int(time.time())), "555", "666"]

    res = fresh_d_client.post(
        "/zkp/emergency-access",
        json={
            "record_id": nonexistent_record_id,
            "proof": fake_proof,
            "public_signals": fake_signals,
            "reason": "SEC-24 oracle test"
        },
        headers={"X-CSRF-Token": fresh_d_csrf}
    )
    assert res.status_code == 403, (
        f"SEC-24 violation: expected 403 for nonexistent record, got {res.status_code}. "
        "Returning 404 would reveal to an authenticated caller that the record ID does not exist."
    )


def test_p9_zkp_endpoints_require_auth_and_role():
    import uuid
    from fastapi.testclient import TestClient
    from app.main import app

    anon = TestClient(app)
    assert anon.get("/zkp/merkle-root").status_code == 401
    assert anon.get("/zkp/eta-public-key").status_code == 401

    patient = TestClient(app)
    p_reg = patient.post("/auth/register", json={
        "name": "ZKP Auth Patient",
        "email": f"zkp_pat_{uuid.uuid4().hex[:8]}@example.com",
        "password": "ZkpPatPass#2026",
        "role": "patient",
    })
    assert p_reg.status_code == 201
    assert patient.get("/zkp/merkle-root").status_code == 403
    assert patient.get("/zkp/eta-public-key").status_code == 200

    doctor = TestClient(app)
    d_reg = doctor.post("/auth/register", json={
        "name": "ZKP Auth Doctor",
        "email": f"zkp_doc_{uuid.uuid4().hex[:8]}@example.com",
        "password": "ZkpDocPass#2026",
        "role": "doctor",
    })
    assert d_reg.status_code == 201
    assert doctor.get("/zkp/merkle-root").status_code == 200
    assert doctor.get("/zkp/eta-public-key").status_code == 200

    assert anon.post("/zkp/emergency-access/patient", json={
        "patient_identifier": "missing@example.com",
        "proof": {},
        "public_signals": []
    }).status_code == 401

    p_csrf_cookie = patient.cookies.get("medchain_csrf", "")
    p_denied = patient.post(
        "/zkp/emergency-access/patient",
        json={
            "patient_identifier": "missing@example.com",
            "proof": {},
            "public_signals": []
        },
        headers={"X-CSRF-Token": p_csrf_cookie}
    )
    assert p_denied.status_code == 403


def test_p9_t10_full_patient_emergency_unlocks_all_records_and_triage():
    import base64
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    p_client, p_csrf, p_id = create_client_and_user("patient")
    other_client, other_csrf, _ = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")

    db = get_database()
    db.users.update_one(
        {"_id": p_id},
        {
            "$set": {
                "blood_group": "O-",
                "known_allergies": "Penicillin",
                "emergency_contact_name": "Alex Triage",
                "emergency_contact_phone": "+1-555-0199"
            }
        }
    )

    p_email = p_client.get("/auth/me").json()["email"]
    rec_1 = str(uuid.uuid4())
    rec_2 = str(uuid.uuid4())
    rec_other = str(uuid.uuid4())
    payload_1 = b"%PDF-1.4 Patient Record One Emergency Full Access"
    payload_2 = b"%PDF-1.4 Patient Record Two Emergency Full Access"
    create_encrypted_record_with_eta(p_client, p_csrf, rec_1, payload_1)
    create_encrypted_record_with_eta(p_client, p_csrf, rec_2, payload_2)
    create_encrypted_record_with_eta(other_client, other_csrf, rec_other, b"%PDF-1.4 Other Patient Secret")

    proof_data = run_proof_generator(f"patient-full:{p_email.lower()}", d_id, cred_idx=0)
    res = d_client.post(
        "/zkp/emergency-access/patient",
        json={
            "patient_identifier": p_email,
            "proof": proof_data["proof"],
            "public_signals": proof_data["publicSignals"],
            "reason": "Acute Trauma Resuscitation"
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res.status_code == 200, f"Full patient emergency access failed: {res.text}"
    body = res.json()
    assert body["status"] == "granted"
    assert body["patient_id"] == p_id
    assert body["blood_group"] == "O-"
    assert body["known_allergies"] == "Penicillin"
    assert body["emergency_contact_name"] == "Alex Triage"
    assert body["emergency_contact_phone"] == "+1-555-0199"
    assert body["records_granted"] == 2
    assert set(body["record_ids"]) == {rec_1, rec_2}

    listed = d_client.get("/records").json()
    listed_by_id = {item["record_id"]: item for item in listed}
    assert rec_1 in listed_by_id and rec_2 in listed_by_id
    assert rec_other not in listed_by_id
    assert listed_by_id[rec_1]["access_type"] == "emergency"
    assert listed_by_id[rec_2]["access_type"] == "emergency"
    assert listed_by_id[rec_1]["grant_expires_at"] is not None

    with open("zkp/build/eta_private_key.pem", "rb") as f:
        eta_priv = serialization.load_pem_private_key(f.read(), password=None)

    for rec_id, expected_plain in [(rec_1, payload_1), (rec_2, payload_2)]:
        pkg_res = d_client.get(f"/records/{rec_id}/package")
        assert pkg_res.status_code == 200
        pkg_data = pkg_res.json()
        wrapped_b64 = pkg_data["envelope"]["wrapped_key"]
        aes_key = eta_priv.decrypt(
            base64.b64decode(wrapped_b64),
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        aesgcm = AESGCM(aes_key)
        decrypted = aesgcm.decrypt(
            base64.b64decode(pkg_data["package"]["iv"]),
            base64.b64decode(pkg_data["package"]["ciphertext"]),
            rec_id.encode("utf-8")
        )
        assert decrypted == expected_plain

    proof_by_record = run_proof_generator(f"patient-full:{rec_1.lower()}", d_id, cred_idx=1)
    res_by_rec = d_client.post(
        "/zkp/emergency-access/patient",
        json={
            "patient_identifier": rec_1,
            "proof": proof_by_record["proof"],
            "public_signals": proof_by_record["publicSignals"],
            "reason": "Unconscious Patient Triage"
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res_by_rec.status_code == 200
    assert res_by_rec.json()["patient_id"] == p_id


def test_p9_t11_full_patient_emergency_nullifier_replay_returns_403():
    p_client, p_csrf, _ = create_client_and_user("patient")
    d_client, d_csrf, d_id = create_client_and_user("doctor")

    rec_id = str(uuid.uuid4())
    create_encrypted_record_with_eta(p_client, p_csrf, rec_id, b"%PDF-1.4 Patient Replay Content")
    p_email = p_client.get("/auth/me").json()["email"]

    proof_data = run_proof_generator(f"patient-full:{p_email.lower()}", d_id, cred_idx=0)
    res1 = d_client.post(
        "/zkp/emergency-access/patient",
        json={
            "patient_identifier": p_email,
            "proof": proof_data["proof"],
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res1.status_code == 200

    res2 = d_client.post(
        "/zkp/emergency-access/patient",
        json={
            "patient_identifier": p_email,
            "proof": proof_data["proof"],
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res2.status_code == 403
    assert "Nullifier reused" in res2.text


def test_p9_t12_nonexistent_patient_emergency_returns_403_not_404():
    d_client, d_csrf, d_id = create_client_and_user("doctor")
    missing_ident = f"missing_{uuid.uuid4().hex[:8]}@example.com"
    proof_data = run_proof_generator(f"patient-full:{missing_ident}", d_id, cred_idx=0)

    res = d_client.post(
        "/zkp/emergency-access/patient",
        json={
            "patient_identifier": missing_ident,
            "proof": proof_data["proof"],
            "public_signals": proof_data["publicSignals"]
        },
        headers={"X-CSRF-Token": d_csrf}
    )
    assert res.status_code == 403
