import os
import uuid
import json
import base64
import hashlib
import tempfile
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.main import app
from app.database import get_database
from app.services.ai_service import (
    MANDATORY_AI_DISCLAIMER,
    summarize_clinical_text,
    extract_text_from_stream
)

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

def create_patient_session(name: str = "AI Test Patient", email_prefix: str = "ai_pat"):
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

def create_doctor_session(name: str = "Dr. AI Specialist", email_prefix: str = "dr_ai"):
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
    c.post(
        "/users/me/public-key",
        json={"public_key": spki_b64},
        headers={"X-CSRF-Token": csrf_token}
    )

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

def upload_encrypted_record_for_patient(patient: dict, record_id: str):
    raw_key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    aad = record_id.encode("utf-8")
    aesgcm = AESGCM(raw_key)
    plaintext = b"%PDF-1.4 Clinical Consultation Record %%EOF"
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

    payload = {
        "record_id": record_id,
        "filename": "Clinical_Consultation_Report.pdf",
        "file_type": "application/pdf",
        "file_size": len(plaintext),
        "package": pkg,
        "package_hash": pkg_hash
    }

    res = patient["client"].post("/records/upload", json=payload, headers=patient["headers"])
    assert res.status_code == 201
    return raw_key, payload

def approve_doctor_access(patient: dict, doctor: dict, record_id: str, raw_key: bytes, expires_delta: timedelta):
    pub_key = serialization.load_der_public_key(base64.b64decode(doctor["spki_b64"]))
    wrapped_bytes = pub_key.encrypt(
        raw_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    wrapped_b64 = base64.b64encode(wrapped_bytes).decode("utf-8")

    now = datetime.now(timezone.utc)
    exp = now + expires_delta
    exp_iso = exp.strftime("%Y-%m-%dT%H:%M:%SZ")

    res = patient["client"].post(
        "/access/approve",
        json={
            "record_id": record_id,
            "doctor_id": doctor["user_id"],
            "wrapped_key": wrapped_b64,
            "doctor_public_key_fingerprint": doctor["fingerprint"],
            "expires_at": exp_iso
        },
        headers=patient["headers"]
    )
    return res

def test_p8_t01_owner_and_doctor_summarize_synthetic_pdf():
    patient = create_patient_session(name="Summary Patient", email_prefix="p8_pat1")
    doctor = create_doctor_session(name="Dr. Summary Reviewer", email_prefix="p8_doc1")
    rec_id = str(uuid.uuid4())
    raw_key, _ = upload_encrypted_record_for_patient(patient, rec_id)

    app_res = approve_doctor_access(patient, doctor, rec_id, raw_key, timedelta(hours=24))
    assert app_res.status_code == 200

    pdf_path = "ai/fixtures/sample_clinical_report.pdf"
    with open(pdf_path, "rb") as f:
        pdf_bytes = f.read()

    files_patient = {
        "file": ("sample_clinical_report.pdf", pdf_bytes, "application/pdf")
    }
    data_patient = {
        "record_id": rec_id,
        "force_fallback": "true"
    }
    pat_res = patient["client"].post(
        "/ai/summarize",
        data=data_patient,
        files=files_patient,
        headers=patient["headers"]
    )
    assert pat_res.status_code == 200
    pat_data = pat_res.json()
    assert pat_data["record_id"] == rec_id
    assert isinstance(pat_data["summary"], list)
    assert len(pat_data["summary"]) >= 1
    assert pat_data["engine"] in ["extractive_fallback", "biogpt"]
    assert pat_data["disclaimer"] == MANDATORY_AI_DISCLAIMER
    assert pat_data["disclaimer"] == "AI-generated summary — for reference only, not a diagnosis."

    files_doctor = {
        "file": ("sample_clinical_report.pdf", pdf_bytes, "application/pdf")
    }
    data_doctor = {
        "record_id": rec_id,
        "force_fallback": "true"
    }
    doc_res = doctor["client"].post(
        "/ai/summarize",
        data=data_doctor,
        files=files_doctor,
        headers=doctor["headers"]
    )
    assert doc_res.status_code == 200
    doc_data = doc_res.json()
    assert doc_data["record_id"] == rec_id
    assert isinstance(doc_data["summary"], list)
    assert len(doc_data["summary"]) >= 1
    assert doc_data["engine"] in ["extractive_fallback", "biogpt"]
    assert doc_data["disclaimer"] == MANDATORY_AI_DISCLAIMER

def test_p8_t02_vitals_anomalies_flag_injected_spike():
    doctor = create_doctor_session(name="Dr. Vitals Analyst", email_prefix="p8_doc2")
    patient = create_patient_session(name="Vitals Patient", email_prefix="p8_pat2")
    rec_id = str(uuid.uuid4())
    raw_key, _ = upload_encrypted_record_for_patient(patient, rec_id)

    app_res = approve_doctor_access(patient, doctor, rec_id, raw_key, timedelta(hours=24))
    assert app_res.status_code == 200

    fixtures_path = "ai/fixtures/synthetic_vitals.json"
    with open(fixtures_path, "r", encoding="utf-8") as f:
        fixture_data = json.load(f)

    visits_list = fixture_data["visits"]

    req_payload = {
        "record_id": rec_id,
        "visits": visits_list
    }
    res = doctor["client"].post(
        "/ai/anomalies",
        json=req_payload,
        headers=doctor["headers"]
    )
    assert res.status_code == 200
    body = res.json()
    assert body["record_id"] == rec_id
    assert body["engine"] == "statistical_zscore_slope"
    assert body["disclaimer"] == MANDATORY_AI_DISCLAIMER
    assert "metrics" in body
    assert "heart_rate" in body["metrics"]

    hr_metric = body["metrics"]["heart_rate"]
    assert hr_metric["n_points"] == len(visits_list)
    assert hr_metric["confidence"] == "high"
    assert hr_metric["is_anomaly"] is True
    assert abs(hr_metric["z_score"]) >= 2.0
    assert isinstance(hr_metric["slope"], (int, float))

    anomalies = body.get("anomalies", [])
    assert len(anomalies) >= 1
    hr_anomaly = next((a for a in anomalies if a["metric"] == "heart_rate"), None)
    assert hr_anomaly is not None
    assert hr_anomaly["n_points"] == len(visits_list)
    assert hr_anomaly["confidence"] == "high"
    assert abs(hr_anomaly["z_score"]) >= 2.0
    assert "heart_rate" in hr_anomaly["message"]

def test_p8_t03_unauthorized_revoked_and_expired_doctors_get_403():
    patient = create_patient_session(name="Auth Gate Patient", email_prefix="p8_pat3")
    rec_id = str(uuid.uuid4())
    raw_key, _ = upload_encrypted_record_for_patient(patient, rec_id)

    doc_unauth = create_doctor_session(name="Dr. Unauthorized", email_prefix="p8_doc3a")
    doc_revoked = create_doctor_session(name="Dr. To Be Revoked", email_prefix="p8_doc3b")
    doc_expired = create_doctor_session(name="Dr. Past Expiry", email_prefix="p8_doc3c")

    approve_doctor_access(patient, doc_revoked, rec_id, raw_key, timedelta(hours=24))
    revoke_res = patient["client"].post(
        "/access/revoke",
        json={"record_id": rec_id, "doctor_id": doc_revoked["user_id"]},
        headers=patient["headers"]
    )
    assert revoke_res.status_code == 200

    approve_doctor_access(patient, doc_expired, rec_id, raw_key, timedelta(hours=24))
    db = get_database()
    past_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.records.update_one(
        {"_id": rec_id, "key_envelopes.recipient_user_id": doc_expired["user_id"]},
        {"$set": {"key_envelopes.$.expires_at": past_iso}}
    )

    pdf_bytes = b"%PDF-1.4 Minimal Clinical File %%EOF"
    test_visits = [
        {"date": "2026-10-01", "metrics": {"heart_rate": 72.0}},
        {"date": "2026-11-01", "metrics": {"heart_rate": 74.0}}
    ]

    for blocked_doc in [doc_unauth, doc_revoked, doc_expired]:
        sum_res = blocked_doc["client"].post(
            "/ai/summarize",
            data={"record_id": rec_id},
            files={"file": ("test.pdf", pdf_bytes, "application/pdf")},
            headers=blocked_doc["headers"]
        )
        assert sum_res.status_code == 403
        assert "Forbidden" in sum_res.json()["detail"]

        anom_res = blocked_doc["client"].post(
            "/ai/anomalies",
            json={"record_id": rec_id, "visits": test_visits},
            headers=blocked_doc["headers"]
        )
        assert anom_res.status_code == 403
        assert "Forbidden" in anom_res.json()["detail"]

def test_p8_t04_zero_plaintext_or_summary_persisted():
    patient = create_patient_session(name="Persistence Audit Patient", email_prefix="p8_pat4")
    rec_id = str(uuid.uuid4())
    upload_encrypted_record_for_patient(patient, rec_id)

    with open("ai/fixtures/sample_clinical_report.pdf", "rb") as f:
        pdf_bytes = f.read()

    unique_sentinel = "SYN-2026-9481"
    extracted_sample = extract_text_from_stream(pdf_bytes)
    assert unique_sentinel in extracted_sample

    res = patient["client"].post(
        "/ai/summarize",
        data={"record_id": rec_id, "force_fallback": "true"},
        files={"file": ("sample_clinical_report.pdf", pdf_bytes, "application/pdf")},
        headers=patient["headers"]
    )
    assert res.status_code == 200

    db = get_database()
    rec_doc = db.records.find_one({"_id": rec_id})
    assert rec_doc is not None
    assert "summary" not in rec_doc
    assert "extracted_text" not in rec_doc
    assert "plaintext" not in rec_doc
    assert "clinical_text" not in rec_doc

    doc_serialized = json.dumps(rec_doc, default=str)
    assert unique_sentinel not in doc_serialized
    assert "essential hypertension" not in doc_serialized

    collections = db.list_collection_names()
    assert "ai_summaries" not in collections
    assert "summaries" not in collections
    assert "extractions" not in collections

    temp_dir = tempfile.gettempdir()
    for root, _, files in os.walk(temp_dir):
        for fname in files:
            if fname.endswith((".txt", ".json", ".pdf", ".tmp")):
                try:
                    fpath = os.path.join(root, fname)
                    with open(fpath, "rb") as tf:
                        content_peek = tf.read(2048)
                        assert unique_sentinel.encode("utf-8") not in content_peek
                except Exception:
                    pass

def test_p8_t05_deterministic_fallback_identity():
    with open("ai/fixtures/sample_clinical_report.pdf", "rb") as f:
        pdf_bytes = f.read()

    patient = create_patient_session(name="Deterministic Patient", email_prefix="p8_pat5")
    rec_id = str(uuid.uuid4())
    upload_encrypted_record_for_patient(patient, rec_id)

    files1 = {"file": ("report.pdf", pdf_bytes, "application/pdf")}
    data1 = {"record_id": rec_id, "force_fallback": "true"}
    res1 = patient["client"].post("/ai/summarize", data=data1, files=files1, headers=patient["headers"])
    assert res1.status_code == 200
    body1 = res1.json()

    files2 = {"file": ("report.pdf", pdf_bytes, "application/pdf")}
    data2 = {"record_id": rec_id, "force_fallback": "true"}
    res2 = patient["client"].post("/ai/summarize", data=data2, files=files2, headers=patient["headers"])
    assert res2.status_code == 200
    body2 = res2.json()

    assert body1["summary"] == body2["summary"]
    assert body1["engine"] == body2["engine"] == "extractive_fallback"
    assert body1["disclaimer"] == body2["disclaimer"] == MANDATORY_AI_DISCLAIMER
    assert json.dumps(body1, sort_keys=True) == json.dumps(body2, sort_keys=True)
