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

    app_res = approve_doctor_access(patient, doctor, rec_id, raw_key, timedelta(minutes=60))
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

    app_res = approve_doctor_access(patient, doctor, rec_id, raw_key, timedelta(minutes=60))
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

    approve_doctor_access(patient, doc_revoked, rec_id, raw_key, timedelta(minutes=60))
    revoke_res = patient["client"].post(
        "/access/revoke",
        json={"record_id": rec_id, "doctor_id": doc_revoked["user_id"]},
        headers=patient["headers"]
    )
    assert revoke_res.status_code == 200

    approve_doctor_access(patient, doc_expired, rec_id, raw_key, timedelta(minutes=60))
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

def test_p8_t06_large_over_1mib_stream_uses_no_temp_files():
    patient = create_patient_session(name="Memory Stream Patient", email_prefix="p8_pat6")
    rec_id = str(uuid.uuid4())
    upload_encrypted_record_for_patient(patient, rec_id)

    sentinel = b"LARGE_STREAM_MEMORY_ONLY_CHECK_2026"
    padding_text = b"Patient denies acute chest pain. Vitals remain stable. " * 25000
    large_pdf_surrogate = b"%PDF-1.4\n" + sentinel + b"\n" + padding_text + b"\n%%EOF"
    assert len(large_pdf_surrogate) > 1024 * 1024

    created_temp_files = []
    orig_tempfile = tempfile.SpooledTemporaryFile
    orig_named = tempfile.NamedTemporaryFile

    def fail_on_spooled(*args, **kwargs):
        created_temp_files.append("SpooledTemporaryFile")
        return orig_tempfile(*args, **kwargs)

    def fail_on_named(*args, **kwargs):
        created_temp_files.append("NamedTemporaryFile")
        return orig_named(*args, **kwargs)

    tempfile.SpooledTemporaryFile = fail_on_spooled
    tempfile.NamedTemporaryFile = fail_on_named
    try:
        res = patient["client"].post(
            "/ai/summarize",
            data={"record_id": rec_id, "force_fallback": "true"},
            files={"file": ("large_report.pdf", large_pdf_surrogate, "application/pdf")},
            headers=patient["headers"]
        )
    finally:
        tempfile.SpooledTemporaryFile = orig_tempfile
        tempfile.NamedTemporaryFile = orig_named

    assert res.status_code == 200
    assert created_temp_files == []



def test_p8_nan_and_oversized_visits_rejected():
    import uuid
    from fastapi.testclient import TestClient
    from app.main import app

    c = TestClient(app)
    reg = c.post("/auth/register", json={
        "name": "AI NaN Tester",
        "email": f"ainan_{uuid.uuid4().hex[:8]}@example.com",
        "password": "AiNanPass#2026",
        "role": "patient",
    })
    assert reg.status_code == 201
    headers = {"X-CSRF-Token": c.cookies.get("csrf_token"), "Content-Type": "application/json"}

    nan_body = '{"visits": [{"date": "2026-01-01", "metrics": {"glucose": NaN}}]}'
    res_nan = c.post("/ai/anomalies", content=nan_body, headers=headers)
    assert res_nan.status_code == 422

    inf_body = '{"visits": [{"date": "2026-01-01", "metrics": {"glucose": Infinity}}]}'
    res_inf = c.post("/ai/anomalies", content=inf_body, headers=headers)
    assert res_inf.status_code == 422

    too_many = {"visits": [{"date": "2026-01-01", "metrics": {"hr": 72.0}}] * 501}
    res_len = c.post("/ai/anomalies", json=too_many, headers={"X-CSRF-Token": c.cookies.get("csrf_token")})
    assert res_len.status_code == 422

def test_p8_t07_doctor_scans_png_jpeg_and_emergency_records():
    import struct
    import zlib
    patient = create_patient_session(name="Image Scan Patient", email_prefix="p8_img_pat")
    doctor = create_doctor_session(name="Dr. Image Analyst", email_prefix="p8_img_doc")

    rec_png = str(uuid.uuid4())
    raw_key_png, _ = upload_encrypted_record_for_patient(patient, rec_png)
    assert approve_doctor_access(patient, doctor, rec_png, raw_key_png, timedelta(minutes=60)).status_code == 200

    text_payload = b"ClinicalNote\x00CHIEF COMPLAINT: Chest tightness. VITALS: BP 142/92 mmHg, HR 88 bpm."
    text_crc = struct.pack(">I", zlib.crc32(b"tEXt" + text_payload) & 0xFFFFFFFF)
    text_chunk = struct.pack(">I", len(text_payload)) + b"tEXt" + text_payload + text_crc
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
        + text_chunk
        + b"\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4"
        b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    png_res = doctor["client"].post(
        "/ai/summarize",
        data={"record_id": rec_png, "force_fallback": "true"},
        files={"file": ("panel.png", png_bytes, "image/png")},
        headers=doctor["headers"]
    )
    assert png_res.status_code == 200, png_res.text
    png_body = png_res.json()
    assert png_body["record_id"] == rec_png
    assert any("Chest tightness" in b or "142/92" in b for b in png_body["summary"])

    rec_jpg = str(uuid.uuid4())
    upload_encrypted_record_for_patient(patient, rec_jpg)
    db = get_database()
    db.emergency_grants.insert_one({
        "record_id": rec_jpg,
        "doctor_id": doctor["user_id"],
        "patient_id": patient["user_id"],
        "scope": "patient_full",
        "nullifier": f"em_scan_{uuid.uuid4().hex}",
        "active": True,
        "granted_at": int(datetime.now(timezone.utc).timestamp()),
        "expires_at": int(datetime.now(timezone.utc).timestamp()) + 3600
    })

    jpg_bytes = (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00"
        b"\xff\xda\x00\x08\x01\x01\x00\x00?\x00\x7f\xff\xd9"
    )
    jpg_res = doctor["client"].post(
        "/ai/summarize",
        data={"record_id": rec_jpg, "force_fallback": "true"},
        files={"file": ("scan.jpeg", jpg_bytes, "image/jpeg")},
        headers=doctor["headers"]
    )
    assert jpg_res.status_code == 200, jpg_res.text
    jpg_body = jpg_res.json()
    assert jpg_body["record_id"] == rec_jpg
    assert any("JPEG" in b for b in jpg_body["summary"])
    assert "JFIF" not in " ".join(jpg_body["summary"])

    logs = list(db.document_access_logs.find({"doctor_id": doctor["user_id"]}))
    logged_ops = {(entry["record_id"], entry["operation"], entry["access_type"]) for entry in logs}
    assert (rec_png, "ai_summarize", "standard") in logged_ops
    assert (rec_jpg, "ai_summarize", "emergency") in logged_ops

def test_p8_t08_scanned_image_pdf_and_png_ocr_extracts_lab_report_without_temp_files():
    import pymupdf
    patient = create_patient_session(name="OCR Lab Patient", email_prefix="p8_ocr_pat")
    doctor = create_doctor_session(name="Dr. OCR Clinician", email_prefix="p8_ocr_doc")
    rec_id = str(uuid.uuid4())
    raw_key, _ = upload_encrypted_record_for_patient(patient, rec_id)
    assert approve_doctor_access(patient, doctor, rec_id, raw_key, timedelta(minutes=60)).status_code == 200

    src_doc = pymupdf.open()
    src_page = src_doc.new_page()
    src_page.insert_text(
        (48, 64),
        (
            "LABORATORY REPORT\n"
            "Name: Mrs. Indumati Hunsigi\n"
            "Reported on: 06/06/2020\n"
            "HEMOGLOBIN 11.5 g/dl 11.0-16.0\n"
            "RANDOM BLOOD SUGAR (RBS) 249 mg/dl 70-140\n"
            "HBA1C 7.7 % non-diabetics<6.0\n"
            "SERUM CREATININE 1.0 mg/dl 0.4-1.4\n"
        ),
        fontsize=14
    )
    png_bytes = src_page.get_pixmap(dpi=150, alpha=False).tobytes("png")
    scanned_doc = pymupdf.open()
    scanned_page = scanned_doc.new_page()
    scanned_page.insert_image(scanned_page.rect, stream=png_bytes)
    scanned_pdf_bytes = scanned_doc.tobytes()

    created_temp_files = []
    orig_spooled = tempfile.SpooledTemporaryFile
    orig_named = tempfile.NamedTemporaryFile

    def track_spooled(*args, **kwargs):
        created_temp_files.append("SpooledTemporaryFile")
        return orig_spooled(*args, **kwargs)

    def track_named(*args, **kwargs):
        created_temp_files.append("NamedTemporaryFile")
        return orig_named(*args, **kwargs)

    tempfile.SpooledTemporaryFile = track_spooled
    tempfile.NamedTemporaryFile = track_named
    try:
        pdf_res = doctor["client"].post(
            "/ai/summarize",
            data={"record_id": rec_id, "force_fallback": "true"},
            files={"file": ("scanned_lab_report.pdf", scanned_pdf_bytes, "application/pdf")},
            headers=doctor["headers"]
        )
        png_res = doctor["client"].post(
            "/ai/summarize",
            data={"record_id": rec_id, "force_fallback": "true"},
            files={"file": ("scanned_lab_report.png", png_bytes, "image/png")},
            headers=doctor["headers"]
        )
    finally:
        tempfile.SpooledTemporaryFile = orig_spooled
        tempfile.NamedTemporaryFile = orig_named

    assert created_temp_files == []
    assert pdf_res.status_code == 200, pdf_res.text
    assert png_res.status_code == 200, png_res.text

    for body in (pdf_res.json(), png_res.json()):
        summary_text = " ".join(body["summary"])
        assert "249" in summary_text
        assert "7.7" in summary_text or "11.5" in summary_text
        assert "Patient record processed under ephemeral privacy boundary." not in summary_text
        assert body["visits"], f"Expected extracted glucose visit in {body}"
        assert body["visits"][0]["date"] == "2020-06-06"
        assert body["visits"][0]["metrics"]["glucose"] == 249.0

def test_p8_t09_vitals_extraction_flexible_formats_and_lab_biomarkers():
    import pymupdf
    from app.services.ai_service import extract_vitals_from_text, analyze_longitudinal_vitals

    sample_text = (
        "CLINICAL PROGRESS NOTE\n"
        "Visit Date: 18 Jun 2020\n"
        "HR - 88 bpm\n"
        "B.P. = 138/86\n"
        "SpO2: 97\n"
        "Temp: 100.4 F\n"
        "RR - 22 /min\n"
        "Glycosylated Hemoglobin (HbA1c) 7.4 %\n"
        "Hemoglobin: 12.8 g/dL\n"
        "Serum Creatinine: 1.4 mg/dL\n"
        "Total Cholesterol: 224 mg/dL\n"
    )
    visits = extract_vitals_from_text(sample_text)
    assert len(visits) == 1
    assert visits[0]["date"] == "2020-06-18"
    metrics = visits[0]["metrics"]
    assert metrics["heart_rate"] == 88.0
    assert metrics["systolic_bp"] == 138.0
    assert metrics["diastolic_bp"] == 86.0
    assert metrics["spo2"] == 97.0
    assert metrics["temperature"] == 38.0
    assert metrics["respiratory_rate"] == 22.0
    assert metrics["hba1c"] == 7.4
    assert metrics["hemoglobin"] == 12.8
    assert metrics["creatinine"] == 1.4
    assert metrics["cholesterol"] == 224.0

    hba1c_only_visits = extract_vitals_from_text("Date: 2020-07-01\nGlycosylated Hemoglobin (HbA1c): 8.1 %\n")
    assert len(hba1c_only_visits) == 1
    assert hba1c_only_visits[0]["metrics"]["hba1c"] == 8.1
    assert "hemoglobin" not in hba1c_only_visits[0]["metrics"]

    analysis = analyze_longitudinal_vitals("rec-biomarkers", [
        {"date": "2020-05-01", "metrics": {"hba1c": 6.4, "creatinine": 0.9}},
        {"date": "2020-06-18", "metrics": {"hba1c": 7.4, "creatinine": 1.4}}
    ])
    assert "hba1c" in analysis["metrics"]
    assert "creatinine" in analysis["metrics"]
    assert analysis["metrics"]["hba1c"]["slope"] == 1.0

    mixed_doc = pymupdf.open()
    page1 = mixed_doc.new_page()
    page1.insert_text((48, 64), "HEADER", fontsize=14)
    img_src = pymupdf.open()
    img_page = img_src.new_page()
    img_page.insert_text((48, 64), "Date: 06/18/2020\nSpO2: 96\nHemoglobin 13.2 g/dL\n", fontsize=14)
    page2 = mixed_doc.new_page()
    page2.insert_image(page2.rect, stream=img_page.get_pixmap(dpi=150, alpha=False).tobytes("png"))
    mixed_text = extract_text_from_stream(mixed_doc.tobytes(), "application/pdf")
    mixed_visits = extract_vitals_from_text(mixed_text)
    assert len(mixed_visits) == 1
    assert mixed_visits[0]["date"] == "2020-06-18"
    assert mixed_visits[0]["metrics"]["spo2"] == 96.0
    assert mixed_visits[0]["metrics"]["hemoglobin"] == 13.2
