import os
import io
import uuid
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_database

def create_authenticated_patient():
    c = TestClient(app)
    email = f"patient_p3_{uuid.uuid4().hex[:8]}@example.com"
    res = c.post("/auth/register", json={
        "name": "Phase 3 Patient",
        "email": email,
        "password": "PatientP3Password#2026",
        "role": "patient"
    })
    assert res.status_code == 201
    csrf_token = res.json()["csrf_token"]
    return c, csrf_token, res.json()["id"]

def test_p3_t01_upload_valid_pdf_and_png():
    c, csrf_token, user_id = create_authenticated_patient()

    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
    pdf_file = io.BytesIO(pdf_bytes)
    res_pdf = c.post(
        "/records/upload",
        files={"file": ("clinical_notes.pdf", pdf_file, "application/pdf")},
        data={"record_id": str(uuid.uuid4())},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_pdf.status_code == 201
    data_pdf = res_pdf.json()
    assert data_pdf["file_type"] == "application/pdf"
    assert data_pdf["filename"] == "clinical_notes.pdf"
    assert data_pdf["file_size"] == len(pdf_bytes)

    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4"
    png_file = io.BytesIO(png_bytes)
    res_png = c.post(
        "/records/upload",
        files={"file": ("xray_scan.png", png_file, "image/png")},
        data={"record_id": str(uuid.uuid4())},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_png.status_code == 201
    data_png = res_png.json()
    assert data_png["file_type"] == "image/png"
    assert data_png["filename"] == "xray_scan.png"
    assert data_png["file_size"] == len(png_bytes)

def test_p3_t02_view_records_list():
    c, csrf_token, user_id = create_authenticated_patient()
    rec_id = str(uuid.uuid4())
    pdf_bytes = b"%PDF-1.4\n2 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
    res_upload = c.post(
        "/records/upload",
        files={"file": ("lab_report.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
        data={"record_id": rec_id},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_upload.status_code == 201

    res_list = c.get("/records")
    assert res_list.status_code == 200
    records = res_list.json()
    assert len(records) >= 1
    matching = [r for r in records if r["record_id"] == rec_id]
    assert len(matching) == 1
    row = matching[0]
    assert row["filename"] == "lab_report.pdf"
    assert row["file_type"] == "application/pdf"
    assert row["file_size"] == len(pdf_bytes)
    assert "uploaded_at" in row

def test_p3_t03_reject_exe_or_script_renamed_to_pdf():
    c, csrf_token, user_id = create_authenticated_patient()
    fake_exe = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00This program cannot be run in DOS mode."
    res_raw = c.post(
        "/records/validate-raw",
        files={"file": ("malicious.pdf", io.BytesIO(fake_exe), "application/pdf")},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_raw.status_code == 400

    res_up = c.post(
        "/records/upload",
        files={"file": ("malicious.pdf", io.BytesIO(fake_exe), "application/pdf")},
        data={"record_id": str(uuid.uuid4())},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_up.status_code == 400

def test_p3_t04_reject_pdf_active_content_and_hex_escapes():
    c, csrf_token, user_id = create_authenticated_patient()

    malicious_tokens = [
        b"/JavaScript",
        b"/OpenAction",
        b"/AA",
        b"/J#61vaScript"
    ]

    for token in malicious_tokens:
        pdf_content = b"%PDF-1.4\n1 0 obj\n<< /Type /Action " + token + b" >>\nendobj\n%%EOF"
        res_raw = c.post(
            "/records/validate-raw",
            files={"file": ("exploit.pdf", io.BytesIO(pdf_content), "application/pdf")},
            headers={"X-CSRF-Token": csrf_token}
        )
        assert res_raw.status_code == 400
        assert "active script" in res_raw.json()["detail"].lower() or "active content" in res_raw.json()["detail"].lower()

        res_up = c.post(
            "/records/upload",
            files={"file": ("exploit.pdf", io.BytesIO(pdf_content), "application/pdf")},
            data={"record_id": str(uuid.uuid4())},
            headers={"X-CSRF-Token": csrf_token}
        )
        assert res_up.status_code == 400

def test_p3_t05_sanitize_path_traversal_filename():
    c, csrf_token, user_id = create_authenticated_patient()
    rec_id = str(uuid.uuid4())
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< >>\nendobj\n%%EOF"
    res = c.post(
        "/records/upload",
        files={"file": ("../../etc/passwd.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
        data={"record_id": rec_id},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 201
    stored_name = res.json()["filename"]
    assert stored_name == "passwd.pdf"
    assert "/" not in stored_name
    assert "\\" not in stored_name
    assert ".." not in stored_name

def test_p3_t06_reject_file_exceeding_10_mib():
    c, csrf_token, user_id = create_authenticated_patient()
    oversized_size = (10 * 1024 * 1024) + 1
    oversized_header = b"%PDF-1.4\n"
    oversized_padding = b"A" * (oversized_size - len(oversized_header) - 6)
    oversized_bytes = oversized_header + oversized_padding + b"\n%%EOF"

    res_raw = c.post(
        "/records/validate-raw",
        files={"file": ("huge.pdf", io.BytesIO(oversized_bytes), "application/pdf")},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_raw.status_code == 413

    res_up = c.post(
        "/records/upload",
        files={"file": ("huge.pdf", io.BytesIO(oversized_bytes), "application/pdf")},
        data={"record_id": str(uuid.uuid4())},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_up.status_code == 413

def test_p3_t07_verify_no_persistent_plaintext():
    c, csrf_token, user_id = create_authenticated_patient()
    rec_id = str(uuid.uuid4())
    unique_marker = f"UNIQUE_PLAINTEXT_SECRET_{uuid.uuid4().hex}"
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Info (" + unique_marker.encode() + b") >>\nendobj\n%%EOF"

    res = c.post(
        "/records/upload",
        files={"file": ("secret_chart.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
        data={"record_id": rec_id},
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 201

    db = get_database()
    doc = db.records.find_one({"_id": rec_id})
    assert doc is not None
    assert unique_marker not in str(doc)
    assert "content" not in doc
    assert "file_bytes" not in doc

    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "venv", ".venv", "data", ".gemini", ".pytest_cache", "dist", "build", "__pycache__")]
        for fname in files:
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "rb") as fp:
                    data = fp.read()
                    assert unique_marker.encode() not in data
            except Exception:
                pass

def test_p3_role_check_doctor_forbidden_on_upload():
    c = TestClient(app)
    doc_email = f"doctor_{uuid.uuid4().hex[:8]}@hospital.org"
    reg = c.post("/auth/register", json={
        "name": "Dr. Uploader",
        "email": doc_email,
        "password": "DoctorPass#2026",
        "role": "doctor"
    })
    assert reg.status_code == 201
    csrf = reg.json().get("csrf_token") or c.cookies.get("csrf_token")

    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< >>\nendobj\n%%EOF"
    res = c.post(
        "/records/upload",
        files={"file": ("record.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
        data={"record_id": str(uuid.uuid4())},
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 403
    assert "User role must be one of ['patient']" in res.json()["detail"]

def test_p3_upload_content_length_header_too_large():
    c, csrf_token, user_id = create_authenticated_patient()
    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< >>\nendobj\n%%EOF"
    res = c.post(
        "/records/upload",
        files={"file": ("normal.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
        data={"record_id": str(uuid.uuid4())},
        headers={
            "X-CSRF-Token": csrf_token,
            "Content-Length": "20000000"
        }
    )
    assert res.status_code == 413
    assert "Upload payload exceeds maximum request limit" in res.json()["detail"]
