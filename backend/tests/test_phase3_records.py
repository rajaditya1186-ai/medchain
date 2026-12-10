"""
Phase 3 record upload tests.

The multipart plaintext upload path and /records/validate-raw endpoint have been
permanently removed to enforce the client-side encryption invariant:

    Patient browser encrypts with AES-256-GCM -> uploads encrypted JSON package only.

These tests verify:
  1. Removed paths return the correct HTTP error codes (410 / 400).
  2. The encrypted-package JSON path accepts valid packages and stores them.
  3. The encrypted-package JSON path enforces schema, entropy, and size limits.
  4. The stored MongoDB document, logs, temp dirs, and error responses never expose plaintext.
  5. Role and CSRF enforcement continue to work on the upload route.
"""

import base64
import hashlib
import io
import json
import logging
import os
import tempfile
import uuid
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_database
from app.utils.logging_utils import JsonLogFormatter


def _register_patient(client: TestClient) -> tuple[str, str]:
    """Register a fresh patient, return (csrf_token, user_id)."""
    email = f"p3_{uuid.uuid4().hex[:8]}@example.com"
    res = client.post("/auth/register", json={
        "name": "Phase3 Patient",
        "email": email,
        "password": "P3Patient#2026!",
        "role": "patient"
    })
    assert res.status_code == 201, res.text
    return res.json()["csrf_token"], res.json()["id"]


def _make_valid_package(record_id: str | None = None) -> tuple[str, dict]:
    """Return (record_id, valid_encrypted_package_dict) with high-entropy ciphertext."""
    if record_id is None:
        record_id = str(uuid.uuid4())
    ciphertext = os.urandom(256)
    iv = os.urandom(12)
    return record_id, {
        "version": 1,
        "record_id": record_id,
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }


def _canonical_hash(package: dict) -> str:
    canonical = {
        "algorithm": package["algorithm"],
        "ciphertext": package["ciphertext"],
        "iv": package["iv"],
        "record_id": package["record_id"],
        "version": package["version"],
    }
    return hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()


def _upload_payload(record_id: str, package: dict, **overrides) -> dict:
    payload = {
        "record_id": record_id,
        "filename": "test_record.pdf",
        "file_type": "application/pdf",
        "file_size": len(base64.b64decode(package["ciphertext"])) - 16,
        "package": package,
        "package_hash": _canonical_hash(package),
    }
    payload.update(overrides)
    return payload


class TestRemovedPaths:
    def test_validate_raw_returns_410(self):
        """POST /records/validate-raw must return 410 Gone."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        res = c.post(
            "/records/validate-raw",
            files={"file": ("test.pdf", io.BytesIO(b"%PDF-1.4\n%%EOF"), "application/pdf")},
            headers={"X-CSRF-Token": csrf},
        )
        assert res.status_code == 410, res.text
        assert "removed" in res.json()["detail"].lower()

    def test_multipart_upload_returns_400(self):
        """POST /records/upload with multipart/form-data must return 400."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        res = c.post(
            "/records/upload",
            files={"file": ("report.pdf", io.BytesIO(b"%PDF-1.4\n%%EOF"), "application/pdf")},
            data={"record_id": str(uuid.uuid4())},
            headers={"X-CSRF-Token": csrf},
        )
        assert res.status_code == 400, res.text
        assert "encrypted" in res.json()["detail"].lower() or "application/json" in res.json()["detail"].lower()

    def test_multipart_content_type_boundary_spoof_returns_400(self):
        """A multipart Content-Type containing application/json in boundary must still be rejected."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        marker = f"SPOOFED_PLAINTEXT_{uuid.uuid4().hex}"
        res = c.post(
            "/records/upload",
            content=marker.encode("utf-8"),
            headers={
                "X-CSRF-Token": csrf,
                "Content-Type": "multipart/form-data; boundary=application/json",
            },
        )
        assert res.status_code == 400, res.text
        assert marker not in res.text

    def test_validate_raw_no_plaintext_stored(self):
        """Even if someone forces a request to validate-raw it must not store anything."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        marker = f"PLAINTEXT_MARKER_{uuid.uuid4().hex}"
        c.post(
            "/records/validate-raw",
            files={"file": ("secret.pdf", io.BytesIO(marker.encode()), "application/pdf")},
            headers={"X-CSRF-Token": csrf},
        )
        db = get_database()
        all_records = list(db.records.find({}))
        for doc in all_records:
            assert marker not in str(doc)


class TestEncryptedUploadHappyPath:
    def test_upload_valid_encrypted_package(self):
        c = TestClient(app)
        csrf, user_id = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg)

        res = c.post(
            "/records/upload",
            json=payload,
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        )
        assert res.status_code == 201, res.text
        data = res.json()
        assert data["record_id"] == rec_id
        assert data["status"] == "encrypted_stored"
        assert data["package_hash"] == _canonical_hash(pkg)
        assert data["owner_id"] == user_id

    def test_uploaded_record_appears_in_list(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg)

        c.post("/records/upload", json=payload,
               headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})

        res_list = c.get("/records")
        assert res_list.status_code == 200
        ids = [r["record_id"] for r in res_list.json()]
        assert rec_id in ids

    def test_stored_document_contains_no_plaintext(self):
        """The MongoDB document must never hold plaintext content or temp files."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        secret_marker = f"PLAINTEXT_SECRET_{uuid.uuid4().hex}"
        payload = _upload_payload(rec_id, pkg, filename=f"{secret_marker}.pdf")

        temp_before = set(os.listdir(tempfile.gettempdir()))
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 201
        temp_after = set(os.listdir(tempfile.gettempdir()))
        assert temp_before == temp_after

        db = get_database()
        doc = db.records.find_one({"_id": rec_id})
        assert doc is not None
        assert "content" not in doc
        assert "file_bytes" not in doc
        assert "plaintext" not in doc
        assert doc.get("status") == "encrypted_stored"

    def test_duplicate_record_id_returns_409(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg)
        c.post("/records/upload", json=payload,
               headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})

        res2 = c.post("/records/upload", json=payload,
                      headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res2.status_code == 409

    def test_path_traversal_filename_sanitized(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg, filename="../../etc/passwd.pdf")

        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 201
        stored = res.json()["filename"]
        assert "/" not in stored
        assert "\\" not in stored
        assert ".." not in stored


class TestEncryptedPackageRejection:
    def test_missing_package_field(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id = str(uuid.uuid4())
        res = c.post(
            "/records/upload",
            json={"record_id": rec_id, "filename": "x.pdf", "file_type": "application/pdf"},
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        )
        assert res.status_code == 400

    def test_non_dict_json_payload_rejected_with_400(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        res = c.post(
            "/records/upload",
            json=["unexpected", "array", "body"],
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        )
        assert res.status_code == 400

    def test_unexpected_plaintext_fields_rejected_without_echo(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        sensitive = "PATIENT_DIAGNOSIS_TOP_SECRET_MARKER"
        payload = _upload_payload(rec_id, pkg, plaintext=sensitive)
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 400
        assert sensitive not in res.text

        payload_extra = _upload_payload(rec_id, pkg, clinical_notes=sensitive)
        res2 = c.post("/records/upload", json=payload_extra,
                      headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res2.status_code == 400
        assert sensitive not in res2.text

    def test_wrong_algorithm_rejected_without_plaintext_echo(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        leaked = "SENSITIVE_DIAGNOSIS_IN_WRONG_FIELD"
        pkg["algorithm"] = leaked
        payload = _upload_payload(rec_id, pkg)
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 400
        assert "AES-256-GCM" in res.json()["detail"]
        assert leaked not in res.text

    def test_wrong_package_version_rejected(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        pkg["version"] = 99
        payload = _upload_payload(rec_id, pkg)
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 400

    def test_iv_wrong_length_rejected(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        pkg["iv"] = base64.b64encode(os.urandom(16)).decode()
        payload = _upload_payload(rec_id, pkg)
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 400
        assert "12" in res.json()["detail"]

    def test_low_entropy_ciphertext_rejected(self):
        """Ciphertext with entropy < 7.0 bits/byte (>= 1 KiB) must be rejected."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id = str(uuid.uuid4())
        low_entropy_ct = base64.b64encode(b"\x00" * 1024).decode()
        pkg = {
            "version": 1,
            "record_id": rec_id,
            "algorithm": "AES-256-GCM",
            "iv": base64.b64encode(os.urandom(12)).decode(),
            "ciphertext": low_entropy_ct,
        }
        payload = _upload_payload(rec_id, pkg)
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 400
        assert "entropy" in res.json()["detail"].lower()

    def test_forbidden_key_in_package_rejected(self):
        """A package containing a forbidden field name (including uppercase variants) must be rejected."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        for key_name in ("aes_key", "AES_KEY", "private_key", "plaintext"):
            rec_id, pkg = _make_valid_package()
            pkg[key_name] = "leaked_secret"
            payload = _upload_payload(rec_id, pkg)
            res = c.post("/records/upload", json=payload,
                         headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
            assert res.status_code == 400
            assert "forbidden" in res.json()["detail"].lower() or "security" in res.json()["detail"].lower()
            assert "leaked_secret" not in res.text

    def test_record_id_mismatch_rejected(self):
        """record_id in the JSON body must match record_id inside the package."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg)
        payload["record_id"] = str(uuid.uuid4())
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 400
        assert "record_id" in res.json()["detail"].lower()

    def test_invalid_file_type_rejected_without_echo(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        bad_mime = "SECRET_MEDICAL_PLAINTEXT_LEAK"
        payload = _upload_payload(rec_id, pkg, file_type=bad_mime)
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 400
        assert "file_type" in res.json()["detail"].lower()
        assert bad_mime not in res.text

    def test_client_hash_mismatch_rejected(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg, package_hash="a" * 64)
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 400
        assert "hash" in res.json()["detail"].lower()


class TestErrorAndLogSanitization:
    def test_validation_error_422_never_echoes_raw_input(self):
        c = TestClient(app)
        secret_pwd = "SuperSecretPlaintextPassword#99"
        res = c.post("/auth/register", json={
            "name": "Validation Tester",
            "email": f"val_{uuid.uuid4().hex[:8]}@example.com",
            "password": secret_pwd,
            "role": "invalid_role",
        })
        assert res.status_code == 422
        assert "invalid_role" not in res.text
        assert secret_pwd not in res.text
        for err in res.json()["detail"]:
            assert "input" not in err

    def test_json_log_formatter_redacts_secrets_and_plaintext(self):
        formatter = JsonLogFormatter()
        raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        raw_record = logging.LogRecord(
            name="medchain.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg=f"Attempted leak password=\"MyPass123!\" token={raw_jwt} content=%PDF-1.4 SECRET_PHI",
            args=(),
            exc_info=None,
        )
        formatted = formatter.format(raw_record)
        assert "MyPass123!" not in formatted
        assert raw_jwt not in formatted
        assert "SECRET_PHI" not in formatted
        assert "[REDACTED" in formatted


class TestSizeEnforcement:
    def test_content_length_header_too_large_returns_413(self):
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg)
        res = c.post(
            "/records/upload",
            json=payload,
            headers={
                "X-CSRF-Token": csrf,
                "Content-Type": "application/json",
                "Content-Length": "20000000",
            },
        )
        assert res.status_code == 413

    def test_oversized_body_returns_413(self):
        """A ciphertext that exceeds 10 MiB + 16 bytes must be rejected."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id = str(uuid.uuid4())
        oversized_ct = base64.b64encode(os.urandom(10 * 1024 * 1024 + 17)).decode()
        pkg = {
            "version": 1,
            "record_id": rec_id,
            "algorithm": "AES-256-GCM",
            "iv": base64.b64encode(os.urandom(12)).decode(),
            "ciphertext": oversized_ct,
        }
        payload = _upload_payload(rec_id, pkg)
        res = c.post(
            "/records/upload",
            content=json.dumps(payload).encode(),
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        )
        assert res.status_code in (400, 413)


class TestRoleAndCsrf:
    def test_doctor_cannot_upload(self):
        c = TestClient(app)
        email = f"doc_{uuid.uuid4().hex[:8]}@hospital.org"
        reg = c.post("/auth/register", json={
            "name": "Dr. Uploader",
            "email": email,
            "password": "DoctorPass#2026",
            "role": "doctor",
        })
        assert reg.status_code == 201
        csrf = reg.json()["csrf_token"]

        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg)
        res = c.post("/records/upload", json=payload,
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
        assert res.status_code == 403
        assert "patient" in res.json()["detail"].lower()

    def test_missing_csrf_returns_403(self):
        c = TestClient(app)
        _register_patient(c)
        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg)
        res = c.post(
            "/records/upload",
            json=payload,
            headers={"Content-Type": "application/json"},
        )
        assert res.status_code == 403

    def test_unauthenticated_returns_401(self):
        rec_id, pkg = _make_valid_package()
        payload = _upload_payload(rec_id, pkg)
        fresh = TestClient(app)
        res = fresh.post(
            "/records/upload",
            json=payload,
            headers={"Content-Type": "application/json", "X-CSRF-Token": "fake"},
        )
        assert res.status_code == 401


class TestPhase3InputHardening:
    def test_non_uuid_record_id_rejected(self):
        """Upload rejects non-UUID v4 identifiers such as path traversal strings."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        _, pkg = _make_valid_package()
        bad_id = "../../etc/passwd"
        pkg["record_id"] = bad_id
        payload = _upload_payload(bad_id, pkg)
        res = c.post(
            "/records/upload",
            json=payload,
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        )
        assert res.status_code == 400

    def test_malformed_emergency_envelope_rejected(self):
        """Upload rejects emergency envelopes missing valid 256-byte wrapped_key data."""
        c = TestClient(app)
        csrf, _ = _register_patient(c)
        rec_id, pkg = _make_valid_package()
        for bad_env in (
            {"doctor_id": "eta"},
            {"wrapped_key": base64.b64encode(b"short").decode("ascii")},
        ):
            payload = _upload_payload(rec_id, pkg)
            payload["emergency_envelope"] = bad_env
            res = c.post(
                "/records/upload",
                json=payload,
                headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
            )
            assert res.status_code == 400
