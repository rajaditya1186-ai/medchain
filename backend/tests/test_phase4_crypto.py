import os
import base64
import uuid
import json
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_database
from app.services.crypto_service import (
    compute_shannon_entropy,
    compute_canonical_package_hash
)
from tests.crypto_test_helpers import (
    aes_gcm_encrypt,
    aes_gcm_decrypt,
    rsa_oaep_wrap,
    rsa_oaep_unwrap,
)

def create_patient_session():
    c = TestClient(app)
    email = f"patient_p4_{uuid.uuid4().hex[:8]}@example.com"
    res = c.post("/auth/register", json={
        "name": "Phase 4 Patient",
        "email": email,
        "password": "PatientP4Password#2026",
        "role": "patient"
    })
    assert res.status_code == 201
    csrf_token = res.json()["csrf_token"]
    return c, csrf_token, res.json()["id"]

def test_p4_t01_to_t04_encrypt_and_decrypt_roundtrip():
    record_id = str(uuid.uuid4())
    plaintext = b"CLINICAL_REPORT_PATIENT_VITALS_BLOOD_PRESSURE_120_80_HEART_RATE_72"

    pkg, key = aes_gcm_encrypt(plaintext, record_id)
    assert "version" in pkg and pkg["version"] == 1
    assert "record_id" in pkg and pkg["record_id"] == record_id
    assert "algorithm" in pkg and pkg["algorithm"] == "AES-256-GCM"
    assert "iv" in pkg
    assert "ciphertext" in pkg

    ct_bytes = base64.b64decode(pkg["ciphertext"])
    assert ct_bytes != plaintext

    iv_bytes = base64.b64decode(pkg["iv"])
    assert len(iv_bytes) == 12

    recovered = aes_gcm_decrypt(pkg, key)
    assert recovered == plaintext

def test_p4_t05_decrypt_tamper_and_wrong_key_failures():
    record_id = str(uuid.uuid4())
    plaintext = b"SENSITIVE_HEALTH_DIAGNOSIS_DATA"
    pkg, key = aes_gcm_encrypt(plaintext, record_id)

    wrong_key = AESGCM.generate_key(bit_length=256)
    with pytest.raises(InvalidTag):
        aes_gcm_decrypt(pkg, wrong_key)

    raw_ct = bytearray(base64.b64decode(pkg["ciphertext"]))
    raw_ct[0] ^= 0x01
    tampered_pkg = dict(pkg)
    tampered_pkg["ciphertext"] = base64.b64encode(raw_ct).decode("utf-8")
    with pytest.raises(InvalidTag):
        aes_gcm_decrypt(tampered_pkg, key)

    tampered_aad_pkg = dict(pkg)
    tampered_aad_pkg["record_id"] = str(uuid.uuid4())
    with pytest.raises(InvalidTag):
        aes_gcm_decrypt(tampered_aad_pkg, key)

def test_p4_t06_no_key_material_in_database():
    c, csrf_token, user_id = create_patient_session()
    record_id = str(uuid.uuid4())
    plaintext = b"PDF_CLINICAL_RECORD_SECRET_TEST"
    pkg, key = aes_gcm_encrypt(plaintext, record_id)

    key_b64 = base64.b64encode(key).decode("utf-8")

    upload_payload = {
        "record_id": record_id,
        "filename": "diagnostic.pdf",
        "file_type": "application/pdf",
        "file_size": len(plaintext),
        "package": pkg
    }

    res = c.post(
        "/records/upload",
        json=upload_payload,
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 201

    db = get_database()
    doc = db.records.find_one({"_id": record_id})
    assert doc is not None
    assert key_b64 not in str(doc)
    assert "key" not in doc
    assert "aes_key" not in doc

def test_p4_t07_entropy_sanity_check():
    c, csrf_token, user_id = create_patient_session()

    fake_bytes = b"A" * 2048
    fake_pkg = {
        "version": 1,
        "record_id": str(uuid.uuid4()),
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(os.urandom(12)).decode("utf-8"),
        "ciphertext": base64.b64encode(fake_bytes).decode("utf-8")
    }

    res_fake = c.post(
        "/records/upload",
        json={
            "record_id": fake_pkg["record_id"],
            "filename": "fake_low_entropy.pdf",
            "file_type": "application/pdf",
            "package": fake_pkg
        },
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_fake.status_code == 400
    assert "entropy" in res_fake.json()["detail"].lower()

    real_data = b"REAL_AUTHENTIC_MEDICAL_DATA" * 100
    real_rec_id = str(uuid.uuid4())
    real_pkg, key = aes_gcm_encrypt(real_data, real_rec_id)
    assert compute_shannon_entropy(base64.b64decode(real_pkg["ciphertext"])) >= 7.0

    res_real = c.post(
        "/records/upload",
        json={
            "record_id": real_rec_id,
            "filename": "real_encrypted.pdf",
            "file_type": "application/pdf",
            "package": real_pkg
        },
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_real.status_code == 201

def test_p4_t08_and_t09_rsa_oaep_self_test():
    aes_key = AESGCM.generate_key(bit_length=256)
    priv_key_1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_key_1 = priv_key_1.public_key()

    wrapped = rsa_oaep_wrap(aes_key, pub_key_1)
    unwrapped = rsa_oaep_unwrap(wrapped, priv_key_1)
    assert unwrapped == aes_key

    priv_key_2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(Exception):
        rsa_oaep_unwrap(wrapped, priv_key_2)

def test_p4_t10_reject_forbidden_key_fields():
    c, csrf_token, user_id = create_patient_session()
    forbidden_fields = ["aes_key", "key", "private_key", "secret"]

    for f_field in forbidden_fields:
        rec_id = str(uuid.uuid4())
        pkg, key = aes_gcm_encrypt(b"SENSITIVE_DATA", rec_id)
        pkg[f_field] = base64.b64encode(key).decode("utf-8")

        res = c.post(
            "/records/upload",
            json={
                "record_id": rec_id,
                "filename": "leak.pdf",
                "file_type": "application/pdf",
                "package": pkg
            },
            headers={"X-CSRF-Token": csrf_token}
        )
        assert res.status_code == 400
        assert f_field in res.json()["detail"].lower() or "forbidden" in res.json()["detail"].lower()

def test_p4_t11_encrypt_same_file_twice_produces_unique_iv_and_ciphertext():
    rec_id_1 = str(uuid.uuid4())
    rec_id_2 = str(uuid.uuid4())
    plaintext = b"IDENTICAL_FILE_BYTES_ENCRYPTION_TEST"

    pkg_1, _ = aes_gcm_encrypt(plaintext, rec_id_1)
    pkg_2, _ = aes_gcm_encrypt(plaintext, rec_id_2)

    assert pkg_1["iv"] != pkg_2["iv"]
    assert pkg_1["ciphertext"] != pkg_2["ciphertext"]

def test_p4_t12_crypto_parameter_report():
    c, csrf_token, user_id = create_patient_session()
    rec_id = str(uuid.uuid4())
    plaintext = b"PARAMETER_REPORT_SOURCE_FILE_BYTES"
    pkg, key = aes_gcm_encrypt(plaintext, rec_id)

    res_up = c.post(
        "/records/upload",
        json={
            "record_id": rec_id,
            "filename": "report_target.pdf",
            "file_type": "application/pdf",
            "package": pkg
        },
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_up.status_code == 201

    res_cert = c.get(f"/records/{rec_id}/certificate")
    assert res_cert.status_code == 200
    report = res_cert.json()
    assert report["report_name"] == "Crypto Parameter Report"
    assert report["algorithm"] == "AES-256-GCM"
    assert report["key_size_bits"] == 256
    assert report["iv_length_bits"] == 96
    assert report["tag_length_bits"] == 128
    assert "record_id" in report["aad_binding"]
    assert "disclaimer" in report
    assert "Self-check of declared parameters" in report["disclaimer"]

def test_p4_t13_record_id_mismatch_and_duplicate_rejection():
    c, csrf_token, user_id = create_patient_session()
    rec_id_1 = str(uuid.uuid4())
    rec_id_2 = str(uuid.uuid4())
    pkg, key = aes_gcm_encrypt(b"RECORD_ID_MISMATCH_DATA", rec_id_1)

    res_mismatch = c.post(
        "/records/upload",
        json={
            "record_id": rec_id_2,
            "filename": "mismatch.pdf",
            "file_type": "application/pdf",
            "package": pkg
        },
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_mismatch.status_code == 400
    assert "record_id" in res_mismatch.json()["detail"].lower()

    res_ok = c.post(
        "/records/upload",
        json={
            "record_id": rec_id_1,
            "filename": "first_upload.pdf",
            "file_type": "application/pdf",
            "package": pkg
        },
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_ok.status_code == 201

    res_duplicate = c.post(
        "/records/upload",
        json={
            "record_id": rec_id_1,
            "filename": "second_upload.pdf",
            "file_type": "application/pdf",
            "package": pkg
        },
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res_duplicate.status_code == 409

def test_p4_t14_passphrase_protected_vault_backup_roundtrip():
    import hashlib
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    vault_keys = {
        str(uuid.uuid4()): base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("utf-8"),
        str(uuid.uuid4()): base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("utf-8")
    }

    passphrase = b"PatientSecretPassphrase#2026"
    salt = os.urandom(16)
    iv = os.urandom(12)
    aad = b"medchain-vault-v1"

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=310000
    )
    derived_key = kdf.derive(passphrase)
    aesgcm = AESGCM(derived_key)
    plaintext_vault = json.dumps(vault_keys).encode("utf-8")
    encrypted_vault = aesgcm.encrypt(iv, plaintext_vault, aad)

    wrong_kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=310000
    )
    wrong_derived_key = wrong_kdf.derive(b"WrongPassphrase#9999")
    wrong_aesgcm = AESGCM(wrong_derived_key)
    with pytest.raises(InvalidTag):
        wrong_aesgcm.decrypt(iv, encrypted_vault, aad)

    restore_kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=310000
    )
    restored_key = restore_kdf.derive(passphrase)
    restore_aesgcm = AESGCM(restored_key)
    decrypted_vault_bytes = restore_aesgcm.decrypt(iv, encrypted_vault, aad)
    restored_vault = json.loads(decrypted_vault_bytes.decode("utf-8"))
    assert restored_vault == vault_keys

def test_p4_tampered_tag_and_corrupted_iv_fail_decryption():
    raw_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(raw_key)
    iv = os.urandom(12)
    record_id = str(uuid.uuid4())
    aad = record_id.encode("utf-8")
    plaintext = b"Clinical report data sensitive payload"

    ciphertext = aesgcm.encrypt(iv, plaintext, aad)
    assert len(ciphertext) == len(plaintext) + 16

    tampered_tag_ct = ciphertext[:-1] + bytes([ciphertext[-1] ^ 0x01])
    with pytest.raises(InvalidTag):
        aesgcm.decrypt(iv, tampered_tag_ct, aad)

    tampered_iv = bytearray(iv)
    tampered_iv[0] ^= 0x01
    with pytest.raises(InvalidTag):
        aesgcm.decrypt(bytes(tampered_iv), ciphertext, aad)

    tampered_aad = str(uuid.uuid4()).encode("utf-8")
    with pytest.raises(InvalidTag):
        aesgcm.decrypt(iv, ciphertext, tampered_aad)

    decrypted = aesgcm.decrypt(iv, ciphertext, aad)
    assert decrypted == plaintext
