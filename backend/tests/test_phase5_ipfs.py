import os
import uuid
import json
import base64
import hashlib
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.config import settings
from app.database import get_database
from app.services.ipfs_service import decode_cid_multihash, fetch_package_by_cid
from tests.crypto_test_helpers import aes_gcm_encrypt, aes_gcm_decrypt

def create_patient_session():
    c = TestClient(app)
    email = f"patient_p5_{uuid.uuid4().hex[:8]}@example.com"
    res = c.post("/auth/register", json={
        "name": "Phase 5 Patient",
        "email": email,
        "password": "PatientP5Password#2026",
        "role": "patient"
    })
    assert res.status_code == 201
    csrf_token = res.json()["csrf_token"]
    return c, csrf_token, res.json()["id"]

def test_p5_t01_upload_returns_ipfs_cid():
    c, csrf_token, user_id = create_patient_session()
    rec_id = str(uuid.uuid4())
    raw_file = b"%PDF-1.4\nSynthetic Patient Clinical Report For IPFS\n%%EOF"
    pkg, key = aes_gcm_encrypt(raw_file, rec_id)

    payload = {
        "record_id": rec_id,
        "filename": "clinical_ipfs_report.pdf",
        "file_type": "application/pdf",
        "file_size": len(raw_file),
        "package": pkg
    }

    res = c.post("/records/upload", json=payload, headers={"X-CSRF-Token": csrf_token})
    assert res.status_code == 201
    data = res.json()
    assert "ipfs_cid" in data
    assert data["ipfs_cid"] is not None
    assert data["ipfs_cid"].startswith("Qm")
    assert data["storage_backend"] in ["pinata", "local"]

def test_p5_t02_network_payload_contains_package_only():
    rec_id = str(uuid.uuid4())
    secret_marker = f"SECRET_PLAINTEXT_MARKER_{uuid.uuid4().hex}"
    raw_file = f"%PDF-1.4\n{secret_marker}\n%%EOF".encode("utf-8")
    pkg, key = aes_gcm_encrypt(raw_file, rec_id)

    payload = {
        "record_id": rec_id,
        "filename": "confidential_health.pdf",
        "file_type": "application/pdf",
        "package": pkg
    }

    serialized_payload = json.dumps(payload)
    assert secret_marker not in serialized_payload
    assert "key" not in payload["package"]
    assert "aes_key" not in payload["package"]
    assert "private_key" not in payload["package"]
    assert payload["package"]["algorithm"] == "AES-256-GCM"

def test_p5_t03_decode_cid_multihash_structure():
    c, csrf_token, user_id = create_patient_session()
    rec_id = str(uuid.uuid4())
    raw_file = b"%PDF-1.4\nMultihash CID Structural Decoding Test\n%%EOF"
    pkg, key = aes_gcm_encrypt(raw_file, rec_id)

    res = c.post("/records/upload", json={
        "record_id": rec_id,
        "filename": "multihash_test.pdf",
        "file_type": "application/pdf",
        "package": pkg
    }, headers={"X-CSRF-Token": csrf_token})
    assert res.status_code == 201

    cid = res.json()["ipfs_cid"]
    assert cid.startswith("Qm")

    decoded_info = decode_cid_multihash(cid)
    assert decoded_info["multihash_code"] == 0x12
    assert decoded_info["digest_length"] == 0x20
    assert len(decoded_info["digest_hex"]) == 64

def test_p5_t04_fetch_by_cid_hash_equals_package_hash():
    c, csrf_token, user_id = create_patient_session()
    rec_id = str(uuid.uuid4())
    raw_file = b"%PDF-1.4\nPackage Hash Integrity Recomputation\n%%EOF"
    pkg, key = aes_gcm_encrypt(raw_file, rec_id)

    res_up = c.post("/records/upload", json={
        "record_id": rec_id,
        "filename": "integrity_hash.pdf",
        "file_type": "application/pdf",
        "package": pkg
    }, headers={"X-CSRF-Token": csrf_token})
    assert res_up.status_code == 201
    cid = res_up.json()["ipfs_cid"]
    expected_hash = res_up.json()["package_hash"]

    res_cid = c.get(f"/records/ipfs/{cid}")
    assert res_cid.status_code == 200
    returned_bytes = res_cid.content

    computed_hash = hashlib.sha256(returned_bytes).hexdigest()
    assert computed_hash == expected_hash

def test_p5_t05_inspect_mongodb_fields():
    c, csrf_token, user_id = create_patient_session()
    rec_id = str(uuid.uuid4())
    raw_file = b"%PDF-1.4\nDatabase Document Field Audit\n%%EOF"
    pkg, key = aes_gcm_encrypt(raw_file, rec_id)

    res = c.post("/records/upload", json={
        "record_id": rec_id,
        "filename": "db_audit.pdf",
        "file_type": "application/pdf",
        "package": pkg
    }, headers={"X-CSRF-Token": csrf_token})
    assert res.status_code == 201

    db = get_database()
    doc = db.records.find_one({"_id": rec_id})
    assert doc is not None
    assert "ipfs_cid" in doc
    assert doc["ipfs_cid"].startswith("Qm")
    assert "package_hash" in doc
    assert len(doc["package_hash"]) == 64
    assert doc["storage_backend"] in ["pinata", "local"]

def test_p5_t06_storage_stats_endpoint():
    c, csrf_token, user_id = create_patient_session()
    res = c.get("/records/storage/stats")
    assert res.status_code == 200
    stats = res.json()
    assert "pin_count" in stats
    assert stats["pin_count"] >= 0
    assert "active_backend" in stats
    assert stats["active_backend"] in ["pinata", "local"]
    assert "gateway_reachable" in stats
    assert isinstance(stats["gateway_reachable"], bool)

def test_p5_t07_cid_payload_is_json_ciphertext_never_plaintext():
    c, csrf_token, user_id = create_patient_session()
    rec_id = str(uuid.uuid4())
    unique_secret = f"STRICT_NO_PLAINTEXT_SECRET_{uuid.uuid4().hex}"
    raw_file = f"%PDF-1.4\n{unique_secret}\n%%EOF".encode("utf-8")
    pkg, key = aes_gcm_encrypt(raw_file, rec_id)

    res = c.post("/records/upload", json={
        "record_id": rec_id,
        "filename": "never_plaintext.pdf",
        "file_type": "application/pdf",
        "package": pkg
    }, headers={"X-CSRF-Token": csrf_token})
    assert res.status_code == 201
    cid = res.json()["ipfs_cid"]

    res_fetch = c.get(f"/records/ipfs/{cid}")
    assert res_fetch.status_code == 200
    data_bytes = res_fetch.content

    assert unique_secret.encode("utf-8") not in data_bytes
    parsed_pkg = json.loads(data_bytes.decode("utf-8"))
    assert parsed_pkg["version"] == 1
    assert parsed_pkg["algorithm"] == "AES-256-GCM"
    assert "ciphertext" in parsed_pkg
    assert "iv" in parsed_pkg
    assert parsed_pkg["record_id"] == rec_id

def test_p5_t08_fetch_verify_hash_and_decrypt():
    c, csrf_token, user_id = create_patient_session()
    rec_id = str(uuid.uuid4())
    original_plaintext = b"%PDF-1.4\nEnd-to-End Client Fetch, Verify & Decrypt Test\n%%EOF"
    pkg, key = aes_gcm_encrypt(original_plaintext, rec_id)

    res_up = c.post("/records/upload", json={
        "record_id": rec_id,
        "filename": "e2e_decrypt.pdf",
        "file_type": "application/pdf",
        "package": pkg
    }, headers={"X-CSRF-Token": csrf_token})
    assert res_up.status_code == 201
    cid = res_up.json()["ipfs_cid"]
    expected_hash = res_up.json()["package_hash"]

    res_fetch = c.get(f"/records/ipfs/{cid}")
    assert res_fetch.status_code == 200
    fetched_bytes = res_fetch.content

    recomputed_hash = hashlib.sha256(fetched_bytes).hexdigest()
    assert recomputed_hash == expected_hash

    fetched_pkg = json.loads(fetched_bytes.decode("utf-8"))
    recovered_bytes = aes_gcm_decrypt(fetched_pkg, key)
    assert recovered_bytes == original_plaintext

def test_p5_t09_disable_pinata_credentials_upload_local_fallback():
    c, csrf_token, user_id = create_patient_session()
    rec_id = str(uuid.uuid4())
    raw_file = b"%PDF-1.4\nLocal Fallback Storage Verification\n%%EOF"
    pkg, key = aes_gcm_encrypt(raw_file, rec_id)

    orig_jwt = settings.PINATA_JWT
    try:
        settings.PINATA_JWT = ""
        res = c.post("/records/upload", json={
            "record_id": rec_id,
            "filename": "local_fallback.pdf",
            "file_type": "application/pdf",
            "package": pkg
        }, headers={"X-CSRF-Token": csrf_token})
        assert res.status_code == 201
        data = res.json()
        assert data["storage_backend"] == "local"
        assert data["ipfs_cid"].startswith("Qm")

        decoded = decode_cid_multihash(data["ipfs_cid"])
        assert decoded["multihash_code"] == 0x12
    finally:
        settings.PINATA_JWT = orig_jwt


def test_p5_ipfs_cid_authorization_and_cache_eviction():
    import base64
    import hashlib
    import uuid
    from fastapi.testclient import TestClient
    from app.main import app
    from app.services import ipfs_service

    client_a = TestClient(app)
    reg_a = client_a.post("/auth/register", json={
        "name": "IPFS Owner",
        "email": f"ipfs_a_{uuid.uuid4().hex[:8]}@example.com",
        "password": "IpfsOwnerPass#2026",
        "role": "patient",
    })
    assert reg_a.status_code == 201
    headers_a = {"X-CSRF-Token": client_a.cookies.get("csrf_token")}

    client_b = TestClient(app)
    reg_b = client_b.post("/auth/register", json={
        "name": "IPFS Intruder",
        "email": f"ipfs_b_{uuid.uuid4().hex[:8]}@example.com",
        "password": "IpfsOtherPass#2026",
        "role": "patient",
    })
    assert reg_b.status_code == 201

    client_doc = TestClient(app)
    reg_doc = client_doc.post("/auth/register", json={
        "name": "IPFS Doctor",
        "email": f"ipfs_d_{uuid.uuid4().hex[:8]}@example.com",
        "password": "IpfsDocPass#2026",
        "role": "doctor",
    })
    assert reg_doc.status_code == 201

    record_id = str(uuid.uuid4())
    from app.services.crypto_service import compute_canonical_package_hash
    package = {
        "version": 1,
        "record_id": record_id,
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(b"123456789012").decode("ascii"),
        "ciphertext": base64.b64encode(b"encrypted-ipfs-payload-bytes").decode("ascii"),
    }
    payload = {
        "record_id": record_id,
        "filename": "ipfs_auth_check.pdf",
        "file_type": "application/pdf",
        "file_size": 12,
        "package": package,
        "package_hash": compute_canonical_package_hash(package),
    }
    up = client_a.post("/records/upload", json=payload, headers=headers_a)
    assert up.status_code == 201
    cid = up.json()["ipfs_cid"]

    res_owner = client_a.get(f"/records/ipfs/{cid}")
    assert res_owner.status_code == 200
    assert res_owner.json()["ciphertext"] == package["ciphertext"]

    assert client_b.get(f"/records/ipfs/{cid}").status_code == 403
    assert client_doc.get(f"/records/ipfs/{cid}").status_code == 403
    assert client_a.get("/records/ipfs/invalid-cid-format").status_code == 400
    b58_alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    digest_num = int.from_bytes(b"\x12\x20" + hashlib.sha256(b"unused-record-blob-never-stored").digest(), "big")
    b58_chars = []
    while digest_num > 0:
        digest_num, rem = divmod(digest_num, 58)
        b58_chars.append(b58_alphabet[rem])
    missing_cid = "".join(reversed(b58_chars))
    assert client_a.get(f"/records/ipfs/{missing_cid}").status_code == 403

    assert cid in ipfs_service._memory_ipfs_blobs
    del_res = client_a.delete(f"/records/{record_id}", headers=headers_a)
    assert del_res.status_code == 200
    assert cid not in ipfs_service._memory_ipfs_blobs
    assert client_a.get(f"/records/ipfs/{cid}").status_code == 403


def test_production_ipfs_requires_pinata_no_silent_local_fallback(monkeypatch):
    """When local fallback is disabled without Pinata JWT, IPFS pinning fails loudly instead of faking CID."""
    import uuid
    import pytest
    from app.services import ipfs_service

    monkeypatch.setattr(ipfs_service.settings, "ALLOW_LOCAL_IPFS_FALLBACK", False)
    monkeypatch.setattr(ipfs_service.settings, "PINATA_JWT", "")
    with pytest.raises(RuntimeError):
        ipfs_service.pin_package_to_ipfs({"version": 1, "record_id": str(uuid.uuid4())}, str(uuid.uuid4()))


def test_production_settings_reject_default_hardhat_signer():
    """Production Settings validator rejects known public Hardhat test private keys."""
    import pytest
    from app.config import Settings

    with pytest.raises(ValueError) as exc_info:
        Settings(
            ENVIRONMENT="production",
            JWT_SECRET_KEY="P" * 48,
            MONGO_URI="mongodb://localhost:27017",
            ALLOW_INMEMORY_DB_FALLBACK=False,
            ALLOW_LOCAL_IPFS_FALLBACK=False,
            PINATA_JWT="test-pinata-jwt",
            COOKIE_SECURE=True,
            CORS_ORIGINS="https://medchain.example",
            RELAYER_PRIVATE_KEY="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
            ALLOW_DEMO_ACCOUNTS=False,
        )
    assert "RELAYER_PRIVATE_KEY" in str(exc_info.value)
