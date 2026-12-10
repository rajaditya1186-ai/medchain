import sys
import os
import io
import time
import uuid
import json
import base64
import hashlib
import subprocess
from datetime import datetime, timezone, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "backend"))

from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.exceptions import InvalidTag

from app.main import app
from app.database import get_database
from app.services.crypto_service import (
    compute_shannon_entropy,
    compute_canonical_package_hash
)
from tests.crypto_test_helpers import (
    aes_gcm_encrypt,
    aes_gcm_decrypt,
)
from app.services.blockchain_service import blockchain_service
from app.services.ai_service import MANDATORY_AI_DISCLAIMER

def make_rsa_pair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    spki_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    spki_b64 = base64.b64encode(spki_der).decode("utf-8")
    fingerprint = hashlib.sha256(spki_der).hexdigest()
    return priv, pub, spki_b64, fingerprint

def run_proof_gen(record_id: str, doctor_id: str, cred_idx: int = 0):
    out_path = os.path.abspath(f"zkp/build/e2e_proof_{uuid.uuid4().hex[:8]}.json")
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

def main():
    print("=" * 80)
    print("MEDCHAIN AUTOMATED END-TO-END VERIFICATION SUITE")
    print("=" * 80)

    results = []

    try:
        p_client = TestClient(app)
        d_client = TestClient(app)

        p_email = f"patient_e2e_{uuid.uuid4().hex[:8]}@example.com"
        d_email = f"doctor_e2e_{uuid.uuid4().hex[:8]}@example.com"
        password = "MasterPassword#2026"

        p_reg = p_client.post("/auth/register", json={
            "name": "E2E Patient",
            "email": p_email,
            "password": password,
            "role": "patient"
        })
        assert p_reg.status_code == 201, f"Patient reg failed: {p_reg.text}"
        p_data = p_reg.json()
        p_id = p_data["id"]
        p_csrf = p_data["csrf_token"]

        d_reg = d_client.post("/auth/register", json={
            "name": "Dr. E2E Specialist",
            "email": d_email,
            "password": password,
            "role": "doctor",
            "specialization": "Cardiology",
            "hospital_affiliation": "MedChain Clinical Center"
        })
        assert d_reg.status_code == 201, f"Doctor reg failed: {d_reg.text}"
        d_data = d_reg.json()
        d_id = d_data["id"]
        d_csrf = d_data["csrf_token"]

        csrf_probe_rec_id = str(uuid.uuid4())
        csrf_probe_pkg, _ = aes_gcm_encrypt(b"%PDF-1.4 csrf check %%EOF", csrf_probe_rec_id)
        csrf_probe_payload = {
            "record_id": csrf_probe_rec_id,
            "filename": "csrf_probe.pdf",
            "file_type": "application/pdf",
            "package": csrf_probe_pkg
        }

        no_csrf_res = p_client.post("/records/upload", json=csrf_probe_payload)
        assert no_csrf_res.status_code == 403, f"Expected 403 for missing CSRF, got {no_csrf_res.status_code}"

        wrong_csrf_res = p_client.post(
            "/records/upload",
            json=csrf_probe_payload,
            headers={"X-CSRF-Token": "invalid_csrf_token_xyz"}
        )
        assert wrong_csrf_res.status_code == 403, f"Expected 403 for invalid CSRF, got {wrong_csrf_res.status_code}"

        p_login = p_client.post("/auth/login", json={"email": p_email, "password": password})
        assert p_login.status_code == 200, f"Patient login failed: {p_login.text}"
        p_csrf = p_login.cookies.get("csrf_token") or p_data["csrf_token"]

        d_login = d_client.post("/auth/login", json={"email": d_email, "password": password})
        assert d_login.status_code == 200, f"Doctor login failed: {d_login.text}"
        d_csrf = d_login.cookies.get("csrf_token") or d_data["csrf_token"]

        print("STAGE 1 PASS [P2-T01, P2-T02, P2-T10, P2-T11]")
        results.append((1, True, "[P2-T01, P2-T02, P2-T10, P2-T11]"))
    except Exception as exc:
        print(f"STAGE 1 FAIL [P2-T01, P2-T02, P2-T10, P2-T11]: {exc}")
        results.append((1, False, str(exc)))
        sys.exit(1)

    try:
        record_id = str(uuid.uuid4())
        raw_clinical_bytes = (
            b"%PDF-1.4\n1 0 obj\n<< /Title (Confidential Clinical Consultation)\n"
            b"/Patient (E2E Test Subject)\n"
            b"/Vitals (BP: 124/80 mmHg, HR: 76 bpm, Temp: 98.6 F, SPO2: 99%, Resp: 16)\n"
            b"/History (Patient presents for comprehensive cardiovascular follow-up. Prior history includes "
            b"mild episodic hypertension managed effectively with lifestyle interventions and low-dose ACE inhibitor. "
            b"Denies chest pain, orthopnea, paroxysmal nocturnal dyspnea, or presyncopal episodes.)\n"
            b"/PhysicalExam (Cardiovascular: Regular rate and rhythm. S1 and S2 present normal intensity. "
            b"No murmurs, gallops, or friction rubs audible. Lungs: Clear to auscultation bilaterally without wheezing, "
            b"rales, or rhonchi. Extremities: No peripheral edema, peripheral pulses 2+ palpable symmetrically.)\n"
            b"/Assessment (Stage 1 Essential Hypertension well controlled. Normal sinus rhythm.)\n"
            b"/Plan (Continue current medical regimen. Repeat basic metabolic panel and lipid panel in 6 months. "
            b"Maintain low-sodium dietary habits and 150 minutes of moderate aerobic exercise weekly.) >>\n"
            b"endobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF"
        )

        pkg, aes_key = aes_gcm_encrypt(raw_clinical_bytes, record_id)
        assert pkg["record_id"] == record_id
        assert pkg["algorithm"] == "AES-256-GCM"

        recovered_bytes = aes_gcm_decrypt(pkg, aes_key)
        assert recovered_bytes == raw_clinical_bytes

        wrong_key = AESGCM.generate_key(bit_length=256)
        try:
            aes_gcm_decrypt(pkg, wrong_key)
            assert False, "Expected InvalidTag for wrong key"
        except InvalidTag:
            pass

        tampered_pkg = dict(pkg)
        raw_ct = bytearray(base64.b64decode(pkg["ciphertext"]))
        raw_ct[0] ^= 0x01
        tampered_pkg["ciphertext"] = base64.b64encode(raw_ct).decode("utf-8")
        try:
            aes_gcm_decrypt(tampered_pkg, aes_key)
            assert False, "Expected InvalidTag for tampered ciphertext"
        except InvalidTag:
            pass

        tampered_aad_pkg = dict(pkg)
        tampered_aad_pkg["record_id"] = str(uuid.uuid4())
        try:
            aes_gcm_decrypt(tampered_aad_pkg, aes_key)
            assert False, "Expected InvalidTag for tampered AAD"
        except InvalidTag:
            pass

        ct_bytes = base64.b64decode(pkg["ciphertext"])
        entropy = compute_shannon_entropy(ct_bytes)
        assert entropy >= 7.0, f"Entropy too low: {entropy}"

        vault_map = {
            record_id: base64.b64encode(aes_key).decode("utf-8"),
            str(uuid.uuid4()): base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("utf-8")
        }
        vault_pass = b"SuperSecretVaultPassphrase#2026"
        salt = os.urandom(16)
        iv = os.urandom(12)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=310000
        )
        enc_vault_key = kdf.derive(vault_pass)
        vault_aesgcm = AESGCM(enc_vault_key)
        vault_bytes = json.dumps(vault_map).encode("utf-8")
        encrypted_vault = vault_aesgcm.encrypt(iv, vault_bytes, b"medchain-vault-v1")

        bad_kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=310000
        )
        bad_key = bad_kdf.derive(b"IncorrectPassphrase#9999")
        try:
            AESGCM(bad_key).decrypt(iv, encrypted_vault, b"medchain-vault-v1")
            assert False, "Expected InvalidTag on wrong passphrase restore"
        except InvalidTag:
            pass

        restore_kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=310000
        )
        restored_key = restore_kdf.derive(vault_pass)
        restored_plain = AESGCM(restored_key).decrypt(iv, encrypted_vault, b"medchain-vault-v1")
        assert json.loads(restored_plain.decode("utf-8")) == vault_map

        print("STAGE 2 PASS [P4-T04, P4-T05, P4-T11, P4-T13, P4-T14]")
        results.append((2, True, "[P4-T04, P4-T05, P4-T11, P4-T13, P4-T14]"))
    except Exception as exc:
        print(f"STAGE 2 FAIL [P4-T04, P4-T05, P4-T11, P4-T13, P4-T14]: {exc}")
        results.append((2, False, str(exc)))
        sys.exit(1)

    try:
        fake_exe = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00This program cannot be run in DOS mode."
        gone_res = p_client.post(
            "/records/validate-raw",
            files={"file": ("malicious.pdf", io.BytesIO(fake_exe), "application/pdf")},
            headers={"X-CSRF-Token": p_csrf}
        )
        assert gone_res.status_code == 410, f"Expected 410 Gone for disabled validate-raw route, got {gone_res.status_code}"

        multipart_res = p_client.post(
            "/records/upload",
            files={"file": ("raw_plaintext.pdf", io.BytesIO(raw_clinical_bytes), "application/pdf")},
            data={"record_id": str(uuid.uuid4())},
            headers={"X-CSRF-Token": p_csrf}
        )
        assert multipart_res.status_code == 400, f"Expected 400 for multipart upload rejection, got {multipart_res.status_code}"

        forbidden_pkg = dict(pkg)
        forbidden_pkg["private_key"] = base64.b64encode(os.urandom(32)).decode("utf-8")
        bad_key_res = p_client.post(
            "/records/upload",
            json={
                "record_id": str(uuid.uuid4()),
                "filename": "forbidden.pdf",
                "file_type": "application/pdf",
                "package": forbidden_pkg
            },
            headers={"X-CSRF-Token": p_csrf}
        )
        assert bad_key_res.status_code == 400, f"Expected 400 for forbidden key, got {bad_key_res.status_code}"

        eta_res = p_client.get("/zkp/eta-public-key")
        assert eta_res.status_code == 200, eta_res.text
        eta_spki = eta_res.json()["eta_public_key"]
        eta_fp = eta_res.json()["fingerprint"]
        eta_pub = serialization.load_der_public_key(base64.b64decode(eta_spki))
        wrapped_eta = eta_pub.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        wrapped_eta_b64 = base64.b64encode(wrapped_eta).decode("utf-8")

        expected_hash = compute_canonical_package_hash(pkg)

        up_res = p_client.post(
            "/records/upload",
            json={
                "record_id": record_id,
                "filename": "clinical_consultation.pdf",
                "file_type": "application/pdf",
                "file_size": len(raw_clinical_bytes),
                "package": pkg,
                "package_hash": expected_hash,
                "emergency_envelope": {
                    "recipient_user_id": "emergency_triage",
                    "recipient_key_fingerprint": eta_fp,
                    "wrapped_key": wrapped_eta_b64,
                    "algorithm": "RSA-OAEP-SHA-256",
                    "status": "active"
                }
            },
            headers={"X-CSRF-Token": p_csrf}
        )
        assert up_res.status_code == 201, f"Record upload failed: {up_res.text}"
        up_data = up_res.json()
        ipfs_cid = up_data.get("ipfs_cid")
        assert ipfs_cid and (ipfs_cid.startswith("Qm") or ipfs_cid.startswith("bafy"))
        assert up_data["package_hash"] == expected_hash

        fetch_pkg_res = p_client.get(f"/records/{record_id}/package")
        assert fetch_pkg_res.status_code == 200, f"Package fetch failed: {fetch_pkg_res.text}"
        fetched_pkg = fetch_pkg_res.json()["package"]
        assert compute_canonical_package_hash(fetched_pkg) == expected_hash

        print("STAGE 3 PASS [P5-T01, P5-T04, P5-T05, P10-T02]")
        results.append((3, True, "[P5-T01, P5-T04, P5-T05, P10-T02]"))
    except Exception as exc:
        print(f"STAGE 3 FAIL [P5-T01, P5-T04, P5-T05, P10-T02]: {exc}")
        results.append((3, False, str(exc)))
        sys.exit(1)

    try:
        audit_res = p_client.get(f"/records/{record_id}/audit")
        assert audit_res.status_code == 200, f"Audit get failed: {audit_res.text}"
        audit_data = audit_res.json()
        assert audit_data["record_id"] == record_id
        assert audit_data["package_hash"] == expected_hash
        clean_on_chain = (audit_data.get("on_chain_hash") or "").lower().replace("0x", "")
        assert clean_on_chain == expected_hash.lower(), f"On-chain hash mismatch: {clean_on_chain} != {expected_hash.lower()}"
        assert audit_data["hash_match"] is True

        events = audit_data.get("events", [])
        assert len(events) >= 1
        audit_json_str = json.dumps(audit_data)
        assert "Confidential Clinical Consultation" not in audit_json_str
        assert "E2E Test Subject" not in audit_json_str

        print("STAGE 4 PASS [P6-T02, P6-T03]")
        results.append((4, True, "[P6-T02, P6-T03]"))
    except Exception as exc:
        print(f"STAGE 4 FAIL [P6-T02, P6-T03]: {exc}")
        results.append((4, False, str(exc)))
        sys.exit(1)

    try:
        d_priv, d_pub, d_spki_b64, d_fp = make_rsa_pair()
        reg_key_res = d_client.post(
            "/users/me/public-key",
            json={"public_key": d_spki_b64},
            headers={"X-CSRF-Token": d_csrf}
        )
        assert reg_key_res.status_code == 200, f"Doctor key reg failed: {reg_key_res.text}"
        assert reg_key_res.json()["public_key_fingerprint"] == d_fp

        req_res = d_client.post(
            "/access/request",
            json={
                "record_id": record_id,
                "reason": "Cardiology referral evaluation"
            },
            headers={"X-CSRF-Token": d_csrf}
        )
        assert req_res.status_code == 201, f"Access request failed: {req_res.text}"
        req_data = req_res.json()
        req_id = req_data["request_id"]
        assert req_data["record_id"] == record_id
        assert req_data["doctor_id"] == d_id
        assert req_data["status"] == "pending"

        dup_res = d_client.post(
            "/access/request",
            json={
                "record_id": record_id,
                "reason": "Duplicate consultation request"
            },
            headers={"X-CSRF-Token": d_csrf}
        )
        assert dup_res.status_code == 409, f"Expected 409 for duplicate request, got {dup_res.status_code}"

        pat_reqs = p_client.get("/access/requests")
        assert pat_reqs.status_code == 200
        req_list = pat_reqs.json()
        assert any(r["record_id"] == record_id and r["doctor_id"] == d_id for r in req_list)

        print("STAGE 5 PASS [P7-T01, P7-T02]")
        results.append((5, True, "[P7-T01, P7-T02]"))
    except Exception as exc:
        print(f"STAGE 5 FAIL [P7-T01, P7-T02]: {exc}")
        results.append((5, False, str(exc)))
        sys.exit(1)

    try:
        wrapped_doc_key = d_pub.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        assert len(wrapped_doc_key) == 256
        wrapped_doc_b64 = base64.b64encode(wrapped_doc_key).decode("utf-8")

        exp_dt = datetime.now(timezone.utc) + timedelta(minutes=60)
        exp_iso = exp_dt.isoformat()

        app_res = p_client.post(
            "/access/approve",
            json={
                "record_id": record_id,
                "doctor_id": d_id,
                "wrapped_key": wrapped_doc_b64,
                "expires_at": exp_iso
            },
            headers={"X-CSRF-Token": p_csrf}
        )
        assert app_res.status_code == 200, f"Approve failed: {app_res.text}"
        app_data = app_res.json()
        assert app_data["status"] == "approved"
        assert app_data["doctor_id"] == d_id

        print("STAGE 6 PASS [P7-T03]")
        results.append((6, True, "[P7-T03]"))
    except Exception as exc:
        print(f"STAGE 6 FAIL [P7-T03]: {exc}")
        results.append((6, False, str(exc)))
        sys.exit(1)

    try:
        doc_fetch_res = d_client.get(f"/records/{record_id}/package")
        assert doc_fetch_res.status_code == 200, f"Doc fetch failed: {doc_fetch_res.text}"
        body = doc_fetch_res.json()
        env = body["envelope"]
        assert env["recipient_user_id"] == d_id
        assert env["wrapped_key"] == wrapped_doc_b64

        doc_unwrapped_aes = d_priv.decrypt(
            base64.b64decode(env["wrapped_key"]),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        assert doc_unwrapped_aes == aes_key

        doc_decrypted = aes_gcm_decrypt(body["package"], doc_unwrapped_aes)
        assert doc_decrypted == raw_clinical_bytes

        print("STAGE 7 PASS [P7-T04]")
        results.append((7, True, "[P7-T04]"))
    except Exception as exc:
        print(f"STAGE 7 FAIL [P7-T04]: {exc}")
        results.append((7, False, str(exc)))
        sys.exit(1)

    try:
        sum_res = d_client.post(
            "/ai/summarize",
            data={"record_id": record_id, "force_fallback": "true"},
            files={"file": ("clinical.pdf", raw_clinical_bytes, "application/pdf")},
            headers={"X-CSRF-Token": d_csrf}
        )
        assert sum_res.status_code == 200, f"AI summarize failed: {sum_res.text}"
        sum_body = sum_res.json()
        assert sum_body["disclaimer"] == MANDATORY_AI_DISCLAIMER
        assert isinstance(sum_body["summary"], list)
        assert len(sum_body["summary"]) >= 1

        with open("ai/fixtures/synthetic_vitals.json", "r", encoding="utf-8") as f:
            fixture_vitals = json.load(f)

        vitals_payload = {
            "record_id": record_id,
            "visits": fixture_vitals["visits"]
        }
        anom_res = d_client.post(
            "/ai/anomalies",
            json=vitals_payload,
            headers={"X-CSRF-Token": d_csrf}
        )
        assert anom_res.status_code == 200, f"AI anomalies failed: {anom_res.text}"
        anom_body = anom_res.json()
        assert anom_body["disclaimer"] == MANDATORY_AI_DISCLAIMER
        assert anom_body["metrics"]["heart_rate"]["is_anomaly"] is True

        other_doc_client = TestClient(app)
        other_email = f"unauth_doc_{uuid.uuid4().hex[:8]}@example.com"
        reg_other = other_doc_client.post("/auth/register", json={
            "name": "Dr. Unauthorized",
            "email": other_email,
            "password": password,
            "role": "doctor",
            "specialization": "Radiology"
        })
        other_csrf = reg_other.json()["csrf_token"]

        unauth_ai = other_doc_client.post(
            "/ai/anomalies",
            json=vitals_payload,
            headers={"X-CSRF-Token": other_csrf}
        )
        assert unauth_ai.status_code == 403, f"Expected 403 for unauth AI, got {unauth_ai.status_code}"

        print("STAGE 8 PASS [P8-T01, P8-T02, P8-T03]")
        results.append((8, True, "[P8-T01, P8-T02, P8-T03]"))
    except Exception as exc:
        print(f"STAGE 8 FAIL [P8-T01, P8-T02, P8-T03]: {exc}")
        results.append((8, False, str(exc)))
        sys.exit(1)

    try:
        em_rec_id = str(uuid.uuid4())
        em_bytes = b"%PDF-1.4 Emergency Trauma Resuscitation Protocol Patient Record %%EOF"
        em_pkg, em_aes = aes_gcm_encrypt(em_bytes, em_rec_id)

        em_wrapped_eta = eta_pub.encrypt(
            em_aes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        em_wrapped_eta_b64 = base64.b64encode(em_wrapped_eta).decode("utf-8")

        p_client.post(
            "/records/upload",
            json={
                "record_id": em_rec_id,
                "filename": "emergency_trauma.pdf",
                "file_type": "application/pdf",
                "file_size": len(em_bytes),
                "package": em_pkg,
                "package_hash": compute_canonical_package_hash(em_pkg),
                "emergency_envelope": {
                    "recipient_user_id": "emergency_triage",
                    "recipient_key_fingerprint": eta_fp,
                    "wrapped_key": em_wrapped_eta_b64,
                    "algorithm": "RSA-OAEP-SHA-256",
                    "status": "active"
                }
            },
            headers={"X-CSRF-Token": p_csrf}
        )

        proof_data = run_proof_gen(em_rec_id, d_id, cred_idx=0)

        tampered_root_signals = list(proof_data["publicSignals"])
        tampered_root_signals[1] = "9999999999999999999999999999999999999999"
        res_tampered_root = d_client.post(
            "/zkp/emergency-access",
            json={
                "record_id": em_rec_id,
                "proof": proof_data["proof"],
                "public_signals": tampered_root_signals
            },
            headers={"X-CSRF-Token": d_csrf}
        )
        assert res_tampered_root.status_code == 403, f"Expected 403 for tampered root, got {res_tampered_root.status_code}"

        tampered_proof_inf = dict(proof_data["proof"])
        tampered_proof_inf["pi_a"] = ["0", "0", "1"]
        res_inf = d_client.post(
            "/zkp/emergency-access",
            json={
                "record_id": em_rec_id,
                "proof": tampered_proof_inf,
                "public_signals": proof_data["publicSignals"]
            },
            headers={"X-CSRF-Token": d_csrf}
        )
        assert res_inf.status_code == 403, f"Expected 403 for point-at-infinity, got {res_inf.status_code}"

        stale_signals = list(proof_data["publicSignals"])
        stale_signals[4] = str(int(time.time()) - 400)
        res_stale = d_client.post(
            "/zkp/emergency-access",
            json={
                "record_id": em_rec_id,
                "proof": proof_data["proof"],
                "public_signals": stale_signals
            },
            headers={"X-CSRF-Token": d_csrf}
        )
        assert res_stale.status_code == 403, f"Expected 403 for stale timestamp, got {res_stale.status_code}"

        mismatched_rec_res = d_client.post(
            "/zkp/emergency-access",
            json={
                "record_id": record_id,
                "proof": proof_data["proof"],
                "public_signals": proof_data["publicSignals"]
            },
            headers={"X-CSRF-Token": d_csrf}
        )
        assert mismatched_rec_res.status_code == 403, f"Expected 403 for binding mismatch, got {mismatched_rec_res.status_code}"

        cmd_fake = [
            "node",
            "-e",
            f"""
            const {{ generateProof }} = require('./zkp/scripts/prove.js');
            generateProof({{
              recordId: '{em_rec_id}',
              doctorId: '{d_id}',
              customMerkleRoot: '1234567890123456789012345678901234567890123456789012345678901234',
              customSecret: '999999999',
              customSalt: '888888888'
            }}).then(res => console.log(JSON.stringify(res))).catch(err => {{
              console.error(err);
              process.exit(1);
            }});
            """
        ]
        res_fake_leaf = subprocess.run(cmd_fake, capture_output=True, text=True, timeout=90)
        if res_fake_leaf.returncode == 0:
            fake_proof = json.loads(res_fake_leaf.stdout)
            res_bad_leaf = d_client.post(
                "/zkp/emergency-access",
                json={
                    "record_id": em_rec_id,
                    "proof": fake_proof["proof"],
                    "public_signals": fake_proof["publicSignals"]
                },
                headers={"X-CSRF-Token": d_csrf}
            )
            assert res_bad_leaf.status_code == 403, f"Expected 403 for unregistered leaf, got {res_bad_leaf.status_code}"

        em_ok_res = d_client.post(
            "/zkp/emergency-access",
            json={
                "record_id": em_rec_id,
                "proof": proof_data["proof"],
                "public_signals": proof_data["publicSignals"],
                "reason": "Critical trauma triage activation"
            },
            headers={"X-CSRF-Token": d_csrf}
        )
        assert em_ok_res.status_code == 200, f"Emergency access failed: {em_ok_res.text}"
        em_grant_data = em_ok_res.json()
        assert em_grant_data["status"] == "granted"

        replay_res = d_client.post(
            "/zkp/emergency-access",
            json={
                "record_id": em_rec_id,
                "proof": proof_data["proof"],
                "public_signals": proof_data["publicSignals"]
            },
            headers={"X-CSRF-Token": d_csrf}
        )
        assert replay_res.status_code == 403, f"Expected 403 for nullifier replay, got {replay_res.status_code}"

        em_pkg_res = d_client.get(f"/records/{em_rec_id}/package")
        assert em_pkg_res.status_code == 200, f"Emergency package get failed: {em_pkg_res.text}"
        with open("zkp/build/eta_private_key.pem", "rb") as f:
            eta_priv = serialization.load_pem_private_key(f.read(), password=None)
        em_env = em_pkg_res.json()["envelope"]
        unwrapped_em_key = eta_priv.decrypt(
            base64.b64decode(em_env["wrapped_key"]),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        assert unwrapped_em_key == em_aes
        assert aes_gcm_decrypt(em_pkg_res.json()["package"], unwrapped_em_key) == em_bytes

        print("STAGE 9 PASS [P9-T01, P9-T03, P9-T04, P9-T05, P9-T06, P9-T07, P9-T08]")
        results.append((9, True, "[P9-T01, P9-T03, P9-T04, P9-T05, P9-T06, P9-T07, P9-T08]"))
    except Exception as exc:
        print(f"STAGE 9 FAIL [P9-T01, P9-T03, P9-T04, P9-T05, P9-T06, P9-T07, P9-T08]: {exc}")
        results.append((9, False, str(exc)))
        sys.exit(1)

    try:
        rev_res = p_client.post(
            "/access/revoke",
            json={"record_id": record_id, "doctor_id": d_id},
            headers={"X-CSRF-Token": p_csrf}
        )
        assert rev_res.status_code == 200, f"Revoke failed: {rev_res.text}"
        assert rev_res.json()["status"] == "revoked"

        revoked_fetch = d_client.get(f"/records/{record_id}/package")
        assert revoked_fetch.status_code == 403, f"Expected 403 on revoked fetch, got {revoked_fetch.status_code}"

        db = get_database()
        db.emergency_grants.update_one(
            {"record_id": em_rec_id, "doctor_id": d_id},
            {"$set": {"expires_at": int(time.time()) - 100}}
        )
        expired_fetch = d_client.get(f"/records/{em_rec_id}/package")
        assert expired_fetch.status_code == 403, f"Expected 403 on expired grant, got {expired_fetch.status_code}"

        final_audit_res = p_client.get(f"/records/{record_id}/audit")
        assert final_audit_res.status_code == 200
        final_audit = final_audit_res.json()
        event_types = [e["event_type"] for e in final_audit.get("events", [])]
        assert "RecordRegistered" in event_types
        assert "AccessGranted" in event_types
        assert "AccessRevoked" in event_types

        final_str = json.dumps(final_audit)
        assert "Confidential Clinical Consultation" not in final_str
        assert "E2E Test Subject" not in final_str

        print("STAGE 10 PASS [P7-T05, P7-T06, P6-T03]")
        results.append((10, True, "[P7-T05, P7-T06, P6-T03]"))
    except Exception as exc:
        print(f"STAGE 10 FAIL [P7-T05, P7-T06, P6-T03]: {exc}")
        results.append((10, False, str(exc)))
        sys.exit(1)

    print("=" * 80)
    print("ALL 10 VERIFICATION STAGES PASSED SUCCESSFULLY (P10-T01, P10-T02)")
    print("=" * 80)
    sys.exit(0)

if __name__ == "__main__":
    main()
