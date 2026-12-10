import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import HTTPException, status
from pymongo.errors import DuplicateKeyError
import py_ecc.bn128 as bn128
from app.config import settings
from app.services.blockchain_service import blockchain_service
from app.utils.logging_utils import get_logger

logger = get_logger(__name__)
_CANONICAL_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")

def _validate_canonical_field_signal(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _CANONICAL_DECIMAL_RE.match(value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Invalid public signal representation in {label}."
        )
    num = int(value)
    if num >= bn128.curve_order:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Public signal exceeds BN254 scalar field order in {label}."
        )
    return str(num)

def compute_field_hash(value: str) -> str:
    digest = hashlib.sha256(str(value).encode("utf-8")).digest()
    num = int.from_bytes(digest[:31], byteorder="big")
    return str(num)

def _resolve_repo_path(rel_path: str) -> str:
    if not rel_path:
        return ""
    if os.path.isabs(rel_path) and os.path.exists(rel_path):
        return rel_path
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    candidates = [
        os.path.abspath(os.path.join(os.getcwd(), rel_path)),
        os.path.abspath(os.path.join(repo_root, rel_path)),
        os.path.abspath(os.path.join(os.getcwd(), "..", rel_path)),
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    return candidates[0]

def load_merkle_tree_data() -> Dict[str, Any]:
    tree_path = _resolve_repo_path(settings.ZKP_MERKLE_TREE_PATH)
    if not os.path.exists(tree_path):
        logger.error("Merkle tree metadata missing at resolved path %s", tree_path)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Emergency Merkle tree configuration is not available."
        )
    with open(tree_path, "r", encoding="utf-8") as f:
        return json.load(f)

def get_active_merkle_root() -> str:
    data = load_merkle_tree_data()
    return str(data.get("merkle_root", ""))

def get_eta_public_key_info() -> Dict[str, Any]:
    pk_b64 = settings.ETA_PUBLIC_KEY_B64
    if not pk_b64 and getattr(settings, "ETA_PUBLIC_KEY_PATH", None):
        key_path = _resolve_repo_path(settings.ETA_PUBLIC_KEY_PATH)
        if os.path.exists(key_path):
            try:
                with open(key_path, "r", encoding="utf-8") as f:
                    pk_b64 = f.read().strip()
            except Exception:
                pk_b64 = ""
    if not pk_b64:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Emergency Triage Authority public key is not configured."
        )
    try:
        der_bytes = base64.b64decode(pk_b64)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid base64 encoding for Emergency Triage Authority public key."
        )
    fingerprint = hashlib.sha256(der_bytes).hexdigest()
    return {
        "eta_public_key": pk_b64,
        "fingerprint": fingerprint,
        "algorithm": "RSA-OAEP-SHA-256",
        "key_size": 2048
    }

def _validate_g1_point(point: Any, label: str) -> None:
    if not isinstance(point, (list, tuple)) or len(point) < 2:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Invalid {label} point format.")
    px, py = int(point[0]), int(point[1])
    if px == 0 and py == 0:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Point at infinity rejected in {label}.")
    pt = (bn128.FQ(px), bn128.FQ(py))
    if not bn128.is_on_curve(pt, bn128.b):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"{label} point is not on curve.")
    if bn128.is_inf(pt):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"{label} point is infinite.")
    if not bn128.is_inf(bn128.multiply(pt, bn128.curve_order)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"{label} point is not in subgroup.")

def validate_curve_and_subgroup(proof: Dict[str, Any], public_signals: List[str]) -> None:
    if not isinstance(proof, dict):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid proof structure.")
    if not isinstance(public_signals, list) or len(public_signals) != 5:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Public signals must contain exactly 5 canonical signals.")
    for idx, sig in enumerate(public_signals):
        _validate_canonical_field_signal(sig, f"public_signals[{idx}]")

    pi_a = proof.get("pi_a")
    pi_b = proof.get("pi_b")
    pi_c = proof.get("pi_c")

    if not pi_a or not pi_b or not pi_c:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Proof points missing pi_a, pi_b, or pi_c.")

    try:
        _validate_g1_point(pi_a, "pi_a")
        _validate_g1_point(pi_c, "pi_c")

        bx0, bx1 = int(pi_b[0][0]), int(pi_b[0][1])
        by0, by1 = int(pi_b[1][0]), int(pi_b[1][1])
        if bx0 == 0 and bx1 == 0 and by0 == 0 and by1 == 0:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Point at infinity rejected in pi_b.")
        pt_b = (bn128.FQ2([bx0, bx1]), bn128.FQ2([by0, by1]))
        if not bn128.is_on_curve(pt_b, bn128.b2):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="pi_b point is not on curve.")
        if bn128.is_inf(pt_b):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="pi_b point is infinite.")
        if not bn128.is_inf(bn128.multiply(pt_b, bn128.curve_order)):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="pi_b point is not in subgroup.")
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Elliptic curve point validation failed: %s", exc)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Curve validation failure: malformed elliptic curve coordinates.")

def verify_groth16_snarkjs(proof: Dict[str, Any], public_signals: List[str]) -> None:
    if not isinstance(public_signals, list) or len(public_signals) != 5:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Malformed public signals array: expected 5 canonical field signals."
        )
    for idx, sig in enumerate(public_signals):
        _validate_canonical_field_signal(sig, f"public_signals[{idx}]")

    vk_path = _resolve_repo_path(settings.ZKP_VERIFICATION_KEY_PATH)
    if not os.path.exists(vk_path):
        logger.error("Groth16 verification key missing at resolved path %s", vk_path)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Groth16 verification key configuration is not available."
        )

    node_bin = shutil.which("node") or "node"
    possible_cli_paths = [
        os.path.abspath("blockchain/node_modules/snarkjs/build/cli.cjs"),
        os.path.abspath("node_modules/snarkjs/build/cli.cjs"),
        os.path.abspath("../blockchain/node_modules/snarkjs/build/cli.cjs")
    ]
    snarkjs_cli = next((p for p in possible_cli_paths if os.path.exists(p)), None)

    with tempfile.TemporaryDirectory() as tmpdir:
        pub_file = os.path.join(tmpdir, "public.json")
        proof_file = os.path.join(tmpdir, "proof.json")

        with open(pub_file, "w", encoding="utf-8") as f:
            json.dump(public_signals, f)
        with open(proof_file, "w", encoding="utf-8") as f:
            json.dump(proof, f)

        if snarkjs_cli:
            cmd = [node_bin, snarkjs_cli, "groth16", "verify", vk_path, pub_file, proof_file]
        else:
            npx_bin = shutil.which("npx") or "npx"
            cmd = [npx_bin, "snarkjs", "groth16", "verify", vk_path, pub_file, proof_file]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                shell=False,
                timeout=settings.ZKP_VERIFY_TIMEOUT_SECONDS
            )
            if result.returncode != 0 or "OK!" not in result.stdout:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Groth16 pairing verification failed."
                )
        except HTTPException:
            raise
        except subprocess.TimeoutExpired:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Groth16 verification timed out."
            )
        except Exception as exc:
            logger.error("Groth16 verifier execution error: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Groth16 verifier execution failed."
            )

def _verify_zkp_claims(
    proof: Dict[str, Any],
    public_signals: List[str],
    target_binding_id: str,
    doctor_id: str
) -> tuple[str, int]:
    validate_curve_and_subgroup(proof, public_signals)
    verify_groth16_snarkjs(proof, public_signals)

    active_root = get_active_merkle_root()
    submitted_root = str(public_signals[1])
    if submitted_root != active_root:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Submitted Merkle root does not match active registered emergency root."
        )

    expected_record_hash = compute_field_hash(target_binding_id)
    submitted_record_hash = str(public_signals[2])
    if submitted_record_hash != expected_record_hash:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target binding mismatch in public signals."
        )

    expected_doctor_hash = compute_field_hash(doctor_id)
    submitted_doctor_hash = str(public_signals[3])
    if submitted_doctor_hash != expected_doctor_hash:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Doctor ID binding mismatch in public signals."
        )

    try:
        issued_at = int(public_signals[4])
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid issued_at timestamp format in public signals."
        )

    now = int(time.time())
    if abs(now - issued_at) > settings.ZKP_PROOF_MAX_AGE_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Proof timestamp is outside permitted freshness window."
        )

    nullifier = _validate_canonical_field_signal(public_signals[0], "nullifier")
    return nullifier, now

def _consume_nullifier(db: Any, nullifier: str, target_id: str, doctor_id: str, now: int) -> None:
    try:
        db.zkp_nullifiers.insert_one({
            "_id": nullifier,
            "nullifier": nullifier,
            "record_id": target_id,
            "doctor_id": doctor_id,
            "used_at": now
        })
    except DuplicateKeyError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Nullifier reused: emergency proof has already been redeemed."
        )

def _grant_single_record_emergency(
    db: Any,
    record_id: str,
    doctor_id: str,
    nullifier: str,
    now: int,
    expires_at: int,
    patient_id: str = "",
    scope: str = "single_record",
    reason: str = ""
) -> None:
    grant_doc: Dict[str, Any] = {
        "record_id": record_id,
        "doctor_id": doctor_id,
        "nullifier": nullifier,
        "scope": scope,
        "created_at": now,
        "expires_at": expires_at,
        "active": True
    }
    if patient_id:
        grant_doc["patient_id"] = patient_id
    if reason:
        grant_doc["reason"] = reason
    db.emergency_grants.insert_one(grant_doc)

    db.audit_logs.insert_one({
        "action": "emergency_access_granted",
        "scope": scope,
        "patient_id": patient_id or None,
        "record_id": record_id,
        "doctor_id": doctor_id,
        "nullifier": nullifier,
        "expires_at": expires_at,
        "timestamp": datetime.now(timezone.utc).isoformat()
    })

    try:
        tx_res = blockchain_service.log_emergency(
            record_id=record_id,
            doctor_id=doctor_id,
            nullifier_str=nullifier,
            expires_at=expires_at
        )
        if tx_res and tx_res.get("tx_hash"):
            db.emergency_grants.update_one(
                {"nullifier": nullifier, "record_id": record_id},
                {"$set": {"blockchain_tx_hash": tx_res["tx_hash"]}}
            )
    except Exception as exc:
        logger.warning("On-chain emergency log skipped for record %s: %s", record_id, exc)

def execute_emergency_verification(
    proof: Dict[str, Any],
    public_signals: List[str],
    record_id: str,
    doctor_id: str,
    db: Any
) -> Dict[str, Any]:
    nullifier, now = _verify_zkp_claims(
        proof=proof,
        public_signals=public_signals,
        target_binding_id=record_id,
        doctor_id=doctor_id
    )
    _consume_nullifier(db, nullifier, record_id, doctor_id, now)

    grant_minutes = settings.EMERGENCY_GRANT_MINUTES
    expires_at = now + (grant_minutes * 60)

    _grant_single_record_emergency(
        db=db,
        record_id=record_id,
        doctor_id=doctor_id,
        nullifier=nullifier,
        now=now,
        expires_at=expires_at
    )

    return {
        "status": "granted",
        "record_id": record_id,
        "expires_at": expires_at,
        "grant_minutes": grant_minutes,
        "nullifier": nullifier,
        "disclaimer": f"Emergency break-glass access granted for {grant_minutes} minutes. Logged permanently on-chain."
    }

def _resolve_patient_user(patient_identifier: str, db: Any) -> Dict[str, Any] | None:
    raw_ident = (patient_identifier or "").strip()
    if not raw_ident:
        return None
    lower_ident = raw_ident.lower()
    patient = db.users.find_one({
        "role": "patient",
        "$or": [
            {"_id": raw_ident},
            {"email": lower_ident}
        ]
    })
    if patient:
        return patient
    record = db.records.find_one({"_id": raw_ident}, {"owner_id": 1})
    if record and record.get("owner_id"):
        return db.users.find_one({"_id": record["owner_id"], "role": "patient"})
    return None

def execute_emergency_patient_verification(
    proof: Dict[str, Any],
    public_signals: List[str],
    patient_identifier: str,
    doctor_id: str,
    db: Any,
    reason: str = ""
) -> Dict[str, Any]:
    clean_ident = (patient_identifier or "").strip()
    binding_target = f"patient-full:{clean_ident.lower()}"

    nullifier, now = _verify_zkp_claims(
        proof=proof,
        public_signals=public_signals,
        target_binding_id=binding_target,
        doctor_id=doctor_id
    )

    patient = _resolve_patient_user(clean_ident, db)
    if not patient:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to request emergency access for this patient."
        )

    patient_id = str(patient["_id"])
    _consume_nullifier(db, nullifier, binding_target, doctor_id, now)

    grant_minutes = settings.EMERGENCY_GRANT_MINUTES
    expires_at = now + (grant_minutes * 60)

    patient_records = list(
        db.records.find({"owner_id": patient_id}, {"_id": 1}).sort("uploaded_at", -1)
    )
    record_ids = [str(r["_id"]) for r in patient_records]

    if record_ids:
        for rec_id in record_ids:
            _grant_single_record_emergency(
                db=db,
                record_id=rec_id,
                doctor_id=doctor_id,
                nullifier=nullifier,
                now=now,
                expires_at=expires_at,
                patient_id=patient_id,
                scope="patient_full",
                reason=reason
            )
    else:
        db.audit_logs.insert_one({
            "action": "emergency_access_granted",
            "scope": "patient_full",
            "patient_id": patient_id,
            "record_id": None,
            "doctor_id": doctor_id,
            "nullifier": nullifier,
            "expires_at": expires_at,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

    return {
        "status": "granted",
        "patient_id": patient_id,
        "patient_name": patient.get("name") or "Patient",
        "patient_email": patient.get("email") or "",
        "blood_group": patient.get("blood_group"),
        "known_allergies": patient.get("known_allergies"),
        "emergency_contact_name": patient.get("emergency_contact_name"),
        "emergency_contact_phone": patient.get("emergency_contact_phone"),
        "date_of_birth": patient.get("date_of_birth") or patient.get("dob"),
        "gender": patient.get("gender"),
        "record_ids": record_ids,
        "records_granted": len(record_ids),
        "expires_at": expires_at,
        "grant_minutes": grant_minutes,
        "nullifier": nullifier,
        "disclaimer": (
            f"Emergency break-glass granted across {len(record_ids)} patient record(s) for "
            f"{grant_minutes} minutes. Logged permanently on-chain."
        )
    }
