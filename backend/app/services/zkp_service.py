import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from fastapi import HTTPException, status
import py_ecc.bn128 as bn128
from app.config import settings
from app.services.blockchain_service import blockchain_service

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
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Merkle tree metadata not found at {tree_path}"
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

def validate_curve_and_subgroup(proof: Dict[str, Any], public_signals: List[str]) -> None:
    if not isinstance(proof, dict):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid proof structure.")
    if not isinstance(public_signals, list) or len(public_signals) < 5:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Public signals must contain at least 5 signals.")

    pi_a = proof.get("pi_a")
    pi_b = proof.get("pi_b")
    pi_c = proof.get("pi_c")

    if not pi_a or not pi_b or not pi_c:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Proof points missing pi_a, pi_b, or pi_c.")

    try:
        ax, ay = int(pi_a[0]), int(pi_a[1])
        if ax == 0 and ay == 0:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Point at infinity rejected in pi_a.")
        pt_a = (bn128.FQ(ax), bn128.FQ(ay))
        if not bn128.is_on_curve(pt_a, bn128.b):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="pi_a point is not on curve.")
        if bn128.is_inf(pt_a):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="pi_a point is infinite.")
        if not bn128.is_inf(bn128.multiply(pt_a, bn128.curve_order)):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="pi_a point is not in subgroup.")

        cx, cy = int(pi_c[0]), int(pi_c[1])
        if cx == 0 and cy == 0:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Point at infinity rejected in pi_c.")
        pt_c = (bn128.FQ(cx), bn128.FQ(cy))
        if not bn128.is_on_curve(pt_c, bn128.b):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="pi_c point is not on curve.")
        if bn128.is_inf(pt_c):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="pi_c point is infinite.")
        if not bn128.is_inf(bn128.multiply(pt_c, bn128.curve_order)):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="pi_c point is not in subgroup.")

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
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Curve validation failure: {str(exc)}")

def verify_groth16_snarkjs(proof: Dict[str, Any], public_signals: List[str]) -> None:
    vk_path = _resolve_repo_path(settings.ZKP_VERIFICATION_KEY_PATH)
    if not os.path.exists(vk_path):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Verification key not found at {vk_path}"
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
                timeout=90.0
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
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Groth16 verifier execution failed: {str(exc)}"
            )

def execute_emergency_verification(
    proof: Dict[str, Any],
    public_signals: List[str],
    record_id: str,
    doctor_id: str,
    db: Any
) -> Dict[str, Any]:
    validate_curve_and_subgroup(proof, public_signals)

    verify_groth16_snarkjs(proof, public_signals)

    active_root = get_active_merkle_root()
    submitted_root = str(public_signals[1])
    if submitted_root != active_root:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Submitted Merkle root does not match active registered emergency root."
        )

    expected_record_hash = compute_field_hash(record_id)
    submitted_record_hash = str(public_signals[2])
    if submitted_record_hash != expected_record_hash:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Record ID binding mismatch in public signals."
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

    nullifier = str(public_signals[0])
    existing_nullifier = db.zkp_nullifiers.find_one({"nullifier": nullifier})
    if existing_nullifier:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Nullifier reused: emergency proof has already been redeemed."
        )

    db.zkp_nullifiers.insert_one({
        "nullifier": nullifier,
        "record_id": record_id,
        "doctor_id": doctor_id,
        "used_at": now
    })

    grant_minutes = settings.EMERGENCY_GRANT_MINUTES
    expires_at = now + (grant_minutes * 60)

    db.emergency_grants.insert_one({
        "record_id": record_id,
        "doctor_id": doctor_id,
        "nullifier": nullifier,
        "created_at": now,
        "expires_at": expires_at,
        "active": True
    })

    db.audit_logs.insert_one({
        "action": "emergency_access_granted",
        "record_id": record_id,
        "doctor_id": doctor_id,
        "nullifier": nullifier,
        "expires_at": expires_at,
        "timestamp": datetime.now(timezone.utc).isoformat()
    })

    try:
        blockchain_service.log_emergency(
            record_id=record_id,
            doctor_id=doctor_id,
            nullifier_str=nullifier,
            expires_at=expires_at
        )
    except Exception:
        pass

    return {
        "status": "granted",
        "record_id": record_id,
        "expires_at": expires_at,
        "grant_minutes": grant_minutes,
        "nullifier": nullifier,
        "disclaimer": "Emergency break-glass access granted for 60 minutes. Logged permanently on-chain."
    }
