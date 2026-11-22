import uuid
import base64
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.database import get_database
from app.config import settings
from app.utils.security import get_current_user, RoleChecker, verify_csrf
from app.services.blockchain_service import blockchain_service

router = APIRouter(tags=["access"])

class AccessRequestCreate(BaseModel):
    record_id: str
    reason: Optional[str] = "Clinical Consultation"

class AccessApproveRequest(BaseModel):
    record_id: str
    doctor_id: str
    wrapped_key: str
    expires_at: str
    request_id: Optional[str] = None

class AccessRevokeRequest(BaseModel):
    record_id: str
    doctor_id: str

class AccessRequestItem(BaseModel):
    request_id: str
    record_id: str
    record_filename: Optional[str] = None
    doctor_id: str
    doctor_name: str
    doctor_fingerprint: Optional[str] = None
    specialization: Optional[str] = None
    patient_id: Optional[str] = None
    patient_name: Optional[str] = None
    reason: Optional[str] = None
    status: str
    requested_at: str
    resolved_at: Optional[str] = None

@router.post("/access/request", status_code=status.HTTP_201_CREATED)
def request_record_access(
    payload: AccessRequestCreate,
    current_user: dict = Depends(RoleChecker(allowed_roles=["doctor"])),
    csrf: None = Depends(verify_csrf)
):
    db = get_database()
    doctor_id = str(current_user["_id"])
    record_id = payload.record_id.strip()

    record = db.records.find_one({"_id": record_id})
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record with ID '{record_id}' not found."
        )

    for req in record.get("access_requests", []):
        if req.get("doctor_id") == doctor_id and req.get("status") == "pending":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A pending access request already exists for this record."
            )

    req_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    new_req = {
        "request_id": req_id,
        "record_id": record_id,
        "doctor_id": doctor_id,
        "doctor_name": current_user.get("name", "Doctor"),
        "specialization": current_user.get("specialization"),
        "reason": payload.reason or "Clinical Consultation",
        "status": "pending",
        "requested_at": now_iso,
        "resolved_at": None
    }

    db.records.update_one(
        {"_id": record_id},
        {"$push": {"access_requests": new_req}}
    )

    return new_req

@router.get("/access/requests", response_model=List[AccessRequestItem])
def list_access_requests(current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user["_id"])
    role = current_user.get("role")

    results = []

    if role == "patient":
        records_cursor = db.records.find({"owner_id": user_id, "access_requests": {"$exists": True, "$ne": []}})
        for rec in records_cursor:
            rec_id = str(rec["_id"])
            filename = rec.get("filename", "Record")
            for req in rec.get("access_requests", []):
                doc_user = db.users.find_one({"_id": req.get("doctor_id")})
                results.append(AccessRequestItem(
                    request_id=req.get("request_id") or str(uuid.uuid4()),
                    record_id=rec_id,
                    record_filename=filename,
                    doctor_id=req.get("doctor_id"),
                    doctor_name=req.get("doctor_name") or (doc_user.get("name") if doc_user else "Doctor"),
                    doctor_fingerprint=doc_user.get("public_key_fingerprint") if doc_user else None,
                    specialization=req.get("specialization") or (doc_user.get("specialization") if doc_user else None),
                    patient_id=user_id,
                    patient_name=current_user.get("name", "Patient"),
                    reason=req.get("reason"),
                    status=req.get("status", "pending"),
                    requested_at=req.get("requested_at", ""),
                    resolved_at=req.get("resolved_at")
                ))
    else:
        records_cursor = db.records.find({"access_requests.doctor_id": user_id})
        for rec in records_cursor:
            rec_id = str(rec["_id"])
            filename = rec.get("filename", "Record")
            patient_user = db.users.find_one({"_id": rec.get("owner_id")})
            for req in rec.get("access_requests", []):
                if req.get("doctor_id") == user_id:
                    results.append(AccessRequestItem(
                        request_id=req.get("request_id") or str(uuid.uuid4()),
                        record_id=rec_id,
                        record_filename=filename,
                        doctor_id=user_id,
                        doctor_name=current_user.get("name", "Doctor"),
                        doctor_fingerprint=current_user.get("public_key_fingerprint"),
                        specialization=current_user.get("specialization"),
                        patient_id=rec.get("owner_id"),
                        patient_name=patient_user.get("name") if patient_user else "Patient",
                        reason=req.get("reason"),
                        status=req.get("status", "pending"),
                        requested_at=req.get("requested_at", ""),
                        resolved_at=req.get("resolved_at")
                    ))

    results.sort(key=lambda x: x.requested_at, reverse=True)
    return results

@router.post("/access/approve")
def approve_record_access(
    payload: AccessApproveRequest,
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"])),
    csrf: None = Depends(verify_csrf)
):
    db = get_database()
    patient_id = str(current_user["_id"])
    record_id = payload.record_id.strip()

    record = db.records.find_one({"_id": record_id})
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record with ID '{record_id}' not found."
        )

    if record.get("owner_id") != patient_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Only the record owner can approve access."
        )

    now_utc = datetime.now(timezone.utc)
    try:
        expires_at_dt = datetime.fromisoformat(payload.expires_at.replace("Z", "+00:00"))
        if expires_at_dt.tzinfo is None:
            expires_at_dt = expires_at_dt.replace(tzinfo=timezone.utc)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid expires_at format: must be valid ISO-8601 UTC timestamp."
        )

    max_expiry_dt = now_utc + timedelta(days=settings.GRANT_MAX_DAYS)
    if expires_at_dt <= now_utc or expires_at_dt > max_expiry_dt:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"expires_at must be in the future and cannot exceed {settings.GRANT_MAX_DAYS} days."
        )

    try:
        decoded_wrapped = base64.b64decode(payload.wrapped_key)
        if len(decoded_wrapped) != 256:
            raise ValueError("Decoded wrapped key length is not 256 bytes")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="wrapped_key must be exactly 256 bytes Base64-encoded RSA-OAEP-2048 ciphertext."
        )

    doctor = db.users.find_one({"_id": payload.doctor_id, "role": "doctor"})
    if not doctor:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Doctor with ID '{payload.doctor_id}' not found."
        )

    doctor_fingerprint = doctor.get("public_key_fingerprint")
    if not doctor.get("public_key") or not doctor_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Doctor '{doctor.get('name')}' has not registered an RSA public key."
        )

    exp_unix = int(expires_at_dt.timestamp())
    blockchain_tx_hash = None
    try:
        if blockchain_service.is_connected():
            tx_res = blockchain_service.log_grant(record_id, payload.doctor_id, exp_unix)
            if tx_res:
                blockchain_tx_hash = tx_res.get("tx_hash")
    except Exception:
        blockchain_tx_hash = None

    now_iso = now_utc.isoformat()
    new_envelope = {
        "recipient_user_id": payload.doctor_id,
        "recipient_key_fingerprint": doctor_fingerprint,
        "wrapped_key": payload.wrapped_key,
        "algorithm": "RSA-OAEP-SHA-256",
        "status": "active",
        "created_at": now_iso,
        "expires_at": payload.expires_at,
        "revoked_at": None,
        "blockchain_tx_hash": blockchain_tx_hash
    }

    key_envelopes = record.get("key_envelopes", [])
    replaced = False
    for idx, env in enumerate(key_envelopes):
        if env.get("recipient_user_id") == payload.doctor_id:
            key_envelopes[idx] = new_envelope
            replaced = True
            break
    if not replaced:
        key_envelopes.append(new_envelope)

    access_requests = record.get("access_requests", [])
    for req in access_requests:
        if payload.request_id and req.get("request_id") == payload.request_id:
            req["status"] = "approved"
            req["resolved_at"] = now_iso
        elif not payload.request_id and req.get("doctor_id") == payload.doctor_id and req.get("status") == "pending":
            req["status"] = "approved"
            req["resolved_at"] = now_iso

    db.records.update_one(
        {"_id": record_id},
        {
            "$set": {
                "key_envelopes": key_envelopes,
                "access_requests": access_requests
            }
        }
    )

    return {
        "status": "approved",
        "record_id": record_id,
        "doctor_id": payload.doctor_id,
        "recipient_key_fingerprint": doctor_fingerprint,
        "expires_at": payload.expires_at,
        "blockchain_tx_hash": blockchain_tx_hash
    }

@router.post("/access/revoke")
def revoke_record_access(
    payload: AccessRevokeRequest,
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"])),
    csrf: None = Depends(verify_csrf)
):
    db = get_database()
    patient_id = str(current_user["_id"])
    record_id = payload.record_id.strip()

    record = db.records.find_one({"_id": record_id})
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record with ID '{record_id}' not found."
        )

    if record.get("owner_id") != patient_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Only the record owner can revoke access."
        )

    key_envelopes = record.get("key_envelopes", [])
    found_env = None
    for env in key_envelopes:
        if env.get("recipient_user_id") == payload.doctor_id:
            found_env = env
            break

    if not found_env:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Access grant not found for doctor '{payload.doctor_id}'."
        )

    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.isoformat()

    blockchain_tx_hash = None
    try:
        if blockchain_service.is_connected():
            tx_res = blockchain_service.log_revocation(record_id, payload.doctor_id)
            if tx_res:
                blockchain_tx_hash = tx_res.get("tx_hash")
    except Exception:
        blockchain_tx_hash = None

    found_env["status"] = "revoked"
    found_env["revoked_at"] = now_iso
    if blockchain_tx_hash:
        found_env["blockchain_tx_hash"] = blockchain_tx_hash

    access_requests = record.get("access_requests", [])
    for req in access_requests:
        if req.get("doctor_id") == payload.doctor_id and req.get("status") in ("pending", "approved"):
            req["status"] = "revoked"
            req["resolved_at"] = now_iso

    db.records.update_one(
        {"_id": record_id},
        {
            "$set": {
                "key_envelopes": key_envelopes,
                "access_requests": access_requests
            }
        }
    )

    return {
        "status": "revoked",
        "record_id": record_id,
        "doctor_id": payload.doctor_id,
        "revoked_at": now_iso,
        "blockchain_tx_hash": blockchain_tx_hash
    }
