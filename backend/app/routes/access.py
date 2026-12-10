import uuid
import base64
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.database import get_database
from app.config import settings
from app.utils.security import get_current_user, RoleChecker, verify_csrf, check_ip_rate_limit
from app.utils.logging_utils import get_logger
from app.services.blockchain_service import blockchain_service
from app.services.record_service import (
    parse_iso_utc,
    build_patient_access_activity
)

logger = get_logger(__name__)
router = APIRouter(tags=["access"])

class AccessRequestCreate(BaseModel):
    record_id: str = Field(..., min_length=1, max_length=128)
    reason: Optional[str] = Field("Clinical Consultation", max_length=500)

class AccessApproveRequest(BaseModel):
    record_id: str = Field(..., min_length=1, max_length=128)
    doctor_id: str = Field(..., min_length=1, max_length=128)
    wrapped_key: str = Field(..., min_length=16, max_length=1024)
    expires_at: str = Field(..., min_length=10, max_length=64)
    request_id: Optional[str] = Field(None, max_length=128)
    expected_fingerprint: Optional[str] = Field(None, min_length=64, max_length=64)

class AccessRevokeRequest(BaseModel):
    record_id: str = Field(..., min_length=1, max_length=128)
    doctor_id: str = Field(..., min_length=1, max_length=128)
    access_type: Optional[str] = Field(None, max_length=32)

class AccessRequestItem(BaseModel):
    request_id: str
    record_id: str
    record_filename: Optional[str] = None
    doctor_id: str
    doctor_name: str
    doctor_fingerprint: Optional[str] = None
    specialization: Optional[str] = None
    hospital_affiliation: Optional[str] = None
    patient_id: Optional[str] = None
    patient_name: Optional[str] = None
    reason: Optional[str] = None
    status: str
    requested_at: str
    resolved_at: Optional[str] = None

@router.post("/access/request", status_code=status.HTTP_201_CREATED)
def request_record_access(
    payload: AccessRequestCreate,
    request: Request,
    current_user: dict = Depends(RoleChecker(allowed_roles=["doctor"])),
    csrf: None = Depends(verify_csrf)
):
    check_ip_rate_limit(request, "access_request", settings.SENSITIVE_RATE_LIMIT_MAX_REQUESTS)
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
    reason_clean = payload.reason.strip() if isinstance(payload.reason, str) and payload.reason.strip() else "Clinical Consultation"
    new_req = {
        "request_id": req_id,
        "record_id": record_id,
        "doctor_id": doctor_id,
        "doctor_name": current_user.get("name", "Doctor"),
        "specialization": current_user.get("specialization"),
        "hospital_affiliation": current_user.get("hospital_or_clinic") or current_user.get("hospital_affiliation"),
        "reason": reason_clean,
        "status": "pending",
        "requested_at": now_iso,
        "resolved_at": None
    }

    push_result = db.records.update_one(
        {
            "_id": record_id,
            "access_requests": {"$not": {"$elemMatch": {"doctor_id": doctor_id, "status": "pending"}}}
        },
        {"$push": {"access_requests": new_req}, "$inc": {"grant_version": 1}}
    )
    if getattr(push_result, "matched_count", 1) == 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A pending access request already exists for this record."
        )

    return new_req

@router.get("/access/requests", response_model=List[AccessRequestItem])
def list_access_requests(current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user["_id"])
    role = current_user.get("role")

    results = []

    if role == "patient":
        records = list(
            db.records.find(
                {"owner_id": user_id, "access_requests": {"$exists": True, "$ne": []}},
                {"package": 0}
            )
        )
        doctor_ids = {
            req.get("doctor_id")
            for rec in records
            for req in rec.get("access_requests", [])
            if req.get("doctor_id")
        }
        doctors_map: Dict[str, Dict[str, Any]] = {}
        if doctor_ids:
            for u in db.users.find({"_id": {"$in": list(doctor_ids)}}):
                doctors_map[str(u["_id"])] = u

        for rec in records:
            rec_id = str(rec["_id"])
            filename = rec.get("filename", "Record")
            for req in rec.get("access_requests", []):
                doc_id = req.get("doctor_id")
                doc_user = doctors_map.get(doc_id) if doc_id else None
                results.append(AccessRequestItem(
                    request_id=req.get("request_id") or str(uuid.uuid4()),
                    record_id=rec_id,
                    record_filename=filename,
                    doctor_id=doc_id,
                    doctor_name=(doc_user.get("name") if doc_user and doc_user.get("name") else None) or req.get("doctor_name") or "Doctor",
                    doctor_fingerprint=doc_user.get("public_key_fingerprint") if doc_user else None,
                    specialization=(doc_user.get("specialization") if doc_user and doc_user.get("specialization") else None) or req.get("specialization"),
                    hospital_affiliation=(
                        (doc_user.get("hospital_or_clinic") or doc_user.get("hospital_affiliation")) if doc_user else None
                    ) or req.get("hospital_affiliation"),
                    patient_id=user_id,
                    patient_name=current_user.get("name", "Patient"),
                    reason=req.get("reason"),
                    status=req.get("status", "pending"),
                    requested_at=req.get("requested_at", ""),
                    resolved_at=req.get("resolved_at")
                ))
    else:
        records = list(
            db.records.find(
                {"access_requests.doctor_id": user_id},
                {"package": 0}
            )
        )
        owner_ids = {rec.get("owner_id") for rec in records if rec.get("owner_id")}
        patients_map: Dict[str, Dict[str, Any]] = {}
        if owner_ids:
            for u in db.users.find({"_id": {"$in": list(owner_ids)}}):
                patients_map[str(u["_id"])] = u

        for rec in records:
            rec_id = str(rec["_id"])
            filename = rec.get("filename", "Record")
            patient_user = patients_map.get(rec.get("owner_id"))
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
                        hospital_affiliation=current_user.get("hospital_or_clinic") or current_user.get("hospital_affiliation"),
                        patient_id=rec.get("owner_id"),
                        patient_name=patient_user.get("name") if patient_user else "Patient",
                        reason=req.get("reason"),
                        status=req.get("status", "pending"),
                        requested_at=req.get("requested_at", ""),
                        resolved_at=req.get("resolved_at")
                    ))

    results.sort(key=lambda x: x.requested_at, reverse=True)
    return results

@router.get("/access/activity")
def get_patient_access_activity(
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"]))
):
    db = get_database()
    activity = build_patient_access_activity(db, str(current_user["_id"]))
    return {
        "grants": activity["grants"],
        "access_logs": activity["access_logs"]
    }

@router.post("/access/approve")
def approve_record_access(
    payload: AccessApproveRequest,
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"])),
    csrf: None = Depends(verify_csrf)
):
    db = get_database()
    patient_id = str(current_user["_id"])
    record_id = payload.record_id.strip()
    doctor_id = payload.doctor_id.strip()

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
    expires_at_dt = parse_iso_utc(payload.expires_at)
    if expires_at_dt is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid expires_at format: must be valid ISO-8601 UTC timestamp."
        )

    max_expiry_dt = now_utc + timedelta(minutes=settings.GRANT_MAX_MINUTES)
    if expires_at_dt <= now_utc or expires_at_dt > max_expiry_dt:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"expires_at must be in the future and cannot exceed {settings.GRANT_MAX_MINUTES} minutes."
        )

    try:
        decoded_wrapped = base64.b64decode(payload.wrapped_key, validate=True)
        if len(decoded_wrapped) != 256:
            raise ValueError("Decoded wrapped key length is not 256 bytes")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="wrapped_key must be exactly 256 bytes Base64-encoded RSA-OAEP-2048 ciphertext."
        )

    doctor = db.users.find_one({"_id": doctor_id, "role": "doctor"})
    if not doctor:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Doctor with ID '{doctor_id}' not found."
        )

    doctor_fingerprint = doctor.get("public_key_fingerprint")
    if not doctor.get("public_key") or not doctor_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Doctor '{doctor.get('name')}' has not registered an RSA public key."
        )

    if payload.expected_fingerprint and payload.expected_fingerprint.strip().lower() != doctor_fingerprint.lower():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Doctor public key fingerprint changed before approval. Refresh doctor key and re-verify fingerprint."
        )

    exp_unix = int(expires_at_dt.timestamp())
    now_iso = now_utc.isoformat()
    new_envelope = {
        "recipient_user_id": doctor_id,
        "recipient_key_fingerprint": doctor_fingerprint,
        "wrapped_key": payload.wrapped_key,
        "algorithm": "RSA-OAEP-SHA-256",
        "status": "active",
        "created_at": now_iso,
        "expires_at": payload.expires_at,
        "revoked_at": None,
        "blockchain_tx_hash": None
    }

    updated = False
    for attempt in range(4):
        current_doc = record if attempt == 0 else db.records.find_one({"_id": record_id})
        if not current_doc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Record with ID '{record_id}' not found."
            )
        if current_doc.get("owner_id") != patient_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Only the record owner can approve access."
            )

        key_envelopes = list(current_doc.get("key_envelopes", []))
        replaced = False
        for idx, env in enumerate(key_envelopes):
            if env.get("recipient_user_id") == doctor_id:
                key_envelopes[idx] = new_envelope
                replaced = True
                break
        if not replaced:
            key_envelopes.append(new_envelope)

        access_requests = [dict(r) for r in current_doc.get("access_requests", [])]
        for req in access_requests:
            if payload.request_id and req.get("request_id") == payload.request_id:
                req["status"] = "approved"
                req["resolved_at"] = now_iso
            elif not payload.request_id and req.get("doctor_id") == doctor_id and req.get("status") == "pending":
                req["status"] = "approved"
                req["resolved_at"] = now_iso

        cas_filter: Dict[str, Any] = {"_id": record_id}
        if "grant_version" in current_doc:
            cas_filter["grant_version"] = current_doc["grant_version"]
        else:
            cas_filter["grant_version"] = {"$exists": False}

        cas_res = db.records.update_one(
            cas_filter,
            {
                "$set": {
                    "key_envelopes": key_envelopes,
                    "access_requests": access_requests
                },
                "$inc": {"grant_version": 1}
            }
        )
        if getattr(cas_res, "matched_count", 1) > 0:
            updated = True
            break

    if not updated:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent modification on record access grants. Please retry."
        )

    blockchain_tx_hash = None
    try:
        if blockchain_service.is_connected():
            tx_res = blockchain_service.log_grant(record_id, doctor_id, exp_unix)
            if tx_res:
                blockchain_tx_hash = tx_res.get("tx_hash")
    except Exception as exc:
        logger.warning("On-chain grant logging failed for record %s: %s", record_id, exc)
        blockchain_tx_hash = None

    if blockchain_tx_hash:
        for _ in range(4):
            synced_doc = db.records.find_one({"_id": record_id})
            if not synced_doc:
                break
            sync_envelopes = [dict(e) for e in synced_doc.get("key_envelopes", [])]
            for env in sync_envelopes:
                if env.get("recipient_user_id") == doctor_id and env.get("created_at") == now_iso:
                    env["blockchain_tx_hash"] = blockchain_tx_hash
                    break
            sync_filter: Dict[str, Any] = {"_id": record_id, "grant_version": synced_doc.get("grant_version")}
            sync_res = db.records.update_one(sync_filter, {"$set": {"key_envelopes": sync_envelopes}})
            if getattr(sync_res, "matched_count", 1) > 0:
                break

    return {
        "status": "approved",
        "record_id": record_id,
        "doctor_id": doctor_id,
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
    doctor_id = payload.doctor_id.strip()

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

    requested_type = (payload.access_type or "").strip().lower() or None
    has_envelope = any(env.get("recipient_user_id") == doctor_id for env in record.get("key_envelopes", []))
    active_em_grant = db.emergency_grants.find_one({
        "record_id": record_id,
        "doctor_id": doctor_id,
        "active": True
    })

    if requested_type == "emergency":
        if not active_em_grant:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Active emergency access grant not found for doctor '{doctor_id}'."
            )
    elif requested_type == "standard":
        if not has_envelope:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Access grant not found for doctor '{doctor_id}'."
            )
    elif not has_envelope and not active_em_grant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Access grant not found for doctor '{doctor_id}'."
        )

    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.isoformat()

    if requested_type != "emergency" and has_envelope:
        updated = False
        for attempt in range(4):
            current_doc = record if attempt == 0 else db.records.find_one({"_id": record_id})
            if not current_doc:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Record with ID '{record_id}' not found."
                )
            if current_doc.get("owner_id") != patient_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: Only the record owner can revoke access."
                )

            key_envelopes = [dict(e) for e in current_doc.get("key_envelopes", [])]
            found_env = None
            for env in key_envelopes:
                if env.get("recipient_user_id") == doctor_id:
                    found_env = env
                    break
            if not found_env:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Access grant not found for doctor '{doctor_id}'."
                )

            found_env["status"] = "revoked"
            found_env["revoked_at"] = now_iso

            access_requests = [dict(r) for r in current_doc.get("access_requests", [])]
            for req in access_requests:
                if req.get("doctor_id") == doctor_id and req.get("status") in ("pending", "approved"):
                    req["status"] = "revoked"
                    req["resolved_at"] = now_iso

            cas_filter: Dict[str, Any] = {"_id": record_id}
            if "grant_version" in current_doc:
                cas_filter["grant_version"] = current_doc["grant_version"]
            else:
                cas_filter["grant_version"] = {"$exists": False}

            cas_res = db.records.update_one(
                cas_filter,
                {
                    "$set": {
                        "key_envelopes": key_envelopes,
                        "access_requests": access_requests
                    },
                    "$inc": {"grant_version": 1}
                }
            )
            if getattr(cas_res, "matched_count", 1) > 0:
                updated = True
                break

        if not updated:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Concurrent modification on record access revocation. Please retry."
            )

    if requested_type != "standard" and active_em_grant:
        for em_doc in list(db.emergency_grants.find({"record_id": record_id, "doctor_id": doctor_id, "active": True})):
            db.emergency_grants.update_one(
                {"_id": em_doc["_id"]},
                {"$set": {"active": False, "status": "revoked", "revoked_at": now_iso}}
            )

    blockchain_tx_hash = None
    try:
        if blockchain_service.is_connected():
            tx_res = blockchain_service.log_revocation(record_id, doctor_id)
            if tx_res:
                blockchain_tx_hash = tx_res.get("tx_hash")
    except Exception as exc:
        logger.warning("On-chain revocation logging failed for record %s: %s", record_id, exc)
        blockchain_tx_hash = None

    if blockchain_tx_hash and requested_type != "emergency" and has_envelope:
        for _ in range(4):
            synced_doc = db.records.find_one({"_id": record_id})
            if not synced_doc:
                break
            sync_envelopes = [dict(e) for e in synced_doc.get("key_envelopes", [])]
            for env in sync_envelopes:
                if env.get("recipient_user_id") == doctor_id and env.get("revoked_at") == now_iso:
                    env["blockchain_tx_hash"] = blockchain_tx_hash
                    break
            sync_filter: Dict[str, Any] = {"_id": record_id, "grant_version": synced_doc.get("grant_version")}
            sync_res = db.records.update_one(sync_filter, {"$set": {"key_envelopes": sync_envelopes}})
            if getattr(sync_res, "matched_count", 1) > 0:
                break

    return {
        "status": "revoked",
        "record_id": record_id,
        "doctor_id": doctor_id,
        "access_type": requested_type or ("emergency" if not has_envelope else "standard"),
        "revoked_at": now_iso,
        "blockchain_tx_hash": blockchain_tx_hash
    }
