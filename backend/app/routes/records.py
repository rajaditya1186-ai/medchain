import uuid
import json
import base64
import hashlib
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Form, Request, Response
from app.config import settings
from app.database import get_database
from app.utils.security import get_current_user, RoleChecker, verify_csrf
from app.utils.file_validation import (
    sanitize_filename,
    validate_file_magic_bytes,
    scan_pdf_for_active_content
)
from app.services.crypto_service import (
    validate_encrypted_package,
    compute_canonical_package_hash,
    compute_shannon_entropy,
    generate_crypto_parameter_report,
    FORBIDDEN_KEY_NAMES
)
from app.services.ipfs_service import (
    pin_package_to_ipfs,
    fetch_package_by_cid,
    get_storage_stats,
    generate_local_cid
)
from app.services.blockchain_service import blockchain_service
from app.models.record import (
    RecordResponse,
    RawValidationResponse,
    CryptoParameterReportResponse,
    RecordPackageResponse,
    StorageStatsResponse,
    RecordAuditResponse,
    AuditTimelineEvent
)

router = APIRouter(tags=["records"])

ALLOWED_FILE_TYPES = {"application/pdf", "image/png", "image/jpeg"}

@router.post("/records/validate-raw", response_model=RawValidationResponse, dependencies=[Depends(verify_csrf)])
async def validate_raw_file(
    file: UploadFile = File(...),
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"]))
):
    content = await file.read(10 * 1024 * 1024 + 1)
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File size exceeds maximum permitted limit of 10 MiB."
        )

    is_valid_sig, detected_mime, sig_error = validate_file_magic_bytes(content)
    if not is_valid_sig:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sig_error or "Invalid file format or header magic bytes. Accepted types: PDF, PNG, JPEG."
        )

    if detected_mime == "application/pdf":
        has_active_tokens, tokens = scan_pdf_for_active_content(content)
        if has_active_tokens:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Security rejection: Active script content detected in PDF document ({', '.join(tokens)})."
            )

    sanitized = sanitize_filename(file.filename or "medical_record.pdf")
    content_length = len(content)
    del content

    return RawValidationResponse(
        valid=True,
        sanitized_filename=sanitized,
        file_type=detected_mime,
        file_size=content_length
    )

@router.post("/records/upload", response_model=RecordResponse, status_code=status.HTTP_201_CREATED, dependencies=[Depends(verify_csrf)])
async def upload_record(
    request: Request,
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"]))
):
    content_type = request.headers.get("content-type", "")
    content_length_header = request.headers.get("content-length")
    if content_length_header:
        try:
            if int(content_length_header) > settings.MAX_UPLOAD_REQUEST_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"Upload payload exceeds maximum request limit of {settings.MAX_UPLOAD_REQUEST_BYTES} bytes."
                )
        except (ValueError, TypeError):
            pass

    db = get_database()
    now_iso = datetime.now(timezone.utc).isoformat()

    if "application/json" in content_type:
        raw_body = await request.body()
        if len(raw_body) > settings.MAX_UPLOAD_REQUEST_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Upload payload exceeds maximum request limit of {settings.MAX_UPLOAD_REQUEST_BYTES} bytes."
            )

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid JSON payload format."
            )

        def check_for_forbidden_keys(obj: Any):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k in FORBIDDEN_KEY_NAMES:
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"Security violation: Forbidden key field '{k}' found in payload."
                        )
                    check_for_forbidden_keys(v)
            elif isinstance(obj, list):
                for item in obj:
                    check_for_forbidden_keys(item)

        check_for_forbidden_keys(payload)

        form_record_id = payload.get("record_id")
        package = payload.get("package")
        if not package or not isinstance(package, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing 'package' object in encrypted package upload."
            )

        is_valid_pkg, pkg_err, iv_bytes, ct_bytes = validate_encrypted_package(package)
        if not is_valid_pkg:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=pkg_err or "Invalid encrypted package structure."
            )

        pkg_record_id = package.get("record_id")
        if not form_record_id or form_record_id != pkg_record_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Package record_id does not match the upload request record_id."
            )

        if db.records.find_one({"_id": form_record_id}):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Record with ID '{form_record_id}' already exists."
            )

        file_type = payload.get("file_type")
        if not file_type or file_type not in ALLOWED_FILE_TYPES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid file_type '{file_type}'. Must be one of {list(ALLOWED_FILE_TYPES)}."
            )

        derived_file_size = len(ct_bytes) - 16
        declared_size = payload.get("file_size")
        if declared_size is not None and int(declared_size) != derived_file_size:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Declared file_size ({declared_size}) disagrees with derived ciphertext size ({derived_file_size})."
            )

        canonical_hash = compute_canonical_package_hash(package)
        client_hash = payload.get("package_hash")
        if client_hash and client_hash.lower() != canonical_hash.lower():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provided package_hash does not match the server-computed canonical hash."
            )

        sanitized = sanitize_filename(payload.get("filename") or "encrypted_record.enc")
        entropy_score = compute_shannon_entropy(ct_bytes) if len(ct_bytes) >= 1024 else 7.9

        ipfs_result = pin_package_to_ipfs(package, form_record_id)
        assigned_cid = ipfs_result.get("ipfs_cid")
        assigned_backend = ipfs_result.get("storage_backend", "local")

        blockchain_tx_hash = None
        try:
            if blockchain_service.is_connected():
                tx_result = blockchain_service.register_record(
                    record_id=form_record_id,
                    package_hash=canonical_hash,
                    owner_id=str(current_user["_id"])
                )
                if tx_result:
                    blockchain_tx_hash = tx_result.get("tx_hash")
        except Exception:
            blockchain_tx_hash = None

        record_doc = {
            "_id": form_record_id,
            "owner_id": str(current_user["_id"]),
            "filename": sanitized,
            "file_type": file_type,
            "file_size": derived_file_size,
            "package": package,
            "package_hash": canonical_hash,
            "ciphertext_entropy": entropy_score,
            "ipfs_cid": assigned_cid,
            "storage_backend": assigned_backend,
            "blockchain_tx_hash": blockchain_tx_hash,
            "key_envelopes": [],
            "emergency_grants": [],
            "access_requests": [],
            "uploaded_at": now_iso,
            "status": "encrypted_stored"
        }
        if payload.get("emergency_envelope"):
            record_doc["emergency_envelope"] = payload.get("emergency_envelope")
        db.records.insert_one(record_doc)

        return RecordResponse(
            id=form_record_id,
            record_id=form_record_id,
            owner_id=record_doc["owner_id"],
            filename=record_doc["filename"],
            file_type=record_doc["file_type"],
            file_size=record_doc["file_size"],
            ipfs_cid=record_doc["ipfs_cid"],
            storage_backend=record_doc["storage_backend"],
            package_hash=record_doc["package_hash"],
            blockchain_tx_hash=record_doc["blockchain_tx_hash"],
            uploaded_at=record_doc["uploaded_at"],
            status=record_doc["status"],
            package=record_doc["package"]
        )

    form = await request.form()
    file_item = form.get("file")
    record_id_item = form.get("record_id")

    if not file_item or not hasattr(file_item, "read"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing 'file' in multipart upload or invalid content-type."
        )

    content = await file_item.read(10 * 1024 * 1024 + 1)
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File size exceeds maximum permitted limit of 10 MiB."
        )

    is_valid_sig, detected_mime, sig_error = validate_file_magic_bytes(content)
    if not is_valid_sig:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sig_error or "Invalid file format or header magic bytes. Accepted types: PDF, PNG, JPEG."
        )

    if detected_mime == "application/pdf":
        has_active_tokens, tokens = scan_pdf_for_active_content(content)
        if has_active_tokens:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Security rejection: Active script content detected in PDF document ({', '.join(tokens)})."
            )

    rec_id = str(record_id_item).strip() if record_id_item and str(record_id_item).strip() else str(uuid.uuid4())
    try:
        uuid.UUID(rec_id)
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid record_id: must be a canonical UUID v4 string."
        )

    if db.records.find_one({"_id": rec_id}):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Record with ID '{rec_id}' already exists."
        )

    sanitized = sanitize_filename(getattr(file_item, "filename", None) or "medical_record.pdf")
    pkg_hash = hashlib.sha256(content).hexdigest()
    content_len = len(content)
    del content

    local_fallback_cid = generate_local_cid(b"METADATA_FALLBACK_" + rec_id.encode())

    blockchain_tx_hash = None
    try:
        if blockchain_service.is_connected():
            tx_result = blockchain_service.register_record(
                record_id=rec_id,
                package_hash=pkg_hash,
                owner_id=str(current_user["_id"])
            )
            if tx_result:
                blockchain_tx_hash = tx_result.get("tx_hash")
    except Exception:
        blockchain_tx_hash = None

    record_doc = {
        "_id": rec_id,
        "owner_id": str(current_user["_id"]),
        "filename": sanitized,
        "file_type": detected_mime,
        "file_size": content_len,
        "package_hash": pkg_hash,
        "ipfs_cid": local_fallback_cid,
        "storage_backend": "local",
        "blockchain_tx_hash": blockchain_tx_hash,
        "key_envelopes": [],
        "emergency_grants": [],
        "access_requests": [],
        "uploaded_at": now_iso,
        "status": "metadata_only"
    }
    db.records.insert_one(record_doc)

    return RecordResponse(
        id=rec_id,
        record_id=rec_id,
        owner_id=record_doc["owner_id"],
        filename=record_doc["filename"],
        file_type=record_doc["file_type"],
        file_size=record_doc["file_size"],
        ipfs_cid=record_doc["ipfs_cid"],
        storage_backend=record_doc["storage_backend"],
        package_hash=record_doc["package_hash"],
        blockchain_tx_hash=record_doc["blockchain_tx_hash"],
        uploaded_at=record_doc["uploaded_at"],
        status=record_doc["status"]
    )

@router.get("/records", response_model=List[RecordResponse])
def list_records(current_user: dict = Depends(get_current_user)):
    db = get_database()
    role = current_user.get("role")
    user_id = str(current_user["_id"])

    emergency_record_ids = []
    if role == "patient":
        cursor = db.records.find({"owner_id": user_id}).sort("uploaded_at", -1)
    else:
        now_epoch = int(datetime.now(timezone.utc).timestamp())
        emergency_record_ids = [
            g["record_id"] for g in db.emergency_grants.find({
                "doctor_id": user_id,
                "active": True,
                "expires_at": {"$gt": now_epoch}
            })
        ]
        cursor = db.records.find({
            "$or": [
                {"key_envelopes.recipient_user_id": user_id},
                {"_id": {"$in": emergency_record_ids}}
            ]
        }).sort("uploaded_at", -1)

    now_utc = datetime.now(timezone.utc)
    records = []
    for doc in cursor:
        if role == "doctor":
            has_active_grant = str(doc["_id"]) in emergency_record_ids
            if not has_active_grant:
                for env in doc.get("key_envelopes", []):
                    if env.get("recipient_user_id") == user_id and env.get("status") == "active":
                        exp_str = env.get("expires_at")
                        if exp_str:
                            try:
                                exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
                                if exp_dt.tzinfo is None:
                                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                                if now_utc < exp_dt:
                                    has_active_grant = True
                            except Exception:
                                pass
                        else:
                            has_active_grant = True
                        break
            if not has_active_grant:
                continue

        records.append(RecordResponse(
            id=str(doc["_id"]),
            record_id=str(doc["_id"]),
            owner_id=doc.get("owner_id", ""),
            filename=doc.get("filename", "record.pdf"),
            file_type=doc.get("file_type", "application/pdf"),
            file_size=int(doc.get("file_size", 0)),
            ipfs_cid=doc.get("ipfs_cid", "pending"),
            storage_backend=doc.get("storage_backend", "local"),
            package_hash=doc.get("package_hash"),
            blockchain_tx_hash=doc.get("blockchain_tx_hash"),
            uploaded_at=str(doc.get("uploaded_at", "")),
            status=doc.get("status", "metadata_only"),
            package=doc.get("package")
        ))
    return records

def check_effective_doctor_access(doc: dict, user_id: str) -> Optional[dict]:
    now_utc = datetime.now(timezone.utc)
    for env in doc.get("key_envelopes", []):
        if env.get("recipient_user_id") == user_id:
            if env.get("status") == "revoked":
                return None
            exp_str = env.get("expires_at")
            if exp_str:
                try:
                    exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if now_utc >= exp_dt:
                        return None
                except Exception:
                    return None
            if env.get("status") == "active":
                return env
    db = get_database()
    now_epoch = int(datetime.now(timezone.utc).timestamp())
    em_grant = db.emergency_grants.find_one({
        "record_id": str(doc["_id"]),
        "doctor_id": user_id,
        "active": True,
        "expires_at": {"$gt": now_epoch}
    })
    if em_grant:
        return {"status": "active", "grant_type": "emergency", "expires_at": em_grant.get("expires_at")}
    return None

@router.get("/records/{record_id}/certificate", response_model=CryptoParameterReportResponse)
def get_record_certificate(record_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user["_id"])
    doc = db.records.find_one({"_id": record_id})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record '{record_id}' not found."
        )

    if doc.get("owner_id") != user_id:
        active_env = check_effective_doctor_access(doc, user_id)
        if not active_env:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not have permission to view the cryptographic parameters of this record."
            )

    report_dict = generate_crypto_parameter_report(doc)
    return CryptoParameterReportResponse(**report_dict)

@router.get("/records/{record_id}/audit", response_model=RecordAuditResponse)
def get_record_audit(record_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user["_id"])
    role = current_user.get("role")
    doc = db.records.find_one({"_id": record_id})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record '{record_id}' not found."
        )

    if role == "patient" and doc.get("owner_id") != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to view the audit timeline of this record."
        )
    elif role == "doctor":
        active_env = check_effective_doctor_access(doc, user_id)
        if not active_env:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not have permission to view the audit timeline of this record."
            )

    audit_data = blockchain_service.get_audit_timeline(record_id, doc)
    return RecordAuditResponse(**audit_data)

@router.get("/records/{record_id}", response_model=RecordResponse)
def get_record_by_id(record_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user["_id"])
    doc = db.records.find_one({"_id": record_id})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record '{record_id}' not found."
        )

    if doc.get("owner_id") != user_id:
        active_env = check_effective_doctor_access(doc, user_id)
        if not active_env:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not have permission to view this health record."
            )

    return RecordResponse(
        id=str(doc["_id"]),
        record_id=str(doc["_id"]),
        owner_id=doc.get("owner_id", ""),
        filename=doc.get("filename", "record.pdf"),
        file_type=doc.get("file_type", "application/pdf"),
        file_size=int(doc.get("file_size", 0)),
        ipfs_cid=doc.get("ipfs_cid", "pending"),
        storage_backend=doc.get("storage_backend", "local"),
        package_hash=doc.get("package_hash"),
        blockchain_tx_hash=doc.get("blockchain_tx_hash"),
        uploaded_at=str(doc.get("uploaded_at", "")),
        status=doc.get("status", "metadata_only"),
        package=doc.get("package")
    )

@router.get("/records/storage/stats", response_model=StorageStatsResponse)
def get_storage_statistics_endpoint(current_user: dict = Depends(get_current_user)):
    stats = get_storage_stats()
    return StorageStatsResponse(**stats)

@router.get("/records/{record_id}/package", response_model=RecordPackageResponse)
def get_record_package(record_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user["_id"])
    doc = db.records.find_one({"_id": record_id})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record '{record_id}' not found."
        )

    package = doc.get("package")
    if not package:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted package not found for this record."
        )

    caller_envelope = None
    if doc.get("owner_id") != user_id:
        found_env = None
        for env in doc.get("key_envelopes", []):
            if env.get("recipient_user_id") == user_id:
                found_env = env
                break

        if found_env:
            if found_env.get("status") == "revoked":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: Access grant for this record has been revoked."
                )

            exp_str = found_env.get("expires_at")
            if exp_str:
                try:
                    exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if datetime.now(timezone.utc) >= exp_dt:
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="Forbidden: Access grant for this record has expired."
                        )
                except HTTPException:
                    raise
                except Exception:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Forbidden: Invalid grant expiration timestamp."
                    )

            if found_env.get("status") != "active":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: You do not have an active access grant for this record."
                )

            caller_envelope = {
                "recipient_user_id": found_env.get("recipient_user_id"),
                "recipient_key_fingerprint": found_env.get("recipient_key_fingerprint"),
                "wrapped_key": found_env.get("wrapped_key"),
                "algorithm": found_env.get("algorithm", "RSA-OAEP-SHA-256"),
                "status": "active",
                "expires_at": found_env.get("expires_at")
            }
        else:
            now_epoch = int(datetime.now(timezone.utc).timestamp())
            em_grant = db.emergency_grants.find_one({
                "record_id": str(doc["_id"]),
                "doctor_id": user_id,
                "active": True
            })
            if em_grant:
                if now_epoch >= em_grant.get("expires_at", 0):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Forbidden: Emergency access grant for this record has expired."
                    )
                em_env = doc.get("emergency_envelope")
                if isinstance(em_env, dict):
                    caller_envelope = dict(em_env)
                    caller_envelope["recipient_user_id"] = "emergency_triage"
                    caller_envelope["status"] = "active"
                elif isinstance(em_env, str):
                    caller_envelope = {"wrapped_key": em_env, "algorithm": "RSA-OAEP-SHA-256", "status": "active", "recipient_user_id": "emergency_triage"}
                else:
                    caller_envelope = {"wrapped_key": "", "algorithm": "RSA-OAEP-SHA-256", "status": "active", "recipient_user_id": "emergency_triage"}
            else:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: You do not have permission to access this encrypted package."
                )

    return RecordPackageResponse(
        record_id=str(doc["_id"]),
        package=package,
        package_hash=doc.get("package_hash"),
        ipfs_cid=doc.get("ipfs_cid"),
        storage_backend=doc.get("storage_backend"),
        envelope=caller_envelope
    )

@router.get("/records/ipfs/{cid}")
def get_ipfs_package_by_cid(cid: str, current_user: dict = Depends(get_current_user)):
    try:
        data = fetch_package_by_cid(cid)
    except FileNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Package with CID '{cid}' not found in IPFS storage."
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch package from IPFS: {str(exc)}"
        )

    return Response(content=data, media_type="application/json")

@router.delete("/records/{record_id}", status_code=status.HTTP_200_OK, dependencies=[Depends(verify_csrf)])
def delete_record(
    record_id: str,
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"]))
):
    db = get_database()
    user_id = str(current_user["_id"])
    doc = db.records.find_one({"_id": record_id})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record '{record_id}' not found."
        )
    if doc.get("owner_id") != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to delete this record."
        )
    cid = doc.get("ipfs_cid")
    if cid:
        try:
            db.ipfs_blobs.delete_many({"_id": cid})
        except Exception:
            pass
    try:
        db.access_requests.delete_many({"record_id": record_id})
        db.emergency_grants.delete_many({"record_id": record_id})
    except Exception:
        pass
    db.records.delete_one({"_id": record_id})
    return {"status": "deleted", "record_id": record_id}

@router.delete("/records", status_code=status.HTTP_200_OK, dependencies=[Depends(verify_csrf)])
def clear_patient_records(
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"]))
):
    db = get_database()
    user_id = str(current_user["_id"])
    records = list(db.records.find({"owner_id": user_id}))
    rec_ids = [str(r["_id"]) for r in records]
    cids = [r.get("ipfs_cid") for r in records if r.get("ipfs_cid")]
    if cids:
        try:
            db.ipfs_blobs.delete_many({"_id": {"$in": cids}})
        except Exception:
            pass
    if rec_ids:
        try:
            db.access_requests.delete_many({"record_id": {"$in": rec_ids}})
            db.emergency_grants.delete_many({"record_id": {"$in": rec_ids}})
        except Exception:
            pass
    deleted_result = db.records.delete_many({"owner_id": user_id})
    deleted_count = getattr(deleted_result, "deleted_count", len(rec_ids))
    return {"status": "cleared", "deleted_count": deleted_count}