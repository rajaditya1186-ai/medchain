import base64
import uuid
import json
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status, Request, Response
from starlette.concurrency import run_in_threadpool
from app.config import settings
from app.database import get_database
from app.utils.security import get_current_user, RoleChecker, verify_csrf, check_ip_rate_limit
from app.utils.logging_utils import get_logger
from app.utils.file_validation import sanitize_filename
from app.services.crypto_service import (
    validate_encrypted_package,
    compute_canonical_package_hash,
    compute_shannon_entropy,
    generate_crypto_parameter_report,
    is_valid_uuid_v4,
    FORBIDDEN_KEY_NAMES
)
from app.services.ipfs_service import (
    pin_package_to_ipfs,
    fetch_package_by_cid,
    get_storage_stats,
    is_valid_cid,
    evict_local_blobs,
)
from app.services.blockchain_service import blockchain_service
from app.services.record_service import (
    evaluate_doctor_record_access,
    authorize_record_access,
    build_patient_access_activity,
    log_doctor_document_access,
    to_unix_epoch
)
from app.models.record import (
    RecordResponse,
    CryptoParameterReportResponse,
    RecordPackageResponse,
    StorageStatsResponse,
    RecordAuditResponse
)

logger = get_logger(__name__)
router = APIRouter(tags=["records"])

ALLOWED_FILE_TYPES = {"application/pdf", "image/png", "image/jpeg"}
ALLOWED_UPLOAD_FIELDS = {
    "record_id",
    "filename",
    "file_type",
    "file_size",
    "package",
    "package_hash",
    "emergency_envelope",
}
ALLOWED_EMERGENCY_ENVELOPE_FIELDS = {
    "recipient_user_id",
    "recipient_key_fingerprint",
    "eta_key_fingerprint",
    "wrapped_key",
    "algorithm",
    "status",
    "created_at",
}
STATUS_TOO_LARGE = getattr(status, "HTTP_413_CONTENT_TOO_LARGE", 413)
OWNER_VISIBLE_ENVELOPE_FIELDS = (
    "recipient_user_id",
    "recipient_key_fingerprint",
    "status",
    "created_at",
    "expires_at",
    "revoked_at",
    "blockchain_tx_hash",
)

def _owner_envelope_summaries(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {k: env.get(k) for k in OWNER_VISIBLE_ENVELOPE_FIELDS}
        for env in doc.get("key_envelopes", []) or []
        if isinstance(env, dict)
    ]

def _build_record_response(
    doc: Dict[str, Any],
    include_package: bool = True,
    access_type: Optional[str] = None,
    grant_expires_at: Optional[int] = None,
    include_owner_envelopes: bool = False,
    owner_envelopes: Optional[List[Dict[str, Any]]] = None,
    owner_emergency_grants: Optional[List[Dict[str, Any]]] = None
) -> RecordResponse:
    envelopes_out = owner_envelopes if owner_envelopes is not None else (
        _owner_envelope_summaries(doc) if include_owner_envelopes else None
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
        package=doc.get("package") if include_package else None,
        access_type=access_type,
        grant_expires_at=grant_expires_at,
        key_envelopes=envelopes_out,
        emergency_grants=owner_emergency_grants
    )

def _check_for_forbidden_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_lower = str(k).lower()
            if k_lower in FORBIDDEN_KEY_NAMES:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Security violation: Forbidden key field '{k_lower}' found in payload."
                )
            _check_for_forbidden_keys(v)
    elif isinstance(obj, list):
        for item in obj:
            _check_for_forbidden_keys(item)

@router.post("/records/validate-raw", status_code=status.HTTP_410_GONE)
async def validate_raw_file_removed(request: Request):
    raise HTTPException(
        status_code=status.HTTP_410_GONE,
        detail=(
            "This endpoint has been permanently removed. "
            "File validation must be performed client-side using the browser's "
            "Web Crypto API before encryption. Plaintext files must never reach the server."
        )
    )

@router.post("/records/upload", response_model=RecordResponse, status_code=status.HTTP_201_CREATED, dependencies=[Depends(verify_csrf)])
async def upload_record(
    request: Request,
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"]))
):
    check_ip_rate_limit(request, "records_upload", settings.SENSITIVE_RATE_LIMIT_MAX_REQUESTS)
    content_type = request.headers.get("content-type", "")
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Only JSON-encoded encrypted packages are accepted. "
                "Content-Type must be 'application/json'. "
                "Encrypt the file client-side with AES-256-GCM before uploading. "
                "Multipart/plaintext uploads are not permitted."
            )
        )

    content_length_header = request.headers.get("content-length")
    if content_length_header:
        try:
            if int(content_length_header) > settings.MAX_UPLOAD_REQUEST_BYTES:
                raise HTTPException(
                    status_code=STATUS_TOO_LARGE,
                    detail=f"Upload payload exceeds maximum request limit of {settings.MAX_UPLOAD_REQUEST_BYTES} bytes."
                )
        except (ValueError, TypeError):
            pass

    raw_body = await request.body()
    if len(raw_body) > settings.MAX_UPLOAD_REQUEST_BYTES:
        del raw_body
        raise HTTPException(
            status_code=STATUS_TOO_LARGE,
            detail=f"Upload payload exceeds maximum request limit of {settings.MAX_UPLOAD_REQUEST_BYTES} bytes."
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload format."
        )
    finally:
        del raw_body

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload format: expected a JSON object."
        )

    _check_for_forbidden_keys(payload)

    if any(k not in ALLOWED_UPLOAD_FIELDS for k in payload.keys()):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid upload schema: unexpected field found. Only encrypted package payloads are accepted."
        )

    form_record_id = payload.get("record_id")
    if not isinstance(form_record_id, str) or not form_record_id.strip() or len(form_record_id.strip()) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing or invalid 'record_id' in upload request."
        )
    form_record_id = form_record_id.strip()
    if not is_valid_uuid_v4(form_record_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid 'record_id': expected canonical lowercase UUID v4."
        )

    package = payload.get("package")
    if not package or not isinstance(package, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing 'package' object in encrypted package upload."
        )

    is_valid_pkg, pkg_err, _, ct_bytes = validate_encrypted_package(package)
    if not is_valid_pkg:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=pkg_err or "Invalid encrypted package structure."
        )

    pkg_record_id = package.get("record_id")
    if form_record_id != pkg_record_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Package record_id does not match the upload request record_id."
        )

    db = get_database()
    if db.records.find_one({"_id": form_record_id}):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Record with ID '{form_record_id}' already exists."
        )

    file_type = payload.get("file_type")
    if not isinstance(file_type, str) or file_type not in ALLOWED_FILE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid file_type. Must be one of {sorted(ALLOWED_FILE_TYPES)}."
        )

    derived_file_size = len(ct_bytes) - 16
    declared_size = payload.get("file_size")
    if declared_size is not None:
        if isinstance(declared_size, bool):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid file_size: must be an integer byte count."
            )
        try:
            declared_size_int = int(declared_size)
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid file_size: must be an integer byte count."
            )
        if declared_size_int != derived_file_size:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Declared file_size ({declared_size_int}) disagrees with derived ciphertext size ({derived_file_size})."
            )

    raw_filename = payload.get("filename")
    if raw_filename is not None and not isinstance(raw_filename, str):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: must be a string."
        )

    canonical_hash = compute_canonical_package_hash(package)
    client_hash = payload.get("package_hash")
    if client_hash is not None:
        if not isinstance(client_hash, str) or client_hash.lower() != canonical_hash.lower():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provided package_hash does not match the server-computed canonical hash."
            )

    sanitized = sanitize_filename(raw_filename or "encrypted_record.enc")
    entropy_score = round(compute_shannon_entropy(ct_bytes), 4)
    del ct_bytes

    emergency_env = payload.get("emergency_envelope")
    if emergency_env is not None:
        if not isinstance(emergency_env, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid emergency_envelope format: expected JSON object."
            )
        if any(k not in ALLOWED_EMERGENCY_ENVELOPE_FIELDS for k in emergency_env.keys()):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid emergency_envelope: unexpected field found."
            )
        wrapped_key_val = emergency_env.get("wrapped_key")
        if not isinstance(wrapped_key_val, str) or not wrapped_key_val.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid emergency_envelope: wrapped_key is required."
            )
        try:
            decoded_eta_wrapped = base64.b64decode(wrapped_key_val, validate=True)
            if len(decoded_eta_wrapped) != 256:
                raise ValueError("Invalid length")
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid emergency_envelope wrapped_key: must be 256 bytes Base64-encoded RSA-OAEP-2048 ciphertext."
            )
        env_alg = emergency_env.get("algorithm")
        if env_alg is not None and env_alg != "RSA-OAEP-SHA-256":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid emergency_envelope algorithm: expected RSA-OAEP-SHA-256."
            )

    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        ipfs_result = await run_in_threadpool(pin_package_to_ipfs, package, form_record_id)
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc)
        )
    assigned_cid = ipfs_result.get("ipfs_cid")
    assigned_backend = ipfs_result.get("storage_backend", "local")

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
        "blockchain_tx_hash": None,
        "key_envelopes": [],
        "emergency_grants": [],
        "access_requests": [],
        "uploaded_at": now_iso,
        "status": "encrypted_stored"
    }
    if emergency_env is not None:
        record_doc["emergency_envelope"] = emergency_env
    try:
        db.records.insert_one(record_doc)
    except Exception as exc:
        if assigned_cid:
            evict_local_blobs([assigned_cid])
        if "DuplicateKeyError" in type(exc).__name__:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Record with ID '{form_record_id}' already exists."
            )
        raise

    blockchain_tx_hash = None
    try:
        if await run_in_threadpool(blockchain_service.is_connected):
            tx_result = await run_in_threadpool(
                blockchain_service.register_record,
                record_id=form_record_id,
                package_hash=canonical_hash,
                owner_id=str(current_user["_id"])
            )
            if tx_result:
                blockchain_tx_hash = tx_result.get("tx_hash")
    except Exception as exc:
        logger.warning("Blockchain anchor skipped during upload for %s: %s", form_record_id, exc)
        blockchain_tx_hash = None

    if blockchain_tx_hash:
        record_doc["blockchain_tx_hash"] = blockchain_tx_hash
        db.records.update_one(
            {"_id": form_record_id},
            {"$set": {"blockchain_tx_hash": blockchain_tx_hash}}
        )

    return _build_record_response(record_doc, include_package=True)

@router.get("/records", response_model=List[RecordResponse])
def list_records(current_user: dict = Depends(get_current_user)):
    db = get_database()
    role = current_user.get("role")
    user_id = str(current_user["_id"])

    emergency_record_id_set = set()
    if role == "patient":
        docs = list(db.records.find({"owner_id": user_id}, {"package": 0}).sort("uploaded_at", -1))
        activity = build_patient_access_activity(db, user_id, owned_records=docs)
        records = []
        for doc in docs:
            rec_id = str(doc["_id"])
            records.append(
                _build_record_response(
                    doc,
                    include_package=False,
                    owner_envelopes=activity["envelopes_by_record"].get(rec_id, []),
                    owner_emergency_grants=activity["emergency_by_record"].get(rec_id, [])
                )
            )
        return records

    now_epoch = int(datetime.now(timezone.utc).timestamp())
    emergency_record_ids = [
        g["record_id"] for g in db.emergency_grants.find({
            "doctor_id": user_id,
            "active": True,
            "expires_at": {"$gt": now_epoch}
        })
    ]
    emergency_record_id_set = set(emergency_record_ids)
    cursor = db.records.find(
        {
            "$or": [
                {"key_envelopes.recipient_user_id": user_id},
                {"_id": {"$in": emergency_record_ids}}
            ]
        },
        {"package": 0}
    ).sort("uploaded_at", -1)

    records = []
    for doc in cursor:
        grant_info, _ = evaluate_doctor_record_access(
            doc, user_id, db, emergency_record_ids=emergency_record_id_set
        )
        if not grant_info:
            continue
        access_type = grant_info.get("grant_type")
        grant_expires_at = to_unix_epoch(grant_info.get("expires_at"))
        records.append(
            _build_record_response(
                doc,
                include_package=False,
                access_type=access_type,
                grant_expires_at=grant_expires_at
            )
        )
    return records

@router.get("/records/storage/stats", response_model=StorageStatsResponse)
def get_storage_statistics_endpoint(current_user: dict = Depends(get_current_user)):
    stats = get_storage_stats()
    return StorageStatsResponse(**stats)

@router.get("/records/ipfs/{cid}")
def get_ipfs_package_by_cid(cid: str, current_user: dict = Depends(get_current_user)):
    if not is_valid_cid(cid):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid IPFS CID format."
        )

    db = get_database()
    user_id = str(current_user["_id"])
    doc = db.records.find_one({"ipfs_cid": cid}, {"owner_id": 1, "key_envelopes": 1, "emergency_envelope": 1})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to access this encrypted package."
        )

    grant_info = None
    if doc.get("owner_id") != user_id:
        grant_info, denial_detail = evaluate_doctor_record_access(doc, user_id, db)
        if not grant_info:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=denial_detail or "Forbidden: You do not have permission to access this encrypted package."
            )

    try:
        data = fetch_package_by_cid(cid)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid IPFS CID format."
        )
    except FileNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Package with CID '{cid}' not found in IPFS storage."
        )
    except Exception as exc:
        logger.error("IPFS retrieval failed for CID %s: %s", cid, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve encrypted package from IPFS storage."
        )

    if grant_info:
        log_doctor_document_access(
            db=db,
            doc=doc,
            current_user=current_user,
            access_type=grant_info.get("grant_type", "standard"),
            operation="ipfs_fetch",
            expires_at=grant_info.get("expires_at")
        )

    return Response(content=data, media_type="application/json")

@router.get("/records/{record_id}/certificate", response_model=CryptoParameterReportResponse)
def get_record_certificate(record_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    doc = authorize_record_access(record_id, current_user, db)
    report_dict = generate_crypto_parameter_report(doc)
    return CryptoParameterReportResponse(**report_dict)

@router.get("/records/{record_id}/audit", response_model=RecordAuditResponse)
def get_record_audit(record_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    doc = authorize_record_access(record_id, current_user, db)
    audit_data = blockchain_service.get_audit_timeline(record_id, doc)
    return RecordAuditResponse(**audit_data)

@router.get("/records/{record_id}", response_model=RecordResponse)
def get_record_by_id(record_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    doc = authorize_record_access(record_id, current_user, db)
    return _build_record_response(doc, include_package=True)

@router.get("/records/{record_id}/package", response_model=RecordPackageResponse)
def get_record_package(record_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user["_id"])
    doc = db.records.find_one({"_id": record_id})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to access this encrypted package."
        )

    caller_envelope = None
    grant_info = None
    if doc.get("owner_id") != user_id:
        grant_info, denial_detail = evaluate_doctor_record_access(doc, user_id, db)
        if not grant_info:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=denial_detail or "Forbidden: You do not have permission to access this encrypted package."
            )
        caller_envelope = grant_info.get("caller_envelope")

    package = doc.get("package")
    if not package:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted package not found for this record."
        )

    if grant_info:
        log_doctor_document_access(
            db=db,
            doc=doc,
            current_user=current_user,
            access_type=grant_info.get("grant_type", "standard"),
            operation="package_fetch",
            expires_at=grant_info.get("expires_at")
        )

    return RecordPackageResponse(
        record_id=str(doc["_id"]),
        package=package,
        package_hash=doc.get("package_hash"),
        ipfs_cid=doc.get("ipfs_cid"),
        storage_backend=doc.get("storage_backend"),
        envelope=caller_envelope
    )

@router.delete("/records/{record_id}", status_code=status.HTTP_200_OK, dependencies=[Depends(verify_csrf)])
def delete_record(
    record_id: str,
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"]))
):
    db = get_database()
    user_id = str(current_user["_id"])
    doc = db.records.find_one({"_id": record_id})
    if not doc or doc.get("owner_id") != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to delete this record."
        )
    cid = doc.get("ipfs_cid")
    if cid:
        evict_local_blobs([cid])
        try:
            db.ipfs_blobs.delete_many({"_id": cid})
        except Exception as exc:
            logger.warning("Cleanup of IPFS blob cache failed for CID %s: %s", cid, exc)
    try:
        db.access_requests.delete_many({"record_id": record_id})
        db.emergency_grants.delete_many({"record_id": record_id})
        db.document_access_logs.delete_many({"record_id": record_id})
    except Exception as exc:
        logger.warning("Cleanup of related grants failed for record %s: %s", record_id, exc)
    db.records.delete_one({"_id": record_id})
    return {"status": "deleted", "record_id": record_id}

@router.delete("/records", status_code=status.HTTP_200_OK, dependencies=[Depends(verify_csrf)])
def clear_patient_records(
    current_user: dict = Depends(RoleChecker(allowed_roles=["patient"]))
):
    db = get_database()
    user_id = str(current_user["_id"])
    records = list(db.records.find({"owner_id": user_id}, {"ipfs_cid": 1}))
    rec_ids = [str(r["_id"]) for r in records]
    cids = [r.get("ipfs_cid") for r in records if r.get("ipfs_cid")]
    if cids:
        evict_local_blobs(cids)
        try:
            db.ipfs_blobs.delete_many({"_id": {"$in": cids}})
        except Exception as exc:
            logger.warning("Bulk IPFS blob cache cleanup failed: %s", exc)
    if rec_ids:
        try:
            db.access_requests.delete_many({"record_id": {"$in": rec_ids}})
            db.emergency_grants.delete_many({"record_id": {"$in": rec_ids}})
            db.document_access_logs.delete_many({"record_id": {"$in": rec_ids}})
        except Exception as exc:
            logger.warning("Bulk grant cleanup failed: %s", exc)
    deleted_result = db.records.delete_many({"owner_id": user_id})
    deleted_count = getattr(deleted_result, "deleted_count", len(rec_ids))
    return {"status": "cleared", "deleted_count": deleted_count}
