from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid
from fastapi import HTTPException, status
from app.database import get_database
from app.utils.logging_utils import get_logger

logger = get_logger(__name__)

def parse_iso_utc(raw_value: Any) -> Optional[datetime]:
    if not raw_value:
        return None
    if isinstance(raw_value, (int, float)) and not isinstance(raw_value, bool):
        return datetime.fromtimestamp(float(raw_value), tz=timezone.utc)
    if not isinstance(raw_value, str):
        return None
    try:
        dt = datetime.fromisoformat(raw_value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None

def to_unix_epoch(raw_value: Any) -> Optional[int]:
    dt = parse_iso_utc(raw_value)
    return int(dt.timestamp()) if dt is not None else None

def to_iso_utc(raw_value: Any) -> Optional[str]:
    dt = parse_iso_utc(raw_value)
    return dt.isoformat() if dt is not None else None

def resolve_effective_grant_status(
    status_val: Optional[str],
    expires_at: Any,
    now_utc: Optional[datetime] = None,
    active_flag: Optional[bool] = None
) -> str:
    if status_val == "revoked" or active_flag is False:
        return "revoked"
    ref_now = now_utc if now_utc is not None else datetime.now(timezone.utc)
    exp_dt = parse_iso_utc(expires_at)
    if exp_dt is not None and ref_now >= exp_dt:
        return "expired"
    if status_val and status_val != "active":
        return str(status_val)
    return "active"

def get_active_emergency_grant(record_id: str, doctor_id: str, db=None) -> Optional[Dict[str, Any]]:
    database = db if db is not None else get_database()
    now_epoch = int(datetime.now(timezone.utc).timestamp())
    return database.emergency_grants.find_one({
        "record_id": str(record_id),
        "doctor_id": str(doctor_id),
        "active": True,
        "expires_at": {"$gt": now_epoch}
    })

def build_caller_envelope(doc: Dict[str, Any], env: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "recipient_user_id": env.get("recipient_user_id"),
        "recipient_key_fingerprint": env.get("recipient_key_fingerprint"),
        "wrapped_key": env.get("wrapped_key"),
        "algorithm": env.get("algorithm", "RSA-OAEP-SHA-256"),
        "status": "active",
        "expires_at": env.get("expires_at")
    }

def build_emergency_caller_envelope(doc: Dict[str, Any]) -> Dict[str, Any]:
    em_env = doc.get("emergency_envelope")
    if isinstance(em_env, dict):
        result = dict(em_env)
        result["recipient_user_id"] = "emergency_triage"
        result["status"] = "active"
        return result
    if isinstance(em_env, str):
        return {
            "wrapped_key": em_env,
            "algorithm": "RSA-OAEP-SHA-256",
            "status": "active",
            "recipient_user_id": "emergency_triage"
        }
    return {
        "wrapped_key": "",
        "algorithm": "RSA-OAEP-SHA-256",
        "status": "active",
        "recipient_user_id": "emergency_triage"
    }

def evaluate_doctor_record_access(
    doc: Dict[str, Any],
    doctor_id: str,
    db=None,
    emergency_record_ids: Optional[Set[str]] = None
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    database = db if db is not None else get_database()
    rec_id_str = str(doc["_id"])
    now_utc = datetime.now(timezone.utc)
    found_env = None
    for env in doc.get("key_envelopes", []):
        if env.get("recipient_user_id") == doctor_id:
            found_env = env
            break

    personal_denial = None
    if found_env:
        if found_env.get("status") == "revoked":
            personal_denial = "Forbidden: Access grant for this record has been revoked."
        else:
            exp_str = found_env.get("expires_at")
            exp_valid = True
            if exp_str:
                exp_dt = parse_iso_utc(exp_str)
                if exp_dt is None:
                    personal_denial = "Forbidden: Invalid grant expiration timestamp."
                    exp_valid = False
                elif now_utc >= exp_dt:
                    personal_denial = "Forbidden: Access grant for this record has expired."
                    exp_valid = False
            if exp_valid:
                if found_env.get("status") != "active":
                    personal_denial = "Forbidden: You do not have an active access grant for this record."
                else:
                    return (
                        {
                            **found_env,
                            "grant_type": "standard",
                            "caller_envelope": build_caller_envelope(doc, found_env),
                        },
                        None,
                    )

    if emergency_record_ids is not None:
        if rec_id_str in emergency_record_ids:
            em_grant = get_active_emergency_grant(rec_id_str, doctor_id, database)
        else:
            em_grant = None
    else:
        em_grant = get_active_emergency_grant(rec_id_str, doctor_id, database)
    if em_grant:
        return (
            {
                "status": "active",
                "grant_type": "emergency",
                "expires_at": em_grant.get("expires_at"),
                "caller_envelope": build_emergency_caller_envelope(doc),
            },
            None,
        )

    if personal_denial:
        return None, personal_denial

    if emergency_record_ids is None or rec_id_str not in emergency_record_ids:
        any_em_grant = database.emergency_grants.find_one({
            "record_id": rec_id_str,
            "doctor_id": doctor_id,
            "active": True
        })
        if any_em_grant:
            now_epoch = int(now_utc.timestamp())
            if now_epoch >= int(any_em_grant.get("expires_at", 0)):
                return None, "Forbidden: Emergency access grant for this record has expired."

    return None, "Forbidden: You do not have an active access grant for this record."

def log_doctor_document_access(
    db: Any,
    doc: Dict[str, Any],
    current_user: Dict[str, Any],
    access_type: str,
    operation: str,
    expires_at: Any = None
) -> None:
    if not current_user or current_user.get("role") != "doctor":
        return
    doctor_id = str(current_user.get("_id", ""))
    owner_id = str(doc.get("owner_id", ""))
    if not doctor_id or doctor_id == owner_id:
        return
    database = db if db is not None else get_database()
    try:
        database.document_access_logs.insert_one({
            "_id": str(uuid.uuid4()),
            "record_id": str(doc.get("_id", "")),
            "patient_id": owner_id,
            "doctor_id": doctor_id,
            "access_type": access_type or "standard",
            "operation": operation,
            "accessed_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": to_iso_utc(expires_at)
        })
    except Exception as exc:
        logger.warning("Failed to record document access metadata for record %s: %s", doc.get("_id"), exc)

def authorize_record_access_with_grant(
    record_id: str,
    current_user: Dict[str, Any],
    db=None,
    require_grant: bool = True
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    database = db if db is not None else get_database()
    doc = database.records.find_one({"_id": record_id})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have an active access grant for this record."
        )

    user_id = str(current_user["_id"])
    if doc.get("owner_id") == user_id or not require_grant:
        return doc, None

    grant_info, denial_detail = evaluate_doctor_record_access(doc, user_id, database)
    if not grant_info:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=denial_detail or "Forbidden: You do not have an active access grant for this record."
        )
    return doc, grant_info

def authorize_record_access(
    record_id: str,
    current_user: Dict[str, Any],
    db=None,
    require_grant: bool = True,
    operation: Optional[str] = None
) -> Dict[str, Any]:
    doc, grant_info = authorize_record_access_with_grant(
        record_id=record_id,
        current_user=current_user,
        db=db,
        require_grant=require_grant
    )
    if operation and grant_info:
        log_doctor_document_access(
            db=db,
            doc=doc,
            current_user=current_user,
            access_type=grant_info.get("grant_type", "standard"),
            operation=operation,
            expires_at=grant_info.get("expires_at")
        )
    return doc

def build_doctor_lookup_map(db: Any, doctor_ids: Set[str]) -> Dict[str, Dict[str, Any]]:
    clean_ids = [str(d) for d in doctor_ids if d]
    if not clean_ids:
        return {}
    lookup_candidates: List[Any] = list(clean_ids)
    try:
        from bson import ObjectId
        for cid in clean_ids:
            if len(cid) == 24:
                try:
                    lookup_candidates.append(ObjectId(cid))
                except Exception:
                    pass
    except Exception:
        pass
    doctors_map: Dict[str, Dict[str, Any]] = {}
    for u in db.users.find({"_id": {"$in": lookup_candidates}}):
        doctors_map[str(u["_id"])] = {
            "name": u.get("name") or "Doctor",
            "email": u.get("email", ""),
            "specialization": u.get("specialization"),
            "hospital_affiliation": u.get("hospital_or_clinic") or u.get("hospital_affiliation") or u.get("hospital_name"),
            "public_key_fingerprint": u.get("public_key_fingerprint")
        }
    return doctors_map

def build_patient_access_activity(
    db: Any,
    patient_id: str,
    owned_records: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    records = owned_records if owned_records is not None else list(
        db.records.find({"owner_id": patient_id}, {"package": 0}).sort("uploaded_at", -1)
    )
    rec_map: Dict[str, Dict[str, Any]] = {str(r["_id"]): r for r in records}
    record_ids = list(rec_map.keys())

    emergency_grants_raw = list(
        db.emergency_grants.find({"record_id": {"$in": record_ids}})
    ) if record_ids else []

    access_logs_raw = list(
        db.document_access_logs.find({"patient_id": patient_id}).sort("accessed_at", -1).limit(500)
    )

    doctor_ids: Set[str] = set()
    for rec in records:
        for env in rec.get("key_envelopes", []) or []:
            if isinstance(env, dict) and env.get("recipient_user_id"):
                doctor_ids.add(str(env["recipient_user_id"]))
    for em in emergency_grants_raw:
        if em.get("doctor_id"):
            doctor_ids.add(str(em["doctor_id"]))
    for log_doc in access_logs_raw:
        if log_doc.get("doctor_id"):
            doctor_ids.add(str(log_doc["doctor_id"]))

    doctors_map = build_doctor_lookup_map(db, doctor_ids)
    for rec in records:
        for req in rec.get("access_requests", []) or []:
            if not isinstance(req, dict) or not req.get("doctor_id"):
                continue
            doc_id = str(req["doctor_id"])
            if doc_id not in doctors_map and req.get("doctor_name"):
                doctors_map[doc_id] = {
                    "name": req.get("doctor_name") or "Doctor",
                    "email": "",
                    "specialization": req.get("specialization"),
                    "hospital_affiliation": req.get("hospital_affiliation"),
                    "public_key_fingerprint": None
                }

    access_stats: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for log_doc in access_logs_raw:
        key = (
            str(log_doc.get("record_id", "")),
            str(log_doc.get("doctor_id", "")),
            str(log_doc.get("access_type", "standard"))
        )
        ts = log_doc.get("accessed_at")
        entry = access_stats.get(key)
        if entry is None:
            access_stats[key] = {"count": 1, "last_accessed_at": ts}
        else:
            entry["count"] += 1
            if ts and (not entry["last_accessed_at"] or str(ts) > str(entry["last_accessed_at"])):
                entry["last_accessed_at"] = ts

    now_utc = datetime.now(timezone.utc)
    grants: List[Dict[str, Any]] = []
    envelopes_by_record: Dict[str, List[Dict[str, Any]]] = {}
    emergency_by_record: Dict[str, List[Dict[str, Any]]] = {}
    grant_status_lookup: Dict[Tuple[str, str, str], str] = {}

    for rec in records:
        rec_id = str(rec["_id"])
        rec_filename = rec.get("filename", "Clinical Record")
        req_reason_by_doc: Dict[str, str] = {}
        for req in rec.get("access_requests", []) or []:
            if isinstance(req, dict) and req.get("doctor_id") and req.get("reason"):
                req_reason_by_doc[str(req["doctor_id"])] = req["reason"]

        env_summaries: List[Dict[str, Any]] = []
        for env in rec.get("key_envelopes", []) or []:
            if not isinstance(env, dict):
                continue
            doc_id = str(env.get("recipient_user_id", ""))
            doc_info = doctors_map.get(doc_id, {})
            eff_status = resolve_effective_grant_status(env.get("status"), env.get("expires_at"), now_utc)
            stats = access_stats.get((rec_id, doc_id, "standard"), {"count": 0, "last_accessed_at": None})
            exp_iso = to_iso_utc(env.get("expires_at")) or env.get("expires_at")
            exp_epoch = to_unix_epoch(env.get("expires_at"))
            grant_status_lookup[(rec_id, doc_id, "standard")] = eff_status

            env_summary = {
                "recipient_user_id": doc_id,
                "recipient_name": doc_info.get("name", "Doctor"),
                "recipient_email": doc_info.get("email", ""),
                "recipient_specialization": doc_info.get("specialization"),
                "recipient_hospital": doc_info.get("hospital_affiliation"),
                "recipient_key_fingerprint": env.get("recipient_key_fingerprint"),
                "status": env.get("status", "active"),
                "effective_status": eff_status,
                "created_at": env.get("created_at"),
                "expires_at": exp_iso,
                "expires_at_epoch": exp_epoch,
                "revoked_at": env.get("revoked_at"),
                "blockchain_tx_hash": env.get("blockchain_tx_hash"),
                "access_count": stats["count"],
                "last_accessed_at": stats["last_accessed_at"]
            }
            env_summaries.append(env_summary)

            grants.append({
                "grant_id": f"std:{rec_id}:{doc_id}",
                "record_id": rec_id,
                "record_filename": rec_filename,
                "doctor_id": doc_id,
                "doctor_name": doc_info.get("name", "Doctor"),
                "doctor_email": doc_info.get("email", ""),
                "specialization": doc_info.get("specialization"),
                "hospital_affiliation": doc_info.get("hospital_affiliation"),
                "doctor_fingerprint": env.get("recipient_key_fingerprint"),
                "access_type": "standard",
                "status": eff_status,
                "granted_at": to_iso_utc(env.get("created_at")) or env.get("created_at"),
                "expires_at": exp_iso,
                "expires_at_epoch": exp_epoch,
                "revoked_at": env.get("revoked_at"),
                "blockchain_tx_hash": env.get("blockchain_tx_hash"),
                "reason": req_reason_by_doc.get(doc_id),
                "access_count": stats["count"],
                "last_accessed_at": stats["last_accessed_at"]
            })

        envelopes_by_record[rec_id] = env_summaries

    for em in emergency_grants_raw:
        rec_id = str(em.get("record_id", ""))
        rec = rec_map.get(rec_id, {})
        rec_filename = rec.get("filename", "Clinical Record")
        doc_id = str(em.get("doctor_id", ""))
        doc_info = doctors_map.get(doc_id, {})
        eff_status = resolve_effective_grant_status(
            em.get("status", "active"),
            em.get("expires_at"),
            now_utc,
            active_flag=em.get("active", True)
        )
        stats = access_stats.get((rec_id, doc_id, "emergency"), {"count": 0, "last_accessed_at": None})
        granted_iso = to_iso_utc(em.get("created_at"))
        exp_iso = to_iso_utc(em.get("expires_at"))
        exp_epoch = to_unix_epoch(em.get("expires_at"))
        prev_status = grant_status_lookup.get((rec_id, doc_id, "emergency"))
        if prev_status != "active":
            grant_status_lookup[(rec_id, doc_id, "emergency")] = eff_status

        em_summary = {
            "grant_id": str(em.get("_id") or f"em:{rec_id}:{doc_id}:{em.get('nullifier', '')}"),
            "doctor_id": doc_id,
            "doctor_name": doc_info.get("name", "Doctor"),
            "doctor_email": doc_info.get("email", ""),
            "specialization": doc_info.get("specialization"),
            "hospital_affiliation": doc_info.get("hospital_affiliation"),
            "status": eff_status,
            "granted_at": granted_iso,
            "expires_at": exp_iso,
            "expires_at_epoch": exp_epoch,
            "revoked_at": em.get("revoked_at"),
            "reason": em.get("reason"),
            "blockchain_tx_hash": em.get("blockchain_tx_hash"),
            "access_count": stats["count"],
            "last_accessed_at": stats["last_accessed_at"]
        }
        emergency_by_record.setdefault(rec_id, []).append(em_summary)

        grants.append({
            "grant_id": em_summary["grant_id"],
            "record_id": rec_id,
            "record_filename": rec_filename,
            "doctor_id": doc_id,
            "doctor_name": doc_info.get("name", "Doctor"),
            "doctor_email": doc_info.get("email", ""),
            "specialization": doc_info.get("specialization"),
            "hospital_affiliation": doc_info.get("hospital_affiliation"),
            "doctor_fingerprint": doc_info.get("public_key_fingerprint"),
            "access_type": "emergency",
            "status": eff_status,
            "granted_at": granted_iso,
            "expires_at": exp_iso,
            "expires_at_epoch": exp_epoch,
            "revoked_at": em.get("revoked_at"),
            "blockchain_tx_hash": em.get("blockchain_tx_hash"),
            "reason": em.get("reason") or "Emergency Break-Glass ZKP",
            "access_count": stats["count"],
            "last_accessed_at": stats["last_accessed_at"]
        })

    grants.sort(
        key=lambda g: (0 if g["status"] == "active" else 1, -(to_unix_epoch(g.get("granted_at")) or 0))
    )

    access_logs: List[Dict[str, Any]] = []
    for log_doc in access_logs_raw:
        rec_id = str(log_doc.get("record_id", ""))
        rec = rec_map.get(rec_id, {})
        doc_id = str(log_doc.get("doctor_id", ""))
        doc_info = doctors_map.get(doc_id, {})
        acc_type = str(log_doc.get("access_type", "standard"))
        grant_status = grant_status_lookup.get((rec_id, doc_id, acc_type))
        if not grant_status:
            grant_status = resolve_effective_grant_status("active", log_doc.get("expires_at"), now_utc)
        access_logs.append({
            "log_id": str(log_doc.get("_id", "")),
            "record_id": rec_id,
            "record_filename": rec.get("filename", "Clinical Record"),
            "doctor_id": doc_id,
            "doctor_name": doc_info.get("name", "Doctor"),
            "doctor_email": doc_info.get("email", ""),
            "specialization": doc_info.get("specialization"),
            "hospital_affiliation": doc_info.get("hospital_affiliation"),
            "access_type": acc_type,
            "operation": log_doc.get("operation", "package_fetch"),
            "accessed_at": log_doc.get("accessed_at"),
            "expires_at": log_doc.get("expires_at"),
            "grant_status": grant_status
        })

    return {
        "grants": grants,
        "access_logs": access_logs,
        "envelopes_by_record": envelopes_by_record,
        "emergency_by_record": emergency_by_record
    }
