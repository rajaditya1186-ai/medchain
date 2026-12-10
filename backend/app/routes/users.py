import base64
import hashlib
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Request, Response
from pydantic import BaseModel, Field
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from app.config import settings
from app.database import get_database
from app.models.user import UserResponse, UserProfileUpdateRequest, ChangePasswordRequest
from app.utils.security import (
    get_current_user,
    RoleChecker,
    verify_csrf,
    hash_password,
    verify_password,
    validate_password_strength,
    log_security_event
)

router = APIRouter(tags=["users"])

class PublicKeyRegisterRequest(BaseModel):
    public_key: str = Field(..., min_length=10)

class DoctorPublicProfile(BaseModel):
    id: str
    name: str
    email: str
    specialization: Optional[str] = None
    hospital_affiliation: Optional[str] = None
    public_key_registered: bool = False
    public_key_fingerprint: Optional[str] = None

class DoctorPublicKeyResponse(BaseModel):
    doctor_id: str
    name: str
    public_key: str
    public_key_fingerprint: str
    registered_at: Optional[str] = None

def build_user_response(user: dict) -> UserResponse:
    hosp = user.get("hospital_or_clinic") or user.get("hospital_affiliation") or user.get("hospital_name")
    return UserResponse(
        id=str(user["_id"]),
        name=user.get("name", "User"),
        email=user.get("email", ""),
        role=user.get("role", "patient"),
        phone=user.get("phone"),
        created_at=str(user.get("created_at", "")),
        profile_updated_at=user.get("profile_updated_at"),
        public_key=user.get("public_key"),
        public_key_fingerprint=user.get("public_key_fingerprint"),
        date_of_birth=user.get("date_of_birth") or user.get("dob"),
        dob=user.get("dob") or user.get("date_of_birth"),
        gender=user.get("gender"),
        blood_group=user.get("blood_group"),
        emergency_contact_name=user.get("emergency_contact_name"),
        emergency_contact_phone=user.get("emergency_contact_phone"),
        known_allergies=user.get("known_allergies"),
        specialization=user.get("specialization"),
        license_number=user.get("license_number"),
        hospital_or_clinic=hosp,
        hospital_affiliation=hosp,
        years_of_experience=user.get("years_of_experience"),
        bio=user.get("bio"),
        verification_status=user.get("verification_status", "unverified")
    )

@router.get("/users/me", response_model=UserResponse)
def get_user_profile(current_user: dict = Depends(get_current_user)):
    db = get_database()
    user = db.users.find_one({"_id": current_user["_id"]})
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found."
        )
    return build_user_response(user)

@router.put("/users/me", response_model=UserResponse)
async def update_user_profile(
    payload: UserProfileUpdateRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
    csrf: None = Depends(verify_csrf)
):
    try:
        raw_body = await request.json()
    except Exception:
        raw_body = {}

    forbidden_fields = {
        "email",
        "role",
        "_id",
        "id",
        "password_hash",
        "password",
        "public_key",
        "public_key_fingerprint",
        "public_key_registered_at",
        "verification_status",
        "token_version",
        "failed_login_count",
        "locked_until",
        "created_at",
    }
    attempted_forbidden = [k for k in forbidden_fields if k in raw_body and raw_body[k] is not None]
    if attempted_forbidden:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Modifying protected fields ({', '.join(sorted(attempted_forbidden))}) is strictly prohibited."
        )

    db = get_database()
    user_role = current_user.get("role")
    now_iso = datetime.now(timezone.utc).isoformat()
    updates = {"profile_updated_at": now_iso}

    if payload.name is not None:
        cleaned_name = payload.name.strip()
        if len(cleaned_name) < 2 or len(cleaned_name) > 100:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Name must be between 2 and 100 characters."
            )
        updates["name"] = cleaned_name

    if payload.phone is not None:
        updates["phone"] = payload.phone.strip() if payload.phone.strip() else None

    if user_role == "patient":
        if payload.date_of_birth is not None or payload.dob is not None:
            dob_val = (payload.date_of_birth or payload.dob or "").strip()
            updates["date_of_birth"] = dob_val if dob_val else None

        if payload.gender is not None:
            updates["gender"] = payload.gender.strip() if payload.gender.strip() else None

        if payload.blood_group is not None:
            bg_clean = payload.blood_group.strip().upper() if payload.blood_group.strip() else None
            valid_bgs = {"A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-", ""}
            if bg_clean and bg_clean not in valid_bgs:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid blood group format. Permitted values: A+, A-, B+, B-, AB+, AB-, O+, O-."
                )
            updates["blood_group"] = bg_clean if bg_clean else None

        if payload.emergency_contact_name is not None:
            updates["emergency_contact_name"] = payload.emergency_contact_name.strip() if payload.emergency_contact_name.strip() else None

        if payload.emergency_contact_phone is not None:
            updates["emergency_contact_phone"] = payload.emergency_contact_phone.strip() if payload.emergency_contact_phone.strip() else None

        if payload.known_allergies is not None:
            updates["known_allergies"] = payload.known_allergies.strip() if payload.known_allergies.strip() else None

    elif user_role == "doctor":
        if payload.specialization is not None:
            updates["specialization"] = payload.specialization.strip() if payload.specialization.strip() else None

        if payload.license_number is not None:
            updates["license_number"] = payload.license_number.strip() if payload.license_number.strip() else None

        if payload.hospital_or_clinic is not None or payload.hospital_affiliation is not None:
            hosp_val = (payload.hospital_or_clinic or payload.hospital_affiliation or "").strip()
            updates["hospital_affiliation"] = hosp_val if hosp_val else None

        if payload.years_of_experience is not None:
            if payload.years_of_experience < 0 or payload.years_of_experience > 70:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Years of experience must be between 0 and 70."
                )
            updates["years_of_experience"] = payload.years_of_experience

        if payload.bio is not None:
            updates["bio"] = payload.bio.strip() if payload.bio.strip() else None

    db.users.update_one({"_id": current_user["_id"]}, {"$set": updates})

    updated_user = db.users.find_one({"_id": current_user["_id"]})
    return build_user_response(updated_user)

@router.put("/users/me/password")
def change_password(
    payload: ChangePasswordRequest,
    response: Response,
    request: Request,
    current_user: dict = Depends(get_current_user),
    csrf: None = Depends(verify_csrf)
):
    db = get_database()
    user = db.users.find_one({"_id": current_user["_id"]})
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found."
        )

    current_hash = user.get("password_hash") or ""
    if not verify_password(payload.current_password, current_hash):
        log_security_event("password_change_failure", user.get("email", ""), "failed", request, "Invalid current password")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect."
        )

    if payload.new_password == payload.current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password cannot be identical to the current password."
        )

    valid_pwd, pwd_error = validate_password_strength(payload.new_password, user.get("email", ""))
    if not valid_pwd:
        log_security_event("password_change_failure", user.get("email", ""), "failed", request, pwd_error or "")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=pwd_error or "Password does not meet complexity requirements."
        )

    new_hash = hash_password(payload.new_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    next_token_version = int(user.get("token_version", 0)) + 1

    db.users.update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "password_hash": new_hash,
                "profile_updated_at": now_iso,
                "password_changed_at": now_iso,
                "token_version": next_token_version
            }
        }
    )

    log_security_event("password_change_success", user.get("email", ""), "success", request, "Password successfully changed; session invalidated")

    response.set_cookie(
        key="access_token",
        value="",
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="strict",
        path="/",
        max_age=0
    )
    response.set_cookie(
        key="csrf_token",
        value="",
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite="strict",
        path="/",
        max_age=0
    )

    return {
        "status": "success",
        "detail": "Password updated successfully. Session has been invalidated; please log in with your new password."
    }

@router.get("/users/doctors", response_model=List[DoctorPublicProfile])
def list_doctors(current_user: dict = Depends(get_current_user)):
    db = get_database()
    cursor = db.users.find({"role": "doctor"}).sort("name", 1)
    doctors = []
    for doc in cursor:
        pk = doc.get("public_key")
        doctors.append(DoctorPublicProfile(
            id=str(doc["_id"]),
            name=doc.get("name", "Doctor"),
            email=doc.get("email", ""),
            specialization=doc.get("specialization"),
            hospital_affiliation=doc.get("hospital_affiliation") or doc.get("hospital_name") or doc.get("hospital_or_clinic"),
            public_key_registered=bool(pk),
            public_key_fingerprint=doc.get("public_key_fingerprint")
        ))
    return doctors

@router.post("/users/me/public-key")
def register_doctor_public_key(
    payload: PublicKeyRegisterRequest,
    current_user: dict = Depends(RoleChecker(allowed_roles=["doctor"])),
    csrf: None = Depends(verify_csrf)
):
    try:
        der_bytes = base64.b64decode(payload.public_key, validate=True)
        if len(der_bytes) < 100:
            raise ValueError("SPKI DER byte payload is suspiciously small")
        pub_key_obj = load_der_public_key(der_bytes)
        if not isinstance(pub_key_obj, rsa.RSAPublicKey):
            raise ValueError("Public key must be an RSA key")
        if pub_key_obj.key_size != 2048:
            raise ValueError("RSA key must be exactly 2048 bits (grant wrapped keys are validated as 256-byte RSA-OAEP-2048 ciphertext)")
        if pub_key_obj.public_numbers().e < 65537:
            raise ValueError("RSA public exponent must be at least 65537")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid RSA-OAEP public key: must be valid Base64-encoded SPKI DER bytes of a 2048-bit RSA key."
        )

    fingerprint = hashlib.sha256(der_bytes).hexdigest()
    now_iso = datetime.now(timezone.utc).isoformat()
    doctor_id = str(current_user["_id"])

    db = get_database()
    existing_user = db.users.find_one({"_id": doctor_id})
    old_fingerprint = existing_user.get("public_key_fingerprint") if existing_user else None
    key_rotated = bool(old_fingerprint and old_fingerprint != fingerprint)

    db.users.update_one(
        {"_id": doctor_id},
        {
            "$set": {
                "public_key": payload.public_key,
                "public_key_fingerprint": fingerprint,
                "public_key_registered_at": now_iso
            }
        }
    )

    revoked_stale_envelopes = 0
    if key_rotated:
        candidate_records = list(
            db.records.find(
                {"key_envelopes.recipient_user_id": doctor_id},
                {"package": 0}
            )
        )
        for rec in candidate_records:
            rec_id = rec["_id"]
            for _ in range(4):
                current_rec = db.records.find_one({"_id": rec_id}, {"package": 0})
                if not current_rec:
                    break
                envelopes = [dict(env) for env in current_rec.get("key_envelopes", [])]
                changed = 0
                for env in envelopes:
                    if (
                        env.get("recipient_user_id") == doctor_id
                        and env.get("status") == "active"
                        and env.get("recipient_key_fingerprint") != fingerprint
                    ):
                        env["status"] = "revoked"
                        env["revoked_at"] = now_iso
                        env["revocation_reason"] = "doctor_key_rotated"
                        changed += 1
                if changed == 0:
                    break
                cas_filter = {"_id": rec_id}
                if "grant_version" in current_rec:
                    cas_filter["grant_version"] = current_rec["grant_version"]
                else:
                    cas_filter["grant_version"] = {"$exists": False}
                cas_res = db.records.update_one(
                    cas_filter,
                    {"$set": {"key_envelopes": envelopes}, "$inc": {"grant_version": 1}}
                )
                if getattr(cas_res, "matched_count", 1) > 0:
                    revoked_stale_envelopes += changed
                    break

    return {
        "status": "registered",
        "public_key_fingerprint": fingerprint,
        "registered_at": now_iso,
        "key_rotated": key_rotated,
        "revoked_stale_envelopes": revoked_stale_envelopes
    }

@router.get("/users/{doctor_id}/public-key", response_model=DoctorPublicKeyResponse)
def get_doctor_public_key(doctor_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    doctor = db.users.find_one({"_id": doctor_id, "role": "doctor"})
    if not doctor:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Doctor with ID '{doctor_id}' not found."
        )

    public_key = doctor.get("public_key")
    fingerprint = doctor.get("public_key_fingerprint")
    if not public_key or not fingerprint:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Doctor '{doctor.get('name')}' has not registered a public key."
        )

    return DoctorPublicKeyResponse(
        doctor_id=str(doctor["_id"]),
        name=doctor.get("name", "Doctor"),
        public_key=public_key,
        public_key_fingerprint=fingerprint,
        registered_at=doctor.get("public_key_registered_at")
    )
