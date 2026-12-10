from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool
from app.config import settings
from app.utils.security import RoleChecker, get_current_user, verify_csrf, check_ip_rate_limit
from app.database import get_database
from app.services.zkp_service import (
    get_active_merkle_root,
    get_eta_public_key_info,
    execute_emergency_verification,
    execute_emergency_patient_verification
)

router = APIRouter(tags=["zkp"])

class MerkleRootResponse(BaseModel):
    merkle_root: str
    depth: int = 8
    capacity: int = 256

class ETAPublicKeyResponse(BaseModel):
    eta_public_key: str
    fingerprint: str
    algorithm: str = "RSA-OAEP-SHA-256"
    key_size: int = 2048

class EmergencyAccessRequest(BaseModel):
    record_id: str
    proof: Dict[str, Any]
    public_signals: List[str]
    reason: Optional[str] = None

class EmergencyAccessResponse(BaseModel):
    status: str = "granted"
    record_id: str
    expires_at: int
    grant_minutes: int = 60
    nullifier: str
    disclaimer: str

class EmergencyPatientAccessRequest(BaseModel):
    patient_identifier: str
    proof: Dict[str, Any]
    public_signals: List[str]
    reason: Optional[str] = None

class EmergencyPatientAccessResponse(BaseModel):
    status: str = "granted"
    patient_id: str
    patient_name: str
    patient_email: str
    blood_group: Optional[str] = None
    known_allergies: Optional[str] = None
    emergency_contact_name: Optional[str] = None
    emergency_contact_phone: Optional[str] = None
    date_of_birth: Optional[str] = None
    gender: Optional[str] = None
    record_ids: List[str]
    records_granted: int
    expires_at: int
    grant_minutes: int = 60
    nullifier: str
    disclaimer: str

@router.get("/zkp/merkle-root", response_model=MerkleRootResponse)
def get_merkle_root(current_user: dict = Depends(RoleChecker(allowed_roles=["doctor"]))):
    root = get_active_merkle_root()
    return MerkleRootResponse(merkle_root=root, depth=8, capacity=256)

@router.get("/zkp/eta-public-key", response_model=ETAPublicKeyResponse)
def get_eta_public_key(current_user: dict = Depends(get_current_user)):
    info = get_eta_public_key_info()
    return ETAPublicKeyResponse(
        eta_public_key=info["eta_public_key"],
        fingerprint=info["fingerprint"],
        algorithm=info["algorithm"],
        key_size=info["key_size"]
    )

@router.post("/zkp/emergency-access", response_model=EmergencyAccessResponse, dependencies=[Depends(verify_csrf)])
async def request_emergency_access(
    payload: EmergencyAccessRequest,
    request: Request,
    current_user: dict = Depends(RoleChecker(allowed_roles=["doctor"]))
):
    check_ip_rate_limit(request, "zkp_emergency", settings.ZKP_RATE_LIMIT_MAX_REQUESTS)
    db = get_database()
    record = db.records.find_one({"_id": payload.record_id})
    if not record:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to request emergency access for this record."
        )

    doctor_id = str(current_user["_id"])
    result = await run_in_threadpool(
        execute_emergency_verification,
        proof=payload.proof,
        public_signals=payload.public_signals,
        record_id=payload.record_id,
        doctor_id=doctor_id,
        db=db
    )
    return EmergencyAccessResponse(**result)

@router.post("/zkp/emergency-access/patient", response_model=EmergencyPatientAccessResponse, dependencies=[Depends(verify_csrf)])
async def request_emergency_patient_access(
    payload: EmergencyPatientAccessRequest,
    request: Request,
    current_user: dict = Depends(RoleChecker(allowed_roles=["doctor"]))
):
    check_ip_rate_limit(request, "zkp_emergency", settings.ZKP_RATE_LIMIT_MAX_REQUESTS)
    db = get_database()
    doctor_id = str(current_user["_id"])
    result = await run_in_threadpool(
        execute_emergency_patient_verification,
        proof=payload.proof,
        public_signals=payload.public_signals,
        patient_identifier=payload.patient_identifier,
        doctor_id=doctor_id,
        db=db,
        reason=payload.reason or ""
    )
    return EmergencyPatientAccessResponse(**result)
