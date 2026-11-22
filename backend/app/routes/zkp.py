from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from app.utils.security import get_current_user, RoleChecker, verify_csrf
from app.database import get_database
from app.services.zkp_service import (
    get_active_merkle_root,
    get_eta_public_key_info,
    execute_emergency_verification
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

@router.get("/zkp/merkle-root", response_model=MerkleRootResponse)
def get_merkle_root():
    root = get_active_merkle_root()
    return MerkleRootResponse(merkle_root=root, depth=8, capacity=256)

@router.get("/zkp/eta-public-key", response_model=ETAPublicKeyResponse)
def get_eta_public_key():
    info = get_eta_public_key_info()
    return ETAPublicKeyResponse(
        eta_public_key=info["eta_public_key"],
        fingerprint=info["fingerprint"],
        algorithm=info["algorithm"],
        key_size=info["key_size"]
    )

@router.post("/zkp/emergency-access", response_model=EmergencyAccessResponse, dependencies=[Depends(verify_csrf)])
def request_emergency_access(
    payload: EmergencyAccessRequest,
    current_user: dict = Depends(RoleChecker(allowed_roles=["doctor"]))
):
    db = get_database()
    record = db.records.find_one({"_id": payload.record_id})
    if not record:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to request emergency access for this record."
        )

    doctor_id = str(current_user["_id"])
    result = execute_emergency_verification(
        proof=payload.proof,
        public_signals=payload.public_signals,
        record_id=payload.record_id,
        doctor_id=doctor_id,
        db=db
    )
    return EmergencyAccessResponse(**result)
