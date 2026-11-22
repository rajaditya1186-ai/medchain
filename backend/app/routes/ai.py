from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Form, Request
from app.database import get_database
from app.utils.security import get_current_user, verify_csrf
from app.routes.records import check_effective_doctor_access
from app.models.ai import AISummaryResponse, AIAnomaliesRequest, AIAnomaliesResponse
from app.services.ai_service import (
    extract_text_from_stream,
    summarize_clinical_text,
    analyze_longitudinal_vitals
)

router = APIRouter(tags=["ai"])

@router.post("/ai/summarize", response_model=AISummaryResponse, dependencies=[Depends(verify_csrf)])
async def summarize_record(
    record_id: str = Form(...),
    file: UploadFile = File(...),
    force_fallback: bool = Form(False),
    current_user: dict = Depends(get_current_user)
):
    db = get_database()
    user_id = str(current_user["_id"])
    role = current_user.get("role")

    doc = db.records.find_one({"_id": record_id})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record '{record_id}' not found."
        )

    if role == "patient":
        if doc.get("owner_id") != user_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not have permission to run AI analysis on this record."
            )
    elif role == "doctor":
        active_env = check_effective_doctor_access(doc, user_id)
        if not active_env:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not hold an active, non-expired grant for this record."
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Unauthorized role for AI operations."
        )

    content = await file.read(10 * 1024 * 1024 + 1)
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File size exceeds maximum permitted limit of 10 MiB."
        )

    extracted = extract_text_from_stream(content, file_type=file.content_type or "application/pdf")
    del content

    summary_result = summarize_clinical_text(extracted, record_id=record_id, force_fallback=force_fallback)
    del extracted

    return AISummaryResponse(**summary_result)

@router.post("/ai/anomalies", response_model=AIAnomaliesResponse, dependencies=[Depends(verify_csrf)])
def analyze_vitals_anomalies(
    payload: AIAnomaliesRequest,
    current_user: dict = Depends(get_current_user)
):
    db = get_database()
    user_id = str(current_user["_id"])
    role = current_user.get("role")

    doc = db.records.find_one({"_id": payload.record_id})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Record '{payload.record_id}' not found."
        )

    if role == "patient":
        if doc.get("owner_id") != user_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not have permission to run AI analysis on this record."
            )
    elif role == "doctor":
        active_env = check_effective_doctor_access(doc, user_id)
        if not active_env:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not hold an active, non-expired grant for this record."
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Unauthorized role for AI operations."
        )

    visits_dicts = [v.model_dump() for v in payload.visits]
    analysis_result = analyze_longitudinal_vitals(record_id=payload.record_id, visits=visits_dicts)
    return AIAnomaliesResponse(**analysis_result)
