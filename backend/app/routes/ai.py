import io
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from python_multipart.multipart import MultipartParser, parse_options_header
from starlette.concurrency import run_in_threadpool
from app.config import settings
from app.database import get_database
from app.utils.security import get_current_user, verify_csrf, check_ip_rate_limit
from app.services.record_service import (
    authorize_record_access,
    authorize_record_access_with_grant,
    log_doctor_document_access
)
from app.models.ai import AISummaryResponse, AIAnomaliesRequest, AIAnomaliesResponse
from app.services.ai_service import (
    extract_text_from_stream,
    summarize_clinical_text,
    analyze_longitudinal_vitals
)

router = APIRouter(tags=["ai"])
STATUS_TOO_LARGE = getattr(status, "HTTP_413_CONTENT_TOO_LARGE", 413)
MAX_FORM_FIELD_BYTES = 4096

async def _parse_ai_multipart_in_memory(
    request: Request,
    current_user: dict,
    db
) -> tuple[str, bytes, str, bool, dict, Optional[dict]]:
    content_type_raw = request.headers.get("content-type", "")
    media_type, params = parse_options_header(content_type_raw.encode("latin-1"))
    boundary = params.get(b"boundary")
    if media_type.lower() != b"multipart/form-data" or not boundary:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid Content-Type: expected multipart/form-data for ephemeral AI summarization."
        )

    content_length_header = request.headers.get("content-length")
    if content_length_header:
        try:
            if int(content_length_header) > settings.MAX_UPLOAD_REQUEST_BYTES:
                raise HTTPException(
                    status_code=STATUS_TOO_LARGE,
                    detail="File size exceeds maximum permitted limit of 10 MiB."
                )
        except (ValueError, TypeError):
            pass

    max_plain_bytes = settings.MAX_PLAINTEXT_BYTES
    header_field_buf = bytearray()
    header_val_buf = bytearray()
    current_headers: dict[str, bytes] = {}
    current_name: Optional[str] = None
    current_content_type = "application/pdf"
    part_buf: Optional[io.BytesIO] = None
    part_size = 0

    record_id: Optional[str] = None
    force_fallback = False
    file_buffer: Optional[io.BytesIO] = None
    file_type = "application/pdf"
    oversized_error = False
    bad_field_error = False
    file_before_record_error = False

    def on_part_begin() -> None:
        nonlocal current_headers, current_name, current_content_type, part_buf, part_size
        header_field_buf.clear()
        header_val_buf.clear()
        current_headers = {}
        current_name = None
        current_content_type = "application/pdf"
        part_buf = io.BytesIO()
        part_size = 0

    def on_header_field(data: bytes, start: int, end: int) -> None:
        if len(header_field_buf) + (end - start) <= MAX_FORM_FIELD_BYTES:
            header_field_buf.extend(data[start:end])

    def on_header_value(data: bytes, start: int, end: int) -> None:
        if len(header_val_buf) + (end - start) <= MAX_FORM_FIELD_BYTES:
            header_val_buf.extend(data[start:end])

    def on_header_end() -> None:
        key = bytes(header_field_buf).decode("latin-1").strip().lower()
        current_headers[key] = bytes(header_val_buf)
        header_field_buf.clear()
        header_val_buf.clear()

    def on_headers_finished() -> None:
        nonlocal current_name, current_content_type, file_before_record_error
        disp_raw = current_headers.get("content-disposition", b"")
        _, disp_params = parse_options_header(disp_raw)
        current_name = disp_params.get(b"name", b"").decode("utf-8", errors="ignore")
        if current_name == "file" and not record_id:
            file_before_record_error = True
        ct_raw = current_headers.get("content-type")
        if ct_raw:
            part_ct, _ = parse_options_header(ct_raw)
            decoded_ct = part_ct.decode("latin-1").strip().lower()
            if decoded_ct:
                current_content_type = decoded_ct

    def on_part_data(data: bytes, start: int, end: int) -> None:
        nonlocal part_size, oversized_error, bad_field_error
        if oversized_error or bad_field_error or file_before_record_error or part_buf is None:
            return
        chunk = data[start:end]
        next_size = part_size + len(chunk)
        if current_name == "file":
            if next_size > max_plain_bytes:
                oversized_error = True
                return
            part_buf.write(chunk)
            part_size = next_size
        elif current_name in ("record_id", "force_fallback"):
            if next_size > MAX_FORM_FIELD_BYTES:
                bad_field_error = True
                return
            part_buf.write(chunk)
            part_size = next_size

    def on_part_end() -> None:
        nonlocal part_buf, record_id, force_fallback, file_buffer, file_type
        if part_buf is None:
            return
        try:
            raw_val = part_buf.getvalue()
            if current_name == "record_id":
                record_id = raw_val.decode("utf-8", errors="ignore").strip()
            elif current_name == "force_fallback":
                force_fallback = raw_val.decode("utf-8", errors="ignore").strip().lower() in ("true", "1", "yes", "on")
            elif current_name == "file":
                if file_buffer is not None:
                    file_buffer.seek(0)
                    file_buffer.truncate(0)
                    file_buffer.close()
                file_buffer = part_buf
                file_type = current_content_type or "application/pdf"
                part_buf = None
                return
        finally:
            if part_buf is not None:
                part_buf.seek(0)
                part_buf.truncate(0)
                part_buf.close()
                part_buf = None

    callbacks = {
        "on_part_begin": on_part_begin,
        "on_header_field": on_header_field,
        "on_header_value": on_header_value,
        "on_header_end": on_header_end,
        "on_headers_finished": on_headers_finished,
        "on_part_data": on_part_data,
        "on_part_end": on_part_end,
    }

    parser = MultipartParser(boundary, callbacks, max_size=settings.MAX_UPLOAD_REQUEST_BYTES)
    access_verified = False
    authorized_doc = None
    authorized_grant = None
    total_read = 0

    try:
        async for chunk in request.stream():
            total_read += len(chunk)
            if total_read > settings.MAX_UPLOAD_REQUEST_BYTES:
                raise HTTPException(
                    status_code=STATUS_TOO_LARGE,
                    detail="File size exceeds maximum permitted limit of 10 MiB."
                )
            parser.write(chunk)
            if file_before_record_error:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Multipart field 'record_id' must precede 'file' for pre-stream authorization."
                )
            if oversized_error:
                raise HTTPException(
                    status_code=STATUS_TOO_LARGE,
                    detail="File size exceeds maximum permitted limit of 10 MiB."
                )
            if bad_field_error:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid form parameter length in AI request."
                )
            if record_id and not access_verified:
                authorized_doc, authorized_grant = await run_in_threadpool(
                    authorize_record_access_with_grant, record_id, current_user, db
                )
                access_verified = True

        parser.finalize()

        if not record_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT if hasattr(status, "HTTP_422_UNPROCESSABLE_CONTENT") else 422,
                detail=[{"loc": ["body", "record_id"], "msg": "Field required", "type": "missing"}]
            )

        if not access_verified:
            authorized_doc, authorized_grant = await run_in_threadpool(
                authorize_record_access_with_grant, record_id, current_user, db
            )

        if file_buffer is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT if hasattr(status, "HTTP_422_UNPROCESSABLE_CONTENT") else 422,
                detail=[{"loc": ["body", "file"], "msg": "Field required", "type": "missing"}]
            )

        file_bytes = file_buffer.getvalue()
        return record_id, file_bytes, file_type, force_fallback, authorized_doc, authorized_grant
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid multipart payload for AI summarization."
        )
    finally:
        if part_buf is not None:
            part_buf.seek(0)
            part_buf.truncate(0)
            part_buf.close()
        if file_buffer is not None:
            file_buffer.seek(0)
            file_buffer.truncate(0)
            file_buffer.close()

@router.post("/ai/summarize", response_model=AISummaryResponse, dependencies=[Depends(verify_csrf)])
async def summarize_record(
    request: Request,
    current_user: dict = Depends(get_current_user)
):
    check_ip_rate_limit(request, "ai", settings.SENSITIVE_RATE_LIMIT_MAX_REQUESTS)
    if current_user.get("role") not in ("patient", "doctor"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Unauthorized role for AI operations."
        )

    db = get_database()
    content = b""
    extracted = ""
    try:
        record_id, content, file_type, force_fallback, authorized_doc, authorized_grant = await _parse_ai_multipart_in_memory(
            request, current_user, db
        )
        extracted = await run_in_threadpool(
            extract_text_from_stream,
            content,
            file_type=file_type
        )
        summary_result = await run_in_threadpool(
            summarize_clinical_text,
            extracted,
            record_id=record_id,
            force_fallback=force_fallback
        )
        if authorized_grant and authorized_doc:
            log_doctor_document_access(
                db=db,
                doc=authorized_doc,
                current_user=current_user,
                access_type=authorized_grant.get("grant_type", "standard"),
                operation="ai_summarize",
                expires_at=authorized_grant.get("expires_at")
            )
        return AISummaryResponse(**summary_result)
    finally:
        del content
        del extracted

@router.post("/ai/anomalies", response_model=AIAnomaliesResponse, dependencies=[Depends(verify_csrf)])
def analyze_vitals_anomalies(
    payload: AIAnomaliesRequest,
    request: Request,
    current_user: dict = Depends(get_current_user)
):
    check_ip_rate_limit(request, "ai", settings.SENSITIVE_RATE_LIMIT_MAX_REQUESTS)
    if current_user.get("role") not in ("patient", "doctor"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Unauthorized role for AI operations."
        )

    db = get_database()
    authorize_record_access(payload.record_id, current_user, db, operation="ai_anomalies")

    visits_dicts = [v.model_dump() for v in payload.visits]
    analysis_result = analyze_longitudinal_vitals(record_id=payload.record_id, visits=visits_dicts)
    return AIAnomaliesResponse(**analysis_result)
