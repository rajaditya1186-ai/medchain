import io
import re
import struct
import threading
import zlib
from typing import List, Dict, Any, Optional, Tuple
from app.config import settings
from app.utils.logging_utils import get_logger

logger = get_logger(__name__)

MANDATORY_AI_DISCLAIMER = "AI-generated summary — for reference only, not a diagnosis."
VITAL_METRIC_KEYS = (
    "heart_rate",
    "systolic_bp",
    "diastolic_bp",
    "spo2",
    "temperature",
    "glucose",
    "respiratory_rate",
    "hba1c",
    "hemoglobin",
    "creatinine",
    "cholesterol"
)
SLOPE_THRESHOLDS = {
    "heart_rate": 8.0,
    "systolic_bp": 10.0,
    "diastolic_bp": 6.0,
    "spo2": 3.0,
    "temperature": 0.5,
    "glucose": 15.0,
    "respiratory_rate": 4.0,
    "hba1c": 1.0,
    "hemoglobin": 2.0,
    "creatinine": 0.5,
    "cholesterol": 25.0
}
_MONTH_MAP = {
    "jan": "01", "january": "01",
    "feb": "02", "february": "02",
    "mar": "03", "march": "03",
    "apr": "04", "april": "04",
    "may": "05",
    "jun": "06", "june": "06",
    "jul": "07", "july": "07",
    "aug": "08", "august": "08",
    "sep": "09", "sept": "09", "september": "09",
    "oct": "10", "october": "10",
    "nov": "11", "november": "11",
    "dec": "12", "december": "12"
}
_SIMPLE_BIOMARKER_SPECS = (
    (
        "glucose",
        r"(?i)\b(?:random\s*blood\s*sugar(?:\s*\(rbs\))?|fasting\s*blood\s*sugar(?:\s*\(fbs\))?|post\s*prandial\s*blood\s*sugar(?:\s*\(ppbs\))?|mean\s*blood\s*glucose|blood\s*glucose|plasma\s*glucose|blood\s*sugar|glucose|rbs|fbs|ppbs|grbs|bg)\b(?:\s*\([^)\n]{1,24}\))?[ \t:=|*–-]*(\d{2,3}(?:\.\d)?)\s*(?:mg/dl|mgs%|mmol/l)?",
        20.0,
        999.0
    ),
    (
        "hba1c",
        r"(?i)\b(?:hba1c|hbaic|glycosylated\s*h(?:ae|e)moglobin|glycosalated\s*h(?:ae|e)moglobin|glycated\s*h(?:ae|e)moglobin|a1c)\b(?:\s*\([^)\n]{1,24}\))?[ \t:=|*–-]*(\d{1,2}(?:\.\d)?)\s*%?",
        2.0,
        25.0
    ),
    (
        "hemoglobin",
        r"(?i)(?<!glycosylated\s)(?<!glycosalated\s)(?<!glycated\s)\b(?:h(?:ae|e)moglobin|hb|hgb)\b(?!\s*[-]?\s*a[1i]c)(?!\s*\([^)\n]*(?:a1c|glycos))[ \t:=|*–-]*(\d{1,2}(?:\.\d)?)\s*(?:g/dl|gm/dl|gm%|g%)?",
        2.0,
        25.0
    ),
    (
        "creatinine",
        r"(?i)\b(?:serum\s*creatinine|s\.?\s*creatinine|creatinine)\b(?:\s*\([^)\n]{1,24}\))?[ \t:=|*–-]*(\d{1,2}(?:\.\d{1,2})?)\s*(?:mg/dl)?",
        0.1,
        25.0
    ),
    (
        "cholesterol",
        r"(?i)\b(?:total\s*cholesterol|serum\s*cholesterol|cholesterol(?:\s*total)?)\b(?:\s*\([^)\n]{1,24}\))?[ \t:=|*–-]*(\d{2,3}(?:\.\d)?)\s*(?:mg/dl)?",
        50.0,
        800.0
    ),
    (
        "respiratory_rate",
        r"(?i)\b(?:respiratory\s*rate|resp(?:iration)?\s*rate|rr)\b(?:\s*\([^)\n]{1,24}\))?[ \t:=|*–-]*(\d{1,2}(?:\.\d)?)\s*(?:/min|breaths/min|bpm)?",
        5.0,
        60.0
    )
)

_BIOGPT_LOCK = threading.Lock()
_biogpt_generator = None
_OCR_LOCK = threading.Lock()
_ocr_engine = None
MAX_OCR_PDF_PAGES = 5

def _get_biogpt_generator():
    global _biogpt_generator
    if _biogpt_generator is not None:
        return _biogpt_generator
    with _BIOGPT_LOCK:
        if _biogpt_generator is None:
            from transformers import pipeline
            _biogpt_generator = pipeline("text-generation", model=settings.BIOGPT_MODEL_ID, max_new_tokens=80)
    return _biogpt_generator

def _get_ocr_engine():
    global _ocr_engine
    if _ocr_engine is not None:
        return _ocr_engine
    with _OCR_LOCK:
        if _ocr_engine is None:
            from rapidocr_onnxruntime import RapidOCR
            _ocr_engine = RapidOCR()
    return _ocr_engine

def _group_ocr_detections_by_row(detections: Any) -> List[str]:
    if not detections:
        return []
    items = []
    for det in detections:
        if not det or len(det) < 2:
            continue
        box = det[0]
        text = str(det[1]).strip()
        if not text:
            continue
        try:
            xs = [float(pt[0]) for pt in box]
            ys = [float(pt[1]) for pt in box]
            mid_y = sum(ys) / len(ys)
            min_x = min(xs)
            box_h = max(8.0, max(ys) - min(ys))
            items.append((mid_y, min_x, box_h, text))
        except Exception:
            items.append((0.0, 0.0, 12.0, text))
    if not items:
        return []
    items.sort(key=lambda item: (item[0], item[1]))
    rows: List[List[Tuple[float, float, float, str]]] = []
    for item in items:
        if not rows:
            rows.append([item])
            continue
        last_row = rows[-1]
        ref_y = sum(r[0] for r in last_row) / len(last_row)
        tol = max(10.0, max(r[2] for r in last_row) * 0.65)
        if abs(item[0] - ref_y) <= tol:
            last_row.append(item)
        else:
            rows.append([item])
    lines = []
    for row in rows:
        row.sort(key=lambda cell: cell[1])
        line_str = " ".join(cell[3] for cell in row).strip()
        if line_str:
            lines.append(line_str)
    return lines

def _ocr_pixmap_in_memory(pix: Any) -> str:
    if pix is None or pix.width < 16 or pix.height < 16:
        return ""
    try:
        import numpy as np
        arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, pix.n)
        if pix.n == 1:
            arr = np.repeat(arr, 3, axis=2)
        elif pix.n >= 4:
            arr = arr[:, :, :3]
        engine = _get_ocr_engine()
        result, _ = engine(np.ascontiguousarray(arr))
        lines = _group_ocr_detections_by_row(result)
        return "\n".join(lines).strip()
    except Exception as exc:
        logger.warning("In-memory OCR failed cleanly: %s", exc)
        return ""

def _extract_png_text_chunks(stream_bytes: bytes) -> List[str]:
    notes: List[str] = []
    if len(stream_bytes) < 12 or not stream_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return notes
    pos = 8
    total = len(stream_bytes)
    while pos + 12 <= total:
        chunk_len, chunk_type = struct.unpack(">I4s", stream_bytes[pos:pos + 8])
        data_start = pos + 8
        data_end = data_start + chunk_len
        if data_end + 4 > total:
            break
        chunk_data = stream_bytes[data_start:data_end]
        if chunk_type == b"tEXt":
            sep = chunk_data.find(b"\x00")
            if sep != -1:
                key = chunk_data[:sep].decode("latin1", errors="ignore").strip()
                val = chunk_data[sep + 1:].decode("utf-8", errors="ignore").strip()
                if val and key.lower() not in ("software", "creation time"):
                    notes.append(f"{key}: {val}" if key else val)
        elif chunk_type == b"zTXt":
            sep = chunk_data.find(b"\x00")
            if sep != -1 and sep + 2 <= len(chunk_data):
                key = chunk_data[:sep].decode("latin1", errors="ignore").strip()
                comp_method = chunk_data[sep + 1]
                if comp_method == 0:
                    try:
                        val = zlib.decompress(chunk_data[sep + 2:]).decode("utf-8", errors="ignore").strip()
                        if val:
                            notes.append(f"{key}: {val}" if key else val)
                    except Exception:
                        pass
        elif chunk_type == b"iTXt":
            parts = chunk_data.split(b"\x00", 5)
            if len(parts) == 6:
                key = parts[0].decode("latin1", errors="ignore").strip()
                rest = parts[1:]
                comp_flag = rest[0][:1] if rest[0] else b"\x00"
                raw_text = rest[4]
                if comp_flag == b"\x01":
                    try:
                        raw_text = zlib.decompress(raw_text)
                    except Exception:
                        raw_text = b""
                text_val = raw_text.decode("utf-8", errors="ignore").strip()
                if text_val:
                    if text_val.startswith("<"):
                        text_val = re.sub(r"<[^>]+>", " ", text_val)
                        text_val = re.sub(r"\s+", " ", text_val).strip()
                    if text_val:
                        notes.append(f"{key}: {text_val}" if key else text_val)
        elif chunk_type == b"IEND":
            break
        pos = data_end + 4
    return notes

def _extract_jpeg_text_segments(stream_bytes: bytes) -> List[str]:
    notes: List[str] = []
    if len(stream_bytes) < 4 or not stream_bytes.startswith(b"\xff\xd8"):
        return notes
    pos = 2
    total = len(stream_bytes)
    while pos + 4 <= total:
        if stream_bytes[pos] != 0xFF:
            break
        while pos < total and stream_bytes[pos] == 0xFF:
            pos += 1
        if pos >= total:
            break
        marker = stream_bytes[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x00) or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xDA:
            break
        if pos + 2 > total:
            break
        seg_len = struct.unpack(">H", stream_bytes[pos:pos + 2])[0]
        if seg_len < 2 or pos + seg_len > total:
            break
        seg_data = stream_bytes[pos + 2:pos + seg_len]
        if marker == 0xFE:
            txt = seg_data.decode("utf-8", errors="ignore").strip()
            if txt:
                notes.append(txt)
        elif marker == 0xE1:
            if b"<x:xmpmeta" in seg_data or b"http://ns.adobe.com/xap" in seg_data:
                decoded = seg_data.decode("utf-8", errors="ignore")
                stripped = re.sub(r"<[^>]+>", " ", decoded)
                stripped = re.sub(r"\s+", " ", stripped).strip()
                if len(stripped) > 12:
                    notes.append(stripped)
        pos += seg_len
    return notes

def _extract_text_from_image_stream(stream_bytes: bytes, file_type: str) -> str:
    is_png = stream_bytes.startswith(b"\x89PNG\r\n\x1a\n") or file_type in ("image/png", "image/x-png")
    img_label = "PNG" if is_png else "JPEG"
    fitz_fmt = "png" if is_png else "jpeg"
    dimensions_label = ""
    extracted_parts: List[str] = []

    try:
        import pymupdf as fitz
        with fitz.open(stream=stream_bytes, filetype=fitz_fmt) as doc:
            if len(doc) > 0:
                rect = doc[0].rect
                if rect.width > 0 and rect.height > 0:
                    dimensions_label = f", {int(round(rect.width))}x{int(round(rect.height))} px"
                page_txt = (doc[0].get_text() or "").strip()
                if page_txt:
                    extracted_parts.append(page_txt)
                if rect.width >= 16 and rect.height >= 16:
                    pix = doc[0].get_pixmap(alpha=False)
                    ocr_txt = _ocr_pixmap_in_memory(pix)
                    if ocr_txt:
                        extracted_parts.append(ocr_txt)
    except Exception:
        pass

    try:
        import pytesseract
        from PIL import Image
        if not extracted_parts:
            with Image.open(io.BytesIO(stream_bytes)) as img_obj:
                ocr_text = (pytesseract.image_to_string(img_obj) or "").strip()
                if ocr_text:
                    extracted_parts.append(ocr_text)
    except Exception:
        pass

    if is_png:
        extracted_parts.extend(_extract_png_text_chunks(stream_bytes))
    else:
        extracted_parts.extend(_extract_jpeg_text_segments(stream_bytes))

    deduped = []
    seen = set()
    for part in extracted_parts:
        clean_part = part.strip()
        if clean_part and clean_part not in seen:
            seen.add(clean_part)
            deduped.append(clean_part)

    if deduped:
        return "\n".join(deduped)

    return (
        f"Indication & Presentation: Visual clinical image ({img_label}{dimensions_label}) scanned in ephemeral memory.\n"
        f"Physical Examination and Vitals: No embedded text metadata or OCR layer detected in {img_label} image.\n"
        f"Recommendations: Inspect the decrypted {img_label} image preview directly for visual diagnostic findings."
    )

def extract_text_from_stream(stream_bytes: bytes, file_type: str = "application/pdf") -> str:
    norm_type = (file_type or "application/pdf").split(";", 1)[0].strip().lower()
    is_image = (
        norm_type in ("image/png", "image/x-png", "image/jpeg", "image/jpg", "image/pjpeg")
        or stream_bytes.startswith(b"\x89PNG\r\n\x1a\n")
        or stream_bytes.startswith(b"\xff\xd8\xff")
    )
    if is_image and not stream_bytes.startswith(b"%PDF"):
        return _extract_text_from_image_stream(stream_bytes, norm_type)

    extracted_text = ""
    if norm_type == "application/pdf" or stream_bytes.startswith(b"%PDF"):
        try:
            import pymupdf as fitz
            with fitz.open(stream=stream_bytes, filetype="pdf") as doc:
                text_parts = []
                for idx, page in enumerate(doc):
                    page_text = (page.get_text() or "").strip()
                    if page_text:
                        text_parts.append(page_text)
                    if idx < MAX_OCR_PDF_PAGES and len(page_text) < 20:
                        has_visual_content = len(page.get_images(full=True)) > 0 or len(page.get_drawings()) > 20
                        if has_visual_content:
                            pix = page.get_pixmap(dpi=150, alpha=False)
                            page_ocr = _ocr_pixmap_in_memory(pix)
                            if page_ocr:
                                text_parts.append(page_ocr)
                extracted_text = "\n".join(text_parts).strip()
        except Exception:
            extracted_text = ""
    if not extracted_text:
        try:
            cleaned = re.sub(rb"[^\x20-\x7E\n\r\t]", b" ", stream_bytes)
            decoded = cleaned.decode("utf-8", errors="ignore")
            candidate_lines = [line.strip() for line in decoded.splitlines() if len(line.strip()) > 8]
            extracted_text = "\n".join(candidate_lines[:40])
        except Exception:
            extracted_text = ""
    return extracted_text

def deterministic_extractive_summary(text: str) -> List[str]:
    if not text or not text.strip():
        return [
            "No extractable clinical text found in document stream.",
            "Document verified and stored as an encrypted binary package.",
            "Manual clinical review required by an authorized practitioner."
        ]

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.strip() for line in normalized.split("\n") if line.strip()]

    chief_complaint = ""
    history = ""
    vitals = ""
    assessment = ""
    plan = ""

    current_section = None
    for line in lines:
        upper = line.upper()
        if "CHIEF COMPLAINT" in upper:
            current_section = "cc"
            content = re.sub(r"(?i)CHIEF COMPLAINT:?", "", line).strip()
            if content:
                chief_complaint = content
            continue
        elif "HISTORY OF PRESENT ILLNESS" in upper or "CLINICAL HISTORY" in upper:
            current_section = "history"
            content = re.sub(r"(?i)(HISTORY OF PRESENT ILLNESS|CLINICAL HISTORY):?", "", line).strip()
            if content:
                history = content
            continue
        elif "PHYSICAL EXAMINATION" in upper or "VITALS" in upper:
            current_section = "vitals"
            content = re.sub(r"(?i)(PHYSICAL EXAMINATION AND VITALS|VITALS):?", "", line).strip()
            if content:
                vitals = content
            continue
        elif "ASSESSMENT" in upper or "IMPRESSION" in upper:
            current_section = "assessment"
            content = re.sub(r"(?i)(ASSESSMENT AND CLINICAL IMPRESSION|ASSESSMENT):?", "", line).strip()
            if content:
                assessment = content
            continue
        elif "RECOMMENDATIONS" in upper or "MANAGEMENT PLAN" in upper or "PLAN:" in upper:
            current_section = "plan"
            content = re.sub(r"(?i)(RECOMMENDATIONS AND MANAGEMENT PLAN|PLAN):?", "", line).strip()
            if content:
                plan = content
            continue

        if current_section == "cc" and not chief_complaint:
            chief_complaint = line
        elif current_section == "history" and not history:
            history = line
        elif current_section == "vitals" and len(vitals) < 120:
            vitals = f"{vitals}; {line}" if vitals else line
        elif current_section == "assessment" and not assessment:
            assessment = line
        elif current_section == "plan" and not plan:
            plan = line

    bullets = []
    if chief_complaint or history:
        summary_intro = chief_complaint if chief_complaint else history
        bullets.append(f"Indication & Presentation: {summary_intro}")
    if vitals:
        vitals_clean = vitals.strip("; ")
        bullets.append(f"Recorded Vitals & Findings: {vitals_clean}")
    if assessment:
        bullets.append(f"Clinical Assessment: {assessment}")
    if plan:
        bullets.append(f"Management & Follow-up: {plan}")

    if not bullets:
        bullets = _summarize_structured_lab_report(lines)

    if not bullets:
        sentences = re.split(r"(?<=[.!?])\s+", normalized)
        clinical_keywords = [
            "hypertension", "palpitations", "tachycardia", "blood pressure", "vitals",
            "assessment", "plan", "lisinopril", "heart", "regular", "normal",
            "prescribe", "diagnostic", "evaluation", "clinical", "patient"
        ]
        scored = []
        for s in sentences:
            s_clean = s.strip()
            if len(s_clean) < 20 or len(s_clean) > 240:
                continue
            score = sum(1 for kw in clinical_keywords if kw in s_clean.lower())
            scored.append((score, s_clean))
        scored.sort(key=lambda item: item[0], reverse=True)
        for _, s_clean in scored[:4]:
            bullets.append(s_clean)

    if not bullets:
        bullets = [
            "Patient record processed under ephemeral privacy boundary.",
            "Clinical narrative extracted without persistent storage.",
            "Review primary documentation for detailed clinical assessment."
        ]

    return bullets

def _summarize_structured_lab_report(lines: List[str]) -> List[str]:
    lab_keywords = (
        "hemoglobin", "platelet", "neutrophil", "lymphocyte", "rbc", "pcv", "mcv",
        "random blood sugar", "fasting blood sugar", "hba1c", "hbaic", "glycosalated", "glycosylated",
        "mean blood glucose", "blood urea nitrogen", "creatinine", "bilirubin", "sgot",
        "sgpt", "alkaline phosphatase", "gamma gt", "total protein", "albumin", "globulin",
        "sodium", "potassium", "chloride", "complete blood count", "liver function",
        "serum electrolytes", "laboratory report"
    )
    matched_lines = [line for line in lines if any(kw in line.lower() for kw in lab_keywords)]
    if len(matched_lines) < 2:
        return []

    header_parts = []
    flagged_findings = []
    panel_findings = []
    seen_panels = set()

    skip_label_prefixes = ("laboratory report", "test name", "complete blood count", "serum electrolytes", "liver function", "differential count", "end of report")

    for line in lines:
        low = line.lower()
        if any(tag in low for tag in ("patient", "name", "nane", "age/sex", "reported on", "reportedon", "sample received", "samplereceived", "ref. by", "ref.by", "trinity hospital", "hospital")) and len(header_parts) < 4:
            cleaned = re.sub(r"\s+", " ", line).strip(" :|")
            if len(cleaned) >= 5 and cleaned not in header_parts and not any(cleaned[:12].lower() in existing.lower() for existing in header_parts):
                header_parts.append(cleaned)
            continue

        if any(low.startswith(prefix) for prefix in skip_label_prefixes):
            continue

        if not any(ch.isdigit() for ch in line):
            continue

        if any(kw in low for kw in lab_keywords):
            range_match = re.search(
                r"(\d+(?:,\d+)*(?:\.\d+)?)\s*[-–]\s*(\d+(?:,\d+)*(?:\.\d+)?)\s*$",
                line
            )
            lt_range_match = re.search(
                r"(?:^|\s)(\d+(?:\.\d+)?)\s*%?\s*(?:non-diabetics|ref|normal)?\s*<\s*(\d+(?:\.\d+)?)",
                low
            )
            is_flagged = "***" in line
            try:
                if range_match:
                    prefix = line[:range_match.start()]
                    val_match = re.search(r"(?:^|\s)(\d+(?:,\d+)*(?:\.\d+)?)(?=\s|$)", prefix)
                    if val_match:
                        val = float(val_match.group(1).replace(",", ""))
                        low_b = float(range_match.group(1).replace(",", ""))
                        high_b = float(range_match.group(2).replace(",", ""))
                        if val < low_b or val > high_b:
                            is_flagged = True
                elif lt_range_match:
                    val = float(lt_range_match.group(1))
                    limit_b = float(lt_range_match.group(2))
                    if val >= limit_b:
                        is_flagged = True
            except Exception:
                pass

            compact = re.sub(r"\s+", " ", line).strip()
            if is_flagged and compact not in flagged_findings:
                flagged_findings.append(compact)
            elif not is_flagged and compact not in seen_panels and len(panel_findings) < 8:
                seen_panels.add(compact)
                panel_findings.append(compact)

    bullets = []
    if header_parts:
        bullets.append(f"Report Identification: {' | '.join(header_parts)}")
    if flagged_findings:
        bullets.append(f"Elevated / Out-of-Range Findings: {'; '.join(flagged_findings[:4])}")
    if panel_findings:
        bullets.append(f"Measured Lab Values: {'; '.join(panel_findings[:5])}")
    if len(panel_findings) > 5:
        bullets.append(f"Additional Lab Metrics: {'; '.join(panel_findings[5:8])}")
    if not flagged_findings and panel_findings:
        bullets.append("Reference Comparison: Listed biomarkers with printed ranges fell within normal bounds.")
    return bullets

def neural_biogpt_summary(text: str) -> Optional[List[str]]:
    try:
        generator = _get_biogpt_generator()
        prompt = f"Summarize clinical findings:\n{text[:600]}\nKey Findings:"
        result = generator(prompt, num_return_sequences=1)
        generated = result[0]["generated_text"].replace(prompt, "").strip()
        lines = [line.strip("- *").strip() for line in generated.splitlines() if line.strip()]
        if lines:
            return lines[:4]
    except Exception as exc:
        logger.warning("BioGPT neural inference unavailable, using extractive fallback: %s", exc)
    return None

def _extract_report_date(text: str) -> str:
    date_match = re.search(
        r"(?i)(?:date\s*of\s*service|encounter\s*date|visit\s*date|service\s*date|reported\s*on|report\s*date|date)[ \t:=]*(\d{4}-\d{2}-\d{2})",
        text
    )
    if date_match:
        return date_match.group(1)
    iso_match = re.search(r"\b((?:19|20)\d{2}-\d{2}-\d{2})\b", text)
    if iso_match:
        return iso_match.group(1)
    slash_match = re.search(r"\b(\d{1,2})[/\-](\d{1,2})[/\-]((?:19|20)\d{2})\b", text)
    if slash_match:
        first, second, yyyy = int(slash_match.group(1)), int(slash_match.group(2)), slash_match.group(3)
        if 1 <= second <= 12 and 1 <= first <= 31:
            return f"{yyyy}-{second:02d}-{first:02d}"
        if 1 <= first <= 12 and 1 <= second <= 31:
            return f"{yyyy}-{first:02d}-{second:02d}"
    d_mon_y = re.search(
        r"(?i)\b(\d{1,2})[\s\-/]+(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t|tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)[,\s\-/]+((?:19|20)\d{2})\b",
        text
    )
    if d_mon_y:
        dd = int(d_mon_y.group(1))
        mm = _MONTH_MAP.get(d_mon_y.group(2).lower())
        if mm and 1 <= dd <= 31:
            return f"{d_mon_y.group(3)}-{mm}-{dd:02d}"
    mon_d_y = re.search(
        r"(?i)\b(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t|tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)[\s\-]+(\d{1,2}),?\s+((?:19|20)\d{2})\b",
        text
    )
    if mon_d_y:
        dd = int(mon_d_y.group(2))
        mm = _MONTH_MAP.get(mon_d_y.group(1).lower())
        if mm and 1 <= dd <= 31:
            return f"{mon_d_y.group(3)}-{mm}-{dd:02d}"
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")

def _parse_bounded_float(raw: str, min_val: float, max_val: float) -> Optional[float]:
    try:
        val = float(raw)
        if min_val <= val <= max_val:
            return val
    except (ValueError, TypeError):
        pass
    return None

def extract_vitals_from_text(text: str) -> List[Dict[str, Any]]:
    if not text or not text.strip():
        return []
    doc_date = _extract_report_date(text)
    metrics: Dict[str, float] = {}

    hr_match = re.search(
        r"(?i)(?<!24[ \t])(?<!24-)\b(?:resting\s*)?(?:heart\s*rate|pulse(?:\s*rate)?|hr|pr)\b(?:\s*\([^)\n]{1,18}\))?[ \t:=|*–-]*(\d{2,3}(?:\.\d)?)\s*(?:bpm|/min|beats/min)?",
        text
    )
    if hr_match:
        val = _parse_bounded_float(hr_match.group(1), 25.0, 250.0)
        if val is not None:
            metrics["heart_rate"] = val

    bp_match = re.search(
        r"(?i)(?:arterial\s*)?\b(?:blood\s*pressure\b|b\.?\s*p\.?(?!\w))(?:\s*\([^)\n]{1,18}\))?[ \t:=|*–-]*(\d{2,3})\s*/\s*(\d{2,3})",
        text
    )
    if bp_match:
        sys_val = _parse_bounded_float(bp_match.group(1), 50.0, 280.0)
        dia_val = _parse_bounded_float(bp_match.group(2), 30.0, 180.0)
        if sys_val is not None and dia_val is not None and sys_val > dia_val:
            metrics["systolic_bp"] = sys_val
            metrics["diastolic_bp"] = dia_val
    else:
        sys_match = re.search(
            r"(?i)\b(?:systolic\s*(?:bp|blood\s*pressure)?|sbp)\b[ \t:=|*–-]*(\d{2,3}(?:\.\d)?)",
            text
        )
        dia_match = re.search(
            r"(?i)\b(?:diastolic\s*(?:bp|blood\s*pressure)?|dbp)\b[ \t:=|*–-]*(\d{2,3}(?:\.\d)?)",
            text
        )
        if sys_match:
            sys_val = _parse_bounded_float(sys_match.group(1), 50.0, 280.0)
            if sys_val is not None:
                metrics["systolic_bp"] = sys_val
        if dia_match:
            dia_val = _parse_bounded_float(dia_match.group(1), 30.0, 180.0)
            if dia_val is not None:
                metrics["diastolic_bp"] = dia_val

    spo2_match = re.search(
        r"(?i)\b(?:spo2|o2\s*sat(?:uration)?|oxygen\s*sat(?:uration)?|pulse\s*ox(?:imetry)?)\b(?:\s*\([^)\n]{1,18}\))?[ \t:=|*–-]*(\d{2,3}(?:\.\d)?)\s*%?",
        text
    )
    if spo2_match:
        val = _parse_bounded_float(spo2_match.group(1), 50.0, 100.0)
        if val is not None:
            metrics["spo2"] = val

    temp_match = re.search(
        r"(?i)\b(?:body\s*temperature|temperature|temp)\b(?:\s*\([^)\n]{1,18}\))?[ \t:=|*–-]*(\d{2,3}(?:\.\d)?)\s*(?:°?\s*([cf]))?",
        text
    )
    if temp_match:
        try:
            raw_t = float(temp_match.group(1))
            unit = (temp_match.group(2) or "").lower()
            temp_c = round((raw_t - 32.0) * 5.0 / 9.0, 1) if (unit == "f" or 45.0 < raw_t <= 115.0) else raw_t
            if 30.0 <= temp_c <= 45.0:
                metrics["temperature"] = temp_c
        except (ValueError, TypeError):
            pass

    for metric_key, pattern, min_b, max_b in _SIMPLE_BIOMARKER_SPECS:
        match = re.search(pattern, text)
        if match:
            val = _parse_bounded_float(match.group(1), min_b, max_b)
            if val is not None:
                metrics[metric_key] = val

    if metrics:
        return [{"date": doc_date, "metrics": metrics}]
    return []

def summarize_clinical_text(text: str, record_id: str, force_fallback: bool = False) -> Dict[str, Any]:
    engine = "extractive_fallback"
    summary_bullets = None

    if settings.AI_ENABLE_NEURAL and not force_fallback:
        summary_bullets = neural_biogpt_summary(text)
        if summary_bullets:
            engine = "biogpt"

    if not summary_bullets:
        engine = "extractive_fallback"
        summary_bullets = deterministic_extractive_summary(text)

    extracted_visits = extract_vitals_from_text(text)

    return {
        "record_id": record_id,
        "engine": engine,
        "summary": summary_bullets,
        "disclaimer": MANDATORY_AI_DISCLAIMER,
        "visits": extracted_visits
    }

def calculate_linear_slope(values: List[float]) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    mean_t = (n - 1) / 2.0
    mean_x = sum(values) / n
    numerator = sum((i - mean_t) * (values[i] - mean_x) for i in range(n))
    denominator = sum((i - mean_t) ** 2 for i in range(n))
    if denominator == 0:
        return 0.0
    return round(numerator / denominator, 3)

def analyze_longitudinal_vitals(record_id: str, visits: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not visits:
        return {
            "record_id": record_id,
            "engine": "statistical_zscore_slope",
            "metrics": {},
            "anomalies": [],
            "disclaimer": MANDATORY_AI_DISCLAIMER
        }

    visits_sorted = sorted(visits, key=lambda v: str(v.get("date", "")))
    extra_keys = sorted({
        str(k)
        for visit in visits_sorted
        for k in (visit.get("metrics") or {}).keys()
        if str(k) not in VITAL_METRIC_KEYS
    })
    metric_keys = (list(VITAL_METRIC_KEYS) + extra_keys)[:32]
    collected_metrics: Dict[str, List[Tuple[str, float]]] = {k: [] for k in metric_keys}

    for visit in visits_sorted:
        v_date = str(visit.get("date", ""))
        v_metrics = visit.get("metrics") or {}
        for k in metric_keys:
            if k in v_metrics and v_metrics[k] is not None:
                try:
                    val = float(v_metrics[k])
                    if val == val and abs(val) != float("inf"):
                        collected_metrics[k].append((v_date, val))
                except (ValueError, TypeError):
                    pass

    slope_thresholds = SLOPE_THRESHOLDS

    metrics_result: Dict[str, Any] = {}
    anomalies_list: List[Dict[str, Any]] = []

    for metric_name, points in collected_metrics.items():
        if not points:
            continue
        n_points = len(points)
        values = [p[1] for p in points]
        latest_date, latest_value = points[-1]

        if n_points == 1:
            mean_val = latest_value
            std_val = 0.0
            z_score = 0.0
            slope_val = 0.0
            confidence = "low"
            is_anomaly = False
            direction = "normal"
        else:
            baseline_values = values[:-1] if n_points >= 3 else values
            b_count = len(baseline_values)
            mean_val = sum(baseline_values) / b_count
            variance = sum((x - mean_val) ** 2 for x in baseline_values) / (b_count - 1 if b_count > 1 else 1)
            std_val = variance ** 0.5

            if std_val < 1e-4:
                all_var = sum((x - (sum(values) / n_points)) ** 2 for x in values) / (n_points - 1)
                std_val = all_var ** 0.5 if all_var > 0 else 1.0

            z_score = round((latest_value - mean_val) / std_val, 2)
            slope_val = calculate_linear_slope(values)
            confidence = "low" if n_points < 5 else "high"

            threshold_slope = slope_thresholds.get(metric_name, 10.0)
            is_anomaly = bool(abs(z_score) >= 2.0 or abs(slope_val) >= threshold_slope)

            if z_score > 0.5:
                direction = "high"
            elif z_score < -0.5:
                direction = "low"
            else:
                direction = "normal"

        series_data = []
        for d, v in points:
            pt_z = round((v - mean_val) / std_val, 2) if std_val > 0 else 0.0
            series_data.append({
                "date": d,
                "value": v,
                "z_score": pt_z,
                "is_anomaly": bool(abs(pt_z) >= 2.0)
            })

        metrics_result[metric_name] = {
            "latest_value": latest_value,
            "mean": round(mean_val, 2),
            "std": round(std_val, 2),
            "z_score": z_score,
            "slope": slope_val,
            "n_points": n_points,
            "confidence": confidence,
            "is_anomaly": is_anomaly,
            "direction": direction,
            "series": series_data
        }

        if is_anomaly:
            anomalies_list.append({
                "metric": metric_name,
                "date": latest_date,
                "value": latest_value,
                "z_score": z_score,
                "mean": round(mean_val, 2),
                "std": round(std_val, 2),
                "slope": slope_val,
                "n_points": n_points,
                "confidence": confidence,
                "message": f"Longitudinal alert: {metric_name} deviated to {latest_value} (z-score: {z_score}, slope: {slope_val}/visit)."
            })

    return {
        "record_id": record_id,
        "engine": "statistical_zscore_slope",
        "metrics": metrics_result,
        "anomalies": anomalies_list,
        "disclaimer": MANDATORY_AI_DISCLAIMER
    }
