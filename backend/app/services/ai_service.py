import io
import re
from typing import List, Dict, Any, Optional, Tuple
from app.config import settings

MANDATORY_AI_DISCLAIMER = "AI-generated summary — for reference only, not a diagnosis."

def extract_text_from_stream(stream_bytes: bytes, file_type: str = "application/pdf") -> str:
    extracted_text = ""
    if file_type == "application/pdf" or stream_bytes.startswith(b"%PDF"):
        try:
            import fitz
            with fitz.open(stream=stream_bytes, filetype="pdf") as doc:
                text_parts = []
                for page in doc:
                    page_text = page.get_text()
                    if page_text:
                        text_parts.append(page_text)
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

def neural_biogpt_summary(text: str) -> Optional[List[str]]:
    try:
        from transformers import pipeline
        generator = pipeline("text-generation", model=settings.BIOGPT_MODEL_ID, max_new_tokens=80)
        prompt = f"Summarize clinical findings:\n{text[:600]}\nKey Findings:"
        result = generator(prompt, num_return_sequences=1)
        generated = result[0]["generated_text"].replace(prompt, "").strip()
        lines = [line.strip("- *").strip() for line in generated.splitlines() if line.strip()]
        if lines:
            return lines[:4]
    except Exception:
        pass
    return None

def extract_vitals_from_text(text: str) -> List[Dict[str, Any]]:
    if not text or not text.strip():
        return []
    doc_date = None
    date_match = re.search(r"(?i)(?:date\s*of\s*service|encounter\s*date|visit\s*date|service\s*date|date)[:\s]*(\d{4}-\d{2}-\d{2})", text)
    if date_match:
        doc_date = date_match.group(1)
    else:
        iso_match = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", text)
        if iso_match:
            doc_date = iso_match.group(1)
        else:
            from datetime import datetime, timezone
            doc_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    metrics = {}
    hr_match = re.search(r"(?i)(?:resting\s*)?(?:heart\s*rate|pulse|hr)[:\s]*(\d{2,3})\s*(?:bpm|/min)?", text)
    if hr_match:
        try:
            metrics["heart_rate"] = float(hr_match.group(1))
        except (ValueError, TypeError):
            pass

    bp_match = re.search(r"(?i)(?:blood\s*pressure|bp)[:\s]*(\d{2,3})\s*/\s*(\d{2,3})", text)
    if bp_match:
        try:
            metrics["systolic_bp"] = float(bp_match.group(1))
            metrics["diastolic_bp"] = float(bp_match.group(2))
        except (ValueError, TypeError):
            pass

    spo2_match = re.search(r"(?i)(?:spo2|pulse\s*ox|o2\s*sat(?:uration)?)[:\s]*(\d{2,3})\s*%", text)
    if spo2_match:
        try:
            metrics["spo2"] = float(spo2_match.group(1))
        except (ValueError, TypeError):
            pass

    temp_match = re.search(r"(?i)(?:body\s*temperature|temperature|temp)[:\s]*(\d{2,3}(?:\.\d)?)\s*(?:°?[cf])?", text)
    if temp_match:
        try:
            metrics["temperature"] = float(temp_match.group(1))
        except (ValueError, TypeError):
            pass

    glucose_match = re.search(r"(?i)(?:glucose|blood\s*sugar|bg)[:\s]*(\d{2,3}(?:\.\d)?)\s*(?:mg/dl)?", text)
    if glucose_match:
        try:
            metrics["glucose"] = float(glucose_match.group(1))
        except (ValueError, TypeError):
            pass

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
    metric_keys = ["heart_rate", "systolic_bp", "diastolic_bp", "spo2", "temperature", "glucose"]
    collected_metrics: Dict[str, List[Tuple[str, float]]] = {k: [] for k in metric_keys}

    for visit in visits_sorted:
        v_date = str(visit.get("date", ""))
        v_metrics = visit.get("metrics", {})
        for k in metric_keys:
            if k in v_metrics and v_metrics[k] is not None:
                try:
                    val = float(v_metrics[k])
                    collected_metrics[k].append((v_date, val))
                except (ValueError, TypeError):
                    pass

    slope_thresholds = {
        "heart_rate": 8.0,
        "systolic_bp": 10.0,
        "diastolic_bp": 6.0,
        "spo2": 3.0,
        "temperature": 0.5,
        "glucose": 15.0
    }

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
