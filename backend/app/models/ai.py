import math
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field, field_validator

class AISummaryResponse(BaseModel):
    record_id: str
    engine: str
    summary: List[str]
    disclaimer: str = "AI-generated summary — for reference only, not a diagnosis."
    visits: Optional[List[Dict[str, Any]]] = None

class VisitItem(BaseModel):
    date: str = Field(..., min_length=4, max_length=32)
    metrics: Dict[str, Optional[float]]

    @field_validator("metrics")
    @classmethod
    def validate_finite_metrics(cls, value: Dict[str, Optional[float]]) -> Dict[str, Optional[float]]:
        if len(value) > 32:
            raise ValueError("Too many vital metric keys in single visit.")
        for k, v in value.items():
            if len(str(k)) > 64:
                raise ValueError("Metric key length exceeds maximum allowed limit.")
            if v is not None and not math.isfinite(v):
                raise ValueError("Metric values must be finite numbers.")
        return value

class AIAnomaliesRequest(BaseModel):
    record_id: str = Field(..., min_length=1, max_length=128)
    visits: List[VisitItem] = Field(..., max_length=500)

class MetricAnalysis(BaseModel):
    latest_value: float
    mean: float
    std: float
    z_score: float
    slope: float
    n_points: int
    confidence: str
    is_anomaly: bool
    direction: str
    series: Optional[List[Dict[str, Any]]] = None

class AnomalyItem(BaseModel):
    metric: str
    date: str
    value: float
    z_score: float
    mean: float
    std: float
    slope: float
    n_points: int
    confidence: str
    message: str

class AIAnomaliesResponse(BaseModel):
    record_id: str
    engine: str = "statistical_zscore_slope"
    metrics: Dict[str, MetricAnalysis]
    anomalies: List[AnomalyItem]
    disclaimer: str = "AI-generated summary — for reference only, not a diagnosis."
