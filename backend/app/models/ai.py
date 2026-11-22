from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field

class AISummaryResponse(BaseModel):
    record_id: str
    engine: str
    summary: List[str]
    disclaimer: str = "AI-generated summary — for reference only, not a diagnosis."
    visits: Optional[List[Dict[str, Any]]] = None

class VisitItem(BaseModel):
    date: str
    metrics: Dict[str, Optional[float]]

class AIAnomaliesRequest(BaseModel):
    record_id: str
    visits: List[VisitItem]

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
