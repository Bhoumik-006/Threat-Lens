from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

IndicatorType = Literal["ip", "domain", "hash", "url"]
ThreatType = Literal["malware", "phishing", "c2", "unknown"]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class NormalizedIOC(BaseModel):
    indicator: str
    type: IndicatorType
    source: str
    threat_type: ThreatType = "unknown"
    confidence_score: float = Field(default=0, ge=0, le=100)
    first_seen: datetime = Field(default_factory=utc_now)
    last_seen: datetime = Field(default_factory=utc_now)
    raw_data: dict[str, Any] = Field(default_factory=dict)


class IOCResponse(NormalizedIOC):
    id: str
    sources: list[str] = Field(default_factory=list)


class IngestionLog(BaseModel):
    source: str
    status: Literal["running", "success", "error"]
    started_at: datetime = Field(default_factory=utc_now)
    finished_at: datetime | None = None
    records_processed: int = 0
    error: str | None = None


class ConnectorResult(BaseModel):
    source: str
    iocs: list[NormalizedIOC]
    raw_count: int = 0
