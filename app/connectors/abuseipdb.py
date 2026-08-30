from datetime import datetime, timezone
import httpx
from app.config import settings
from app.models import ConnectorResult, NormalizedIOC
from .base import FeedConnector


class AbuseIPDBConnector(FeedConnector):
    source = "abuseipdb"

    async def fetch(self) -> ConnectorResult:
        if not settings.abuseipdb_api_key:
            raise RuntimeError("ABUSEIPDB_API_KEY is not configured")
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get("https://api.abuseipdb.com/api/v2/blacklist", headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"}, params={"confidenceMinimum": 50, "limit": 1000})
            response.raise_for_status()
        records = response.json().get("data", [])
        now = datetime.now(timezone.utc)
        iocs = [NormalizedIOC(indicator=item["ipAddress"], type="ip", source=self.source, confidence_score=float(item.get("abuseConfidenceScore", 50)), first_seen=now, last_seen=now, raw_data=item) for item in records if item.get("ipAddress")]
        return ConnectorResult(source=self.source, iocs=iocs, raw_count=len(records))
