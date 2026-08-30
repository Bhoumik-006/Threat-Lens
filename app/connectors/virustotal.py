from datetime import datetime, timezone
import httpx
from app.config import settings
from app.models import ConnectorResult, NormalizedIOC
from .base import FeedConnector


class VirusTotalConnector(FeedConnector):
    source = "virustotal"

    async def fetch(self) -> ConnectorResult:
        if not settings.virustotal_api_key:
            raise RuntimeError("VIRUSTOTAL_API_KEY is not configured")
        # VT is an enrichment API; bulk indicators should be supplied by a feed or queue.
        return ConnectorResult(source=self.source, iocs=[], raw_count=0)

    async def enrich(self, indicator: str, indicator_type: str) -> NormalizedIOC | None:
        if not settings.virustotal_api_key:
            raise RuntimeError("VIRUSTOTAL_API_KEY is not configured")
        endpoint = {"ip": "ip_addresses", "domain": "domains", "hash": "files", "url": "urls"}.get(indicator_type)
        if not endpoint:
            return None
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.get(f"https://www.virustotal.com/api/v3/{endpoint}/{indicator}", headers={"x-apikey": settings.virustotal_api_key})
            response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        total = sum(stats.values()) or 1
        confidence = min(100, round((stats.get("malicious", 0) / total) * 100, 2))
        now = datetime.now(timezone.utc)
        return NormalizedIOC(indicator=indicator, type=indicator_type, source=self.source, confidence_score=confidence, first_seen=now, last_seen=now, raw_data=attributes)
