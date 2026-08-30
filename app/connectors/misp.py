from datetime import datetime, timezone
import httpx
from app.config import settings
from app.models import ConnectorResult, NormalizedIOC
from .base import FeedConnector


class MISPConnector(FeedConnector):
    source = "misp"
    type_map = {"ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain", "url": "url", "md5": "hash", "sha1": "hash", "sha256": "hash"}

    async def fetch(self) -> ConnectorResult:
        if not settings.misp_url or not settings.misp_api_key:
            raise RuntimeError("MISP_URL and MISP_API_KEY are required")
        async with httpx.AsyncClient(timeout=30, verify=settings.misp_verify_ssl) as client:
            response = await client.post(f"{settings.misp_url.rstrip('/')}/events/restSearch", headers={"Authorization": settings.misp_api_key, "Accept": "application/json", "Content-Type": "application/json"}, json={"returnFormat": "json", "limit": 100})
            response.raise_for_status()
        events = response.json().get("response", response.json()).get("Event", [])
        now = datetime.now(timezone.utc)
        iocs = []
        for event in events:
            for attribute in event.get("Attribute", []):
                kind = self.type_map.get(attribute.get("type"))
                if kind and attribute.get("value"):
                    iocs.append(NormalizedIOC(indicator=attribute["value"], type=kind, source=self.source, confidence_score=float(attribute.get("Sighting", {}).get("count", 0) and 75 or 50), first_seen=now, last_seen=now, raw_data={"event": event, "attribute": attribute}))
        return ConnectorResult(source=self.source, iocs=iocs, raw_count=len(events))
