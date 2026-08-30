from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.config import settings
from app.models import ConnectorResult, NormalizedIOC, ThreatType
from .base import FeedConnector

OTX_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"


class OTXConnector(FeedConnector):
    source = "alienvault_otx"

    def _threat_type(self, pulse: dict[str, Any]) -> ThreatType:
        text = " ".join(str(pulse.get(key, "")) for key in ("name", "description", "tags")).lower()
        if any(word in text for word in ("phish", "credential", "scam")):
            return "phishing"
        if any(word in text for word in ("c2", "command and control", "botnet", "beacon")):
            return "c2"
        if any(word in text for word in ("malware", "ransom", "trojan", "payload")):
            return "malware"
        return "unknown"

    def _normalize(self, pulse: dict[str, Any], indicator: dict[str, Any]) -> NormalizedIOC | None:
        kind = {"IPv4": "ip", "IPv6": "ip", "domain": "domain", "hostname": "domain", "URL": "url", "FileHash-MD5": "hash", "FileHash-SHA1": "hash", "FileHash-SHA256": "hash"}.get(indicator.get("type"))
        value = str(indicator.get("indicator", "")).strip()
        if not kind or not value:
            return None
        created = pulse.get("created") or pulse.get("modified")
        try:
            seen = datetime.fromisoformat(str(created).replace("Z", "+00:00")) if created else datetime.now(timezone.utc)
        except ValueError:
            seen = datetime.now(timezone.utc)
        return NormalizedIOC(indicator=value, type=kind, source=self.source, threat_type=self._threat_type(pulse), confidence_score=min(100, float(indicator.get("confidence", 50))), first_seen=seen, last_seen=seen, raw_data={"pulse": pulse, "indicator": indicator})

    async def fetch(self) -> ConnectorResult:
        if not settings.otx_api_key:
            raise RuntimeError("OTX_API_KEY is not configured")
        headers = {"X-OTX-API-KEY": settings.otx_api_key}
        params = {"limit": 100, "modified_since": (datetime.now(timezone.utc) - timedelta(hours=settings.otx_lookback_hours)).isoformat()}
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(OTX_URL, headers=headers, params=params)
            response.raise_for_status()
        pulses = response.json().get("results", [])
        iocs = [normalized for pulse in pulses for indicator in pulse.get("indicators", []) if (normalized := self._normalize(pulse, indicator))]
        return ConnectorResult(source=self.source, iocs=iocs, raw_count=len(pulses))
