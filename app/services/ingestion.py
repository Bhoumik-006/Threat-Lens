from datetime import datetime, timezone
from typing import Any

from pymongo.errors import DuplicateKeyError

from app.database import database
from app.models import ConnectorResult, IngestionLog, NormalizedIOC
from app.services.normalization import canonical_indicator, infer_threat_type


def _aware(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _confidence(existing: float, incoming: float, source_count: int) -> float:
    return min(100, round(max(existing, incoming) + min(15, source_count * 5), 2))


async def merge_iocs(iocs: list[NormalizedIOC]) -> int:
    merged = 0
    for ioc in iocs:
        ioc.indicator = canonical_indicator(ioc.indicator, ioc.type)
        ioc.threat_type = infer_threat_type(ioc)
        payload = ioc.model_dump()
        payload.pop("source", None)
        payload["sources"] = [ioc.source]
        payload["raw_data"] = {ioc.source: ioc.raw_data}
        existing = await database.iocs.find_one({"indicator": ioc.indicator})
        if not existing:
            try:
                await database.iocs.insert_one(payload)
                continue
            except DuplicateKeyError:
                existing = await database.iocs.find_one({"indicator": ioc.indicator})
                if not existing:
                    raise
        sources = sorted(set(existing.get("sources", [])) | {ioc.source})
        update: dict[str, Any] = {
            "sources": sources,
            "first_seen": min(_aware(existing.get("first_seen", ioc.first_seen)), ioc.first_seen),
            "last_seen": max(_aware(existing.get("last_seen", ioc.last_seen)), ioc.last_seen),
            "raw_data": {**existing.get("raw_data", {}), ioc.source: ioc.raw_data},
        }
        if existing.get("threat_type") == "unknown" and ioc.threat_type != "unknown":
            update["threat_type"] = ioc.threat_type
        if ioc.source not in existing.get("sources", []):
            update["confidence_score"] = _confidence(existing.get("confidence_score", 0), ioc.confidence_score, len(sources))
        else:
            update["confidence_score"] = max(existing.get("confidence_score", 0), ioc.confidence_score)
        await database.iocs.update_one({"indicator": ioc.indicator}, {"$set": update})
        merged += 1
    return merged


async def run_ingestion(connector) -> ConnectorResult:
    started = datetime.now(timezone.utc)
    running = IngestionLog(source=connector.source, status="running", started_at=started)
    result = await database.ingestion_logs.insert_one(running.model_dump())
    try:
        fetched = await connector.fetch()
        await merge_iocs(fetched.iocs)
        await database.ingestion_logs.update_one({"_id": result.inserted_id}, {"$set": {"status": "success", "finished_at": datetime.now(timezone.utc), "records_processed": len(fetched.iocs)}})
        await database.sources_metadata.update_one({"source": connector.source}, {"$set": {"source": connector.source, "last_success": datetime.now(timezone.utc), "records_processed": len(fetched.iocs)}}, upsert=True)
        return fetched
    except Exception as exc:
        await database.ingestion_logs.update_one({"_id": result.inserted_id}, {"$set": {"status": "error", "finished_at": datetime.now(timezone.utc), "error": str(exc)}})
        raise
