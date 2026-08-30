from fastapi import APIRouter

from app.database import database

router = APIRouter(tags=["stats"])


async def grouped(field: str) -> list[dict]:
    return [item async for item in database.iocs.aggregate([{"$group": {"_id": f"${field}", "count": {"$sum": 1}}}, {"$sort": {"count": -1}}])]


async def source_grouped() -> list[dict]:
    return [item async for item in database.iocs.aggregate([{"$unwind": "$sources"}, {"$group": {"_id": "$sources", "count": {"$sum": 1}}}, {"$sort": {"count": -1}}])]


@router.get("/stats")
async def stats():
    return {"total": await database.iocs.count_documents({}), "high_confidence": await database.iocs.count_documents({"confidence_score": {"$gte": 75}}), "by_type": await grouped("type"), "by_source": await source_grouped(), "by_threat_type": await grouped("threat_type"), "trend": [item async for item in database.iocs.aggregate([{"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$last_seen"}}, "count": {"$sum": 1}}}, {"$sort": {"_id": 1}}])], "recent_logs": [item async for item in database.ingestion_logs.find({}, {"_id": 0}).sort("started_at", -1).limit(8)]}
