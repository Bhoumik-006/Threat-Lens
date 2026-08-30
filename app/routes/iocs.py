from bson import ObjectId
from fastapi import APIRouter, HTTPException, Query

from app.connectors.virustotal import VirusTotalConnector
from app.database import database
from app.services.ingestion import merge_iocs

router = APIRouter(prefix="/iocs", tags=["iocs"])


def serialize(document: dict) -> dict:
    document["id"] = str(document.pop("_id"))
    return document


@router.get("")
async def list_iocs(page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100), q: str | None = None, type: str | None = None, source: str | None = None, threat_type: str | None = None, min_confidence: float | None = Query(None, ge=0, le=100)):
    filters = {}
    if q: filters["indicator"] = {"$regex": q, "$options": "i"}
    if type: filters["type"] = type
    if source: filters["sources"] = source
    if threat_type: filters["threat_type"] = threat_type
    if min_confidence is not None: filters["confidence_score"] = {"$gte": min_confidence}
    total = await database.iocs.count_documents(filters)
    cursor = database.iocs.find(filters).sort("last_seen", -1).skip((page - 1) * page_size).limit(page_size)
    return {"items": [serialize(item) async for item in cursor], "page": page, "page_size": page_size, "total": total}


@router.get("/{ioc_id}")
async def get_ioc(ioc_id: str):
    try: document = await database.iocs.find_one({"_id": ObjectId(ioc_id)})
    except Exception as exc: raise HTTPException(400, "Invalid IoC id") from exc
    if not document: raise HTTPException(404, "IoC not found")
    return serialize(document)


@router.post("/{ioc_id}/enrich/virustotal")
async def enrich_with_virustotal(ioc_id: str):
    try: document = await database.iocs.find_one({"_id": ObjectId(ioc_id)})
    except Exception as exc: raise HTTPException(400, "Invalid IoC id") from exc
    if not document: raise HTTPException(404, "IoC not found")
    enriched = await VirusTotalConnector().enrich(document["indicator"], document["type"])
    if not enriched: raise HTTPException(422, "Indicator type cannot be enriched")
    await merge_iocs([enriched])
    updated = await database.iocs.find_one({"_id": ObjectId(ioc_id)})
    return serialize(updated)
