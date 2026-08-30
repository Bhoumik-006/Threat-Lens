from fastapi import APIRouter, HTTPException, BackgroundTasks

from app.connectors.otx import OTXConnector
from app.connectors.virustotal import VirusTotalConnector
from app.connectors.abuseipdb import AbuseIPDBConnector
from app.connectors.misp import MISPConnector
from app.services.ingestion import run_ingestion

router = APIRouter(prefix="/ingest", tags=["ingestion"])
connectors = {"otx": OTXConnector, "virustotal": VirusTotalConnector, "abuseipdb": AbuseIPDBConnector, "misp": MISPConnector}
bulk_connectors = {"otx": OTXConnector, "abuseipdb": AbuseIPDBConnector, "misp": MISPConnector}


@router.post("/{source}", status_code=202)
async def ingest(source: str, background_tasks: BackgroundTasks):
    connector = connectors.get(source)
    if not connector: raise HTTPException(404, f"Unknown source: {source}")
    background_tasks.add_task(run_ingestion, connector())
    return {"status": "accepted", "source": source}


@router.post("", status_code=202)
async def ingest_all(background_tasks: BackgroundTasks):
    for connector in bulk_connectors.values():
        background_tasks.add_task(run_ingestion, connector())
    return {"status": "accepted", "sources": list(bulk_connectors)}
