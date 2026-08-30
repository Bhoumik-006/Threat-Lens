from apscheduler.schedulers.asyncio import AsyncIOScheduler

from app.config import settings
from app.connectors.otx import OTXConnector
from app.connectors.abuseipdb import AbuseIPDBConnector
from app.connectors.misp import MISPConnector
from app.connectors.virustotal import VirusTotalConnector
from app.services.ingestion import run_ingestion

scheduler = AsyncIOScheduler()


def start_scheduler() -> None:
    for connector in (OTXConnector, AbuseIPDBConnector, MISPConnector, VirusTotalConnector):
        async def refresh(connector=connector) -> None:
            await run_ingestion(connector())

        scheduler.add_job(refresh, "interval", hours=settings.refresh_interval_hours, id=f"{connector.source}-refresh", replace_existing=True)
    scheduler.start()


def stop_scheduler() -> None:
    scheduler.shutdown(wait=False)
