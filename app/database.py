from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase

from .config import settings

client = AsyncIOMotorClient(settings.mongodb_url)
database: AsyncIOMotorDatabase = client[settings.mongodb_database]


def get_collection(name: str):
    return database[name]


async def ensure_indexes() -> None:
    await database.iocs.create_index("indicator", unique=True)
    await database.iocs.create_index([("type", 1), ("threat_type", 1), ("confidence_score", -1)])
    await database.iocs.create_index("sources")
    await database.ingestion_logs.create_index([("started_at", -1)])
