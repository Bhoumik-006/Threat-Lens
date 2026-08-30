from abc import ABC, abstractmethod

from app.models import ConnectorResult


class FeedConnector(ABC):
    source: str

    @abstractmethod
    async def fetch(self) -> ConnectorResult:
        raise NotImplementedError
