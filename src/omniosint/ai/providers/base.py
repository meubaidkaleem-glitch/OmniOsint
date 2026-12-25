"""The one interface every model adapter implements."""

from __future__ import annotations

from abc import ABC, abstractmethod

from omniosint.ai.model import Capabilities, ModelRequest, ModelResponse, ProviderInfo


class LLMProvider(ABC):
    id: str
    kind: str  # "cloud", "local" or "simulated"
    capabilities: Capabilities

    @property
    @abstractmethod
    def model(self) -> str: ...

    @abstractmethod
    async def complete(self, request: ModelRequest) -> ModelResponse:
        """One model turn. Raises :class:`AiError` subclasses on failure."""

    @abstractmethod
    def info(self) -> ProviderInfo: ...

    async def aclose(self) -> None:
        return None
