"""Service ports (implemented in 5B) and integration ports (implemented in 5C). Interfaces only."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any, Protocol
from uuid import UUID

from kavach.domain.enums import FindingStatus, Language, ScanTrigger, Severity
from kavach.schemas.endpoints import EndpointPage
from kavach.schemas.findings import ApplyFixResponse, FindingPage, FindingResponse, FixResponse
from kavach.schemas.policy import PolicyResponse, PolicyValidateResponse
from kavach.schemas.proxy import BaselineResponse, ProxyStartRequest, ProxyStatusResponse
from kavach.schemas.scan import ScanRequest, ScanResponse
from kavach.schemas.status import StatusResponse
from kavach.schemas.watch import WatchEvent, WatchStartRequest, WatchStatusResponse

# ---------------------------------------------------------------- service ports (5B)


class StatusService(Protocol):
    def get_status(self) -> StatusResponse: ...


class ScanService(Protocol):
    def scan(self, req: ScanRequest, trigger: ScanTrigger = ScanTrigger.MANUAL) -> ScanResponse: ...


class FindingService(Protocol):
    def list_findings(
        self,
        *,
        status: FindingStatus | None,
        min_severity: Severity | None,
        min_confidence: float,
        endpoint_id: UUID | None,
        limit: int,
        cursor: str | None,
    ) -> FindingPage: ...

    def get_finding(self, finding_id: UUID) -> FindingResponse: ...

    def suppress(self, finding_id: UUID, reason: str) -> FindingResponse: ...


class EndpointService(Protocol):
    def list_endpoints(self, *, limit: int, cursor: str | None) -> EndpointPage: ...


class PolicyService(Protocol):
    def get_policy(self) -> PolicyResponse: ...

    def update_policy(self, yaml_text: str) -> PolicyResponse: ...

    def validate_policy(self, yaml_text: str) -> PolicyValidateResponse: ...


class WatchService(Protocol):
    async def start(self, req: WatchStartRequest) -> WatchStatusResponse: ...

    async def stop(self) -> WatchStatusResponse: ...

    def events(self) -> AsyncIterator[WatchEvent]: ...


class FixService(Protocol):
    def get_fix(self, finding_id: UUID) -> FixResponse: ...

    def apply_fix(self, finding_id: UUID) -> ApplyFixResponse: ...


class ProxyService(Protocol):
    async def start(self, req: ProxyStartRequest) -> ProxyStatusResponse: ...

    async def stop(self) -> ProxyStatusResponse: ...

    def get_baseline(self, endpoint_id: UUID) -> BaselineResponse: ...


# ------------------------------------------------------- integration ports (5C)


class FileWatcher(Protocol):
    """Yields batches of changed file paths under a root (debounced)."""

    def watch(self, root: str, *, debounce_ms: int) -> AsyncIterator[set[str]]: ...

    def stop(self) -> None: ...


class TreeParser(Protocol):
    """Parses source bytes into a syntax tree for the extractors. Error-tolerant."""

    def parse(self, language: Language, source: bytes) -> Any: ...


class AnomalyModel(Protocol):
    """Optional isolation forest. `score` returns None when the model is not trained."""

    def fit(self, features: list[list[float]]) -> bytes: ...

    def score(self, blob: bytes | None, features: list[float]) -> float | None: ...


class ProxyRunner(Protocol):
    """Reverse proxy to the developer's local API; calls back with each exchange for inspection."""

    async def start(
        self, *, listen_port: int, upstream_url: str, on_exchange: Callable[[dict[str, Any]], Awaitable[None]]
    ) -> None: ...

    async def stop(self) -> None: ...
