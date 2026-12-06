"""Composition root: the one place that wires integrations into services. Routers get services only."""

from __future__ import annotations

from sqlalchemy import Engine

from kavach.config import Settings
from kavach.integrations.isolation_forest.index import create_anomaly_model
from kavach.integrations.proxy.index import create_proxy_runner
from kavach.integrations.watcher.index import create_file_watcher
from kavach.routers.common import Services
from kavach.schemas.scan import ScanRequest
from kavach.services.events import EventBus
from kavach.services.findings import (
    create_endpoint_service,
    create_finding_service,
    create_policy_service,
    create_status_service,
)
from kavach.services.fix import create_fix_service
from kavach.services.proxy import create_proxy_service
from kavach.services.scan import create_scan_service
from kavach.services.watch import create_watch_service


def build_services(engine: Engine, settings: Settings) -> Services:
    bus = EventBus()
    model = create_anomaly_model(settings)

    def rescan(rel: str) -> None:
        scan.scan(ScanRequest(paths=[rel]))

    scan = create_scan_service(engine=engine, settings=settings, publish=bus.publish)
    return Services(
        status=create_status_service(engine=engine, settings=settings, model_available=model is not None),
        scan=scan,
        findings=create_finding_service(engine=engine, settings=settings),
        endpoints=create_endpoint_service(engine=engine),
        policy=create_policy_service(engine=engine, settings=settings),
        watch=create_watch_service(
            engine=engine, settings=settings, watcher=create_file_watcher(settings), scan=scan, bus=bus
        ),
        fixes=create_fix_service(engine=engine, settings=settings, rescan=rescan),
        proxy=create_proxy_service(
            engine=engine,
            settings=settings,
            runner=create_proxy_runner(settings),
            model=model,
            publish=bus.publish,
        ),
    )
