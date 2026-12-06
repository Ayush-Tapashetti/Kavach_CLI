from __future__ import annotations

from kavach.config import Settings
from kavach.integrations.proxy.adapter import HttpxReverseProxy
from kavach.integrations.proxy.proxy_mock import MockProxyRunner
from kavach.services.ports import ProxyRunner


def create_proxy_runner(settings: Settings) -> ProxyRunner:
    if settings.integration_mode == "mock":
        return MockProxyRunner()
    return HttpxReverseProxy(allow_hosts=settings.egress_hosts, max_body=settings.max_body_bytes)
