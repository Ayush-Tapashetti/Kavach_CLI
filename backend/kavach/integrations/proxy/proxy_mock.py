from __future__ import annotations

from typing import Any

from kavach.services.ports import ProxyRunner  # noqa: F401  (documents the port this implements)


class MockProxyRunner:
    def __init__(self) -> None:
        self.running = False
        self.on_exchange: Any = None
        self.fail_next = False

    async def start(self, *, listen_port: int, upstream_url: str, on_exchange: Any) -> None:
        if self.fail_next:
            self.fail_next = False
            raise OSError("mock proxy failure")
        self.running, self.on_exchange = True, on_exchange

    async def stop(self) -> None:
        self.running = False

    async def inject(self, exchange: dict[str, Any]) -> None:
        assert self.on_exchange is not None
        await self.on_exchange(exchange)
