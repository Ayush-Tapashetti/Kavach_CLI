"""Typed, validated configuration. The only module that reads environment variables."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_LOOPBACK_NAMES = {"localhost"}


def _is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KAVACH_", env_file=None, extra="ignore", frozen=True)

    host: str = "127.0.0.1"
    port: int = Field(7878, ge=1, le=65535)
    db_path: str = ".kavach/kavach.db"
    log_level: Literal["debug", "info", "warning", "error", "critical"] = "info"

    project_root: str = "."
    scan_debounce_ms: int = Field(50, ge=0, le=5000)
    max_file_bytes: int = Field(1_048_576, ge=1024)

    proxy_port: int = Field(7879, ge=1, le=65535)
    upstream_url: str = "http://127.0.0.1:3000"
    max_body_bytes: int = Field(1_048_576, ge=1024)
    min_samples: int = Field(50, ge=5)
    sample_retention_hours: int = Field(24, ge=1)

    idle_rss_mb: int = Field(150, ge=16)
    peak_rss_mb: int = Field(300, ge=32)
    force_fallback: bool = False
    integration_mode: Literal["live", "mock"] = (
        "live"  # mock: in-memory fakes for tests, no OS watchers or sockets
    )

    egress_allowlist: str = ""

    @field_validator("host")
    @classmethod
    def _host_must_be_loopback(cls, v: str) -> str:
        # Zero-trust applied to ourselves: the control API never binds a routable address.
        if not _is_loopback(v):
            raise ValueError("host must be a loopback address (127.0.0.1, ::1 or localhost)")
        return v

    @field_validator("upstream_url")
    @classmethod
    def _upstream_must_be_http(cls, v: str) -> str:
        if not v.startswith(("http://", "https://")):
            raise ValueError("upstream_url must start with http:// or https://")
        return v

    @property
    def egress_hosts(self) -> list[str]:
        return [h.strip() for h in self.egress_allowlist.split(",") if h.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
