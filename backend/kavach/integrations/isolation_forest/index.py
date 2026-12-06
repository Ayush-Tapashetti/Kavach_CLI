from __future__ import annotations

import importlib.util

from kavach.config import Settings
from kavach.integrations.isolation_forest.forest_mock import MockAnomalyModel
from kavach.services.ports import AnomalyModel


def create_anomaly_model(settings: Settings) -> AnomalyModel | None:
    """None means 'run without the ML detector': the strict schema diff and statistics take over."""
    if settings.force_fallback:
        return None
    if settings.integration_mode == "mock":
        return MockAnomalyModel()
    if importlib.util.find_spec("numpy") is None:
        return None
    from kavach.integrations.isolation_forest.adapter import NumpyIsolationForest

    return NumpyIsolationForest()
