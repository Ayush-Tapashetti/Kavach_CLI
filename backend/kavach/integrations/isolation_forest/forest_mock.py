from __future__ import annotations


class MockAnomalyModel:
    """Deterministic stand-in: scores by distance of feature 0 from the training mean."""

    def __init__(self) -> None:
        self.fail_next = False

    def fit(self, features: list[list[float]]) -> bytes:
        return str(sum(r[0] for r in features) / max(1, len(features))).encode()

    def score(self, blob: bytes | None, features: list[float]) -> float | None:
        if self.fail_next:
            self.fail_next = False
            return None
        if not blob:
            return None
        return min(1.0, abs(features[0] - float(blob.decode())) / 10.0)
