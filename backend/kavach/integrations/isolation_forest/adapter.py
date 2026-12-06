"""Tiny isolation forest on numpy (no scikit-learn: keeps the footprint small). numpy loads lazily.

Model blobs are JSON, never pickle, so a tampered database cannot execute code.
"""

from __future__ import annotations

import json
import math
from typing import Any

_TREES = 40
_SAMPLE = 128
_MIN_ROWS = 20
_SEED = 1337


def _c(n: int) -> float:
    return 0.0 if n <= 1 else 2.0 * (math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n


class NumpyIsolationForest:
    def fit(self, features: list[list[float]]) -> bytes:
        import numpy as np

        x = np.asarray(features, dtype=float)
        if x.ndim != 2 or len(x) < _MIN_ROWS:
            return b""
        rng = np.random.default_rng(_SEED)
        height = max(1, math.ceil(math.log2(min(_SAMPLE, len(x)))))
        trees: list[list[list[float]]] = []
        for _ in range(_TREES):
            idx = rng.choice(len(x), size=min(_SAMPLE, len(x)), replace=False)
            nodes: list[list[float]] = []  # [feature, threshold, left, right, size] ; feature -1 = leaf

            def build(rows: Any, depth: int, nodes: list[list[float]] = nodes) -> int:
                me = len(nodes)
                nodes.append([-1, 0.0, -1, -1, float(len(rows))])
                if depth >= height or len(rows) <= 1:
                    return me
                spans = rows.max(axis=0) - rows.min(axis=0)
                cand = np.flatnonzero(spans > 0)
                if len(cand) == 0:
                    return me
                f = int(rng.choice(cand))
                t = float(rng.uniform(rows[:, f].min(), rows[:, f].max()))
                mask = rows[:, f] < t
                nodes[me][0], nodes[me][1] = f, t
                nodes[me][2] = build(rows[mask], depth + 1)
                nodes[me][3] = build(rows[~mask], depth + 1)
                return me

            build(x[idx], 0)
            trees.append(nodes)
        return json.dumps({"n": min(_SAMPLE, len(x)), "trees": trees}, separators=(",", ":")).encode()

    def score(self, blob: bytes | None, features: list[float]) -> float | None:
        if not blob:
            return None
        try:
            model = json.loads(blob)
            n, trees = int(model["n"]), model["trees"]
            lengths = []
            for nodes in trees:
                i, depth = 0, 0
                while nodes[i][0] >= 0:
                    f, t, left, right = int(nodes[i][0]), nodes[i][1], int(nodes[i][2]), int(nodes[i][3])
                    i, depth = (left if features[f] < t else right), depth + 1
                lengths.append(depth + _c(int(nodes[i][4])))
            return float(2.0 ** (-(sum(lengths) / len(lengths)) / _c(n)))
        except (ValueError, KeyError, IndexError, TypeError, ZeroDivisionError):
            return None  # corrupted blob: the caller falls back to the statistical detector
