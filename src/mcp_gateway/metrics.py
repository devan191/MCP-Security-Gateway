"""A tiny Prometheus text-format registry, so the gateway needs no metrics dependency."""

from __future__ import annotations

import threading
from collections import defaultdict

_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)


def _labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{v.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"'
                     for k, v in labels)
    return "{" + inner + "}"


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(dict)
        self._gauges: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(dict)
        self._hist: dict[tuple[tuple[str, str], ...], list[float]] = {}
        self._hist_sum: dict[tuple[tuple[str, str], ...], float] = defaultdict(float)
        self._help: dict[str, str] = {
            "mcp_gateway_tool_calls_total": "Tool calls by outcome and deciding stage.",
            "mcp_gateway_tools": "Tools known to the gateway by pin status.",
            "mcp_gateway_upstream_up": "1 if the upstream is connected and healthy.",
            "mcp_gateway_call_duration_seconds": "Tool call latency through the gateway.",
        }

    def inc(self, name: str, value: float = 1.0, **labels: str) -> None:
        key = tuple(sorted(labels.items()))
        with self._lock:
            self._counters[name][key] = self._counters[name].get(key, 0.0) + value

    def set(self, name: str, value: float, **labels: str) -> None:
        key = tuple(sorted(labels.items()))
        with self._lock:
            self._gauges[name][key] = value

    def clear_gauge(self, name: str) -> None:
        with self._lock:
            self._gauges[name].clear()

    def observe(self, seconds: float, **labels: str) -> None:
        key = tuple(sorted(labels.items()))
        with self._lock:
            counts = self._hist.setdefault(key, [0.0] * (len(_BUCKETS) + 1))
            for i, bound in enumerate(_BUCKETS):
                if seconds <= bound:
                    counts[i] += 1
            counts[-1] += 1
            self._hist_sum[key] += seconds

    def counter_value(self, name: str, **labels: str) -> float:
        return self._counters[name].get(tuple(sorted(labels.items())), 0.0)

    def render(self) -> str:
        lines: list[str] = []
        with self._lock:
            for kind, store in (("counter", self._counters), ("gauge", self._gauges)):
                for name, series in sorted(store.items()):
                    lines.append(f"# HELP {name} {self._help.get(name, name)}")
                    lines.append(f"# TYPE {name} {kind}")
                    for key, val in sorted(series.items()):
                        lines.append(f"{name}{_labels(key)} {val:g}")
            hname = "mcp_gateway_call_duration_seconds"
            if self._hist:
                lines.append(f"# HELP {hname} {self._help[hname]}")
                lines.append(f"# TYPE {hname} histogram")
            for key, counts in sorted(self._hist.items()):
                for bound, c in zip((*_BUCKETS, float("inf")), counts, strict=True):
                    le = "+Inf" if bound == float("inf") else f"{bound:g}"
                    lines.append(f"{hname}_bucket{_labels((*key, ('le', le)))} {c:g}")
                lines.append(f"{hname}_sum{_labels(key)} {self._hist_sum[key]:.6f}")
                lines.append(f"{hname}_count{_labels(key)} {counts[-1]:g}")
        return "\n".join(lines) + "\n"
