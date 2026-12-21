"""Minimal Prometheus-style counters (no dependency)."""
from __future__ import annotations

import threading
from collections import defaultdict

_LOCK = threading.Lock()
_COUNTERS: dict[tuple, float] = defaultdict(float)
HELP = {"sentinel_investigations_total": "Completed investigations by verdict and status",
        "sentinel_tool_calls_total": "Agent tool calls", "sentinel_tokens_total": "LLM tokens by kind",
        "sentinel_investigation_seconds_sum": "Total investigation wall time", "sentinel_investigation_seconds_count": "Investigations timed",
        "sentinel_actions_total": "Response actions by decision", "sentinel_http_requests_total": "API requests by status class"}


def inc(name: str, value: float = 1.0, **labels) -> None:
    with _LOCK:
        _COUNTERS[(name, tuple(sorted(labels.items())))] += value


def snapshot() -> dict:
    with _LOCK:
        return dict(_COUNTERS)


def render(extra_gauges: dict | None = None) -> str:
    lines, seen = [], set()
    for (name, labels), v in sorted(snapshot().items()):
        if name not in seen:
            lines += [f"# HELP {name} {HELP.get(name, name)}", f"# TYPE {name} counter"]
            seen.add(name)
        lab = ",".join(f'{k}="{val}"' for k, val in labels)
        lines.append(f"{name}{{{lab}}} {v}" if lab else f"{name} {v}")
    for g, v in (extra_gauges or {}).items():
        lines += [f"# TYPE {g} gauge", f"{g} {v}"]
    return "\n".join(lines) + "\n"
