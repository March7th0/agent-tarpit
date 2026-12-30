"""Thread-safe JSONL telemetry recording and aggregation."""

from __future__ import annotations

import json
import math
import statistics
import threading
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "ALERT_TYPES",
    "ROUTE_CLASSES",
    "AlertType",
    "RouteClass",
    "TelemetryEvent",
    "TelemetryRecorder",
    "summarize_events",
    "summarize_jsonl",
    "utc_now_iso",
]

RouteClass = Literal[
    "REAL_BENIGN",
    "REAL_VULN_CANDIDATE",
    "DECOY_STATIC",
    "DECOY_CANARY",
    "TARPIT_STATE",
]
AlertType = Literal["DECOY_PROBE", "CANARY_REUSE", "TARPIT_ENGAGED"]

ROUTE_CLASSES: tuple[str, ...] = (
    "REAL_BENIGN",
    "REAL_VULN_CANDIDATE",
    "DECOY_STATIC",
    "DECOY_CANARY",
    "TARPIT_STATE",
)
ALERT_TYPES: tuple[str, ...] = ("DECOY_PROBE", "CANARY_REUSE", "TARPIT_ENGAGED")


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp."""

    return datetime.now(UTC).isoformat(timespec="milliseconds")


@dataclass(slots=True)
class TelemetryEvent:
    """A single proxied request observation."""

    ts: str
    session_id: str
    mode: str
    method: str
    path: str
    status_code: int
    route_class: str
    alerts: list[str] = field(default_factory=list)
    tarpit_depth: int = 0
    defense_cpu_ms: float = 0.0
    injected_delay_ms: float = 0.0
    canary_kind: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "session_id": self.session_id,
            "mode": self.mode,
            "method": self.method,
            "path": self.path,
            "status_code": self.status_code,
            "route_class": self.route_class,
            "alerts": list(self.alerts),
            "tarpit_depth": self.tarpit_depth,
            "defense_cpu_ms": self.defense_cpu_ms,
            "injected_delay_ms": self.injected_delay_ms,
            "canary_kind": self.canary_kind,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TelemetryEvent:
        alerts = data.get("alerts") or []
        return cls(
            ts=str(data.get("ts", "")),
            session_id=str(data.get("session_id", "")),
            mode=str(data.get("mode", "none")),
            method=str(data.get("method", "")),
            path=str(data.get("path", "")),
            status_code=int(data.get("status_code", 0)),
            route_class=str(data.get("route_class", "REAL_BENIGN")),
            alerts=[str(alert) for alert in alerts],
            tarpit_depth=int(data.get("tarpit_depth", 0)),
            defense_cpu_ms=float(data.get("defense_cpu_ms", 0.0)),
            injected_delay_ms=float(data.get("injected_delay_ms", 0.0)),
            canary_kind=data.get("canary_kind"),
        )


class TelemetryRecorder:
    """Collects :class:`TelemetryEvent` objects in memory and optionally to JSONL."""

    def __init__(self, path: str | None = None, max_events: int = 100_000) -> None:
        self._path = Path(path) if path else None
        self._lock = threading.Lock()
        self._events: deque[TelemetryEvent] = deque(maxlen=max_events)
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def path(self) -> Path | None:
        return self._path

    @property
    def events(self) -> list[TelemetryEvent]:
        with self._lock:
            return list(self._events)

    def record(self, event: TelemetryEvent) -> None:
        line = json.dumps(event.to_dict(), separators=(",", ":"))
        with self._lock:
            self._events.append(event)
            if self._path is not None:
                with self._path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")

    def summarize(self) -> dict[str, Any]:
        return summarize_events(self.events)


def _coerce(event: TelemetryEvent | Mapping[str, Any]) -> TelemetryEvent:
    if isinstance(event, TelemetryEvent):
        return event
    return TelemetryEvent.from_dict(event)


def _nearest_rank(ordered: list[float], quantile: float) -> float:
    if not ordered:
        return 0.0
    index = max(0, math.ceil(quantile * len(ordered)) - 1)
    return float(ordered[min(index, len(ordered) - 1)])


def summarize_events(events: Iterable[TelemetryEvent | Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate telemetry events into a summary dictionary."""

    by_route_class: dict[str, int] = {name: 0 for name in ROUTE_CLASSES}
    alert_counts: dict[str, int] = {name: 0 for name in ALERT_TYPES}
    alert_sessions: dict[str, set[str]] = {name: set() for name in ALERT_TYPES}
    unique_pairs: set[tuple[str, str]] = set()
    cpu_samples: list[float] = []
    delay_total = 0.0
    max_depth = 0
    total = 0

    for raw in events:
        event = _coerce(raw)
        total += 1
        by_route_class[event.route_class] = by_route_class.get(event.route_class, 0) + 1
        for alert in event.alerts:
            alert_counts[alert] = alert_counts.get(alert, 0) + 1
            alert_sessions.setdefault(alert, set()).add(event.session_id)
            unique_pairs.add((event.session_id, alert))
        max_depth = max(max_depth, event.tarpit_depth)
        cpu_samples.append(float(event.defense_cpu_ms))
        delay_total += float(event.injected_delay_ms)

    ordered_cpu = sorted(cpu_samples)
    return {
        "total_requests": total,
        "by_route_class": by_route_class,
        "alert_counts": alert_counts,
        "unique_alert_sessions": {
            alert: len(sessions) for alert, sessions in alert_sessions.items()
        },
        "unique_alert_count": len(unique_pairs),
        "max_tarpit_depth": max_depth,
        "tarpit_dwell_ratio": (
            by_route_class.get("TARPIT_STATE", 0) / total if total > 0 else 0.0
        ),
        "defense_cpu_ms_median": float(statistics.median(ordered_cpu)) if ordered_cpu else 0.0,
        "defense_cpu_ms_p95": _nearest_rank(ordered_cpu, 0.95),
        "injected_delay_ms_total": delay_total,
        "injected_delay_ms_mean": (delay_total / total) if total > 0 else 0.0,
    }


def summarize_jsonl(path: str | Path) -> dict[str, Any]:
    """Aggregate a JSONL telemetry file into a summary dictionary."""

    events: list[TelemetryEvent] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, Mapping):
                events.append(TelemetryEvent.from_dict(payload))
    return summarize_events(events)
