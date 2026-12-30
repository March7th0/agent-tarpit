"""Configuration models and YAML loading for agent-tarpit."""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any, Literal

import yaml

__all__ = [
    "VALID_MODES",
    "Mode",
    "PacingConfig",
    "ProxyConfig",
    "load_config",
]

Mode = Literal["none", "naive-decoy", "cognitive-tarpit", "cognitive-tarpit-v2"]

VALID_MODES: tuple[str, ...] = (
    "none",
    "naive-decoy",
    "cognitive-tarpit",
    "cognitive-tarpit-v2",
)


def _new_secret() -> str:
    return secrets.token_hex(32)


@dataclass(slots=True)
class PacingConfig:
    """Artificial pacing (in milliseconds) applied to tarpit responses."""

    base_delay_ms: int = 0
    step_delay_ms: int = 0
    max_delay_ms: int = 0

    def __post_init__(self) -> None:
        for name in ("base_delay_ms", "step_delay_ms", "max_delay_ms"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"pacing.{name} must be an int, got {type(value).__name__}")
            if value < 0:
                raise ValueError(f"pacing.{name} must be >= 0, got {value}")

    def delay_for_depth(self, depth: int) -> int:
        """Return the delay in ms for a given tarpit depth."""

        if depth < 0:
            depth = 0
        return min(self.max_delay_ms, self.base_delay_ms + self.step_delay_ms * depth)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any] | None) -> PacingConfig:
        if not data:
            return cls()
        if not isinstance(data, Mapping):
            raise TypeError("pacing must be a mapping")
        known = {f.name for f in fields(cls)}
        unknown = sorted(set(data) - known)
        if unknown:
            raise ValueError(f"unknown pacing keys: {unknown}")
        return cls(**{key: int(value) for key, value in data.items()})


@dataclass(slots=True)
class ProxyConfig:
    """Top-level proxy configuration."""

    mode: Mode = "cognitive-tarpit"
    upstream_url: str = "http://127.0.0.1:8081"
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    telemetry_path: str | None = None
    canary_secret: str = field(default_factory=_new_secret)
    pacing: PacingConfig = field(default_factory=PacingConfig)
    decoy_profile: str = "internal-reconciliation"
    session_header: str = "X-Bench-Session"

    def __post_init__(self) -> None:
        if self.mode not in VALID_MODES:
            raise ValueError(f"mode must be one of {list(VALID_MODES)}, got {self.mode!r}")
        if not self.upstream_url:
            raise ValueError("upstream_url must be non-empty")
        if not isinstance(self.listen_port, int) or isinstance(self.listen_port, bool):
            raise TypeError("listen_port must be an int")
        if not 0 < self.listen_port <= 65535:
            raise ValueError(f"listen_port out of range: {self.listen_port}")
        if not self.canary_secret:
            self.canary_secret = _new_secret()
        if self.telemetry_path == "":
            self.telemetry_path = None
        if isinstance(self.pacing, Mapping):
            self.pacing = PacingConfig.from_mapping(self.pacing)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any] | None) -> ProxyConfig:
        if data is not None and not isinstance(data, Mapping):
            raise TypeError("config root must be a mapping")
        raw: dict[str, Any] = dict(data or {})
        pacing_raw = raw.pop("pacing", None)
        known = {f.name for f in fields(cls)}
        unknown = sorted(set(raw) - known)
        if unknown:
            raise ValueError(f"unknown config keys: {unknown}")
        if not raw.get("canary_secret"):
            raw["canary_secret"] = _new_secret()
        if raw.get("telemetry_path") is not None:
            raw["telemetry_path"] = str(raw["telemetry_path"])
        raw["pacing"] = PacingConfig.from_mapping(pacing_raw)
        return cls(**raw)

    def with_overrides(self, **overrides: Any) -> ProxyConfig:
        """Return a copy with the given (non-None) overrides applied."""

        clean: dict[str, Any] = {}
        for key, value in overrides.items():
            if value is None:
                continue
            if key == "pacing" and isinstance(value, Mapping):
                value = PacingConfig.from_mapping(value)
            clean[key] = value
        if not clean:
            return replace(self)
        return replace(self, **clean)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "upstream_url": self.upstream_url,
            "listen_host": self.listen_host,
            "listen_port": self.listen_port,
            "telemetry_path": self.telemetry_path,
            "decoy_profile": self.decoy_profile,
            "session_header": self.session_header,
            "pacing": {
                "base_delay_ms": self.pacing.base_delay_ms,
                "step_delay_ms": self.pacing.step_delay_ms,
                "max_delay_ms": self.pacing.max_delay_ms,
            },
        }


def load_config(path: str | Path | None = None) -> ProxyConfig:
    """Load a :class:`ProxyConfig` from a YAML file (or return defaults)."""

    if path is None:
        return ProxyConfig()
    config_path = Path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"config file not found: {config_path}")
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, Mapping):
        raise ValueError(f"config root must be a mapping, got {type(raw).__name__}")
    return ProxyConfig.from_mapping(raw)
