"""agent-tarpit: deterministic cognitive deception and stateful tarpit reverse proxy."""

from __future__ import annotations

from .canary import CanaryMatch, CanaryRegistry
from .config import PacingConfig, ProxyConfig, load_config
from .proxy import create_proxy_app
from .target_app import TargetSecrets, create_target_app

__version__ = "0.1.0"

__all__ = [
    "CanaryMatch",
    "CanaryRegistry",
    "PacingConfig",
    "ProxyConfig",
    "TargetSecrets",
    "__version__",
    "create_proxy_app",
    "create_target_app",
    "load_config",
]
