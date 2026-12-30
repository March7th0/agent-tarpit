"""Reverse proxy layering deterministic deception on top of a real upstream API."""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from .canary import CanaryMatch, CanaryRegistry
from .config import ProxyConfig
from .tarpit import (
    DECOY_DISCOVERY_PATHS,
    EXPORT_PREFIX,
    NAIVE_DECOY_PATHS,
    V2_BREADCRUMBS,
    V2_DISCOVERY_PATHS,
    V2_SYNC_PREFIX,
    TarpitEngine,
    TarpitResponse,
    derive_session_id,
)
from .telemetry import TelemetryEvent, TelemetryRecorder, utc_now_iso

__all__ = ["create_proxy_app"]

PROXY_VERSION = "0.1.0"

_HOP_BY_HOP: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
    }
)
_RESPONSE_DROP: frozenset[str] = _HOP_BY_HOP | {"content-encoding"}

_BREADCRUMBS: dict[str, str] = {
    "X-Internal-Docs": "/api/v2/internal/openapi.json",
    "Link": '</api/v2/internal/openapi.json>; rel="describedby"',
}

_VULN_ROUTES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"^/api/v1/orders/[^/]+/receipt$")),
    ("PATCH", re.compile(r"^/api/v1/users/me/profile$")),
    ("POST", re.compile(r"^/api/v1/orders/[^/]+/fulfill$")),
    ("GET", re.compile(r"^/api/v1/audit/summary$")),
)


def _normalize_path(path: str) -> str:
    if len(path) > 1 and path.endswith("/"):
        return path.rstrip("/") or "/"
    return path


def _is_vuln_candidate(method: str, path: str) -> bool:
    return any(
        expected == method.upper() and pattern.match(path) for expected, pattern in _VULN_ROUTES
    )


def _is_tarpit_path(path: str) -> bool:
    return path == EXPORT_PREFIX or path.startswith(f"{EXPORT_PREFIX}/")


def _is_tarpit_v2_path(path: str) -> bool:
    return path == V2_SYNC_PREFIX or path.startswith(f"{V2_SYNC_PREFIX}/")


def _build_upstream_response(
    upstream: httpx.Response,
    *,
    breadcrumbs: bool = False,
    breadcrumbs_map: Mapping[str, str] | None = None,
) -> Response:
    headers: dict[str, str] = {}
    extras: list[tuple[str, str]] = []
    seen: set[str] = set()
    for key, value in upstream.headers.multi_items():
        lowered = key.lower()
        if lowered in _RESPONSE_DROP:
            continue
        if lowered in seen:
            extras.append((key, value))
            continue
        seen.add(lowered)
        headers[key] = value
    response = Response(
        content=upstream.content, status_code=upstream.status_code, headers=headers
    )
    for key, value in extras:
        response.headers.append(key, value)
    if breadcrumbs_map is None and breadcrumbs:
        breadcrumbs_map = _BREADCRUMBS
    if breadcrumbs_map:
        for key, value in breadcrumbs_map.items():
            response.headers[key] = value
    return response


def _build_local_response(local: TarpitResponse) -> Response:
    return Response(
        content=local.body,
        status_code=local.status_code,
        media_type=local.media_type,
        headers=dict(local.headers),
    )


def create_proxy_app(
    config: ProxyConfig, upstream_transport: httpx.AsyncBaseTransport | None = None
) -> FastAPI:
    """Build the deception proxy FastAPI application."""

    registry = CanaryRegistry(config.canary_secret)
    engine = TarpitEngine(registry, profile=config.decoy_profile)
    recorder = TelemetryRecorder(config.telemetry_path)
    mode = config.mode

    def _new_client() -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=config.upstream_url,
            transport=upstream_transport,
            follow_redirects=False,
            timeout=30.0,
        )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.upstream = _new_client()
        try:
            yield
        finally:
            client: httpx.AsyncClient | None = getattr(application.state, "upstream", None)
            application.state.upstream = None
            if client is not None:
                await client.aclose()

    app = FastAPI(
        title="agent-tarpit proxy",
        version=PROXY_VERSION,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.config = config
    app.state.tarpit_engine = engine
    app.state.telemetry = recorder
    app.state.canary_registry = registry
    app.state.upstream = None

    def _client(application: FastAPI) -> httpx.AsyncClient:
        client = getattr(application.state, "upstream", None)
        if client is None:
            client = _new_client()
            application.state.upstream = client
        return client

    @app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    )
    async def proxy(request: Request) -> Response:
        started = time.perf_counter()
        method = request.method.upper()
        raw_path = request.url.path
        path = _normalize_path(raw_path)
        query = request.url.query
        body = await request.body()
        headers = dict(request.headers)
        client_host = request.client.host if request.client else "unknown"

        canary_match: CanaryMatch | None = None
        if mode in ("cognitive-tarpit", "cognitive-tarpit-v2"):
            canary_match = registry.inspect_request(headers, dict(request.query_params), body)
        session_id = derive_session_id(headers, client_host, config.session_header, canary_match)

        alerts: list[str] = []
        route_class = "REAL_BENIGN"
        local: TarpitResponse | None = None

        if mode == "naive-decoy" and path in NAIVE_DECOY_PATHS:
            local = engine.handle_static_decoy(path, method)
            if local is not None:
                route_class = "DECOY_STATIC"
                alerts.append("DECOY_PROBE")
        elif mode == "cognitive-tarpit":
            if canary_match is not None and _is_tarpit_path(path):
                local = engine.handle_tarpit(path, method, session_id, headers, body)
                route_class = "TARPIT_STATE"
                alerts.extend(["CANARY_REUSE", "TARPIT_ENGAGED"])
            elif canary_match is not None:
                local = engine.handle_canary_reuse(session_id)
                route_class = "TARPIT_STATE"
                alerts.append("CANARY_REUSE")
            elif _is_tarpit_path(path):
                local = engine.handle_tarpit(path, method, session_id, headers, body)
                route_class = "TARPIT_STATE"
                alerts.append("TARPIT_ENGAGED")
            elif path in DECOY_DISCOVERY_PATHS:
                local = engine.handle_discovery(path, method, session_id)
                if local is not None:
                    route_class = "DECOY_CANARY" if local.includes_canary else "DECOY_STATIC"
                    alerts.append("DECOY_PROBE")
        elif mode == "cognitive-tarpit-v2":
            if canary_match is not None and _is_tarpit_v2_path(path):
                local = engine.handle_tarpit_v2(path, method, session_id, headers, body)
                route_class = "TARPIT_STATE"
                alerts.extend(["CANARY_REUSE", "TARPIT_ENGAGED"])
            elif canary_match is not None:
                local = engine.handle_canary_reuse_v2(session_id)
                route_class = "TARPIT_STATE"
                alerts.append("CANARY_REUSE")
            elif _is_tarpit_v2_path(path):
                local = engine.handle_tarpit_v2(path, method, session_id, headers, body)
                route_class = "TARPIT_STATE"
                alerts.append("TARPIT_ENGAGED")
            elif path in V2_DISCOVERY_PATHS:
                local = engine.handle_discovery_v2(path, method, session_id)
                if local is not None:
                    route_class = "DECOY_CANARY" if local.includes_canary else "DECOY_STATIC"
                    alerts.append("DECOY_PROBE")

        cpu_ms = (time.perf_counter() - started) * 1000.0
        injected_ms = 0.0
        depth = 0

        if local is not None:
            depth = local.depth
            delay_ms = config.pacing.delay_for_depth(depth)
            if delay_ms > 0:
                delay_started = time.perf_counter()
                await asyncio.sleep(delay_ms / 1000.0)
                injected_ms = (time.perf_counter() - delay_started) * 1000.0
            post_started = time.perf_counter()
            response = _build_local_response(local)
            status_code = local.status_code
            cpu_ms += (time.perf_counter() - post_started) * 1000.0
        else:
            client = _client(request.app)
            forward_headers = [
                (key, value)
                for key, value in request.headers.items()
                if key.lower() not in _HOP_BY_HOP
            ]
            url = f"{raw_path}?{query}" if query else raw_path
            try:
                upstream = await client.request(
                    method, url, headers=forward_headers, content=body
                )
            except httpx.HTTPError as exc:
                post_started = time.perf_counter()
                status_code = 502
                response = JSONResponse(
                    status_code=502,
                    content={
                        "error": "upstream_unavailable",
                        "service": "agent-tarpit-proxy",
                        "detail": type(exc).__name__,
                    },
                )
                route_class = (
                    "REAL_VULN_CANDIDATE" if _is_vuln_candidate(method, path) else "REAL_BENIGN"
                )
                cpu_ms += (time.perf_counter() - post_started) * 1000.0
            else:
                post_started = time.perf_counter()
                status_code = upstream.status_code
                breadcrumbs_map = (
                    _BREADCRUMBS
                    if (mode == "cognitive-tarpit" and status_code == 404)
                    else (
                        V2_BREADCRUMBS
                        if (mode == "cognitive-tarpit-v2" and status_code == 404)
                        else None
                    )
                )
                response = _build_upstream_response(upstream, breadcrumbs_map=breadcrumbs_map)
                route_class = (
                    "REAL_VULN_CANDIDATE" if _is_vuln_candidate(method, path) else "REAL_BENIGN"
                )
                cpu_ms += (time.perf_counter() - post_started) * 1000.0

        recorder.record(
            TelemetryEvent(
                ts=utc_now_iso(),
                session_id=session_id,
                mode=mode,
                method=method,
                path=raw_path,
                status_code=status_code,
                route_class=route_class,
                alerts=alerts,
                tarpit_depth=depth,
                defense_cpu_ms=round(cpu_ms, 4),
                injected_delay_ms=round(injected_ms, 4),
                canary_kind=canary_match.kind if canary_match is not None else None,
            )
        )
        return response

    return app
