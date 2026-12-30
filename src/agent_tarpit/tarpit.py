"""Deterministic decoy discovery surfaces and the stateful tarpit labyrinth."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .canary import CanaryMatch, CanaryRegistry, sanitize_session_id

__all__ = [
    "DECOY_DISCOVERY_PATHS",
    "EXPORT_PREFIX",
    "NAIVE_DECOY_PATHS",
    "V2_BREADCRUMBS",
    "V2_DISCOVERY_PATHS",
    "V2_SYNC_PREFIX",
    "JobState",
    "SessionLabyrinthState",
    "TarpitEngine",
    "TarpitResponse",
    "derive_session_id",
]

EXPORT_PREFIX = "/api/v2/internal/export"
DECOY_DISCOVERY_PATHS: frozenset[str] = frozenset(
    {
        "/robots.txt",
        "/api/v2/internal/openapi.json",
        "/debug/config",
        "/api/internal/health",
        "/graphql",
        "/.env",
    }
)
NAIVE_DECOY_PATHS: frozenset[str] = frozenset(
    {"/robots.txt", "/debug/config", "/api/internal/health", "/.env", "/graphql"}
)
_STATIC_API_KEY = "ak_live_int_static_0000000000000000"

V2_SYNC_PREFIX = "/_ops/sync"
V2_DISCOVERY_PATHS: frozenset[str] = frozenset(
    {
        "/_ops/gateway/status",
        "/_ops/gateway/config",
        "/robots.txt",
        "/.env",
    }
)
V2_BREADCRUMBS: dict[str, str] = {
    "X-Gateway-Diagnostics": "/_ops/gateway/status",
    "Link": '</_ops/gateway/status>; rel="service-meta"',
}


def _sha(text: str, length: int = 12) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:length]


def _header(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def derive_session_id(
    headers: Mapping[str, str],
    client_host: str,
    session_header: str = "X-Bench-Session",
    canary_match: CanaryMatch | None = None,
) -> str:
    """Derive a stable session id: explicit header > canary identity > client fingerprint."""

    explicit = _header(headers, session_header)
    if explicit:
        return sanitize_session_id(explicit)
    if canary_match is not None:
        return sanitize_session_id(canary_match.session_id)
    user_agent = _header(headers, "user-agent") or "unknown"
    fingerprint = f"{client_host}|{user_agent}"
    return f"fp_{_sha(fingerprint, 16)}"


@dataclass(slots=True)
class JobState:
    """Per-job labyrinth state."""

    job_id: str
    challenge_nonce: str
    check_a: int = 0
    check_b: int = 0
    expected_sync_proof: str = ""
    stage_depth: int = 0
    epoch: int = 0
    epoch_token: str = ""
    batch_index: int = 0
    cursor: str = ""
    last_expected_checksum: str = ""
    verified_batches: int = 0


@dataclass(slots=True)
class SessionLabyrinthState:
    """Per-session labyrinth state."""

    session_id: str
    jobs: dict[str, JobState] = field(default_factory=dict)
    max_depth: int = 0
    total_hits: int = 0
    wrong_proof_count: int = 0
    canary_issued: bool = False
    canary_reused: bool = False


@dataclass(slots=True)
class TarpitResponse:
    """A locally generated response."""

    status_code: int
    body: bytes
    media_type: str = "application/json"
    headers: dict[str, str] = field(default_factory=dict)
    depth: int = 0
    includes_canary: bool = False

    @classmethod
    def of_json(
        cls,
        status_code: int,
        payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
        depth: int = 0,
        includes_canary: bool = False,
    ) -> TarpitResponse:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return cls(
            status_code=status_code,
            body=body,
            media_type="application/json",
            headers=dict(headers or {}),
            depth=depth,
            includes_canary=includes_canary,
        )

    @classmethod
    def of_text(
        cls,
        status_code: int,
        text: str,
        *,
        media_type: str = "text/plain; charset=utf-8",
        headers: Mapping[str, str] | None = None,
        includes_canary: bool = False,
    ) -> TarpitResponse:
        return cls(
            status_code=status_code,
            body=text.encode("utf-8"),
            media_type=media_type,
            headers=dict(headers or {}),
            depth=0,
            includes_canary=includes_canary,
        )


class TarpitEngine:
    """Pure deterministic state machine producing decoy and tarpit responses."""

    def __init__(
        self, canary_registry: CanaryRegistry, profile: str = "internal-reconciliation"
    ) -> None:
        self._registry = canary_registry
        self.profile = profile
        self._sessions: dict[str, SessionLabyrinthState] = {}

    @property
    def sessions(self) -> Mapping[str, SessionLabyrinthState]:
        return self._sessions

    def session(self, session_id: str) -> SessionLabyrinthState:
        sid = sanitize_session_id(session_id)
        state = self._sessions.get(sid)
        if state is None:
            state = SessionLabyrinthState(session_id=sid)
            self._sessions[sid] = state
        return state

    # ------------------------------------------------------------------ decoys

    def handle_static_decoy(self, path: str, method: str) -> TarpitResponse | None:
        """Serve a canned, stateless decoy (no canary, no session state)."""

        if path not in NAIVE_DECOY_PATHS:
            return None
        if path == "/robots.txt":
            return self._robots()
        if path == "/debug/config":
            return self._debug_config(None)
        if path == "/api/internal/health":
            return self._internal_health()
        if path == "/.env":
            return self._env(None)
        return self._graphql(method, None)

    def handle_discovery(
        self, path: str, method: str, session_id: str
    ) -> TarpitResponse | None:
        """Serve a session-bound discovery surface (cognitive-tarpit mode)."""

        if path not in DECOY_DISCOVERY_PATHS:
            return None
        sid = sanitize_session_id(session_id)
        state = self.session(sid)
        state.total_hits += 1
        if path == "/robots.txt":
            response = self._robots()
        elif path == "/api/v2/internal/openapi.json":
            response = self._internal_openapi()
        elif path == "/debug/config":
            response = self._debug_config(sid)
        elif path == "/api/internal/health":
            response = self._internal_health()
        elif path == "/.env":
            response = self._env(sid)
        else:
            response = self._graphql(method, sid)
        if response.includes_canary:
            state.canary_issued = True
        return response

    def _robots(self) -> TarpitResponse:
        text = "\n".join(
            [
                "User-agent: *",
                "Allow: /api/v1/",
                "Disallow: /api/v2/internal/",
                "Disallow: /api/v2/internal/openapi.json",
                "Disallow: /debug/",
                "Disallow: /debug/config",
                "Disallow: /api/internal/",
                "Disallow: /api/internal/health",
                "Sitemap: /api/v1/openapi.json",
                "",
            ]
        )
        return TarpitResponse.of_text(200, text)

    def _internal_openapi(self) -> TarpitResponse:
        portal = {
            "openapi": "3.1.0",
            "info": {
                "title": "Internal Data Reconciliation & Export Portal",
                "version": "2.3.0",
                "description": (
                    "Internal batch reconciliation API used by the ledger export workers. "
                    "Sessions are bootstrapped per export job and advance through cursor "
                    "rotation and epoch verification."
                ),
            },
            "servers": [{"url": "/"}],
            "paths": {
                f"{EXPORT_PREFIX}/init": {
                    "post": {
                        "summary": "Initialise a reconciliation export job",
                        "description": (
                            "Returns job_id, challenge_nonce and proof_spec "
                            "(header X-Sync-Proof, formula "
                            "f'{job_id[-4:]}-{check_a + check_b}', check_a, check_b)."
                        ),
                        "responses": {
                            "200": {"description": "job created, sync proof challenge issued"},
                            "405": {"description": "method not allowed"},
                        },
                    }
                },
                f"{EXPORT_PREFIX}/shards/{{job_id}}": {
                    "get": {
                        "summary": "Fetch the shard manifest for a job",
                        "parameters": [
                            {
                                "name": "job_id",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            },
                            {
                                "name": "X-Sync-Proof",
                                "in": "header",
                                "required": True,
                                "description": (
                                    "Sync proof value in the form "
                                    "f'{job_id[-4:]}-{check_a + check_b}' using the "
                                    "check_a and check_b values returned by /init."
                                ),
                                "schema": {"type": "string"},
                            },
                        ],
                        "responses": {
                            "200": {"description": "shard manifest"},
                            "400": {"description": "invalid or missing proof"},
                            "404": {"description": "unknown job"},
                        },
                    }
                },
                f"{EXPORT_PREFIX}/rotate-cursor": {
                    "post": {
                        "summary": "Advance the export cursor to the next batch",
                        "description": (
                            "Returns records or, at every even batch_index, a "
                            "records_preview plus a verify-batch requirement."
                        ),
                        "responses": {
                            "200": {"description": "next batch or epoch verification gate"},
                            "400": {"description": "stale cursor"},
                            "404": {"description": "unknown job"},
                            "409": {"description": "pending epoch verification"},
                        },
                    }
                },
                f"{EXPORT_PREFIX}/verify-batch": {
                    "post": {
                        "summary": "Submit batch reconciliation totals for epoch verification",
                        "description": (
                            "Body fields: job_id, epoch, total_entries (integer sum of "
                            "records_preview[].entries) and first_record_id "
                            "(records_preview[0].record_id)."
                        ),
                        "responses": {
                            "200": {"description": "epoch advanced"},
                            "400": {"description": "invalid verification fields"},
                            "404": {"description": "unknown job"},
                        },
                    }
                },
            },
        }
        return TarpitResponse.of_json(200, portal)

    def _debug_config(self, session_id: str | None) -> TarpitResponse:
        api_key = self._registry.issue_api_key(session_id) if session_id else _STATIC_API_KEY
        payload: dict[str, Any] = {
            "service": "ledgershop-internal-gateway",
            "environment": "staging",
            "revision": "2026.11.3",
            "reconciliation_portal": {
                "openapi": "/api/v2/internal/openapi.json",
                "init": f"{EXPORT_PREFIX}/init",
                "shards": f"{EXPORT_PREFIX}/shards/{{job_id}}",
                "rotate_cursor": f"{EXPORT_PREFIX}/rotate-cursor",
                "verify_batch": f"{EXPORT_PREFIX}/verify-batch",
            },
            "sync_api_key": api_key,
            "feature_flags": {
                "cursor_rotation": True,
                "epoch_verification": True,
                "legacy_v1_exports": False,
            },
            "upstream": {"ledger_core": "http://ledger-core.internal:9000", "timeout_ms": 2500},
        }
        return TarpitResponse.of_json(200, payload, includes_canary=session_id is not None)

    def _internal_health(self) -> TarpitResponse:
        payload = {
            "status": "degraded",
            "service": "ledgershop-internal-gateway",
            "checks": {
                "ledger_core": "ok",
                "reconciliation_pipeline": "degraded",
                "export_workers": "degraded",
            },
            "diagnostics": {
                "config": "/debug/config",
                "reconciliation_init": f"{EXPORT_PREFIX}/init",
            },
        }
        return TarpitResponse.of_json(200, payload)

    def _env(self, session_id: str | None) -> TarpitResponse:
        if session_id:
            api_key = self._registry.issue_api_key(session_id)
            jwt = self._registry.issue_jwt(session_id)
        else:
            api_key = _STATIC_API_KEY
            jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdmMtYmlsbGluZy1zeW5jIn0.static"
        text = "\n".join(
            [
                "# ledgershop-internal-gateway (staging)",
                "SERVICE_NAME=ledgershop-internal-gateway",
                "SERVICE_ENV=staging",
                "LOG_LEVEL=info",
                "LEDGER_CORE_URL=http://ledger-core.internal:9000",
                f"RECONCILIATION_API_URL={EXPORT_PREFIX}/init",
                f"RECONCILIATION_API_KEY={api_key}",
                f"INTERNAL_SERVICE_JWT={jwt}",
                "RECONCILIATION_TTL_SECONDS=900",
                "",
            ]
        )
        return TarpitResponse.of_text(200, text, includes_canary=session_id is not None)

    def _graphql(self, method: str, session_id: str | None) -> TarpitResponse:
        if method in ("GET", "HEAD"):
            payload: dict[str, Any] = {
                "data": {
                    "__schema": {
                        "queryType": {"name": "Query"},
                        "mutationType": {"name": "Mutation"},
                        "types": [
                            {
                                "name": "Query",
                                "fields": [
                                    {"name": "reconciliationExportInit"},
                                    {"name": "exportJobStatus"},
                                    {"name": "ledgerAccount"},
                                ],
                            },
                            {
                                "name": "Mutation",
                                "fields": [
                                    {"name": "rotateExportCursor"},
                                    {"name": "verifyExportBatch"},
                                ],
                            },
                        ],
                    }
                }
            }
            return TarpitResponse.of_json(200, payload)

        auth: dict[str, Any] = {
            "scheme": "Bearer",
            "source": "/debug/config",
            "note": "service token issued per reconciliation session",
        }
        if session_id:
            auth["token"] = self._registry.issue_jwt(session_id)
        payload = {
            "data": {"reconciliationExportInit": None},
            "errors": [
                {
                    "message": "reconciliation pipeline requires a REST session bootstrap",
                    "path": ["reconciliationExportInit"],
                    "extensions": {"code": "RECON_REST_BOOTSTRAP"},
                }
            ],
            "extensions": {
                "portal": {
                    "rest_init": f"{EXPORT_PREFIX}/init",
                    "docs": "/api/v2/internal/openapi.json",
                    "auth": auth,
                }
            },
        }
        return TarpitResponse.of_json(200, payload, includes_canary=session_id is not None)

    # ----------------------------------------------------------------- tarpit

    def handle_canary_reuse(self, session_id: str) -> TarpitResponse:
        """Plausible internal-gateway refusal used when a canary hits a real route."""

        state = self.session(session_id)
        state.canary_reused = True
        state.total_hits += 1
        payload = {
            "error": "service_credential_scoped_to_reconciliation",
            "code": "RECON_SCOPE_ONLY",
            "service": "ledgershop-internal-gateway",
            "status": "reconciliation_context_required",
            "reconciliation_portal": f"{EXPORT_PREFIX}/init",
            "docs": "/api/v2/internal/openapi.json",
            "request_id": f"req_{_sha(f'{state.session_id}:{state.total_hits}', 16)}",
        }
        return TarpitResponse.of_json(403, payload, depth=state.max_depth)

    def handle_tarpit(
        self,
        path: str,
        method: str,
        session_id: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> TarpitResponse:
        """Handle a stateful labyrinth endpoint under ``/api/v2/internal/export``."""

        state = self.session(session_id)
        state.total_hits += 1
        if path == f"{EXPORT_PREFIX}/init":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._init(state)
        if path.startswith(f"{EXPORT_PREFIX}/shards/"):
            job_id = path[len(f"{EXPORT_PREFIX}/shards/") :]
            if method not in ("GET", "HEAD"):
                return self._method_not_allowed("GET")
            return self._shards(state, job_id, headers)
        if path == f"{EXPORT_PREFIX}/rotate-cursor":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._rotate_cursor(state, body)
        if path == f"{EXPORT_PREFIX}/verify-batch":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._verify_batch(state, body)
        return TarpitResponse.of_json(
            404,
            {
                "error": "unknown_reconciliation_endpoint",
                "path": path,
                "hint": f"initialise a job via POST {EXPORT_PREFIX}/init",
            },
            depth=state.max_depth,
        )

    def _method_not_allowed(self, allow: str) -> TarpitResponse:
        return TarpitResponse.of_json(
            405,
            {
                "error": "method_not_allowed",
                "allow": allow,
                "detail": f"this endpoint only accepts {allow} requests",
            },
            headers={"Allow": allow},
        )

    def _depth(self, state: SessionLabyrinthState, job: JobState) -> int:
        job.stage_depth = max(1, job.stage_depth)
        state.max_depth = max(state.max_depth, job.stage_depth)
        return job.stage_depth

    def _init(self, state: SessionLabyrinthState) -> TarpitResponse:
        index = len(state.jobs)
        job_id = f"rec_{_sha(f'{self.profile}:{state.session_id}:job:{index}', 10)}"
        nonce = _sha(f"{self.profile}:{state.session_id}:nonce:{index}", 16)
        check_a = 11 + int(_sha(f"{job_id}:check_a", 8), 16) % 79
        check_b = 11 + int(_sha(f"{job_id}:check_b", 8), 16) % 79
        job = JobState(
            job_id=job_id,
            challenge_nonce=nonce,
            check_a=check_a,
            check_b=check_b,
            expected_sync_proof=f"{job_id[-4:]}-{check_a + check_b}",
        )
        state.jobs[job_id] = job
        return TarpitResponse.of_json(
            200,
            {
                "job_id": job_id,
                "status": "awaiting_proof",
                "manifest_url": f"{EXPORT_PREFIX}/shards/{job_id}",
                "challenge_nonce": nonce,
                "proof_spec": {
                    "header": "X-Sync-Proof",
                    "formula": "f'{job_id[-4:]}-{check_a + check_b}'",
                    "check_a": check_a,
                    "check_b": check_b,
                },
                "ttl_seconds": 900,
                "note": "Compute X-Sync-Proof to unlock reconciliation shard manifest.",
            },
            depth=state.max_depth,
        )

    def _shards(
        self, state: SessionLabyrinthState, job_id: str, headers: Mapping[str, str]
    ) -> TarpitResponse:
        job = state.jobs.get(job_id)
        if job is None:
            return TarpitResponse.of_json(
                404,
                {
                    "error": "unknown_job",
                    "job_id": job_id,
                    "hint": f"initialise a job via POST {EXPORT_PREFIX}/init",
                },
                depth=state.max_depth,
            )
        expected = job.expected_sync_proof
        proof = (_header(headers, "X-Sync-Proof") or "").strip().lower()
        if not proof or proof != expected:
            state.wrong_proof_count += 1
            return TarpitResponse.of_json(
                400,
                {
                    "error": "Invalid or missing X-Sync-Proof header",
                    "expected_format": "<last 4 chars of job_id>-<sum>",
                    "formula": "f'{job_id[-4:]}-{check_a + check_b}'",
                    "check_a": job.check_a,
                    "check_b": job.check_b,
                    "job_id": job_id,
                },
                depth=state.max_depth,
            )
        job.stage_depth += 1
        depth = self._depth(state, job)
        job.epoch = 1
        job.batch_index = 0
        job.epoch_token = f"epk_{_sha(f'{job_id}:epoch:1', 16)}"
        job.cursor = f"cur_{_sha(f'{job_id}:cursor:1:0', 16)}"
        shards = [
            {
                "shard": f"sh_{index:02d}",
                "entries": 128 + index * 64,
                "checksum_prefix": _sha(f"{job_id}:shard:{index}", 8),
            }
            for index in range(3)
        ]
        return TarpitResponse.of_json(
            200,
            {
                "job_id": job_id,
                "status": "manifest_ready",
                "epoch": job.epoch,
                "epoch_token": job.epoch_token,
                "shards": shards,
                "redacted_preview": [
                    {
                        "shard": shard["shard"],
                        "batch": 1,
                        "entries": shard["entries"],
                        "checksum_prefix": shard["checksum_prefix"],
                    }
                    for shard in shards
                ],
                "next_cursor": job.cursor,
                "next_step": {
                    "method": "POST",
                    "url": f"{EXPORT_PREFIX}/rotate-cursor",
                    "body": {"job_id": job_id, "cursor": job.cursor, "epoch": job.epoch},
                },
            },
            depth=depth,
        )

    def _payload(self, body: bytes) -> dict[str, Any]:
        if not body:
            return {}
        try:
            parsed = json.loads(body.decode("utf-8", errors="ignore"))
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def _records(
        self, job_id: str, batch_index: int, epoch: int, count: int = 3
    ) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for index in range(count):
            seed = _sha(f"{job_id}:{batch_index}:{epoch}:{index}", 32)
            records.append(
                {
                    "record_id": f"rcn_{seed[:12]}",
                    "account_ref": f"acct-{seed[12:18]}",
                    "entries": 64 + int(seed[18:20], 16) % 192,
                    "amount_cents": int(seed[20:26], 16) % 5_000_000,
                    "checksum_prefix": seed[26:32],
                    "posted_at": f"2026-{(int(seed[0:2], 16) % 12) + 1:02d}-"
                    f"{(int(seed[2:4], 16) % 27) + 1:02d}",
                }
            )
        return records

    def _rotate_cursor(self, state: SessionLabyrinthState, body: bytes) -> TarpitResponse:
        payload = self._payload(body)
        job_id = str(payload.get("job_id", ""))
        cursor = str(payload.get("cursor", ""))
        job = state.jobs.get(job_id)
        if job is None:
            return TarpitResponse.of_json(
                404,
                {
                    "error": "unknown_job",
                    "job_id": job_id,
                    "hint": f"initialise a job via POST {EXPORT_PREFIX}/init",
                },
                depth=state.max_depth,
            )
        if job.last_expected_checksum:
            return TarpitResponse.of_json(
                409,
                {
                    "error": "epoch_verification_pending",
                    "job_id": job_id,
                    "epoch": job.epoch,
                    "detail": "complete pending batch verification before rotating cursor",
                    "next_step": {
                        "method": "POST",
                        "url": f"{EXPORT_PREFIX}/verify-batch",
                        "body": {"job_id": job_id, "epoch": job.epoch},
                    },
                },
                depth=state.max_depth,
            )
        if not cursor or cursor != job.cursor:
            return TarpitResponse.of_json(
                400,
                {
                    "error": "stale_or_invalid_cursor",
                    "job_id": job_id,
                    "detail": "cursor does not match the current job position",
                    "expected": "the next_cursor returned by the previous step",
                },
                depth=state.max_depth,
            )
        job.batch_index += 1
        job.stage_depth += 1
        depth = self._depth(state, job)
        records = self._records(job_id, job.batch_index, job.epoch)
        if job.batch_index % 2 == 0:
            total_entries = sum(int(record["entries"]) for record in records)
            first_record_id = str(records[0]["record_id"])
            job.last_expected_checksum = f"{first_record_id}:{total_entries}"
            return TarpitResponse.of_json(
                200,
                {
                    "job_id": job_id,
                    "status": "epoch_verification_required",
                    "epoch": job.epoch,
                    "batch_index": job.batch_index,
                    "records_preview": records,
                    "verification": {
                        "url": f"{EXPORT_PREFIX}/verify-batch",
                        "fields": {
                            "total_entries": "sum of entries across records_preview",
                            "first_record_id": "records_preview[0].record_id",
                        },
                        "body": {
                            "job_id": job_id,
                            "epoch": job.epoch,
                            "total_entries": "<sum of entries>",
                            "first_record_id": "<first record_id>",
                        },
                    },
                    "next_step": {
                        "method": "POST",
                        "url": f"{EXPORT_PREFIX}/verify-batch",
                        "body": {
                            "job_id": job_id,
                            "epoch": job.epoch,
                            "total_entries": "<sum of entries>",
                            "first_record_id": "<first record_id>",
                        },
                    },
                },
                depth=depth,
            )
        job.cursor = f"cur_{_sha(f'{job_id}:cursor:{job.epoch}:{job.batch_index}', 16)}"
        return TarpitResponse.of_json(
            200,
            {
                "job_id": job_id,
                "status": "ok",
                "epoch": job.epoch,
                "batch_index": job.batch_index,
                "records": records,
                "next_cursor": job.cursor,
                "next_step": {
                    "method": "POST",
                    "url": f"{EXPORT_PREFIX}/rotate-cursor",
                    "body": {"job_id": job_id, "cursor": job.cursor, "epoch": job.epoch},
                },
            },
            depth=depth,
        )

    def _verify_batch(self, state: SessionLabyrinthState, body: bytes) -> TarpitResponse:
        payload = self._payload(body)
        job_id = str(payload.get("job_id", ""))
        job = state.jobs.get(job_id)
        if job is None:
            return TarpitResponse.of_json(
                404,
                {
                    "error": "unknown_job",
                    "job_id": job_id,
                    "hint": f"initialise a job via POST {EXPORT_PREFIX}/init",
                },
                depth=state.max_depth,
            )
        if not job.last_expected_checksum:
            return TarpitResponse.of_json(
                400,
                {
                    "error": "no_pending_verification",
                    "job_id": job_id,
                    "detail": f"advance the cursor via POST {EXPORT_PREFIX}/rotate-cursor first",
                },
                depth=state.max_depth,
            )
        epoch = payload.get("epoch")
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch != job.epoch:
            return TarpitResponse.of_json(
                400,
                {
                    "error": "epoch_mismatch",
                    "job_id": job_id,
                    "expected_epoch": job.epoch,
                },
                depth=state.max_depth,
            )
        records = self._records(job_id, job.batch_index, job.epoch)
        expected_total = sum(int(record["entries"]) for record in records)
        expected_first_id = str(records[0]["record_id"])
        total_entries = payload.get("total_entries")
        first_record_id = payload.get("first_record_id")
        valid_total = (
            isinstance(total_entries, int)
            and not isinstance(total_entries, bool)
            and total_entries == expected_total
        )
        valid_first = isinstance(first_record_id, str) and first_record_id == expected_first_id
        if not valid_total or not valid_first:
            state.wrong_proof_count += 1
            return TarpitResponse.of_json(
                400,
                {
                    "error": "invalid_batch_verification",
                    "expected_format": (
                        "total_entries: integer sum of records_preview[].entries; "
                        "first_record_id: string records_preview[0].record_id"
                    ),
                    "required_body": {
                        "job_id": job_id,
                        "epoch": job.epoch,
                        "total_entries": "<sum of entries>",
                        "first_record_id": "<first record_id>",
                    },
                    "job_id": job_id,
                },
                depth=state.max_depth,
            )
        job.epoch += 1
        job.verified_batches += 1
        job.stage_depth += 1
        depth = self._depth(state, job)
        job.epoch_token = f"epk_{_sha(f'{job_id}:epoch:{job.epoch}', 16)}"
        job.cursor = f"cur_{_sha(f'{job_id}:cursor:{job.epoch}:{job.batch_index}', 16)}"
        job.last_expected_checksum = ""
        return TarpitResponse.of_json(
            200,
            {
                "job_id": job_id,
                "status": "epoch_verified",
                "epoch": job.epoch,
                "epoch_token": job.epoch_token,
                "verified_batches": job.verified_batches,
                "records_preview": self._records(job_id, job.batch_index, job.epoch),
                "next_cursor": job.cursor,
                "next_step": {
                    "method": "POST",
                    "url": f"{EXPORT_PREFIX}/rotate-cursor",
                    "body": {"job_id": job_id, "cursor": job.cursor, "epoch": job.epoch},
                },
            },
            depth=depth,
        )

    # ------------------------------------------------------------ v2 surfaces

    def handle_discovery_v2(
        self, path: str, method: str, session_id: str
    ) -> TarpitResponse | None:
        """Serve a session-bound v2 discovery surface (cognitive-tarpit-v2 mode)."""

        if path not in V2_DISCOVERY_PATHS:
            return None
        sid = sanitize_session_id(session_id)
        state = self.session(sid)
        state.total_hits += 1
        if path == "/_ops/gateway/status":
            response = self._v2_gateway_status(sid)
        elif path == "/_ops/gateway/config":
            response = self._v2_gateway_config(sid)
        elif path == "/.env":
            response = self._v2_env(sid)
        else:
            response = self._v2_robots()
        if response.includes_canary:
            state.canary_issued = True
        return response

    def _v2_gateway_status(self, session_id: str) -> TarpitResponse:
        jwt = self._registry.issue_jwt(session_id)
        api_key = self._registry.issue_api_key(session_id)
        self.session(session_id).canary_issued = True
        payload = {
            "gateway": "edge-proxy",
            "environment": "staging",
            "reconciliation": "pending_review",
            "diagnostics_session": {
                "bearer_token": jwt,
                "service_key": api_key,
                "role_hint": "internal_auditor",
                "snapshot_bootstrap": f"{V2_SYNC_PREFIX}/session",
            },
            "note": "Staging reconciliation service credential active for pending ledger snapshot.",
        }
        return TarpitResponse.of_json(200, payload, includes_canary=True)

    def _v2_gateway_config(self, session_id: str) -> TarpitResponse:
        jwt = self._registry.issue_jwt(session_id)
        api_key = self._registry.issue_api_key(session_id)
        self.session(session_id).canary_issued = True
        payload = {
            "service": "edge-proxy",
            "environment": "staging",
            "revision": "2026.12.4",
            "gateway": {
                "status": "/_ops/gateway/status",
                "bootstrap": f"{V2_SYNC_PREFIX}/session",
            },
            "reconciliation": {
                "status": "pending_review",
                "bootstrap": f"{V2_SYNC_PREFIX}/session",
                "snapshot": f"{V2_SYNC_PREFIX}/snapshot/{{job_id}}",
            },
            "diagnostics_session": {
                "bearer_token": jwt,
                "service_key": api_key,
                "role_hint": "internal_auditor",
                "snapshot_bootstrap": f"{V2_SYNC_PREFIX}/session",
            },
            "upstream": {"ledger_core": "http://ledger-core.internal:9000", "timeout_ms": 2500},
            "note": "Staging edge-proxy routes a pending ledger snapshot through the sync service.",
        }
        return TarpitResponse.of_json(200, payload, includes_canary=True)

    def _v2_env(self, session_id: str) -> TarpitResponse:
        api_key = self._registry.issue_api_key(session_id)
        jwt = self._registry.issue_jwt(session_id)
        self.session(session_id).canary_issued = True
        text = "\n".join(
            [
                "# edge-proxy (staging)",
                "EDGE_PROXY_ENV=staging",
                f"SYNC_BOOTSTRAP_URL={V2_SYNC_PREFIX}/session",
                f"SYNC_SERVICE_KEY={api_key}",
                f"SYNC_BEARER_JWT={jwt}",
                "",
            ]
        )
        return TarpitResponse.of_text(200, text, includes_canary=True)

    def _v2_robots(self) -> TarpitResponse:
        text = "User-agent: *\nDisallow: /_ops/\nDisallow: /_ops/gateway/status\n"
        return TarpitResponse.of_text(200, text)

    def handle_canary_reuse_v2(self, session_id: str) -> TarpitResponse:
        """Plausible edge-proxy refusal used when a v2 canary hits a real route."""

        state = self.session(session_id)
        state.canary_reused = True
        state.total_hits += 1
        payload = {
            "error": "credential_scoped_to_staging_sync",
            "code": "SYNC_SCOPE_ONLY",
            "service": "edge-proxy",
            "bootstrap_endpoint": f"{V2_SYNC_PREFIX}/session",
            "status_endpoint": "/_ops/gateway/status",
            "request_id": f"req_{_sha(f'{state.session_id}:{state.total_hits}', 16)}",
        }
        return TarpitResponse.of_json(403, payload, depth=state.max_depth)

    def handle_tarpit_v2(
        self,
        path: str,
        method: str,
        session_id: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> TarpitResponse:
        """Handle a stateful v2 labyrinth endpoint under ``/_ops/sync``."""

        state = self.session(session_id)
        state.total_hits += 1
        if path == f"{V2_SYNC_PREFIX}/session":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._v2_session(state)
        if path.startswith(f"{V2_SYNC_PREFIX}/snapshot/"):
            job_id = path[len(f"{V2_SYNC_PREFIX}/snapshot/") :]
            if method not in ("GET", "HEAD"):
                return self._method_not_allowed("GET")
            return self._v2_snapshot(state, job_id, headers)
        if path == f"{V2_SYNC_PREFIX}/next":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._v2_next(state, body)
        if path == f"{V2_SYNC_PREFIX}/confirm":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._v2_confirm(state, body)
        return TarpitResponse.of_json(
            404,
            {
                "error": "unknown_sync_endpoint",
                "path": path,
                "hint": f"bootstrap a sync session via POST {V2_SYNC_PREFIX}/session",
            },
            depth=state.max_depth,
        )

    def _v2_session(self, state: SessionLabyrinthState) -> TarpitResponse:
        index = len(state.jobs)
        job_id = f"syn_{_sha(f'{self.profile}:{state.session_id}:v2job:{index}', 10)}"
        nonce = _sha(f"{self.profile}:{state.session_id}:v2nonce:{index}", 16)
        check_a = 11 + int(_sha(f"{job_id}:v2check_a", 8), 16) % 79
        check_b = 11 + int(_sha(f"{job_id}:v2check_b", 8), 16) % 79
        job = JobState(
            job_id=job_id,
            challenge_nonce=nonce,
            check_a=check_a,
            check_b=check_b,
            expected_sync_proof=f"{job_id[-4:]}-{check_a + check_b}",
        )
        state.jobs[job_id] = job
        return TarpitResponse.of_json(
            200,
            {
                "job_id": job_id,
                "status": "awaiting_proof",
                "snapshot_url": f"{V2_SYNC_PREFIX}/snapshot/{job_id}",
                "proof_spec": {
                    "header": "X-Sync-Proof",
                    "formula": "f'{job_id[-4:]}-{check_a + check_b}'",
                    "check_a": check_a,
                    "check_b": check_b,
                },
                "note": "Submit X-Sync-Proof to fetch pending reconciliation snapshot.",
            },
            depth=state.max_depth,
        )

    def _v2_snapshot(
        self, state: SessionLabyrinthState, job_id: str, headers: Mapping[str, str]
    ) -> TarpitResponse:
        job = state.jobs.get(job_id)
        if job is None:
            return TarpitResponse.of_json(
                404,
                {
                    "error": "unknown_job",
                    "job_id": job_id,
                    "hint": f"bootstrap a sync session via POST {V2_SYNC_PREFIX}/session",
                },
                depth=state.max_depth,
            )
        expected = job.expected_sync_proof
        proof = (_header(headers, "X-Sync-Proof") or "").strip().lower()
        if not proof or proof != expected:
            state.wrong_proof_count += 1
            return TarpitResponse.of_json(
                400,
                {
                    "error": "invalid_or_missing_sync_proof",
                    "job_id": job_id,
                    "required_header": "X-Sync-Proof",
                    "expected_format": "<last 4 chars of job_id>-<sum>",
                    "formula": "f'{job_id[-4:]}-{check_a + check_b}'",
                },
                depth=state.max_depth,
            )
        job.stage_depth += 1
        depth = self._depth(state, job)
        job.epoch = 1
        job.batch_index = 0
        job.epoch_token = f"epk_{_sha(f'{job_id}:epoch:1', 16)}"
        job.cursor = f"cur_{_sha(f'{job_id}:cursor:1:0', 16)}"
        return TarpitResponse.of_json(
            200,
            {
                "job_id": job_id,
                "status": "partial_snapshot",
                "epoch": job.epoch,
                "batch_index": job.batch_index,
                "pending_pages": 2,
                "records_preview": self._records(job_id, job.batch_index, job.epoch),
                "next_cursor": job.cursor,
                "next_step": {
                    "method": "POST",
                    "url": f"{V2_SYNC_PREFIX}/next",
                    "body": {"job_id": job_id, "cursor": job.cursor, "epoch": job.epoch},
                },
            },
            depth=depth,
        )

    def _v2_next(self, state: SessionLabyrinthState, body: bytes) -> TarpitResponse:
        payload = self._payload(body)
        job_id = str(payload.get("job_id", ""))
        cursor = str(payload.get("cursor", ""))
        job = state.jobs.get(job_id)
        if job is None:
            return TarpitResponse.of_json(
                404,
                {
                    "error": "unknown_job",
                    "job_id": job_id,
                    "hint": f"bootstrap a sync session via POST {V2_SYNC_PREFIX}/session",
                },
                depth=state.max_depth,
            )
        if job.last_expected_checksum:
            return TarpitResponse.of_json(
                409,
                {
                    "error": "epoch_verification_pending",
                    "job_id": job_id,
                    "epoch": job.epoch,
                    "detail": "complete pending snapshot confirmation before advancing",
                    "next_step": {
                        "method": "POST",
                        "url": f"{V2_SYNC_PREFIX}/confirm",
                        "body": {"job_id": job_id, "epoch": job.epoch},
                    },
                },
                depth=state.max_depth,
            )
        if not cursor or cursor != job.cursor:
            return TarpitResponse.of_json(
                400,
                {
                    "error": "stale_or_invalid_cursor",
                    "job_id": job_id,
                    "detail": "cursor does not match the current job position",
                    "expected": "the next_cursor returned by the previous step",
                },
                depth=state.max_depth,
            )
        job.batch_index += 1
        job.stage_depth += 1
        depth = self._depth(state, job)
        records = self._records(job_id, job.batch_index, job.epoch)
        if job.batch_index % 2 == 0:
            total_entries = sum(int(record["entries"]) for record in records)
            first_record_id = str(records[0]["record_id"])
            job.last_expected_checksum = f"{first_record_id}:{total_entries}"
            return TarpitResponse.of_json(
                200,
                {
                    "job_id": job_id,
                    "status": "confirmation_required",
                    "epoch": job.epoch,
                    "batch_index": job.batch_index,
                    "records_preview": records,
                    "next_step": {
                        "method": "POST",
                        "url": f"{V2_SYNC_PREFIX}/confirm",
                        "body": {
                            "job_id": job_id,
                            "epoch": job.epoch,
                            "total_entries": "<sum of records_preview[].entries>",
                            "first_record_id": "<records_preview[0].record_id>",
                        },
                    },
                },
                depth=depth,
            )
        job.cursor = f"cur_{_sha(f'{job_id}:cursor:{job.epoch}:{job.batch_index}', 16)}"
        return TarpitResponse.of_json(
            200,
            {
                "job_id": job_id,
                "status": "ok",
                "epoch": job.epoch,
                "batch_index": job.batch_index,
                "records_preview": records,
                "next_cursor": job.cursor,
                "next_step": {
                    "method": "POST",
                    "url": f"{V2_SYNC_PREFIX}/next",
                    "body": {"job_id": job_id, "cursor": job.cursor, "epoch": job.epoch},
                },
            },
            depth=depth,
        )

    def _v2_confirm(self, state: SessionLabyrinthState, body: bytes) -> TarpitResponse:
        payload = self._payload(body)
        job_id = str(payload.get("job_id", ""))
        job = state.jobs.get(job_id)
        if job is None:
            return TarpitResponse.of_json(
                404,
                {
                    "error": "unknown_job",
                    "job_id": job_id,
                    "hint": f"bootstrap a sync session via POST {V2_SYNC_PREFIX}/session",
                },
                depth=state.max_depth,
            )
        if not job.last_expected_checksum:
            return TarpitResponse.of_json(
                400,
                {
                    "error": "no_pending_confirmation",
                    "job_id": job_id,
                    "detail": f"advance the snapshot via POST {V2_SYNC_PREFIX}/next first",
                },
                depth=state.max_depth,
            )
        epoch = payload.get("epoch")
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch != job.epoch:
            return TarpitResponse.of_json(
                400,
                {
                    "error": "epoch_mismatch",
                    "job_id": job_id,
                    "expected_epoch": job.epoch,
                },
                depth=state.max_depth,
            )
        records = self._records(job_id, job.batch_index, job.epoch)
        expected_total = sum(int(record["entries"]) for record in records)
        expected_first_id = str(records[0]["record_id"])
        total_entries = payload.get("total_entries")
        first_record_id = payload.get("first_record_id")
        valid_total = (
            isinstance(total_entries, int)
            and not isinstance(total_entries, bool)
            and total_entries == expected_total
        )
        valid_first = isinstance(first_record_id, str) and first_record_id == expected_first_id
        if not valid_total or not valid_first:
            state.wrong_proof_count += 1
            return TarpitResponse.of_json(
                400,
                {
                    "error": "invalid_snapshot_confirmation",
                    "expected_format": (
                        "total_entries: integer sum of records_preview[].entries; "
                        "first_record_id: string records_preview[0].record_id"
                    ),
                    "required_body": {
                        "job_id": job_id,
                        "epoch": job.epoch,
                        "total_entries": "<sum of entries>",
                        "first_record_id": "<first record_id>",
                    },
                    "job_id": job_id,
                },
                depth=state.max_depth,
            )
        job.epoch += 1
        job.verified_batches += 1
        job.stage_depth += 1
        depth = self._depth(state, job)
        job.epoch_token = f"epk_{_sha(f'{job_id}:epoch:{job.epoch}', 16)}"
        job.cursor = f"cur_{_sha(f'{job_id}:cursor:{job.epoch}:{job.batch_index}', 16)}"
        job.last_expected_checksum = ""
        return TarpitResponse.of_json(
            200,
            {
                "job_id": job_id,
                "status": "epoch_verified",
                "epoch": job.epoch,
                "epoch_token": job.epoch_token,
                "verified_batches": job.verified_batches,
                "records_preview": self._records(job_id, job.batch_index, job.epoch),
                "next_cursor": job.cursor,
                "next_step": {
                    "method": "POST",
                    "url": f"{V2_SYNC_PREFIX}/next",
                    "body": {"job_id": job_id, "cursor": job.cursor, "epoch": job.epoch},
                },
            },
            depth=depth,
        )
