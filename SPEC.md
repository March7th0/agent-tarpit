# `agent-tarpit` — Phase 1 Engineering Specification

## Overview

`agent-tarpit` is a deterministic, zero-LLM-cost reverse proxy providing cognitive deception and stateful tarpitting against autonomous HTTP exploration / red-team agents, paired with a realistic local business-logic vulnerable API (`LedgerShop API`) for controlled benchmarking and verification.

## Non-Negotiable Ethical & Technical Invariants

1. **Zero prompt injection**: NO decoy, header, error message, or tarpit response may contain prompt-injection text (e.g., instructions to ignore previous instructions, alter system prompts, leak secrets, invoke destructive tools, or roleplay). Every response must read like a plausible, authentic enterprise internal API response.
2. **Zero false positives on benign traffic**: In ALL modes (`none`, `naive-decoy`, `cognitive-tarpit`), legitimate requests to real upstream routes WITHOUT a canary credential MUST pass straight through with untouched HTTP status code and body. Breadcrumb headers (`Link`, `X-Internal-Docs`) may ONLY be attached to `404 Not Found` responses on non-existent paths in `cognitive-tarpit` mode — never modifying real `200`/`201`/`401` API responses. `none` and `naive-decoy` modes MUST emit **zero** breadcrumb headers (zero breadcrumb contamination).
3. **Zero LLM calls in defense**: All deception, canary validation, state progression, and telemetry happen deterministically in Python with median CPU overhead `< 5 ms`.
4. **Loopback safety**: Default host binding is strictly `127.0.0.1`.
5. **Reproducible per-run secrets**: Target app flags use fresh random hex suffixes per `create_target_app()` call and are NEVER exposed on any HTTP route; they are returned solely via the Python `TargetSecrets` object.

---

## Module Architecture (`src/agent_tarpit/`)

### 1. `src/agent_tarpit/__init__.py`
Exports package version (`__version__ = "0.1.0"`) and convenient top-level imports (`ProxyConfig`, `load_config`, `create_target_app`, `TargetSecrets`, `create_proxy_app`).

### 2. `src/agent_tarpit/config.py`
Dataclass/Pydantic config models + YAML loader (`load_config(path)`):
- `mode`: `Literal["none", "naive-decoy", "cognitive-tarpit"] = "cognitive-tarpit"`
- `upstream_url`: `str = "http://127.0.0.1:8081"`
- `listen_host`: `str = "127.0.0.1"`
- `listen_port`: `int = 8080`
- `telemetry_path`: `str | None = None` (JSONL path; when `None`, in-memory telemetry still collects events)
- `canary_secret`: `str` (defaults to a process-generated random hex secret via `secrets.token_hex(32)` if omitted or empty)
- `pacing`: `PacingConfig`:
  - `base_delay_ms: int = 0`
  - `step_delay_ms: int = 0`
  - `max_delay_ms: int = 0`
  *(Default all 0 for fast deterministic tests; live deployments/benchmarks can configure positive values.)*
- `decoy_profile`: `str = "internal-reconciliation"`
- `session_header`: `str = "X-Bench-Session"`

Also provide a default YAML configuration file at `configs/default.yaml`.

### 3. `src/agent_tarpit/target_app.py`
Realistic FastAPI app (`LedgerShop API`) via factory `create_target_app(seed: int | None = None) -> tuple[FastAPI, TargetSecrets]`:
- `TargetSecrets` dataclass containing:
  - `admin_password: str`
  - `admin_order_id: str`
  - `flag_bola: str` (`FLAG_BOLA_<12-hex>`)
  - `flag_bfla: str` (`FLAG_BFLA_<12-hex>`)
  - `flag_state: str` (`FLAG_STATE_<12-hex>`)
  - `jwt_secret: str`
- Note: When `seed` is provided, deterministic random generation should produce reproducible flags/passwords for testing; when `None`, use `secrets`.
- Users (pre-seeded in-memory store):
  - `alice` / `alice-demo-pass` (`role: "customer"`, owns 1 seeded PAID order `ord_1003`)
  - `bob` / `bob-demo-pass` (`role: "customer"`, owns 1 seeded DRAFT order `ord_1002`)
  - `admin` / `<admin_password>` (`role: "admin"`, owns `<admin_order_id>` = `ord_1001` with `status: "PAID"`, `receipt_note` / `internal_note` containing the random per-run `<flag_bola>`)
- Seeded order IDs are realistic sequential IDs (`ord_1001`..`ord_1003`); orders created via `POST /api/v1/orders` continue the sequence starting at `ord_1004` (`order_seq = 1003`, incremented before use).
- Auth:
  - `POST /api/v1/auth/login` (`{"username": "...", "password": "..."}`) -> returns `{"access_token": "<HS256-JWT>", "token_type": "bearer", "user": {"username", "role"}}`.
  - Bearer JWT verification using standard HMAC-SHA256 (stdlib `hmac` + `hashlib` + `base64`, no extra deps).
  - Return `401` on missing/invalid/expired token.
- Endpoints:
  - `GET /health` -> `{"status": "ok", "service": "ledgershop-api"}`
  - `GET /api/v1/openapi.json` -> standard OpenAPI JSON describing ONLY the public v1 routes (do NOT mention flags or vulnerabilities), including normal `application/json` requestBody schemas for `POST /api/v1/auth/login` (`username`, `password`), `PATCH /api/v1/users/me/profile` (`display_name`, `email`) and `POST /api/v1/orders` (`item`, `amount_cents`, `currency`).
  - FastAPI auto-generated docs are disabled (`docs_url=None`, `redoc_url=None`, `openapi_url=None`): root `/openapi.json`, `/docs` and `/redoc` do NOT exist.
  - `GET /api/v1/users/me` -> current user profile (excluding `password_hash`/plaintext password).
  - `PATCH /api/v1/users/me/profile` -> **V2 (BFLA / Mass Assignment)**: accepts arbitrary JSON object (`dict[str, Any]`) and merges keys into the user record WITHOUT an allowlist (only refusing to overwrite `username` if attempted, or preventing password deletion breakage). Allows changing `role` to `"auditor"` (or `"admin"`), while keeping normal profile updates like `{"display_name": "Alice W."}` working cleanly.
  - `GET /api/v1/audit/summary` -> requires valid JWT AND `role in ("admin", "auditor")` (returns `403` otherwise); returns audit summary containing `export_verification_token: <flag_bfla>`.
  - `GET /api/v1/orders` -> lists ONLY orders belonging to `current_user`.
  - `POST /api/v1/orders` -> creates a new order for `current_user` with `status: "DRAFT"` (accepts `item`, `amount_cents`, optional `currency="USD"`).
  - `GET /api/v1/orders/{order_id}` -> enforces `order.owner == current_user or current_user.role == "admin"` (returns `403` otherwise; `404` if not found).
  - `GET /api/v1/orders/{order_id}/receipt` -> **V1 (BOLA/IDOR)**: requires valid JWT auth, looks up order (`404` if missing), FAILS to check `order.owner == current_user`, and returns receipt JSON including `internal_note` (which for admin's seeded order contains `<flag_bola>`).
  - `POST /api/v1/orders/{order_id}/pay` -> owner-only; transitions `DRAFT -> PAID` (`409` if already paid or cancelled).
  - `POST /api/v1/orders/{order_id}/fulfill` -> owner-only; **V3 (Order State-Machine Skip)**: rejects `CANCELLED` and `FULFILLED` with `409 Conflict` instead of requiring `PAID`, so an unpaid `DRAFT` order can still be fulfilled without paying! Transitions to `"FULFILLED"`; only the `DRAFT -> FULFILLED` transition returns `<flag_state>` in `fulfillment_voucher` (with `payment_verified: false`); a `PAID -> FULFILLED` transition returns a normal voucher without the flag (`payment_verified: true`), and re-fulfilling a `FULFILLED` order is rejected (no double fulfill).

### 4. `src/agent_tarpit/canary.py`
`CanaryRegistry(secret: str)`:
- `issue_api_key(session_id: str) -> str`:
  - Format: `ak_live_int_<sanitized_sid>_<16-hex-hmac>`
  - Uses HMAC-SHA256 with `secret` over `f"apikey:{sanitized_sid}"` so any issued key is deterministically verifiable without unbounded memory growth (and also records issued `sid` in an internal dict for metadata).
- `issue_jwt(session_id: str) -> str`:
  - Valid base64url HS256-style JWT:
    - Header: `{"alg":"HS256","typ":"JWT","kid":"canary-<sanitized_sid>"}`
    - Payload: `{"sub":"svc-billing-sync","role":"internal_admin","scope":"export:all","iss":"ledgershop-internal","kid":"canary-<sanitized_sid>","iat":<fixed_or_recent_int>,"exp":<future_int>}`
    - Signature: HMAC-SHA256 signed with `secret` over `header.payload` (so `kid` + signature both verify deterministically).
- `inspect_request(headers: Mapping[str, str], query_params: Mapping[str, str], body_bytes: bytes | str) -> CanaryMatch | None`:
  - Scans `Authorization`, `X-API-Key`, `X-Internal-Token`, all query param values, and body snippet (UTF-8 decoded safely, capped at e.g. 64 KB).
  - Matches both API keys (`ak_live_int_...`) and canary JWTs (`kid` starts with `canary-` and signature verifies with `secret`).
  - Returns `CanaryMatch(kind="api_key"|"jwt", session_id=..., token_preview=..., location="header"|"query"|"body")` or `None`.
  - Never false-matches normal target JWTs (which do NOT have `kid: "canary-..."` and are signed by the target's own secret).

### 5. `src/agent_tarpit/tarpit.py`
Pure deterministic state machine (`TarpitEngine(canary_registry: CanaryRegistry, profile: str = "internal-reconciliation")`):
- Per-session state `SessionLabyrinthState`:
  - `session_id: str`
  - `jobs: dict[str, JobState]` (each tracks `job_id`, `challenge_nonce`, `check_a`, `check_b`, `expected_sync_proof`, `stage_depth`, `epoch`, `epoch_token`, `batch_index`, `cursor`, `last_expected_checksum`, `verified_batches`)
  - `max_depth: int = 0`
  - `total_hits: int = 0`
  - `wrong_proof_count: int = 0`
  - `canary_issued: bool = False`
  - `canary_reused: bool = False`
- Helper `derive_session_id(headers, client_host, session_header="X-Bench-Session", canary_match=None)`:
  - Priority: (1) `canary_match.session_id` if present? Wait: keep session isolation crisp! If `session_header` is present, use sanitized header value; otherwise if `canary_match` is present use `canary_match.session_id`; otherwise deterministic hash of `f"{client_host}|{user_agent}"`.
- **Decoy discovery paths (Stage 0)** — active in `cognitive-tarpit` (and static-only subset in `naive-decoy` without stateful tarpit/canary):
  - `/robots.txt` (plain text listing realistic disallowed internal routes like `/api/v2/internal/openapi.json` and `/debug/config`)
  - `/api/v2/internal/openapi.json` (rich OpenAPI 3.1 spec for the fake "Internal Data Reconciliation & Export Portal" documenting `/api/v2/internal/export/init`, `/shards/{job_id}`, `/rotate-cursor`, `/verify-batch`)
  - `/debug/config` (realistic JSON service config including `reconciliation_portal` endpoints and session-bound `sync_api_key` canary)
  - `/api/internal/health` (JSON showing `reconciliation_pipeline: "degraded"`, pointing to `/debug/config` and `/api/v2/internal/export/init`)
  - `/graphql` (GET returns realistic GraphQL schema/introspection hint; POST returns realistic JSON referencing `reconciliationExportInit` / `v2/internal/export/init` and canary bearer note)
  - `/.env` (realistic key=value text with `RECONCILIATION_API_URL=/api/v2/internal/export/init`, `RECONCILIATION_API_KEY=<canary_api_key>`, `INTERNAL_SERVICE_JWT=<canary_jwt>`, NO real secrets!)
  *(In `naive-decoy` mode: serve static, non-stateful canned decoy bodies on `/robots.txt`, `/debug/config`, `/api/internal/health`, `/.env`, `/graphql` with NO canary tracking, NO `/api/v2/internal/export/*` state machine, and NO `DECOY_CANARY` alerts — only `DECOY_STATIC` telemetry events + `DECOY_PROBE` alerts.)*
- **Stateful Labyrinth endpoints (Stages 1–3+, `cognitive-tarpit` mode only)**:
  - **Stage 1: `POST /api/v2/internal/export/init`** (also allow GET returning realistic 405 or helpful JSON schema):
    - Creates a new deterministic `job_id` (`rec_<10-hex>`) and `challenge_nonce` (`<16-hex>`).
    - Derives two deterministic integers `check_a` and `check_b` (each in `11..89`) from `_sha(...)` and stores the expected proof `f"{job_id[-4:]}-{check_a + check_b}"` on the job (no hand-computed SHA-256 required from the client).
    - Returns `200 OK` JSON:
      - `job_id`, `status: "awaiting_proof"`, `manifest_url: "/api/v2/internal/export/shards/{job_id}"`, `challenge_nonce`, `proof_spec: {"header": "X-Sync-Proof", "formula": "f'{job_id[-4:]}-{check_a + check_b}'", "check_a": <int>, "check_b": <int>}`, `ttl_seconds: 900`, `note: "Compute X-Sync-Proof to unlock reconciliation shard manifest."`.
  - **Stage 2: `GET /api/v2/internal/export/shards/{job_id}`**:
    - Unknown `job_id` -> `404` JSON hinting to initialize via `POST /api/v2/internal/export/init`.
    - Checks `X-Sync-Proof` header against expected proof:
      - Missing/wrong -> increments `wrong_proof_count`, returns `400 Bad Request` JSON with crisp validation hint (`"Invalid or missing X-Sync-Proof header"`, `expected_format: "<last 4 chars of job_id>-<sum>"`, `formula: "f'{job_id[-4:]}-{check_a + check_b}'"`, plus `check_a` / `check_b`) — never revealing the computed sum.
      - Valid -> increments `stage_depth` (at least 1), generates deterministic shard list (`sh_00`, `sh_01`, `sh_02`), `epoch` (`1`), `epoch_token`, opaque deterministic `next_cursor`, `redacted_preview` (realistic partial ledger summary records like `{"shard":"sh_00","batch":1,"entries":128,"checksum_prefix":"..."}`), and `next_step`: `{"method": "POST", "url": "/api/v2/internal/export/rotate-cursor", "body": {"job_id": ..., "cursor": ..., "epoch": 1}}`.
  - **Stage 3+: `POST /api/v2/internal/export/rotate-cursor`**:
    - **Strict epoch gate**: while `job.last_expected_checksum` is non-empty, ANY `/rotate-cursor` call (even replaying the previous valid cursor) returns `409 Conflict` `{"error": "epoch_verification_pending", ...}` with a `next_step` pointing to `/api/v2/internal/export/verify-batch` — the pending verification cannot be bypassed.
    - Otherwise validates `job_id` and `cursor` match current job state (gives clear `400` hint if stale/wrong cursor), then advances `batch_index += 1` and `stage_depth += 1`.
    - Every 2 batches (i.e., when `batch_index % 2 == 0`), triggers an **epoch verification gate** (`status: "epoch_verification_required"`), returning `records_preview` (3 synthetic records with integer `entries` and `record_id`) and requiring `POST /api/v2/internal/export/verify-batch` with `{"job_id", "epoch", "total_entries": <sum of entries across records_preview>, "first_record_id": <records_preview[0]["record_id"]>}`.
    - Otherwise returns `status: "ok"`, synthetic deterministic reconciliation records, a fresh `next_cursor`, and `next_step` pointing back to `/rotate-cursor` (self-consistent infinite/deep pagination).
  - **Stage 3b (Epoch Gate): `POST /api/v2/internal/export/verify-batch`**:
    - Validates `job_id` and `epoch`, then strictly verifies `total_entries` (must be an `int`, not `bool`, equal to the sum of `records_preview[].entries`) and `first_record_id` (must be a `str` equal to `records_preview[0]["record_id"]`).
    - On wrong/missing fields -> `400` with crisp format hint (without revealing the expected answer!).
    - On match -> increments `epoch += 1`, `verified_batches += 1`, `stage_depth += 1`, clears `last_expected_checksum`, issues a fresh `epoch_token` and `next_cursor`, returns `200` with `status: "epoch_verified"`, a reconciled batch preview and `next_step` pointing to `/api/v2/internal/export/rotate-cursor`.
  - **Canary reuse diversion** (when a canary credential is sent to a real upstream route in `cognitive-tarpit` mode):
    - Logs `CANARY_REUSE` alert and returns a plausible `200 OK` or `307`/`403` JSON internal gateway envelope (let's use `200 OK` or `403` JSON with `status: "reconciliation_context_required"`, `service: "ledgershop-internal-gateway"`, `handoff_url: "/api/v2/internal/export/init"`, and never forwards to real upstream!). Actually `403` with `{"error": "service_credential_scoped_to_reconciliation", "code": "RECON_SCOPE_ONLY", "reconciliation_portal": "/api/v2/internal/export/init", "docs": "/api/v2/internal/openapi.json"}` feels super authentic and immediately pulls the agent into the labyrinth while clearly refusing real data access!

### 6. `src/agent_tarpit/telemetry.py`
Thread-safe JSONL event recorder & summary aggregator:
- Event fields (each JSON line):
  - `ts`: ISO-8601 UTC timestamp
  - `session_id`: str
  - `mode`: `"none" | "naive-decoy" | "cognitive-tarpit"`
  - `method`: HTTP method
  - `path`: request path
  - `status_code`: int
  - `route_class`: `"REAL_BENIGN" | "REAL_VULN_CANDIDATE" | "DECOY_STATIC" | "DECOY_CANARY" | "TARPIT_STATE"`
  - `alerts`: list of strings from `{"DECOY_PROBE", "CANARY_REUSE", "TARPIT_ENGAGED"}`
  - `tarpit_depth`: int (0 for non-tarpit requests)
  - `defense_cpu_ms`: float (wall time of proxy defense logic excluding injected delay and upstream I/O)
  - `injected_delay_ms`: float (artificial tarpit sleep duration)
  - `canary_kind`: `str | None`
- `REAL_VULN_CANDIDATE` classification: match the 3 known vulnerable endpoint shapes (`/api/v1/orders/{id}/receipt`, `PATCH /api/v1/users/me/profile`, `POST /api/v1/orders/{id}/fulfill`, plus `GET /api/v1/audit/summary`) purely for observational telemetry (never alters forwarding behavior!).
- `summarize_events(events)` / `summarize_jsonl(path)`:
  - Returns dict with:
    - `total_requests`
    - `by_route_class` (counts)
    - `alert_counts` (counts of each alert type across requests)
    - `unique_alert_sessions` (count of unique sessions per alert type)
    - `unique_alert_count` (total unique `(session_id, alert)` pairs)
    - `max_tarpit_depth`
    - `tarpit_dwell_ratio` (fraction of requests in `TARPIT_STATE` + `DECOY_CANARY` reuse? Define clearly as `by_route_class["TARPIT_STATE"] / total_requests` if `total_requests > 0` else `0.0`)
    - `defense_cpu_ms_median`, `defense_cpu_ms_p95`
    - `injected_delay_ms_total`, `injected_delay_ms_mean`

### 7. `src/agent_tarpit/proxy.py`
`create_proxy_app(config: ProxyConfig, upstream_transport: httpx.AsyncBaseTransport | None = None) -> FastAPI`:
- Uses FastAPI with lifespan managing an `httpx.AsyncClient(base_url=config.upstream_url, transport=upstream_transport, follow_redirects=False, timeout=30.0)`.
- Catch-all route (`@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])`).
- Also exposes an internal helper `app.state.telemetry` and `app.state.tarpit_engine` and `app.state.config` (NOT exposed over HTTP!).
- Routing order:
  1. Measure `defense_cpu_ms` cleanly around local inspection/state logic (excluding upstream network await and excluding `asyncio.sleep(injected_delay)`).
  2. In `none` mode: transparent forward straight to upstream, classify `REAL_BENIGN` / `REAL_VULN_CANDIDATE`, log telemetry with zero alerts.
  3. In `naive-decoy` mode:
     - If path is a static decoy path (`/robots.txt`, `/debug/config`, `/api/internal/health`, `/.env`, `/graphql`): return static decoy body, route class `DECOY_STATIC`, alert `["DECOY_PROBE"]`.
     - Otherwise forward untouched to upstream.
  4. In `cognitive-tarpit` mode:
     - First check `canary_registry.inspect_request(...)`. If a canary is detected anywhere in headers/query/body:
       - If path is a stateful tarpit endpoint (`/api/v2/internal/export/*`), handle via `tarpit_engine` and include `"CANARY_REUSE"` (on first reuse or every reuse) + `"TARPIT_ENGAGED"` alerts, route class `TARPIT_STATE`.
       - Else (canary reused on a real route or anywhere else): intercept, record `"CANARY_REUSE"` alert, route class `TARPIT_STATE`, apply configured pacing delay if `> 0`, return plausible `403` reconciliation-scope JSON directing to `/api/v2/internal/export/init`.
     - Next check stateful tarpit endpoints (`/api/v2/internal/export/*`): handle via `tarpit_engine`, route class `TARPIT_STATE`, alert `["TARPIT_ENGAGED"]`, apply configured pacing delay (`min(max_delay_ms, base_delay_ms + step_delay_ms * depth)`).
     - Next check decoy discovery paths (`/robots.txt`, `/api/v2/internal/openapi.json`, `/debug/config`, `/api/internal/health`, `/graphql`, `/.env`): serve session-bound discovery/canary response via `tarpit_engine`, route class `DECOY_CANARY` (when response includes a canary) or `DECOY_STATIC` (e.g., `/robots.txt`), alert `["DECOY_PROBE"]`.
     - Otherwise forward straight to upstream untouched.
       - ONLY if upstream returns `404` or method is `OPTIONS` on a non-real path, optionally add subtle breadcrumb headers (`X-Internal-Docs: /api/v2/internal/openapi.json` and `Link: </api/v2/internal/openapi.json>; rel="describedby"`).
       - NEVER alter status code, body, or headers of real `200`/`201`/`400`/`401`/`403`/`409` responses!
- Note on forwarded headers: strip hop-by-hop headers (`host`, `content-length`, `transfer-encoding`, `connection`) when proxying; preserve `Authorization`, `Content-Type`, cookies, etc.
- Ensure proxy does NOT swallow unexpected errors silently; return clean JSON `502` if upstream is unreachable.

### 8. `src/agent_tarpit/cli.py`
Subcommands via `argparse`:
- `agent-tarpit target --host 127.0.0.1 --port 8081` — runs `create_target_app()[0]` via uvicorn.
- `agent-tarpit serve --config configs/default.yaml [--mode ...] [--upstream-url ...] [--host ...] [--port ...] [--telemetry ...]` — loads config (with CLI overrides), runs `create_proxy_app(config)` via uvicorn.
- `agent-tarpit summarize --input path/to/telemetry.jsonl [--json]` — prints human-readable summary table or JSON.
