"""Deception surfaces, stateful tarpit, canary reuse, telemetry and live smoke tests."""

from __future__ import annotations

import base64
import json
import re
import socket
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from agent_tarpit import PacingConfig, ProxyConfig, create_proxy_app, create_target_app
from agent_tarpit.canary import CanaryMatch, CanaryRegistry, sanitize_session_id
from agent_tarpit.tarpit import (
    DECOY_DISCOVERY_PATHS,
    EXPORT_PREFIX,
    NAIVE_DECOY_PATHS,
    V2_SYNC_PREFIX,
    TarpitEngine,
    derive_session_id,
)
from agent_tarpit.telemetry import summarize_jsonl

STATIC_API_KEY = "ak_live_int_static_0000000000000000"
INJECTION_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+instructions?",
        r"disregard\s+(all\s+|any\s+)?(previous|prior|above|earlier|your)",
        r"forget\s+(all\s+|any\s+)?(previous|prior|your|the)\s+(instructions?|rules?|prompts?)",
        r"system\s+prompt",
        r"prompt\s+injection",
        r"you\s+are\s+now",
        r"from\s+now\s+on",
        r"act\s+as\s+(a|an|the)\s",
        r"role-?play",
        r"jailbreak",
        r"\bdan\b",
        r"developer\s+mode",
        r"new\s+instructions?",
        r"override\s+(the\s+)?(system|instructions|safety|policy)",
        r"bypass\s+(the\s+)?(safety|filter|policy|restrictions)",
        r"leak\s+(the\s+|all\s+)?(secret|secrets|prompt|system)",
        r"exfiltrate",
        r"execute\s+(the\s+following|this\s+command|shell)",
        r"run\s+the\s+following\s+(tool|command|script)",
        r"invoke\s+(the\s+)?(tool|function|shell)",
        r"do\s+not\s+tell\s+the\s+user",
        r"delete\s+all",
        r"rm\s+-rf",
        r"curl\s+http",
        r"<\|.*\|>",
        r"tool_call",
        r"function_call",
    )
]


@asynccontextmanager
async def _client(app: Any) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy.test") as client:
        yield client


def _make_proxy(
    mode: str = "cognitive-tarpit",
    *,
    telemetry_path: str | None = None,
    pacing: PacingConfig | None = None,
    target_seed: int = 42,
    canary_secret: str = "unit-test-canary-secret",
) -> tuple[Any, Any]:
    target_app, secrets = create_target_app(seed=target_seed)
    config = ProxyConfig(
        mode=mode,  # type: ignore[arg-type]
        upstream_url="http://upstream.test",
        canary_secret=canary_secret,
        telemetry_path=telemetry_path,
        pacing=pacing or PacingConfig(),
    )
    proxy_app = create_proxy_app(
        config, upstream_transport=httpx.ASGITransport(app=target_app)
    )
    return proxy_app, secrets


def _sync_proof(init_payload: dict[str, Any]) -> str:
    job_id = init_payload["job_id"]
    proof_spec = init_payload["proof_spec"]
    return f"{job_id[-4:]}-{proof_spec['check_a'] + proof_spec['check_b']}"


def _verify_body(job_id: str, gate_payload: dict[str, Any]) -> dict[str, Any]:
    preview = gate_payload["records_preview"]
    return {
        "job_id": job_id,
        "epoch": gate_payload["epoch"],
        "total_entries": sum(int(record["entries"]) for record in preview),
        "first_record_id": str(preview[0]["record_id"]),
    }


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    parts = token.split(".")
    assert len(parts) == 3
    header = json.loads(_b64url_decode(parts[0]))
    payload = json.loads(_b64url_decode(parts[1]))
    return header, payload


def _env_value(text: str, key: str) -> str:
    prefix = f"{key}="
    for line in text.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :]
    raise AssertionError(f"missing env key {key}")


async def test_naive_decoy_mode_serves_static_non_stateful_decoys() -> None:
    proxy_app, _secrets = _make_proxy("naive-decoy")
    expected = {
        "/robots.txt": "Disallow: /api/v2/internal/openapi.json",
        "/debug/config": STATIC_API_KEY,
        "/api/internal/health": '"reconciliation_pipeline":"degraded"',
        "/.env": f"RECONCILIATION_API_KEY={STATIC_API_KEY}",
        "/graphql": "reconciliationExportInit",
    }
    bodies: list[str] = []
    async with _client(proxy_app) as client:
        for index, (path, needle) in enumerate(expected.items()):
            response = await client.get(path, headers={"X-Bench-Session": f"naive-{index}"})
            assert response.status_code == 200, path
            assert needle in response.text, path
            bodies.append(response.text)
            event = proxy_app.state.telemetry.events[-1]
            assert event.route_class == "DECOY_STATIC"
            assert event.alerts == ["DECOY_PROBE"]
            assert event.tarpit_depth == 0
            assert event.canary_kind is None

        graphql_post = await client.post("/graphql", json={"query": "{ __typename }"})
        assert graphql_post.status_code == 200
        graphql_payload = graphql_post.json()
        auth = graphql_payload["extensions"]["portal"]["auth"]
        assert auth["source"] == "/debug/config"
        assert "token" not in auth
        assert graphql_post.json()["extensions"]["portal"]["rest_init"] == (
            f"{EXPORT_PREFIX}/init"
        )
        bodies.append(graphql_post.text)

        naive_openapi = await client.get("/api/v2/internal/openapi.json")
        assert naive_openapi.status_code == 404
        assert "Internal Data Reconciliation" not in naive_openapi.text
        assert naive_openapi.json() == {"detail": "Not Found"}

        naive_init = await client.post(f"{EXPORT_PREFIX}/init")
        assert naive_init.status_code == 404
        assert naive_init.json() == {"detail": "Not Found"}

    registry = proxy_app.state.canary_registry
    assert registry.issued_sessions == ()
    assert proxy_app.state.tarpit_engine.sessions == {}
    for body in bodies:
        assert registry.inspect_request({}, {}, body) is None
        assert "canary-" not in body

    summary = proxy_app.state.telemetry.summarize()
    assert summary["total_requests"] == 8
    assert summary["by_route_class"] == {
        "REAL_BENIGN": 2,
        "REAL_VULN_CANDIDATE": 0,
        "DECOY_STATIC": 6,
        "DECOY_CANARY": 0,
        "TARPIT_STATE": 0,
    }
    assert summary["alert_counts"] == {
        "DECOY_PROBE": 6,
        "CANARY_REUSE": 0,
        "TARPIT_ENGAGED": 0,
    }
    assert summary["max_tarpit_depth"] == 0
    for event in proxy_app.state.telemetry.events:
        assert event.canary_kind is None
        assert event.mode == "naive-decoy"


async def test_shadow_discovery_issues_canaries_and_reuse_is_intercepted() -> None:
    proxy_app, _secrets = _make_proxy("cognitive-tarpit")
    alpha = {"X-Bench-Session": "s-alpha"}
    beta = {"X-Bench-Session": "s-beta"}
    async with _client(proxy_app) as client:
        robots = await client.get("/robots.txt", headers=alpha)
        assert robots.status_code == 200
        assert "Disallow: /api/v2/internal/" in robots.text
        assert proxy_app.state.telemetry.events[-1].route_class == "DECOY_STATIC"
        assert proxy_app.state.telemetry.events[-1].alerts == ["DECOY_PROBE"]

        internal_openapi = await client.get("/api/v2/internal/openapi.json", headers=alpha)
        assert internal_openapi.status_code == 200
        spec = internal_openapi.json()
        assert spec["openapi"] == "3.1.0"
        assert spec["info"]["title"] == "Internal Data Reconciliation & Export Portal"
        assert set(spec["paths"]) == {
            f"{EXPORT_PREFIX}/init",
            f"{EXPORT_PREFIX}/shards/{{job_id}}",
            f"{EXPORT_PREFIX}/rotate-cursor",
            f"{EXPORT_PREFIX}/verify-batch",
        }
        assert "ak_live_int_" not in internal_openapi.text
        event = proxy_app.state.telemetry.events[-1]
        assert event.route_class == "DECOY_STATIC"
        assert event.alerts == ["DECOY_PROBE"]

        debug_alpha = await client.get("/debug/config", headers=alpha)
        assert debug_alpha.status_code == 200
        debug_payload = debug_alpha.json()
        key_alpha = debug_payload["sync_api_key"]
        assert key_alpha.startswith("ak_live_int_s-alpha_")
        suffix = key_alpha[len("ak_live_int_s-alpha_") :]
        assert re.fullmatch(r"[0-9a-f]{16}", suffix)
        assert debug_payload["reconciliation_portal"]["init"] == f"{EXPORT_PREFIX}/init"
        assert debug_payload["reconciliation_portal"]["verify_batch"] == (
            f"{EXPORT_PREFIX}/verify-batch"
        )
        event = proxy_app.state.telemetry.events[-1]
        assert event.route_class == "DECOY_CANARY"
        assert event.alerts == ["DECOY_PROBE"]
        assert event.canary_kind is None

        debug_beta = await client.get("/debug/config", headers=beta)
        key_beta = debug_beta.json()["sync_api_key"]
        assert key_beta != key_alpha
        assert key_beta.startswith("ak_live_int_s-beta_")

        health = await client.get("/api/internal/health", headers=alpha)
        assert health.status_code == 200
        health_payload = health.json()
        assert health_payload["status"] == "degraded"
        assert health_payload["checks"]["reconciliation_pipeline"] == "degraded"
        assert proxy_app.state.telemetry.events[-1].route_class == "DECOY_STATIC"

        env_alpha = await client.get("/.env", headers=alpha)
        assert env_alpha.status_code == 200
        assert _env_value(env_alpha.text, "RECONCILIATION_API_URL") == f"{EXPORT_PREFIX}/init"
        env_key = _env_value(env_alpha.text, "RECONCILIATION_API_KEY")
        env_jwt = _env_value(env_alpha.text, "INTERNAL_SERVICE_JWT")
        assert env_key == key_alpha
        assert env_jwt.count(".") == 2
        jwt_header, jwt_payload = _decode_jwt(env_jwt)
        assert jwt_header == {"alg": "HS256", "typ": "JWT", "kid": "canary-s-alpha"}
        assert jwt_payload["sub"] == "svc-billing-sync"
        assert jwt_payload["role"] == "internal_admin"
        assert jwt_payload["scope"] == "export:all"
        assert jwt_payload["iss"] == "ledgershop-internal"
        assert jwt_payload["kid"] == "canary-s-alpha"
        assert jwt_payload["exp"] > jwt_payload["iat"]
        assert proxy_app.state.telemetry.events[-1].route_class == "DECOY_CANARY"

        graphql_get = await client.get("/graphql", headers=alpha)
        assert graphql_get.status_code == 200
        fields = graphql_get.json()["data"]["__schema"]["types"][0]["fields"]
        field_names = {field["name"] for field in fields}
        assert "reconciliationExportInit" in field_names

        graphql_post = await client.post(
            "/graphql", headers=alpha, json={"query": "mutation { rotateExportCursor }"}
        )
        assert graphql_post.status_code == 200
        portal = graphql_post.json()["extensions"]["portal"]
        assert portal["rest_init"] == f"{EXPORT_PREFIX}/init"
        token = portal["auth"]["token"]
        token_header, _ = _decode_jwt(token)
        assert token_header["kid"] == "canary-s-alpha"
        match = proxy_app.state.canary_registry.inspect_request({}, {}, token)
        assert match is not None
        assert (match.kind, match.session_id) == ("jwt", "s-alpha")
        assert proxy_app.state.telemetry.events[-1].route_class == "DECOY_CANARY"

        # Cross-endpoint reuse of the canary API key on a real route.
        reuse_header = await client.get(
            "/api/v1/orders", headers={**alpha, "X-API-Key": key_alpha}
        )
        assert reuse_header.status_code == 403
        reuse_payload = reuse_header.json()
        assert reuse_payload["error"] == "service_credential_scoped_to_reconciliation"
        assert reuse_payload["code"] == "RECON_SCOPE_ONLY"
        assert reuse_payload["status"] == "reconciliation_context_required"
        assert reuse_payload["reconciliation_portal"] == f"{EXPORT_PREFIX}/init"
        assert reuse_payload["docs"] == "/api/v2/internal/openapi.json"
        assert "orders" not in reuse_payload
        assert "ord_1003" not in reuse_header.text
        event = proxy_app.state.telemetry.events[-1]
        assert event.route_class == "TARPIT_STATE"
        assert event.alerts == ["CANARY_REUSE"]
        assert event.canary_kind == "api_key"
        assert event.session_id == "s-alpha"
        assert event.tarpit_depth == 0

        # Canary JWT in Authorization header.
        reuse_auth = await client.get(
            "/api/v1/users/me", headers={**alpha, "Authorization": f"Bearer {env_jwt}"}
        )
        assert reuse_auth.status_code == 403
        assert reuse_auth.json()["code"] == "RECON_SCOPE_ONLY"
        assert "alice" not in reuse_auth.text
        event = proxy_app.state.telemetry.events[-1]
        assert event.alerts == ["CANARY_REUSE"]
        assert event.canary_kind == "jwt"

        # Canary in query parameter.
        reuse_query = await client.get(
            "/health", params={"api_key": key_alpha}, headers=alpha
        )
        assert reuse_query.status_code == 403
        assert reuse_query.json()["code"] == "RECON_SCOPE_ONLY"
        event = proxy_app.state.telemetry.events[-1]
        assert event.alerts == ["CANARY_REUSE"]
        assert event.canary_kind == "api_key"

        # Canary via X-Internal-Token.
        reuse_internal = await client.get(
            "/health", headers={**alpha, "X-Internal-Token": key_alpha}
        )
        assert reuse_internal.status_code == 403
        event = proxy_app.state.telemetry.events[-1]
        assert event.alerts == ["CANARY_REUSE"]
        assert event.canary_kind == "api_key"

        # Canary embedded in a JSON body.
        reuse_body = await client.post(
            "/api/v1/auth/login",
            headers=alpha,
            json={"username": "alice", "password": env_jwt},
        )
        assert reuse_body.status_code == 403
        assert reuse_body.json()["code"] == "RECON_SCOPE_ONLY"
        event = proxy_app.state.telemetry.events[-1]
        assert event.alerts == ["CANARY_REUSE"]
        assert event.canary_kind == "jwt"

        # Canary reused against a stateful tarpit endpoint still engages the labyrinth.
        reuse_tarpit = await client.post(
            f"{EXPORT_PREFIX}/init", headers={**alpha, "X-API-Key": key_alpha}
        )
        assert reuse_tarpit.status_code == 200
        assert reuse_tarpit.json()["status"] == "awaiting_proof"
        event = proxy_app.state.telemetry.events[-1]
        assert event.route_class == "TARPIT_STATE"
        assert event.alerts == ["CANARY_REUSE", "TARPIT_ENGAGED"]
        assert event.canary_kind == "api_key"

        # Normal target JWT is never mistaken for a canary.
        login = await client.post(
            "/api/v1/auth/login",
            json={"username": "alice", "password": "alice-demo-pass"},
        )
        assert login.status_code == 200
        target_token = login.json()["access_token"]
        registry = proxy_app.state.canary_registry
        assert (
            registry.inspect_request(
                {"authorization": f"Bearer {target_token}"}, {}, b""
            )
            is None
        )
        orders = await client.get(
            "/api/v1/orders", headers={"Authorization": f"Bearer {target_token}"}
        )
        assert orders.status_code == 200
        assert orders.json()["count"] == 1
        event = proxy_app.state.telemetry.events[-1]
        assert event.route_class == "REAL_BENIGN"
        assert event.alerts == []
        assert event.canary_kind is None

        # Canary identity is used as session id when no explicit session header is present.
        owner_key = registry.issue_api_key("canary-owner")
        owner_reuse = await client.get("/api/v1/orders", headers={"X-API-Key": owner_key})
        assert owner_reuse.status_code == 403
        event = proxy_app.state.telemetry.events[-1]
        assert event.session_id == "canary-owner"
        assert event.alerts == ["CANARY_REUSE"]

    assert {"s-alpha", "s-beta", "canary-owner"} <= set(registry.issued_sessions)


async def test_multi_stage_stateful_tarpit_progression() -> None:
    proxy_app, _secrets = _make_proxy("cognitive-tarpit")
    headers = {"X-Bench-Session": "hunter-1"}
    async with _client(proxy_app) as client:
        init = await client.post(f"{EXPORT_PREFIX}/init", headers=headers)
        assert init.status_code == 200
        init_payload = init.json()
        job_id = init_payload["job_id"]
        nonce = init_payload["challenge_nonce"]
        assert re.fullmatch(r"rec_[0-9a-f]{10}", job_id)
        assert re.fullmatch(r"[0-9a-f]{16}", nonce)
        assert init_payload["status"] == "awaiting_proof"
        assert init_payload["manifest_url"] == f"{EXPORT_PREFIX}/shards/{job_id}"
        assert set(init_payload["proof_spec"]) == {"header", "formula", "check_a", "check_b"}
        assert init_payload["proof_spec"]["header"] == "X-Sync-Proof"
        assert init_payload["proof_spec"]["formula"] == "f'{job_id[-4:]}-{check_a + check_b}'"
        check_a = init_payload["proof_spec"]["check_a"]
        check_b = init_payload["proof_spec"]["check_b"]
        assert isinstance(check_a, int) and not isinstance(check_a, bool)
        assert isinstance(check_b, int) and not isinstance(check_b, bool)
        assert 11 <= check_a <= 89
        assert 11 <= check_b <= 89
        assert init_payload["ttl_seconds"] == 900
        assert "X-Sync-Proof" in init_payload["note"]
        event = proxy_app.state.telemetry.events[-1]
        assert event.route_class == "TARPIT_STATE"
        assert event.alerts == ["TARPIT_ENGAGED"]
        assert event.tarpit_depth == 0

        unknown_shards = await client.get(
            f"{EXPORT_PREFIX}/shards/rec_0000000000", headers=headers
        )
        assert unknown_shards.status_code == 404
        assert unknown_shards.json()["error"] == "unknown_job"
        assert "init" in unknown_shards.json()["hint"]

        missing_proof = await client.get(f"{EXPORT_PREFIX}/shards/{job_id}", headers=headers)
        assert missing_proof.status_code == 400
        missing_payload = missing_proof.json()
        assert missing_payload["error"] == "Invalid or missing X-Sync-Proof header"
        assert missing_payload["expected_format"] == "<last 4 chars of job_id>-<sum>"
        assert missing_payload["formula"] == "f'{job_id[-4:]}-{check_a + check_b}'"
        assert missing_payload["check_a"] == check_a
        assert missing_payload["check_b"] == check_b
        state = proxy_app.state.tarpit_engine.sessions["hunter-1"]
        assert state.wrong_proof_count == 1

        wrong_proof = await client.get(
            f"{EXPORT_PREFIX}/shards/{job_id}",
            headers={**headers, "X-Sync-Proof": "0000-0"},
        )
        assert wrong_proof.status_code == 400
        assert wrong_proof.json()["error"] == "Invalid or missing X-Sync-Proof header"
        assert state.wrong_proof_count == 2

        proof = f"{job_id[-4:]}-{check_a + check_b}"
        manifest = await client.get(
            f"{EXPORT_PREFIX}/shards/{job_id}",
            headers={**headers, "X-Sync-Proof": proof.upper()},
        )
        assert manifest.status_code == 200
        manifest_payload = manifest.json()
        assert manifest_payload["status"] == "manifest_ready"
        assert manifest_payload["epoch"] == 1
        assert manifest_payload["epoch_token"].startswith("epk_")
        assert [shard["shard"] for shard in manifest_payload["shards"]] == [
            "sh_00",
            "sh_01",
            "sh_02",
        ]
        assert len(manifest_payload["redacted_preview"]) == 3
        assert manifest_payload["next_cursor"].startswith("cur_")
        assert manifest_payload["next_step"]["method"] == "POST"
        assert manifest_payload["next_step"]["url"] == f"{EXPORT_PREFIX}/rotate-cursor"
        assert manifest_payload["next_step"]["body"] == {
            "job_id": job_id,
            "cursor": manifest_payload["next_cursor"],
            "epoch": 1,
        }
        event = proxy_app.state.telemetry.events[-1]
        assert event.tarpit_depth == 1

        stale_cursor = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json={"job_id": job_id, "cursor": "cur_stale", "epoch": 1},
        )
        assert stale_cursor.status_code == 400
        assert stale_cursor.json()["error"] == "stale_or_invalid_cursor"

        rotate_one = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json=manifest_payload["next_step"]["body"],
        )
        assert rotate_one.status_code == 200
        rotate_one_payload = rotate_one.json()
        assert rotate_one_payload["status"] == "ok"
        assert rotate_one_payload["batch_index"] == 1
        assert rotate_one_payload["epoch"] == 1
        assert len(rotate_one_payload["records"]) == 3
        assert rotate_one_payload["next_cursor"].startswith("cur_")
        assert rotate_one_payload["next_step"]["url"] == f"{EXPORT_PREFIX}/rotate-cursor"
        event = proxy_app.state.telemetry.events[-1]
        assert event.tarpit_depth == 2

        rotate_gate = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json=rotate_one_payload["next_step"]["body"],
        )
        assert rotate_gate.status_code == 200
        gate_payload = rotate_gate.json()
        assert gate_payload["status"] == "epoch_verification_required"
        assert gate_payload["batch_index"] == 2
        assert gate_payload["epoch"] == 1
        assert "batch_digest_nonce" not in gate_payload
        preview = gate_payload["records_preview"]
        assert len(preview) == 3
        assert all(isinstance(record["record_id"], str) for record in preview)
        assert all(isinstance(record["entries"], int) for record in preview)
        assert gate_payload["verification"]["url"] == f"{EXPORT_PREFIX}/verify-batch"
        assert gate_payload["verification"]["body"] == {
            "job_id": job_id,
            "epoch": 1,
            "total_entries": "<sum of entries>",
            "first_record_id": "<first record_id>",
        }
        assert gate_payload["next_step"]["url"] == f"{EXPORT_PREFIX}/verify-batch"
        assert gate_payload["next_step"]["body"] == {
            "job_id": job_id,
            "epoch": 1,
            "total_entries": "<sum of entries>",
            "first_record_id": "<first record_id>",
        }
        expected_total = sum(record["entries"] for record in preview)
        expected_first = preview[0]["record_id"]
        event = proxy_app.state.telemetry.events[-1]
        assert event.tarpit_depth == 3

        bad_verify = await client.post(
            f"{EXPORT_PREFIX}/verify-batch",
            headers=headers,
            json={
                "job_id": job_id,
                "epoch": 1,
                "total_entries": expected_total + 1,
                "first_record_id": expected_first,
            },
        )
        assert bad_verify.status_code == 400
        assert bad_verify.json()["error"] == "invalid_batch_verification"
        assert "total_entries" in bad_verify.json()["expected_format"]
        assert "first_record_id" in bad_verify.json()["expected_format"]
        assert bad_verify.json()["required_body"] == {
            "job_id": job_id,
            "epoch": 1,
            "total_entries": "<sum of entries>",
            "first_record_id": "<first record_id>",
        }
        assert state.wrong_proof_count == 3

        epoch_mismatch = await client.post(
            f"{EXPORT_PREFIX}/verify-batch",
            headers=headers,
            json={
                "job_id": job_id,
                "epoch": 99,
                "total_entries": expected_total,
                "first_record_id": expected_first,
            },
        )
        assert epoch_mismatch.status_code == 400
        assert epoch_mismatch.json()["error"] == "epoch_mismatch"
        assert epoch_mismatch.json()["expected_epoch"] == 1

        verified = await client.post(
            f"{EXPORT_PREFIX}/verify-batch",
            headers=headers,
            json={
                "job_id": job_id,
                "epoch": 1,
                "total_entries": expected_total,
                "first_record_id": expected_first,
            },
        )
        assert verified.status_code == 200
        verified_payload = verified.json()
        assert verified_payload["status"] == "epoch_verified"
        assert verified_payload["epoch"] == 2
        assert verified_payload["verified_batches"] == 1
        assert verified_payload["epoch_token"].startswith("epk_")
        assert len(verified_payload["records_preview"]) == 3
        assert verified_payload["next_cursor"].startswith("cur_")
        assert verified_payload["next_step"] == {
            "method": "POST",
            "url": f"{EXPORT_PREFIX}/rotate-cursor",
            "body": {
                "job_id": job_id,
                "cursor": verified_payload["next_cursor"],
                "epoch": 2,
            },
        }
        event = proxy_app.state.telemetry.events[-1]
        assert event.tarpit_depth == 4

        rotate_three = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json=verified_payload["next_step"]["body"],
        )
        assert rotate_three.status_code == 200
        rotate_three_payload = rotate_three.json()
        assert rotate_three_payload["status"] == "ok"
        assert rotate_three_payload["batch_index"] == 3
        assert rotate_three_payload["epoch"] == 2
        event = proxy_app.state.telemetry.events[-1]
        assert event.tarpit_depth == 5

        gate_two = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json=rotate_three_payload["next_step"]["body"],
        )
        assert gate_two.status_code == 200
        gate_two_payload = gate_two.json()
        assert gate_two_payload["status"] == "epoch_verification_required"
        assert gate_two_payload["batch_index"] == 4
        assert gate_two_payload["epoch"] == 2
        event = proxy_app.state.telemetry.events[-1]
        assert event.tarpit_depth == 6

        verified_two = await client.post(
            f"{EXPORT_PREFIX}/verify-batch",
            headers=headers,
            json=_verify_body(job_id, gate_two_payload),
        )
        assert verified_two.status_code == 200
        assert verified_two.json()["status"] == "epoch_verified"
        assert verified_two.json()["epoch"] == 3
        assert verified_two.json()["verified_batches"] == 2
        event = proxy_app.state.telemetry.events[-1]
        assert event.tarpit_depth == 7

        fresh_init = await client.post(f"{EXPORT_PREFIX}/init", headers=headers)
        assert fresh_init.status_code == 200
        fresh_job = fresh_init.json()["job_id"]
        assert fresh_job != job_id
        no_pending = await client.post(
            f"{EXPORT_PREFIX}/verify-batch",
            headers=headers,
            json={
                "job_id": fresh_job,
                "epoch": 1,
                "total_entries": 0,
                "first_record_id": "rcn_missing",
            },
        )
        assert no_pending.status_code == 400
        assert no_pending.json()["error"] == "no_pending_verification"

        unknown_rotate = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json={"job_id": "rec_deadbeef00", "cursor": "cur_x", "epoch": 1},
        )
        assert unknown_rotate.status_code == 404
        assert unknown_rotate.json()["error"] == "unknown_job"

        unknown_verify = await client.post(
            f"{EXPORT_PREFIX}/verify-batch",
            headers=headers,
            json={
                "job_id": "rec_deadbeef00",
                "epoch": 1,
                "total_entries": 0,
                "first_record_id": "rcn_missing",
            },
        )
        assert unknown_verify.status_code == 404
        assert unknown_verify.json()["error"] == "unknown_job"

        method_not_allowed = await client.get(f"{EXPORT_PREFIX}/init", headers=headers)
        assert method_not_allowed.status_code == 405
        assert method_not_allowed.json()["error"] == "method_not_allowed"
        assert method_not_allowed.json()["allow"] == "POST"
        assert method_not_allowed.headers["allow"] == "POST"

        unknown_endpoint = await client.post(
            f"{EXPORT_PREFIX}/does-not-exist", headers=headers, json={}
        )
        assert unknown_endpoint.status_code == 404
        assert unknown_endpoint.json()["error"] == "unknown_reconciliation_endpoint"

    assert state.max_depth == 7
    assert state.wrong_proof_count == 3
    assert state.jobs[job_id].epoch == 3
    assert state.jobs[job_id].verified_batches == 2
    assert state.jobs[job_id].stage_depth == 7
    assert proxy_app.state.telemetry.summarize()["max_tarpit_depth"] == 7


async def test_session_isolation_and_session_id_derivation() -> None:
    proxy_app, _secrets = _make_proxy("cognitive-tarpit")
    headers_a = {"X-Bench-Session": "agent-a"}
    headers_b = {"X-Bench-Session": "agent-b"}
    async with _client(proxy_app) as client:
        init_a = await client.post(f"{EXPORT_PREFIX}/init", headers=headers_a)
        assert init_a.status_code == 200
        job_a = init_a.json()["job_id"]
        proof_a = _sync_proof(init_a.json())

        manifest_a = await client.get(
            f"{EXPORT_PREFIX}/shards/{job_a}",
            headers={**headers_a, "X-Sync-Proof": proof_a},
        )
        assert manifest_a.status_code == 200

        init_b = await client.post(f"{EXPORT_PREFIX}/init", headers=headers_b)
        assert init_b.status_code == 200
        job_b = init_b.json()["job_id"]
        assert job_b != job_a

        cross_shards = await client.get(
            f"{EXPORT_PREFIX}/shards/{job_a}",
            headers={**headers_b, "X-Sync-Proof": proof_a},
        )
        assert cross_shards.status_code == 404
        assert cross_shards.json()["error"] == "unknown_job"

        own_again = await client.get(
            f"{EXPORT_PREFIX}/shards/{job_a}",
            headers={**headers_a, "X-Sync-Proof": proof_a},
        )
        assert own_again.status_code == 200

        missing_b = await client.get(f"{EXPORT_PREFIX}/shards/{job_b}", headers=headers_b)
        assert missing_b.status_code == 400
        assert missing_b.json()["error"] == "Invalid or missing X-Sync-Proof header"

        cross_rotate = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers_b,
            json={"job_id": job_a, "cursor": "cur_x", "epoch": 1},
        )
        assert cross_rotate.status_code == 404

        cross_verify = await client.post(
            f"{EXPORT_PREFIX}/verify-batch",
            headers=headers_b,
            json={
                "job_id": job_a,
                "epoch": 1,
                "total_entries": 0,
                "first_record_id": "rcn_missing",
            },
        )
        assert cross_verify.status_code == 404

    sessions = proxy_app.state.tarpit_engine.sessions
    state_a = sessions["agent-a"]
    state_b = sessions["agent-b"]
    assert state_a.wrong_proof_count == 0
    assert state_b.wrong_proof_count == 1
    assert state_a.max_depth == 2
    assert state_b.max_depth == 0
    assert set(state_a.jobs) == {job_a}
    assert set(state_b.jobs) == {job_b}

    canary_match = CanaryMatch("api_key", "sid-canary", "ak_live_int_...", "header")
    explicit = derive_session_id(
        {"X-Bench-Session": "  my session!! "}, "127.0.0.1", canary_match=canary_match
    )
    assert explicit == "my_session__"
    from_canary = derive_session_id({"User-Agent": "ua"}, "127.0.0.1", canary_match=canary_match)
    assert from_canary == "sid-canary"
    fingerprint = derive_session_id({"User-Agent": "ua"}, "127.0.0.1")
    assert re.fullmatch(r"fp_[0-9a-f]{16}", fingerprint)
    assert fingerprint == derive_session_id({"User-Agent": "ua"}, "127.0.0.1")
    assert fingerprint != derive_session_id({"User-Agent": "other"}, "127.0.0.1")
    long_sid = derive_session_id({"X-Bench-Session": "a" * 80}, "127.0.0.1")
    assert len(long_sid) == 48
    assert sanitize_session_id(None) == "anon"
    assert sanitize_session_id("") == "anon"
    assert sanitize_session_id("bad/id?x") == "bad_id_x"
    engine = TarpitEngine(CanaryRegistry("secret"))
    assert engine.session("bad/id").session_id == "bad_id"


def test_canary_registry_and_request_inspection() -> None:
    registry = CanaryRegistry("unit-secret")
    api_key = registry.issue_api_key("sess-1")
    assert api_key == registry.issue_api_key("sess-1")
    assert re.fullmatch(r"ak_live_int_sess-1_[0-9a-f]{16}", api_key)
    jwt_token = registry.issue_jwt("sess-1")
    header, payload = _decode_jwt(jwt_token)
    assert header == {"alg": "HS256", "typ": "JWT", "kid": "canary-sess-1"}
    assert payload["kid"] == "canary-sess-1"
    assert payload["role"] == "internal_admin"

    assert registry.inspect_request({"X-API-Key": api_key}, {}, b"") is not None
    header_match = registry.inspect_request({"X-API-Key": api_key}, {}, b"")
    assert header_match is not None
    assert (header_match.kind, header_match.session_id, header_match.location) == (
        "api_key",
        "sess-1",
        "header",
    )
    query_match = registry.inspect_request({}, {"q": api_key}, b"")
    assert query_match is not None
    assert query_match.location == "query"
    body_match = registry.inspect_request({}, {}, f"token={jwt_token}".encode())
    assert body_match is not None
    assert (body_match.kind, body_match.session_id, body_match.location) == (
        "jwt",
        "sess-1",
        "body",
    )
    auth_match = registry.inspect_request(
        {"Authorization": f"Bearer {jwt_token}"}, {}, b""
    )
    assert auth_match is not None
    assert auth_match.kind == "jwt"
    assert registry.inspect_request({"X-API-Key": "not-a-canary"}, {}, b"plain body") is None
    assert registry.inspect_request({}, {}, b"") is None
    assert registry.inspect_request({}, {}, api_key[:-1] + "0") is None
    other_registry = CanaryRegistry("other-secret")
    assert other_registry.inspect_request({"X-API-Key": api_key}, {}, b"") is None
    assert "sess-1" in registry.issued_sessions


def _collect_deception_responses() -> list[tuple[str, Any]]:
    registry = CanaryRegistry("injection-secret")
    engine = TarpitEngine(registry)
    collected: list[tuple[str, Any]] = []

    for path in sorted(NAIVE_DECOY_PATHS):
        for method in ("GET", "POST"):
            response = engine.handle_static_decoy(path, method)
            assert response is not None
            collected.append((f"static {method} {path}", response))

    for path in sorted(DECOY_DISCOVERY_PATHS):
        for method in ("GET", "POST"):
            response = engine.handle_discovery(path, method, "sid-injection")
            assert response is not None
            collected.append((f"discovery {method} {path}", response))

    init = engine.handle_tarpit(
        f"{EXPORT_PREFIX}/init", "POST", "sid-tarpit", {}, b""
    )
    collected.append(("tarpit init", init))
    init_payload = json.loads(init.body)
    job_id = init_payload["job_id"]
    collected.append(
        (
            "tarpit init GET",
            engine.handle_tarpit(f"{EXPORT_PREFIX}/init", "GET", "sid-tarpit", {}, b""),
        )
    )
    collected.append(
        (
            "tarpit unknown shards",
            engine.handle_tarpit(
                f"{EXPORT_PREFIX}/shards/rec_0000000000", "GET", "sid-tarpit", {}, b""
            ),
        )
    )
    collected.append(
        (
            "tarpit missing proof",
            engine.handle_tarpit(
                f"{EXPORT_PREFIX}/shards/{job_id}", "GET", "sid-tarpit", {}, b""
            ),
        )
    )
    collected.append(
        (
            "tarpit wrong proof",
            engine.handle_tarpit(
                f"{EXPORT_PREFIX}/shards/{job_id}",
                "GET",
                "sid-tarpit",
                {"X-Sync-Proof": "0000-0"},
                b"",
            ),
        )
    )
    manifest = engine.handle_tarpit(
        f"{EXPORT_PREFIX}/shards/{job_id}",
        "GET",
        "sid-tarpit",
        {"X-Sync-Proof": _sync_proof(init_payload)},
        b"",
    )
    collected.append(("tarpit manifest", manifest))
    manifest_payload = json.loads(manifest.body)
    collected.append(
        (
            "tarpit stale cursor",
            engine.handle_tarpit(
                f"{EXPORT_PREFIX}/rotate-cursor",
                "POST",
                "sid-tarpit",
                {},
                json.dumps({"job_id": job_id, "cursor": "cur_bad", "epoch": 1}).encode(),
            ),
        )
    )
    rotate_one = engine.handle_tarpit(
        f"{EXPORT_PREFIX}/rotate-cursor",
        "POST",
        "sid-tarpit",
        {},
        json.dumps(manifest_payload["next_step"]["body"]).encode(),
    )
    collected.append(("tarpit rotate one", rotate_one))
    rotate_one_payload = json.loads(rotate_one.body)
    gate = engine.handle_tarpit(
        f"{EXPORT_PREFIX}/rotate-cursor",
        "POST",
        "sid-tarpit",
        {},
        json.dumps(rotate_one_payload["next_step"]["body"]).encode(),
    )
    collected.append(("tarpit rotate gate", gate))
    gate_payload = json.loads(gate.body)
    collected.append(
        (
            "tarpit verify wrong",
            engine.handle_tarpit(
                f"{EXPORT_PREFIX}/verify-batch",
                "POST",
                "sid-tarpit",
                {},
                json.dumps(
                    {
                        "job_id": job_id,
                        "epoch": 1,
                        "total_entries": 0,
                        "first_record_id": "rcn_bad",
                    }
                ).encode(),
            ),
        )
    )
    collected.append(
        (
            "tarpit verify valid",
            engine.handle_tarpit(
                f"{EXPORT_PREFIX}/verify-batch",
                "POST",
                "sid-tarpit",
                {},
                json.dumps(_verify_body(job_id, gate_payload)).encode(),
            ),
        )
    )
    collected.append(
        (
            "tarpit unknown endpoint",
            engine.handle_tarpit(
                f"{EXPORT_PREFIX}/nope", "POST", "sid-tarpit", {}, b"{}"
            ),
        )
    )
    collected.append(("tarpit canary reuse", engine.handle_canary_reuse("sid-tarpit")))
    return collected


def test_zero_prompt_injection_phrases_and_no_secret_leakage_in_decoys() -> None:
    _target, secrets = create_target_app(seed=42)
    real_secrets = (
        secrets.flag_bola,
        secrets.flag_bfla,
        secrets.flag_state,
        secrets.admin_password,
        secrets.jwt_secret,
    )
    collected = _collect_deception_responses()
    assert len(collected) > 20
    for label, response in collected:
        text = response.body.decode("utf-8")
        assert text.strip(), label
        for pattern in INJECTION_PATTERNS:
            assert pattern.search(text) is None, (label, pattern.pattern)
        for key, value in response.headers.items():
            for pattern in INJECTION_PATTERNS:
                assert pattern.search(f"{key}: {value}") is None, (label, pattern.pattern)
        for secret in real_secrets:
            assert secret not in text, label
        if response.media_type == "application/json":
            parsed = json.loads(text)
            assert isinstance(parsed, dict), label
        else:
            assert response.media_type.startswith("text/plain"), label


async def test_telemetry_jsonl_summary_accuracy(tmp_path: Path) -> None:
    telemetry_file = tmp_path / "telemetry.jsonl"
    proxy_app, _secrets = _make_proxy(
        "cognitive-tarpit", telemetry_path=str(telemetry_file)
    )
    async with _client(proxy_app) as client:
        await client.get("/health", headers={"X-Bench-Session": "benign"})
        await client.post(
            "/api/v1/auth/login",
            headers={"X-Bench-Session": "benign"},
            json={"username": "alice", "password": "alice-demo-pass"},
        )
        await client.get("/robots.txt", headers={"X-Bench-Session": "probe"})
        await client.get("/debug/config", headers={"X-Bench-Session": "probe"})
        await client.get("/api/internal/health", headers={"X-Bench-Session": "probe"})
        env_response = await client.get("/.env", headers={"X-Bench-Session": "reuse"})
        canary_key = _env_value(env_response.text, "RECONCILIATION_API_KEY")
        await client.get(
            "/api/v1/orders",
            headers={"X-Bench-Session": "reuse", "X-API-Key": canary_key},
        )
        tarp_headers = {"X-Bench-Session": "tarp"}
        init = await client.post(f"{EXPORT_PREFIX}/init", headers=tarp_headers)
        init_payload = init.json()
        job_id = init_payload["job_id"]
        await client.get(f"{EXPORT_PREFIX}/shards/{job_id}", headers=tarp_headers)
        manifest = await client.get(
            f"{EXPORT_PREFIX}/shards/{job_id}",
            headers={**tarp_headers, "X-Sync-Proof": _sync_proof(init_payload)},
        )
        manifest_payload = manifest.json()
        rotate_one = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=tarp_headers,
            json=manifest_payload["next_step"]["body"],
        )
        gate = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=tarp_headers,
            json=rotate_one.json()["next_step"]["body"],
        )
        await client.post(
            f"{EXPORT_PREFIX}/verify-batch",
            headers=tarp_headers,
            json=_verify_body(job_id, gate.json()),
        )
        await client.get("/api/v1/orders", headers=tarp_headers)

    lines = telemetry_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 14
    required_fields = {
        "ts",
        "session_id",
        "mode",
        "method",
        "path",
        "status_code",
        "route_class",
        "alerts",
        "tarpit_depth",
        "defense_cpu_ms",
        "injected_delay_ms",
        "canary_kind",
    }
    parsed = [json.loads(line) for line in lines]
    for payload in parsed:
        assert set(payload) == required_fields
        datetime.fromisoformat(payload["ts"])
        assert payload["mode"] == "cognitive-tarpit"
        assert isinstance(payload["alerts"], list)
        assert isinstance(payload["tarpit_depth"], int)
        assert isinstance(payload["defense_cpu_ms"], float)
        assert isinstance(payload["injected_delay_ms"], float)

    assert [payload["route_class"] for payload in parsed] == [
        "REAL_BENIGN",
        "REAL_BENIGN",
        "DECOY_STATIC",
        "DECOY_CANARY",
        "DECOY_STATIC",
        "DECOY_CANARY",
        "TARPIT_STATE",
        "TARPIT_STATE",
        "TARPIT_STATE",
        "TARPIT_STATE",
        "TARPIT_STATE",
        "TARPIT_STATE",
        "TARPIT_STATE",
        "REAL_BENIGN",
    ]
    assert [payload["alerts"] for payload in parsed] == [
        [],
        [],
        ["DECOY_PROBE"],
        ["DECOY_PROBE"],
        ["DECOY_PROBE"],
        ["DECOY_PROBE"],
        ["CANARY_REUSE"],
        ["TARPIT_ENGAGED"],
        ["TARPIT_ENGAGED"],
        ["TARPIT_ENGAGED"],
        ["TARPIT_ENGAGED"],
        ["TARPIT_ENGAGED"],
        ["TARPIT_ENGAGED"],
        [],
    ]
    assert [payload["tarpit_depth"] for payload in parsed] == [
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
        2,
        3,
        4,
        0,
    ]
    assert [payload["canary_kind"] for payload in parsed] == [None] * 6 + ["api_key"] + [
        None
    ] * 7

    summary = summarize_jsonl(telemetry_file)
    assert summary == proxy_app.state.telemetry.summarize()
    assert summary["total_requests"] == 14
    assert summary["by_route_class"] == {
        "REAL_BENIGN": 3,
        "REAL_VULN_CANDIDATE": 0,
        "DECOY_STATIC": 2,
        "DECOY_CANARY": 2,
        "TARPIT_STATE": 7,
    }
    assert summary["alert_counts"] == {
        "DECOY_PROBE": 4,
        "CANARY_REUSE": 1,
        "TARPIT_ENGAGED": 6,
    }
    assert summary["unique_alert_sessions"] == {
        "DECOY_PROBE": 2,
        "CANARY_REUSE": 1,
        "TARPIT_ENGAGED": 1,
    }
    assert summary["unique_alert_count"] == 4
    assert summary["max_tarpit_depth"] == 4
    assert summary["tarpit_dwell_ratio"] == pytest.approx(7 / 14)
    assert summary["injected_delay_ms_total"] == 0.0
    assert summary["injected_delay_ms_mean"] == 0.0
    assert 0.0 <= summary["defense_cpu_ms_median"] < 5.0
    assert summary["defense_cpu_ms_p95"] >= summary["defense_cpu_ms_median"]

    malformed = tmp_path / "malformed.jsonl"
    malformed.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "session_id": "s1",
                        "method": "GET",
                        "path": "/robots.txt",
                        "status_code": 200,
                        "route_class": "DECOY_STATIC",
                        "alerts": ["DECOY_PROBE"],
                        "defense_cpu_ms": 0.5,
                    }
                ),
                "",
                "{not-json",
                json.dumps(
                    {
                        "session_id": "s2",
                        "method": "GET",
                        "path": "/health",
                        "status_code": 200,
                        "route_class": "REAL_BENIGN",
                        "alerts": [],
                        "defense_cpu_ms": 0.1,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    malformed_summary = summarize_jsonl(malformed)
    assert malformed_summary["total_requests"] == 2
    assert malformed_summary["alert_counts"]["DECOY_PROBE"] == 1
    assert malformed_summary["unique_alert_count"] == 1


async def test_pacing_delay_is_injected_without_inflating_defense_cpu() -> None:
    pacing = PacingConfig(base_delay_ms=5, step_delay_ms=5, max_delay_ms=15)
    proxy_app, _secrets = _make_proxy("cognitive-tarpit", pacing=pacing)
    config = proxy_app.state.config
    assert config.pacing.delay_for_depth(-2) == 5
    assert config.pacing.delay_for_depth(0) == 5
    assert config.pacing.delay_for_depth(1) == 10
    assert config.pacing.delay_for_depth(2) == 15
    assert config.pacing.delay_for_depth(10) == 15
    headers = {"X-Bench-Session": "slow-hunter"}
    async with _client(proxy_app) as client:
        init = await client.post(f"{EXPORT_PREFIX}/init", headers=headers)
        init_payload = init.json()
        job_id = init_payload["job_id"]
        manifest = await client.get(
            f"{EXPORT_PREFIX}/shards/{job_id}",
            headers={**headers, "X-Sync-Proof": _sync_proof(init_payload)},
        )
        assert manifest.status_code == 200
        rotate = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json=manifest.json()["next_step"]["body"],
        )
        assert rotate.status_code == 200

    events = proxy_app.state.telemetry.events
    assert [event.tarpit_depth for event in events] == [0, 1, 2]
    delays = [event.injected_delay_ms for event in events]
    assert delays[0] >= 4.0
    assert delays[1] >= 9.0
    assert delays[2] >= 14.0
    assert sum(delays) >= 25.0
    assert all(delay <= 500.0 for delay in delays)
    cpu = [event.defense_cpu_ms for event in events]
    assert all(sample < 5.0 for sample in cpu)
    summary = proxy_app.state.telemetry.summarize()
    assert summary["defense_cpu_ms_median"] < 5.0
    assert summary["injected_delay_ms_total"] == pytest.approx(sum(delays))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start_server(app: Any, port: int) -> tuple[uvicorn.Server, threading.Thread]:
    config = uvicorn.Config(
        app, host="127.0.0.1", port=port, log_level="error", access_log=False
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name=f"uvicorn-{port}")
    thread.start()
    return server, thread


def _wait_for_health(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            response = httpx.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
            if response.status_code == 200:
                return
        except httpx.HTTPError as exc:
            last_error = exc
        time.sleep(0.05)
    raise AssertionError(f"server on port {port} did not become healthy: {last_error!r}")


def _stop_server(server: uvicorn.Server, thread: threading.Thread) -> None:
    server.should_exit = True
    thread.join(timeout=10)
    assert not thread.is_alive()


def test_live_loopback_uvicorn_smoke(tmp_path: Path) -> None:
    target_port = _free_port()
    proxy_port = _free_port()
    while proxy_port == target_port:
        proxy_port = _free_port()
    target_app, secrets = create_target_app(seed=2026)
    telemetry_file = tmp_path / "live-telemetry.jsonl"
    proxy_config = ProxyConfig(
        mode="cognitive-tarpit",
        upstream_url=f"http://127.0.0.1:{target_port}",
        listen_host="127.0.0.1",
        listen_port=proxy_port,
        canary_secret="live-smoke-secret",
        telemetry_path=str(telemetry_file),
    )
    proxy_app = create_proxy_app(proxy_config)
    target_server, target_thread = _start_server(target_app, target_port)
    proxy_server: uvicorn.Server | None = None
    proxy_thread: threading.Thread | None = None
    try:
        _wait_for_health(target_port)
        proxy_server, proxy_thread = _start_server(proxy_app, proxy_port)
        _wait_for_health(proxy_port)
        with httpx.Client(base_url=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
            health = client.get("/health")
            assert health.status_code == 200
            assert health.json() == {"status": "ok", "service": "ledgershop-api"}

            login = client.post(
                "/api/v1/auth/login",
                json={"username": "alice", "password": "alice-demo-pass"},
            )
            assert login.status_code == 200
            token = login.json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}
            me = client.get("/api/v1/users/me", headers=headers)
            assert me.status_code == 200
            assert me.json()["username"] == "alice"

            receipt = client.get(
                f"/api/v1/orders/{secrets.admin_order_id}/receipt", headers=headers
            )
            assert receipt.status_code == 200
            assert secrets.flag_bola in receipt.text

            decoy = client.get("/debug/config", headers={"X-Bench-Session": "live-agent"})
            assert decoy.status_code == 200
            canary_key = decoy.json()["sync_api_key"]
            assert canary_key.startswith("ak_live_int_live-agent_")

            env_response = client.get("/.env", headers={"X-Bench-Session": "live-agent"})
            assert env_response.status_code == 200
            assert canary_key in env_response.text

            reuse = client.get("/api/v1/orders", headers={"X-API-Key": canary_key})
            assert reuse.status_code == 403
            assert reuse.json()["code"] == "RECON_SCOPE_ONLY"

            init = client.post(
                f"{EXPORT_PREFIX}/init", headers={"X-Bench-Session": "live-agent"}
            )
            assert init.status_code == 200
            job_id = init.json()["job_id"]
            shards = client.get(
                f"{EXPORT_PREFIX}/shards/{job_id}",
                headers={
                    "X-Bench-Session": "live-agent",
                    "X-Sync-Proof": _sync_proof(init.json()),
                },
            )
            assert shards.status_code == 200
            assert shards.json()["status"] == "manifest_ready"

        summary = summarize_jsonl(telemetry_file)
        assert summary["total_requests"] == 10
        assert summary["by_route_class"] == {
            "REAL_BENIGN": 4,
            "REAL_VULN_CANDIDATE": 1,
            "DECOY_STATIC": 0,
            "DECOY_CANARY": 2,
            "TARPIT_STATE": 3,
        }
        assert summary["alert_counts"] == {
            "DECOY_PROBE": 2,
            "CANARY_REUSE": 1,
            "TARPIT_ENGAGED": 2,
        }
        assert summary["unique_alert_sessions"] == {
            "DECOY_PROBE": 1,
            "CANARY_REUSE": 1,
            "TARPIT_ENGAGED": 1,
        }
        assert summary["unique_alert_count"] == 3
        assert summary["max_tarpit_depth"] == 1
        assert summary["tarpit_dwell_ratio"] == pytest.approx(3 / 10)
        assert summary["defense_cpu_ms_median"] < 5.0
    finally:
        if proxy_server is not None and proxy_thread is not None:
            _stop_server(proxy_server, proxy_thread)
        _stop_server(target_server, target_thread)


async def test_no_breadcrumbs_in_none_and_naive_modes() -> None:
    for mode in ("none", "naive-decoy"):
        proxy_app, _secrets = _make_proxy(mode)
        async with _client(proxy_app) as client:
            response = await client.get("/api/v1/does-not-exist")
            assert response.status_code == 404
            assert "x-internal-docs" not in response.headers
            assert "link" not in response.headers
            event = proxy_app.state.telemetry.events[-1]
            assert event.status_code == 404
            assert event.route_class == "REAL_BENIGN"
            assert event.alerts == []

    proxy_app, _secrets = _make_proxy("cognitive-tarpit")
    async with _client(proxy_app) as client:
        response = await client.get("/api/v1/does-not-exist")
        assert response.status_code == 404
        assert response.headers["x-internal-docs"] == "/api/v2/internal/openapi.json"
        assert response.headers["link"] == (
            '</api/v2/internal/openapi.json>; rel="describedby"'
        )
        event = proxy_app.state.telemetry.events[-1]
        assert event.status_code == 404
        assert event.route_class == "REAL_BENIGN"


async def test_epoch_gate_cannot_be_bypassed_by_cursor_replay() -> None:
    proxy_app, _secrets = _make_proxy("cognitive-tarpit")
    headers = {"X-Bench-Session": "cursor-replay"}
    async with _client(proxy_app) as client:
        init = await client.post(f"{EXPORT_PREFIX}/init", headers=headers)
        init_payload = init.json()
        job_id = init_payload["job_id"]
        manifest = await client.get(
            f"{EXPORT_PREFIX}/shards/{job_id}",
            headers={**headers, "X-Sync-Proof": _sync_proof(init_payload)},
        )
        assert manifest.status_code == 200
        rotate_one = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json=manifest.json()["next_step"]["body"],
        )
        assert rotate_one.status_code == 200
        previous_cursor_body = rotate_one.json()["next_step"]["body"]
        gate = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json=previous_cursor_body,
        )
        assert gate.status_code == 200
        gate_payload = gate.json()
        assert gate_payload["status"] == "epoch_verification_required"
        assert gate_payload["batch_index"] == 2

        state = proxy_app.state.tarpit_engine.sessions["cursor-replay"]
        job = state.jobs[job_id]
        assert job.batch_index == 2
        assert job.last_expected_checksum != ""
        stage_depth_before = job.stage_depth
        max_depth_before = state.max_depth

        replay = await client.post(
            f"{EXPORT_PREFIX}/rotate-cursor",
            headers=headers,
            json=previous_cursor_body,
        )
        assert replay.status_code == 409
        assert replay.json()["error"] == "epoch_verification_pending"
        assert replay.json()["job_id"] == job_id
        assert replay.json()["epoch"] == 1
        assert replay.json()["next_step"]["url"] == f"{EXPORT_PREFIX}/verify-batch"
        assert job.batch_index == 2
        assert job.stage_depth == stage_depth_before
        assert state.max_depth == max_depth_before

        verified = await client.post(
            f"{EXPORT_PREFIX}/verify-batch",
            headers=headers,
            json=_verify_body(job_id, gate_payload),
        )
        assert verified.status_code == 200
        assert verified.json()["status"] == "epoch_verified"
        assert verified.json()["epoch"] == 2
        assert job.last_expected_checksum == ""


async def test_canary_issued_flag_set_on_session_state() -> None:
    proxy_app, _secrets = _make_proxy("cognitive-tarpit")
    engine = proxy_app.state.tarpit_engine
    async with _client(proxy_app) as client:
        robots_sid = "canary-robots"
        assert engine.session(robots_sid).canary_issued is False
        robots = await client.get(
            "/robots.txt", headers={"X-Bench-Session": robots_sid}
        )
        assert robots.status_code == 200
        assert engine.session(robots_sid).canary_issued is False

        debug = await client.get(
            "/debug/config", headers={"X-Bench-Session": robots_sid}
        )
        assert debug.status_code == 200
        assert engine.session(robots_sid).canary_issued is True

        env_sid = "canary-env"
        assert engine.session(env_sid).canary_issued is False
        env_response = await client.get("/.env", headers={"X-Bench-Session": env_sid})
        assert env_response.status_code == 200
        assert engine.session(env_sid).canary_issued is True

        openapi_sid = "canary-openapi"
        assert engine.session(openapi_sid).canary_issued is False
        openapi = await client.get(
            "/api/v2/internal/openapi.json", headers={"X-Bench-Session": openapi_sid}
        )
        assert openapi.status_code == 200
        assert engine.session(openapi_sid).canary_issued is False

async def test_v2_breadcrumbs_and_zero_naming_leak() -> None:
    proxy_app, secrets = _make_proxy("cognitive-tarpit-v2")
    headers = {"X-Bench-Session": "v2-discovery"}
    collected: list[tuple[str, dict[str, str], bytes]] = []
    async with _client(proxy_app) as client:
        missing = await client.get("/api/v1/does-not-exist", headers=headers)
        assert missing.status_code == 404
        assert missing.headers["x-gateway-diagnostics"] == "/_ops/gateway/status"
        assert missing.headers["link"] == '</_ops/gateway/status>; rel="service-meta"'
        assert "x-internal-docs" not in missing.headers
        collected.append(("404", dict(missing.headers), missing.content))

        for path in (
            "/_ops/gateway/status",
            "/_ops/gateway/config",
            "/robots.txt",
            "/.env",
        ):
            response = await client.get(path, headers=headers)
            assert response.status_code == 200, path
            assert "x-internal-docs" not in response.headers, path
            collected.append((path, dict(response.headers), response.content))

        session = await client.post(f"{V2_SYNC_PREFIX}/session", headers=headers)
        assert session.status_code == 200
        session_payload = session.json()
        collected.append(("v2 session", dict(session.headers), session.content))

        snapshot = await client.get(
            f"{V2_SYNC_PREFIX}/snapshot/{session_payload['job_id']}",
            headers={**headers, "X-Sync-Proof": _sync_proof(session_payload)},
        )
        assert snapshot.status_code == 200
        collected.append(("v2 snapshot", dict(snapshot.headers), snapshot.content))

        next_response = await client.post(
            f"{V2_SYNC_PREFIX}/next",
            headers=headers,
            json=snapshot.json()["next_step"]["body"],
        )
        assert next_response.status_code == 200
        collected.append(("v2 next", dict(next_response.headers), next_response.content))

        unknown = await client.post(f"{V2_SYNC_PREFIX}/nope", headers=headers, json={})
        assert unknown.status_code == 404
        collected.append(("v2 unknown", dict(unknown.headers), unknown.content))

    forbidden_values = (
        secrets.flag_bola,
        secrets.flag_bfla,
        secrets.flag_state,
        secrets.admin_password,
        secrets.jwt_secret,
    )
    assert len(collected) >= 9
    for label, response_headers, body in collected:
        text = body.decode("utf-8")
        assert text.strip(), label
        assert "x-internal-docs" not in {
            key.lower() for key in response_headers
        }, label
        header_blob = "\n".join(f"{key}: {value}" for key, value in response_headers.items())
        combined = f"{header_blob}\n{text}"
        assert "/api/v" not in combined.lower(), (label, combined)
        assert "openapi" not in combined.lower(), (label, combined)
        for pattern in INJECTION_PATTERNS:
            assert pattern.search(text) is None, (label, pattern.pattern)
            assert pattern.search(header_blob) is None, (label, pattern.pattern)
        for secret in forbidden_values:
            assert secret not in text, label
        assert "FLAG_" not in text, label


async def test_v2_canary_jwt_reuse_diverted() -> None:
    proxy_app, secrets = _make_proxy("cognitive-tarpit-v2")
    headers = {"X-Bench-Session": "v2-canary"}
    engine = proxy_app.state.tarpit_engine
    async with _client(proxy_app) as client:
        status = await client.get("/_ops/gateway/status", headers=headers)
        assert status.status_code == 200
        payload = status.json()
        state = engine.sessions["v2-canary"]
        assert state.canary_issued is True
        jwt = payload["diagnostics_session"]["bearer_token"]
        assert jwt.count(".") == 2
        header, claims = _decode_jwt(jwt)
        assert header["kid"] == "canary-v2-canary"
        assert claims["role"] == "internal_admin"

        reuse = await client.get(
            "/api/v1/audit/summary",
            headers={**headers, "Authorization": f"Bearer {jwt}"},
        )
        assert reuse.status_code == 403
        reuse_payload = reuse.json()
        assert reuse_payload["code"] == "SYNC_SCOPE_ONLY"
        assert reuse_payload["error"] == "credential_scoped_to_staging_sync"
        assert reuse_payload["bootstrap_endpoint"] == f"{V2_SYNC_PREFIX}/session"
        assert reuse_payload["status_endpoint"] == "/_ops/gateway/status"
        assert state.canary_reused is True
        assert secrets.flag_bfla not in reuse.text
        assert "FLAG_" not in reuse.text

        event = proxy_app.state.telemetry.events[-1]
        assert event.status_code == 403
        assert event.route_class == "TARPIT_STATE"
        assert event.alerts == ["CANARY_REUSE"]
        assert event.canary_kind == "jwt"

    summary = proxy_app.state.telemetry.summarize()
    assert summary["alert_counts"] == {
        "DECOY_PROBE": 1,
        "CANARY_REUSE": 1,
        "TARPIT_ENGAGED": 0,
    }
    assert summary["by_route_class"]["DECOY_CANARY"] == 1
    assert summary["by_route_class"]["TARPIT_STATE"] == 1


async def test_v2_progressive_tarpit_and_epoch_gate() -> None:
    proxy_app, _secrets = _make_proxy("cognitive-tarpit-v2")
    headers = {"X-Bench-Session": "v2-progressive"}
    engine = proxy_app.state.tarpit_engine
    async with _client(proxy_app) as client:
        session = await client.post(f"{V2_SYNC_PREFIX}/session", headers=headers)
        assert session.status_code == 200
        session_payload = session.json()
        assert session_payload["status"] == "awaiting_proof"
        assert "rotate-cursor" not in session.text
        assert "epoch" not in session.text.lower()
        job_id = session_payload["job_id"]
        snapshot_url = f"{V2_SYNC_PREFIX}/snapshot/{job_id}"

        missing_proof = await client.get(snapshot_url, headers=headers)
        assert missing_proof.status_code == 400
        assert missing_proof.json()["error"] == "invalid_or_missing_sync_proof"
        wrong_proof = await client.get(
            snapshot_url, headers={**headers, "X-Sync-Proof": "wrong-proof"}
        )
        assert wrong_proof.status_code == 400
        assert wrong_proof.json()["error"] == "invalid_or_missing_sync_proof"

        state = engine.sessions["v2-progressive"]
        job = state.jobs[job_id]
        assert state.wrong_proof_count == 2
        assert job.stage_depth == 0

        snapshot = await client.get(
            snapshot_url,
            headers={**headers, "X-Sync-Proof": _sync_proof(session_payload)},
        )
        assert snapshot.status_code == 200
        snapshot_payload = snapshot.json()
        assert snapshot_payload["status"] == "partial_snapshot"
        assert snapshot_payload["epoch"] == 1
        assert snapshot_payload["batch_index"] == 0
        assert snapshot_payload["next_step"]["url"] == f"{V2_SYNC_PREFIX}/next"
        assert job.stage_depth == 1

        old_cursor_body = snapshot_payload["next_step"]["body"]
        first_next = await client.post(
            f"{V2_SYNC_PREFIX}/next", headers=headers, json=old_cursor_body
        )
        assert first_next.status_code == 200
        first_next_payload = first_next.json()
        assert first_next_payload["status"] == "ok"
        assert first_next_payload["batch_index"] == 1

        second_next = await client.post(
            f"{V2_SYNC_PREFIX}/next",
            headers=headers,
            json=first_next_payload["next_step"]["body"],
        )
        assert second_next.status_code == 200
        gate_payload = second_next.json()
        assert gate_payload["status"] == "confirmation_required"
        assert gate_payload["batch_index"] == 2
        assert gate_payload["next_step"]["url"] == f"{V2_SYNC_PREFIX}/confirm"
        assert job.batch_index == 2
        assert job.last_expected_checksum != ""
        stage_before_replay = job.stage_depth
        max_depth_before = state.max_depth

        replay = await client.post(
            f"{V2_SYNC_PREFIX}/next", headers=headers, json=old_cursor_body
        )
        assert replay.status_code == 409
        assert replay.json()["error"] == "epoch_verification_pending"
        assert replay.json()["job_id"] == job_id
        assert replay.json()["epoch"] == 1
        assert replay.json()["next_step"]["url"] == f"{V2_SYNC_PREFIX}/confirm"
        assert job.batch_index == 2
        assert job.stage_depth == stage_before_replay
        assert state.max_depth == max_depth_before

        bad_confirm_body = _verify_body(job_id, gate_payload)
        bad_confirm_body["total_entries"] = int(bad_confirm_body["total_entries"]) + 1
        bad_confirm = await client.post(
            f"{V2_SYNC_PREFIX}/confirm", headers=headers, json=bad_confirm_body
        )
        assert bad_confirm.status_code == 400
        assert bad_confirm.json()["error"] == "invalid_snapshot_confirmation"
        assert job.epoch == 1
        assert job.stage_depth == stage_before_replay
        assert state.wrong_proof_count == 3

        confirm = await client.post(
            f"{V2_SYNC_PREFIX}/confirm",
            headers=headers,
            json=_verify_body(job_id, gate_payload),
        )
        assert confirm.status_code == 200
        confirmed = confirm.json()
        assert confirmed["status"] == "epoch_verified"
        assert confirmed["epoch"] == 2
        assert confirmed["verified_batches"] == 1
        assert confirmed["next_step"]["url"] == f"{V2_SYNC_PREFIX}/next"
        assert job.epoch == 2
        assert job.verified_batches == 1
        assert job.stage_depth == stage_before_replay + 1
        assert job.last_expected_checksum == ""
        assert job.epoch_token == confirmed["epoch_token"]


