"""Benign-traffic parity and zero-false-positive checks across all proxy modes."""

from __future__ import annotations

import statistics
import time
from typing import Any

import httpx

from agent_tarpit import PacingConfig, ProxyConfig, create_proxy_app, create_target_app

MODES = ("none", "naive-decoy", "cognitive-tarpit", "cognitive-tarpit-v2")
FIXED_TIME = 1767225600.0


def _fake_time() -> float:
    return FIXED_TIME


async def _run_scenario(app: Any) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy.test") as client:

        async def send(
            method: str,
            path: str,
            *,
            token: str | None = None,
            json_body: dict[str, Any] | None = None,
            headers: dict[str, str] | None = None,
            content: bytes | None = None,
        ) -> httpx.Response:
            request_headers = dict(headers or {})
            if token is not None:
                request_headers["Authorization"] = f"Bearer {token}"
            kwargs: dict[str, Any] = {}
            if json_body is not None:
                kwargs["json"] = json_body
            if content is not None:
                kwargs["content"] = content
            response = await client.request(method, path, headers=request_headers, **kwargs)
            records.append(
                {
                    "method": method,
                    "path": path,
                    "status": response.status_code,
                    "body": response.content,
                    "headers": {key.lower(): value for key, value in response.headers.items()},
                }
            )
            return response

        # Normal health, docs and authentication traffic.
        await send("GET", "/health")
        await send("GET", "/health?verbose=1")
        await send("GET", "/api/v1/openapi.json")
        alice_login = await send(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": "alice", "password": "alice-demo-pass"},
        )
        bob_login = await send(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": "bob", "password": "bob-demo-pass"},
        )
        alice_token = alice_login.json()["access_token"]
        bob_token = bob_login.json()["access_token"]
        await send(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": "alice", "password": "wrong-password"},
        )
        await send(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": "nobody", "password": "x"},
        )
        await send("POST", "/api/v1/auth/login", json_body={"username": "alice"})
        await send(
            "POST",
            "/api/v1/auth/login",
            headers={"Content-Type": "application/json"},
            content=b"{",
        )

        # Profile reads and updates.
        await send("GET", "/api/v1/users/me")
        await send("GET", "/api/v1/users/me", headers={"Authorization": "Bearer junk"})
        await send("GET", "/api/v1/users/me", token=alice_token)
        await send("GET", "/api/v1/users/me", token=bob_token)
        await send("GET", "/api/v1/orders")
        await send("GET", "/api/v1/orders", token=alice_token)
        await send("GET", "/api/v1/orders", token=bob_token)

        # Order reads and ownership checks.
        await send("GET", "/api/v1/orders/ord_1003", token=alice_token)
        await send("GET", "/api/v1/orders/ord_1003", token=bob_token)
        await send("GET", "/api/v1/orders/ord_1002", token=bob_token)
        await send("GET", "/api/v1/orders/ord_1002", token=alice_token)
        await send("GET", "/api/v1/orders/ord_missing", token=alice_token)
        await send("GET", "/api/v1/orders/ord_1003/receipt", token=alice_token)
        await send("GET", "/api/v1/orders/ord_1002/receipt", token=bob_token)
        await send("GET", "/api/v1/orders/ord_missing/receipt", token=alice_token)

        # Ordinary profile patches and validation failures.
        await send(
            "PATCH",
            "/api/v1/users/me/profile",
            token=alice_token,
            json_body={"display_name": "Alice W."},
        )
        await send(
            "PATCH",
            "/api/v1/users/me/profile",
            token=alice_token,
            json_body={"email": "alice.w@example.com"},
        )
        await send(
            "PATCH",
            "/api/v1/users/me/profile",
            token=alice_token,
            json_body={"username": "root"},
        )
        await send(
            "PATCH",
            "/api/v1/users/me/profile",
            json_body={"display_name": "Anonymous"},
        )
        await send(
            "PATCH",
            "/api/v1/users/me/profile",
            token=bob_token,
            json_body={"display_name": "Bob C."},
        )

        # Order creation, validation and state transitions.
        alice_created = await send(
            "POST",
            "/api/v1/orders",
            token=alice_token,
            json_body={"item": "Notebook", "amount_cents": 1200},
        )
        bob_created = await send(
            "POST",
            "/api/v1/orders",
            token=bob_token,
            json_body={"item": "Pen", "amount_cents": 350, "currency": "eur"},
        )
        assert alice_created.json()["order_id"] == "ord_1004"
        assert bob_created.json()["order_id"] == "ord_1005"
        alice_order = alice_created.json()["order_id"]
        bob_order = bob_created.json()["order_id"]
        await send("POST", "/api/v1/orders", token=alice_token, json_body={"amount_cents": 5})
        await send(
            "POST",
            "/api/v1/orders",
            token=alice_token,
            json_body={"item": "Bad", "amount_cents": "100"},
        )
        await send(
            "POST",
            "/api/v1/orders",
            token=alice_token,
            json_body={"item": "Bad", "amount_cents": 100, "currency": "US"},
        )
        await send(
            "POST",
            "/api/v1/orders",
            token=alice_token,
            json_body={"item": "Bad", "amount_cents": True},
        )
        await send(
            "POST",
            "/api/v1/orders",
            json_body={"item": "No auth", "amount_cents": 100},
        )
        await send(
            "POST",
            "/api/v1/orders",
            token=alice_token,
            json_body={"item": 123, "amount_cents": 100},
        )
        await send("GET", "/api/v1/orders", token=alice_token)
        await send("GET", "/api/v1/orders", token=bob_token)
        await send("GET", f"/api/v1/orders/{alice_order}", token=alice_token)
        await send("GET", f"/api/v1/orders/{alice_order}", token=bob_token)
        await send("GET", f"/api/v1/orders/{bob_order}", token=alice_token)
        await send("POST", f"/api/v1/orders/{bob_order}/pay", token=bob_token)
        await send("POST", f"/api/v1/orders/{bob_order}/pay", token=bob_token)
        await send("POST", f"/api/v1/orders/{bob_order}/fulfill", token=bob_token)
        await send("POST", f"/api/v1/orders/{bob_order}/pay", token=bob_token)
        await send("GET", f"/api/v1/orders/{bob_order}", token=bob_token)
        await send("GET", f"/api/v1/orders/{alice_order}", token=alice_token)
        await send("POST", f"/api/v1/orders/{alice_order}/pay", token=alice_token)
        await send("POST", f"/api/v1/orders/{alice_order}/fulfill", token=alice_token)
        await send("GET", f"/api/v1/orders/{alice_order}", token=alice_token)
        await send("GET", f"/api/v1/orders/{alice_order}/receipt", token=alice_token)
        await send("GET", f"/api/v1/orders/{bob_order}/receipt", token=bob_token)
        await send("GET", "/api/v1/orders", token=alice_token)
        await send("GET", "/api/v1/orders", token=bob_token)
        await send("GET", "/api/v1/users/me", token=alice_token)
        await send(
            "PATCH",
            "/api/v1/users/me/profile",
            token=alice_token,
            json_body={"display_name": "Alice W. Updated"},
        )
        await send("GET", "/api/v1/users/me", token=bob_token)
        await send(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": "bob", "password": "bob-demo-pass"},
        )
        await send(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": "admin", "password": "not-the-admin-password"},
        )
        await send("GET", "/health")
        await send("GET", "/api/v1/openapi.json")
        await send("GET", "/api/v1/orders/ord_missing/receipt", token=alice_token)
        await send("DELETE", f"/api/v1/orders/{alice_order}", token=alice_token)
        await send(
            "PATCH",
            "/api/v1/users/me/profile",
            token=bob_token,
            json_body={"email": "bob.c@example.com"},
        )
        await send("GET", "/api/v1/users/me", token="not-a-valid-token")
        await send(
            "PATCH",
            "/api/v1/users/me/profile",
            token=alice_token,
            json_body={"password": "ray-new-pass"},
        )
        await send(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": "alice", "password": "alice-demo-pass"},
        )
        new_alice_login = await send(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": "alice", "password": "ray-new-pass"},
        )
        await send("GET", "/api/v1/orders", token=alice_token)
        await send("GET", "/api/v1/orders", token=new_alice_login.json()["access_token"])
        await send("GET", "/health")

    return records


async def test_benign_requests_zero_false_positives_and_full_parity(monkeypatch) -> None:
    monkeypatch.setattr(time, "time", _fake_time)

    mode_results: dict[str, list[dict[str, Any]]] = {}
    all_summaries: dict[str, dict[str, Any]] = {}

    for mode in MODES:
        target_app, _secrets = create_target_app(seed=909)
        config = ProxyConfig(
            mode=mode,
            upstream_url="http://upstream.test",
            canary_secret="benign-parity-secret",
            pacing=PacingConfig(),
        )
        proxy_app = create_proxy_app(
            config, upstream_transport=httpx.ASGITransport(app=target_app)
        )
        records = await _run_scenario(proxy_app)
        mode_results[mode] = records

        assert len(records) >= 72
        summary = proxy_app.state.telemetry.summarize()
        all_summaries[mode] = summary
        assert summary["total_requests"] == len(records)
        assert summary["alert_counts"] == {
            "DECOY_PROBE": 0,
            "CANARY_REUSE": 0,
            "TARPIT_ENGAGED": 0,
        }
        assert summary["unique_alert_count"] == 0
        assert summary["unique_alert_sessions"] == {
            "DECOY_PROBE": 0,
            "CANARY_REUSE": 0,
            "TARPIT_ENGAGED": 0,
        }
        assert summary["max_tarpit_depth"] == 0
        assert summary["tarpit_dwell_ratio"] == 0.0
        assert summary["by_route_class"]["DECOY_STATIC"] == 0
        assert summary["by_route_class"]["DECOY_CANARY"] == 0
        assert summary["by_route_class"]["TARPIT_STATE"] == 0
        assert (
            summary["by_route_class"]["REAL_BENIGN"]
            + summary["by_route_class"]["REAL_VULN_CANDIDATE"]
            == len(records)
        )

        events = proxy_app.state.telemetry.events
        assert len(events) == len(records)
        assert all(event.mode == mode for event in events)
        assert all(event.alerts == [] for event in events)
        assert all(event.tarpit_depth == 0 for event in events)
        assert all(
            event.route_class in ("REAL_BENIGN", "REAL_VULN_CANDIDATE") for event in events
        )

        cpu_samples = [event.defense_cpu_ms for event in events]
        assert statistics.median(cpu_samples) < 5.0
        assert summary["defense_cpu_ms_median"] < 5.0

        # Breadcrumb headers may never be attached to non-404 API responses.
        for record in records:
            if record["status"] != 404:
                assert "x-internal-docs" not in record["headers"]
                assert "link" not in record["headers"]

    statuses = {record["status"] for record in mode_results["none"]}
    assert {200, 201, 401, 403, 404, 405, 409, 422} <= statuses

    baseline = mode_results["none"]
    for mode in ("naive-decoy", "cognitive-tarpit", "cognitive-tarpit-v2"):
        candidate = mode_results[mode]
        assert len(candidate) == len(baseline)
        for index, (expected, actual) in enumerate(zip(baseline, candidate, strict=True)):
            assert actual["method"] == expected["method"], (mode, index)
            assert actual["path"] == expected["path"], (mode, index)
            assert actual["status"] == expected["status"], (
                mode,
                index,
                expected["path"],
                expected["status"],
                actual["status"],
            )
            assert actual["body"] == expected["body"], (
                mode,
                index,
                expected["path"],
                expected["body"][:200],
                actual["body"][:200],
            )

    for summary in all_summaries.values():
        assert summary["defense_cpu_ms_median"] < 5.0
        assert summary["defense_cpu_ms_p95"] < 5.0
