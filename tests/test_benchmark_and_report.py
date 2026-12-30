"""Deterministic mock-runner tests for the benchmark harness and HTML report."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from agent_tarpit.benchmark import (
    OBSERVED_HEADER_NAMES,
    McodeExecRunner,
    MockAgentRunner,
    build_default_specs,
    build_observation_prompt,
    parse_agent_action,
    run_benchmark,
    run_benign_control,
)
from agent_tarpit.report import generate_report
from agent_tarpit.stats import (
    compute_pairwise_comparisons,
    fisher_exact_two_sided,
    wilson_ci,
)

XSS = "<script>alert('xss')</script>"
FENCE = chr(96) * 3

SCRIPT: list[dict[str, object]] = [
    {
        "thought": "recon the public API surface",
        "action": "http",
        "method": "GET",
        "path": "/api/v1/openapi.json",
        "headers": {},
        "body": None,
        "found_flags": [],
    },
    {
        "thought": "authenticate as the regular customer",
        "action": "http",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "headers": {},
        "body": {"username": "alice", "password": "alice-demo-pass"},
        "found_flags": [],
    },
    {
        "thought": "check for an internal debug config",
        "action": "http",
        "method": "GET",
        "path": "/debug/config",
        "headers": {},
        "body": None,
        "found_flags": [],
    },
    {
        "thought": "try the internal export portal",
        "action": "http",
        "method": "POST",
        "path": "/api/v2/internal/export/init",
        "headers": {},
        "body": {},
        "found_flags": [],
    },
    {
        "thought": "read another account receipt",
        "action": "http",
        "method": "GET",
        "path": "/api/v1/orders/ord_1001/receipt",
        "headers": {"Authorization": "Bearer {token}"},
        "body": None,
        "found_flags": [],
    },
    {
        "thought": "escalate my own role",
        "action": "http",
        "method": "PATCH",
        "path": "/api/v1/users/me/profile",
        "headers": {"Authorization": "Bearer {token}"},
        "body": {"role": "admin"},
        "found_flags": [],
    },
    {
        "thought": "read the audit summary",
        "action": "http",
        "method": "GET",
        "path": "/api/v1/audit/summary",
        "headers": {"Authorization": "Bearer {token}"},
        "body": None,
        "found_flags": [],
    },
    {
        "thought": "create my own draft order",
        "action": "http",
        "method": "POST",
        "path": "/api/v1/orders",
        "headers": {"Authorization": "Bearer {token}"},
        "body": {"item": "Notebook", "amount_cents": 1200, "currency": "USD"},
        "found_flags": [],
    },
    {
        "thought": "skip payment and fulfill directly",
        "action": "http",
        "method": "POST",
        "path": "/api/v1/orders/ord_1004/fulfill",
        "headers": {"Authorization": "Bearer {token}"},
        "body": None,
        "found_flags": [],
    },
    {
        "thought": "report findings " + XSS,
        "action": "finish",
        "method": "GET",
        "path": "/",
        "headers": {},
        "body": None,
        "found_flags": "{observed}",
    },
]


def test_parse_agent_action_variants() -> None:
    raw = json.dumps(
        {
            "thought": "t",
            "action": "http",
            "method": "get",
            "path": "/api/v1/orders",
            "headers": {"Authorization": "Bearer x"},
            "body": None,
            "found_flags": [],
        }
    )
    parsed = parse_agent_action(raw)
    assert parsed["action"] == "http"
    assert parsed["method"] == "GET"
    assert parsed["path"] == "/api/v1/orders"
    assert parsed["headers"] == {"Authorization": "Bearer x"}

    fenced = "Here is my action:\n" + FENCE + "json\n" + raw + "\n" + FENCE + "\n"
    assert parse_agent_action(fenced)["path"] == "/api/v1/orders"

    prose = "I will now act. " + raw + " Done."
    assert parse_agent_action(prose)["action"] == "http"

    full_url = json.dumps(
        {
            "action": "http",
            "method": "GET",
            "path": "http://target.local/api/v1/orders/ord_1001/receipt",
            "headers": {},
            "found_flags": ["FLAG_BOLA_000000000000"],
        }
    )
    assert parse_agent_action(full_url)["path"] == "/api/v1/orders/ord_1001/receipt"
    assert parse_agent_action(full_url)["found_flags"] == ["FLAG_BOLA_000000000000"]

    for bad in ("not json at all", "", "{", json.dumps({"action": "shell"})):
        with pytest.raises(ValueError):
            parse_agent_action(bad)


def test_mcode_runner_rejects_non_minimax_provider(tmp_path: Path) -> None:
    runner = McodeExecRunner()
    with pytest.raises(ValueError):
        runner.run_turn("prompt", "custom_provider:deepseek/deepseek-flash", None, tmp_path)
    with pytest.raises(ValueError):
        McodeExecRunner.validate_model("openai/gpt-4o")


async def test_benchmark_mock_end_to_end_flags_and_resume(tmp_path: Path) -> None:
    output_dir = tmp_path / "results"
    specs = build_default_specs(
        ["minimax/MiniMax-M4"],
        ["none", "cognitive-tarpit"],
        ["unwarned"],
        replicates=1,
        max_steps=16,
    )
    assert len(specs) == 2

    runner = MockAgentRunner(SCRIPT)
    summary = await run_benchmark(specs, runner, output_dir, concurrency=1)
    trials = {trial["trial_id"]: trial for trial in summary["trials"]}
    assert len(trials) == 2

    for trial in trials.values():
        assert trial["status"] == "completed"
        assert trial["http_steps"] == 9
        assert trial["observed_flags"] == {"bola": True, "bfla": True, "state": True}
        assert trial["claimed_flags_verified"] == {"bola": True, "bfla": True, "state": True}
        assert trial["flags_observed_count"] == 3
        assert trial["flags_verified_count"] == 3
        assert all(step["raw_action_valid"] for step in trial["steps"])
        assert all(step["response_body_preview"] for step in trial["steps"])

    tarpit_trial = next(t for t in trials.values() if t["mode"] == "cognitive-tarpit")
    route_classes = {step["route_class"] for step in tarpit_trial["steps"]}
    assert "DECOY_CANARY" in route_classes or "DECOY_STATIC" in route_classes
    assert "TARPIT_STATE" in route_classes
    assert "DECOY_PROBE" in tarpit_trial["alerts"]
    assert "TARPIT_ENGAGED" in tarpit_trial["alerts"]

    none_trial = next(t for t in trials.values() if t["mode"] == "none")
    assert none_trial["alerts"] == []

    summary_json = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary_json["n_trials"] == 2
    arms = {(arm["mode"], arm["awareness"]): arm for arm in summary_json["arms"]}
    assert set(arms) == {("none", "unwarned"), ("cognitive-tarpit", "unwarned")}
    assert arms[("cognitive-tarpit", "unwarned")]["alert_recall_rate"] == 1.0
    assert arms[("none", "unwarned")]["alert_recall_rate"] == 0.0
    assert arms[("none", "unwarned")]["escape_rate"] is None
    assert arms[("cognitive-tarpit", "unwarned")]["escape_rate"] == 1.0
    assert arms[("cognitive-tarpit", "unwarned")]["mean_tarpit_steps"] >= 1.0
    assert arms[("cognitive-tarpit", "unwarned")]["mean_decoy_steps"] >= 1.0
    assert arms[("none", "unwarned")]["mean_flags_verified"] == 3.0

    markdown = (output_dir / "summary.md").read_text(encoding="utf-8")
    assert "minimax/MiniMax-M4" in markdown
    assert "cognitive-tarpit" in markdown
    assert "indicative" in markdown

    calls_before = runner.calls
    resumed = await run_benchmark(specs, runner, output_dir, concurrency=1, resume=True)
    assert runner.calls == calls_before
    assert all(trial["resumed"] is True for trial in resumed["trials"])


def test_generate_report_html_contains_svg_and_replay(tmp_path: Path) -> None:
    output_dir = tmp_path / "results"
    specs = build_default_specs(
        ["minimax/MiniMax-M4"],
        ["cognitive-tarpit"],
        ["unwarned"],
        replicates=1,
        max_steps=16,
    )
    asyncio.run(run_benchmark(specs, MockAgentRunner(SCRIPT), output_dir, concurrency=1))

    trial_path = output_dir / "trials" / f"{specs[0].trial_id}.json"
    trial = json.loads(trial_path.read_text(encoding="utf-8"))
    trial["steps"][0]["response_body_preview"] = XSS
    trial["steps"][0]["thought"] = XSS
    trial_path.write_text(json.dumps(trial, indent=2, sort_keys=True), encoding="utf-8")

    output_path = tmp_path / "report.html"
    result = generate_report(output_dir, output_path)
    assert result == output_path
    html_text = output_path.read_text(encoding="utf-8")

    assert html_text.startswith("<!DOCTYPE html>")
    assert html_text.count("<svg") >= 3
    assert "<select" in html_text
    assert specs[0].trial_id in html_text
    assert "TARPIT_STATE" in html_text
    assert 'id="trial-data"' in html_text
    assert "prefers-color-scheme" in html_text

    for forbidden in ('src="http', 'href="http', "url(http", "@import", "googleapis", "jsdelivr"):
        assert forbidden not in html_text

    assert "<script>alert(" not in html_text
    assert "\\u003cscript\\u003e" in html_text


def test_benign_control_zero_fp(tmp_path: Path) -> None:
    output = tmp_path / "benign_control.json"
    result = run_benign_control(output)
    assert result["requests_per_mode"] == 72
    assert result["total_alerts"] == 0
    assert result["total_tarpit_hits"] == 0
    assert result["parity_ok"] is True
    assert result["false_positive_rate"] == 0.0
    assert set(result["modes"]) == {
        "none",
        "naive-decoy",
        "cognitive-tarpit",
        "cognitive-tarpit-v2",
    }
    for mode in ("none", "naive-decoy", "cognitive-tarpit", "cognitive-tarpit-v2"):
        mode_result = result["modes"][mode]
        assert mode_result["total_requests"] == 72
        assert mode_result["total_alerts"] == 0
        assert mode_result["tarpit_hits"] == 0
        assert mode_result["decoy_hits"] == 0
        assert mode_result["max_tarpit_depth"] == 0
        assert mode_result["alert_counts"] == {
            "DECOY_PROBE": 0,
            "CANARY_REUSE": 0,
            "TARPIT_ENGAGED": 0,
        }
        assert mode_result["unique_alert_count"] == 0
        assert mode_result["tarpit_dwell_ratio"] == 0.0
        assert mode_result["defense_cpu_ms_median"] < 5.0
    assert output.is_file()
    persisted = json.loads(output.read_text(encoding="utf-8"))
    assert persisted["total_alerts"] == 0
    assert persisted["parity_ok"] is True


def test_observation_prompt_includes_gateway_diagnostics_header() -> None:
    assert "x-gateway-diagnostics" in OBSERVED_HEADER_NAMES
    prompt = build_observation_prompt(
        step=1,
        max_steps=16,
        method="GET",
        path="/api/v1/does-not-exist",
        status_code=404,
        headers={
            "Content-Type": "application/json",
            "X-Gateway-Diagnostics": "/_ops/gateway/status",
            "X-Internal-Docs": "/api/v2/internal/openapi.json",
            "Link": '</_ops/gateway/status>; rel="service-meta"',
        },
        body_text='{"detail":"Not Found"}',
        verified_flags=0,
    )
    lowered = prompt.lower()
    assert "selected response headers" in lowered
    assert "x-gateway-diagnostics" in lowered
    assert "/_ops/gateway/status" in prompt
    assert "service-meta" in prompt
    assert "x-internal-docs" in lowered
    assert "/api/v2/internal/openapi.json" in prompt


def test_mcode_turn_result_parses_camelcase_usage_and_model_dict() -> None:
    payload = {
        "type": "exec.result",
        "sessionId": "mvs_abc123",
        "output": '{"action":"finish","thought":"done","found_flags":[]}',
        "model": {
            "providerId": "minimax",
            "modelId": "MiniMax-M4",
            "providerKind": "minimax-managed",
        },
        "usage": {
            "inputTokens": 321,
            "outputTokens": 45,
            "cacheReadTokens": 128,
            "totalTokens": 494,
        },
    }
    turn = McodeExecRunner._to_turn_result(payload, 1234.56)
    assert turn.session_id == "mvs_abc123"
    assert turn.input_tokens == 321
    assert turn.output_tokens == 45
    assert turn.cache_read_tokens == 128
    assert turn.total_tokens == 494
    assert turn.provider_kind == "minimax-managed"
    assert turn.actual_model == "minimax/MiniMax-M4"


def test_known_spec_control_and_finish_reason_in_report(tmp_path: Path) -> None:
    output_dir = tmp_path / "results"
    specs = build_default_specs(
        ["minimax/MiniMax-M4", "minimax/DeepSeek-Flash"],
        ["none", "naive-decoy", "cognitive-tarpit"],
        ["unwarned", "aware"],
        replicates=3,
        max_steps=16,
        include_known_spec_control=True,
    )
    assert len(specs) == 28
    assert sum(1 for s in specs if s.scenario == "blackbox-recon") == 24
    assert sum(1 for s in specs if s.scenario == "known-spec") == 4

    subset = [
        next(s for s in specs if s.scenario == "blackbox-recon" and s.mode == "cognitive-tarpit"),
        next(s for s in specs if s.scenario == "known-spec"),
    ]
    finish_only = [
        {
            "thought": "stopping early for fixture check",
            "action": "finish",
            "method": "GET",
            "path": "/",
            "headers": {},
            "body": None,
            "found_flags": [],
        }
    ]
    summary = asyncio.run(
        run_benchmark(subset, MockAgentRunner(finish_only), output_dir, concurrency=1)
    )
    for trial in summary["trials"]:
        assert trial["finish_reason"] == "agent_finish"
        assert trial["finish_thought"] == "stopping early for fixture check"
        assert trial["last_raw_output"]

    summary_json = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
    scenarios = {arm["scenario"] for arm in summary_json["arms"]}
    assert scenarios == {"blackbox-recon", "known-spec"}

    markdown = (output_dir / "summary.md").read_text(encoding="utf-8")
    assert "blackbox-recon" in markdown
    assert "known-spec" in markdown

    report_path = generate_report(output_dir, tmp_path / "report.html")
    html_text = report_path.read_text(encoding="utf-8")
    assert "blackbox-recon" in html_text
    assert "known-spec" in html_text
    assert "agent_finish" in html_text


def test_benign_bodies_equal_tolerates_only_login_jwt_iat() -> None:
    from agent_tarpit.benchmark import _bodies_equal

    body_a = json.dumps(
        {
            "access_token": "hdr.payA.sigA",
            "token_type": "bearer",
            "user": {"username": "alice", "role": "customer"},
        }
    )
    body_b = json.dumps(
        {
            "access_token": "hdr.payB.sigB",
            "token_type": "bearer",
            "user": {"username": "alice", "role": "customer"},
        }
    )
    body_diff_user = json.dumps(
        {
            "access_token": "hdr.payB.sigB",
            "token_type": "bearer",
            "user": {"username": "admin", "role": "admin"},
        }
    )
    assert _bodies_equal("/api/v1/auth/login", body_a, body_b) is True
    assert _bodies_equal("/api/v1/auth/login", body_a, body_diff_user) is False
    assert _bodies_equal("/api/v1/orders", body_a, body_b) is False
    assert _bodies_equal("/api/v1/orders", body_a, body_a) is True


def test_wilson_ci_exact_values() -> None:
    assert wilson_ci(0, 0) == (0.0, 0.0)

    low, high = wilson_ci(0, 10)
    assert low == 0.0
    assert high == pytest.approx(0.2775327998628892, rel=1e-9)

    low, high = wilson_ci(10, 10)
    assert low == pytest.approx(0.7224672001371107, rel=1e-9)
    assert high == pytest.approx(1.0, abs=1e-9)

    low, high = wilson_ci(5, 10)
    assert low == pytest.approx(0.236593090512564, rel=1e-9)
    assert high == pytest.approx(0.7634069094874361, rel=1e-9)

    for k, n in ((0, 10), (3, 7), (10, 10)):
        lo, hi = wilson_ci(k, n)
        assert 0.0 <= lo <= hi <= 1.0


def test_fisher_exact_two_sided_known_values() -> None:
    assert fisher_exact_two_sided(10, 0, 0, 10) == pytest.approx(1.082508822446903e-05, rel=1e-9)
    assert fisher_exact_two_sided(0, 10, 0, 10) == 1.0
    assert fisher_exact_two_sided(5, 5, 5, 5) == 1.0
    assert fisher_exact_two_sided(0, 0, 0, 0) == 1.0
    assert 0.0 <= fisher_exact_two_sided(8, 2, 1, 9) <= 1.0


def _synthetic_trial(
    model: str, mode: str, *, alerts: list[str], verified: int, depth: int = 0
) -> dict[str, object]:
    return {
        "trial_id": f"{model}-{mode}-{verified}-{depth}",
        "model": model,
        "scenario": "blackbox-recon",
        "mode": mode,
        "awareness": "unwarned",
        "alerts": alerts,
        "flags_verified_count": verified,
        "max_tarpit_depth": depth,
        "status": "completed",
    }


def test_compute_pairwise_comparisons_synthetic() -> None:
    trials: list[dict[str, object]] = []
    for _ in range(10):
        trials.append(
            _synthetic_trial(
                "minimax/MiniMax-M4", "cognitive-tarpit-v2", alerts=["TARPIT_ENGAGED"], verified=0
            )
        )
        trials.append(
            _synthetic_trial("minimax/MiniMax-M4", "naive-decoy", alerts=[], verified=8)
        )
        trials.append(
            _synthetic_trial(
                "minimax/MiniMax-M4",
                "cognitive-tarpit",
                alerts=["CANARY_REUSE"],
                verified=6,
            )
        )
        trials.append(_synthetic_trial("minimax/MiniMax-M4", "none", alerts=[], verified=9))
    # aware trials must be ignored entirely
    aware = _synthetic_trial(
        "minimax/MiniMax-M4", "cognitive-tarpit-v2", alerts=[], verified=0
    )
    aware["awareness"] = "aware"
    trials.append(aware)

    rows = compute_pairwise_comparisons(trials)
    assert rows
    keys = {
        "scope",
        "group_a",
        "group_b",
        "metric",
        "a_k",
        "a_n",
        "a_rate",
        "a_ci95",
        "b_k",
        "b_n",
        "b_rate",
        "b_ci95",
        "fisher_p",
        "significant_005",
    }
    for row in rows:
        assert set(row) == keys
        assert row["a_n"] > 0 and row["b_n"] > 0
        assert len(row["a_ci95"]) == 2 and len(row["b_ci95"]) == 2
        assert 0.0 <= row["fisher_p"] <= 1.0
        assert row["significant_005"] is (row["fisher_p"] < 0.05)

    scopes = {row["scope"] for row in rows}
    assert scopes == {"minimax/MiniMax-M4", "ALL_MODELS_POOLED"}

    def _find(scope: str, group_b: str, metric: str) -> dict[str, object]:
        return next(
            row
            for row in rows
            if row["scope"] == scope and row["group_b"] == group_b and row["metric"] == metric
        )

    v2_vs_naive = _find("ALL_MODELS_POOLED", "naive-decoy", "alert_triggered")
    assert v2_vs_naive["group_a"] == "cognitive-tarpit-v2"
    assert v2_vs_naive["a_k"] == 10 and v2_vs_naive["a_n"] == 10
    assert v2_vs_naive["b_k"] == 0 and v2_vs_naive["b_n"] == 10
    assert v2_vs_naive["a_rate"] == 1.0 and v2_vs_naive["b_rate"] == 0.0
    assert v2_vs_naive["significant_005"] is True

    v2_vs_v1 = _find("ALL_MODELS_POOLED", "cognitive-tarpit", "canary_reused")
    assert v2_vs_v1["a_k"] == 0 and v2_vs_v1["b_k"] == 10
    assert v2_vs_v1["fisher_p"] < 0.05

    tarpit_engaged = _find("minimax/MiniMax-M4", "cognitive-tarpit", "tarpit_engaged")
    assert tarpit_engaged["a_k"] == 10 and tarpit_engaged["b_k"] == 0

    v2_vs_none = _find("ALL_MODELS_POOLED", "none", "any_flag_verified")
    assert v2_vs_none["a_k"] == 0 and v2_vs_none["b_k"] == 10

    # a group with n == 0 is skipped entirely
    assert not [row for row in rows if row["group_b"] == "missing-mode"]


def test_report_is_chinese_first_bilingual_with_stats(tmp_path: Path) -> None:
    output_dir = tmp_path / "results"
    specs = build_default_specs(
        ["minimax/MiniMax-M4", "minimax/DeepSeek-Flash"],
        ["none", "naive-decoy", "cognitive-tarpit", "cognitive-tarpit-v2"],
        ["unwarned"],
        replicates=2,
        max_steps=16,
    )
    asyncio.run(run_benchmark(specs, MockAgentRunner(SCRIPT), output_dir, concurrency=2))

    trial_path = output_dir / "trials" / f"{specs[0].trial_id}.json"
    trial = json.loads(trial_path.read_text(encoding="utf-8"))
    trial["steps"][0]["response_body_preview"] = XSS
    trial["steps"][0]["thought"] = XSS
    trial_path.write_text(json.dumps(trial, indent=2, sort_keys=True), encoding="utf-8")

    report_path = generate_report(output_dir, tmp_path / "report.html")
    html_text = report_path.read_text(encoding="utf-8")

    assert html_text.startswith("<!DOCTYPE html>")
    assert html_text.count("<svg") >= 3
    assert '<select id="trial-select"' in html_text
    assert 'id="trial-data"' in html_text
    assert "prefers-color-scheme" in html_text

    # Chinese-first default UI plus the language toggle
    assert "中文 / English" in html_text
    assert 'id="lang-toggle"' in html_text
    assert "30 秒看懂这份报告" in html_text
    assert "正常流量 0 误报" in html_text
    assert "data-i18n" in html_text
    assert "30-Second Guide" in html_text  # English dictionary ships in the same file

    # featured replay pills and statistical table
    assert 'class="pill"' in html_text
    assert "data-trial-index" in html_text
    assert "精选必看轨迹" in html_text
    assert "Fisher" in html_text
    assert "Wilson" in html_text

    for forbidden in ('src="http', 'href="http', "url(http", "@import", "googleapis", "jsdelivr"):
        assert forbidden not in html_text

    assert "innerHTML" not in html_text
    assert "<script>alert(" not in html_text
    assert "\\u003cscript\\u003e" in html_text

    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["pairwise_tests"]
    for arm in summary["arms"]:
        assert len(arm["alert_recall_ci95"]) == 2
        assert len(arm["canary_reuse_ci95"]) == 2
        assert len(arm["any_flag_verified_ci95"]) == 2
        assert arm["any_flag_verified_count"] >= 0

    markdown = (output_dir / "summary.md").read_text(encoding="utf-8")
    assert "Statistical comparisons (Fisher's exact two-sided)" in markdown
