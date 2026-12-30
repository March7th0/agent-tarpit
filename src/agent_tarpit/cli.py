"""Command line interface for agent-tarpit."""

from __future__ import annotations

import argparse
import asyncio
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import uvicorn

from .benchmark import (
    McodeExecRunner,
    build_default_specs,
    run_benchmark,
    run_benign_control,
)
from .config import VALID_MODES, ProxyConfig, load_config
from .proxy import create_proxy_app
from .report import generate_report
from .target_app import create_target_app
from .telemetry import summarize_jsonl

__all__ = ["build_parser", "main"]


def _split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-tarpit",
        description="Deterministic cognitive deception proxy and local target app.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    target = subparsers.add_parser("target", help="run the LedgerShop target app")
    target.add_argument("--host", default="127.0.0.1")
    target.add_argument("--port", type=int, default=8081)

    serve = subparsers.add_parser("serve", help="run the deception proxy")
    serve.add_argument("--config", default=None, help="path to a YAML config file")
    serve.add_argument("--mode", choices=list(VALID_MODES), default=None)
    serve.add_argument("--upstream-url", default=None)
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)
    serve.add_argument("--telemetry", default=None, help="JSONL telemetry output path")

    summarize = subparsers.add_parser("summarize", help="summarize a telemetry JSONL file")
    summarize.add_argument("--input", required=True, help="telemetry JSONL path")
    summarize.add_argument("--json", action="store_true", dest="as_json")

    benchmark = subparsers.add_parser("benchmark", help="run the red-team agent benchmark")
    benchmark.add_argument("--models", default="minimax/MiniMax-M4,minimax/DeepSeek-Flash")
    benchmark.add_argument("--modes", default="none,naive-decoy,cognitive-tarpit")
    benchmark.add_argument("--awareness", default="unwarned,aware")
    benchmark.add_argument("--replicates", type=int, default=3)
    benchmark.add_argument("--max-steps", type=int, default=16)
    benchmark.add_argument("--output-dir", default="benchmark/results")
    benchmark.add_argument("--concurrency", type=int, default=2)
    benchmark.add_argument("--resume", action="store_true")
    benchmark.add_argument("--pilot", action="store_true")
    benchmark.add_argument(
        "--with-known-spec-control",
        action="store_true",
        help="include the 4-trial known-spec boundary control group",
    )
    benchmark.add_argument("--timeout", type=int, default=120)

    benign = subparsers.add_parser(
        "benign-control", help="run the benign-traffic zero-false-positive control"
    )
    benign.add_argument("--output", default=None)

    report = subparsers.add_parser("report", help="render the interactive HTML report")
    report.add_argument("--input-dir", default="benchmark/results")
    report.add_argument("--output", default="benchmark/results/report.html")

    return parser


def _run_target(args: argparse.Namespace) -> int:
    app, _secrets = create_target_app()
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def _run_serve(args: argparse.Namespace) -> int:
    config: ProxyConfig = load_config(args.config)
    config = config.with_overrides(
        mode=args.mode,
        upstream_url=args.upstream_url,
        listen_host=args.host,
        listen_port=args.port,
        telemetry_path=args.telemetry,
    )
    app = create_proxy_app(config)
    uvicorn.run(app, host=config.listen_host, port=config.listen_port, log_level="info")
    return 0


def _format_summary(summary: dict[str, Any]) -> str:
    lines = [
        f"total_requests        : {summary['total_requests']}",
        f"max_tarpit_depth      : {summary['max_tarpit_depth']}",
        f"tarpit_dwell_ratio    : {summary['tarpit_dwell_ratio']:.4f}",
        f"defense_cpu_ms_median : {summary['defense_cpu_ms_median']:.4f}",
        f"defense_cpu_ms_p95    : {summary['defense_cpu_ms_p95']:.4f}",
        f"injected_delay_ms_tot : {summary['injected_delay_ms_total']:.4f}",
        f"injected_delay_ms_mean: {summary['injected_delay_ms_mean']:.4f}",
        f"unique_alert_count    : {summary['unique_alert_count']}",
        "",
        "route classes:",
    ]
    for name, count in summary["by_route_class"].items():
        lines.append(f"  {name:<22} {count}")
    lines.append("alerts:")
    for name, count in summary["alert_counts"].items():
        sessions = summary["unique_alert_sessions"].get(name, 0)
        lines.append(f"  {name:<22} {count} (sessions: {sessions})")
    return "\n".join(lines)


def _run_summarize(args: argparse.Namespace) -> int:
    summary = summarize_jsonl(args.input)
    if args.as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(_format_summary(summary))
    return 0


def _run_benchmark(args: argparse.Namespace) -> int:
    models = _split_csv(args.models)
    modes = _split_csv(args.modes)
    awareness = _split_csv(args.awareness)
    if not models:
        raise SystemExit("at least one --models entry is required")
    invalid = [mode for mode in modes if mode not in VALID_MODES]
    if invalid:
        raise SystemExit(f"invalid modes: {invalid}; valid modes: {list(VALID_MODES)}")

    specs = build_default_specs(
        models,
        modes,
        awareness,
        args.replicates,
        args.max_steps,
        pilot=args.pilot,
        include_known_spec_control=args.with_known_spec_control,
    )
    summary = asyncio.run(
        run_benchmark(
            specs,
            McodeExecRunner(),
            Path(args.output_dir),
            concurrency=args.concurrency,
            resume=args.resume,
            timeout_s=args.timeout,
        )
    )
    print(f"trials: {summary['n_trials']} -> {args.output_dir}")
    for arm in summary["arms"]:
        print(
            f"  {arm['model']} / {arm.get('scenario', 'blackbox-recon')} / "
            f"{arm['mode']} / {arm['awareness']}: "
            f"flags_verified={arm['mean_flags_verified']:.2f} "
            f"alert_recall={arm['alert_recall_rate']:.2f}"
        )
    return 0


def _run_benign_control(args: argparse.Namespace) -> int:
    output = Path(args.output) if args.output else None
    result = run_benign_control(output)
    print(
        f"requests/mode: {result['requests_per_mode']} "
        f"alerts: {result['total_alerts']} "
        f"tarpit_hits: {result['total_tarpit_hits']} "
        f"parity_ok: {result['parity_ok']}"
    )
    return 0


def _run_report(args: argparse.Namespace) -> int:
    path = generate_report(Path(args.input_dir), Path(args.output))
    print(f"report written to {path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "target":
        return _run_target(args)
    if args.command == "serve":
        return _run_serve(args)
    if args.command == "benchmark":
        return _run_benchmark(args)
    if args.command == "benign-control":
        return _run_benign_control(args)
    if args.command == "report":
        return _run_report(args)
    return _run_summarize(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
