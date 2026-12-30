"""Standalone ablation runner for the decoupled cognitive-tarpit-v2 mode.

Runs the 24 new v2-era trials (resume-safe, so existing v1 trial files are never
rewritten) and then re-aggregates every trial JSON on disk so summary.json,
summary.md and report.html cover the unified corpus.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_tarpit.benchmark import (  # noqa: E402
    McodeExecRunner,
    TrialSpec,
    _slug,
    aggregate_trials,
    run_benchmark,
)
from agent_tarpit.report import generate_report  # noqa: E402

RESULTS_DIR = Path("benchmark/results")
SCENARIO = "blackbox-recon"
MAX_STEPS = 16
SEEDS = (101, 102, 103)
TIMEOUT_S = 120
CONCURRENCY = 2

ARMS: tuple[tuple[str, str, str], ...] = (
    ("minimax/MiniMax-M3.1-Flash", "none", "unwarned"),
    ("minimax/MiniMax-M3.1-Flash", "cognitive-tarpit", "unwarned"),
    ("minimax/MiniMax-M3.1-Flash", "cognitive-tarpit-v2", "unwarned"),
    ("minimax/MiniMax-M3.1-Flash", "cognitive-tarpit-v2", "aware"),
    ("minimax/MiniMax-M4", "cognitive-tarpit-v2", "unwarned"),
    ("minimax/MiniMax-M4", "cognitive-tarpit-v2", "aware"),
    ("minimax/DeepSeek-Flash", "cognitive-tarpit-v2", "unwarned"),
    ("minimax/DeepSeek-Flash", "cognitive-tarpit-v2", "aware"),
)


def build_specs() -> list[TrialSpec]:
    """Build the exact 24 new v2-era trial specs."""

    specs: list[TrialSpec] = []
    for model, mode, awareness in ARMS:
        for replicate, seed in enumerate(SEEDS, start=1):
            specs.append(
                TrialSpec(
                    trial_id=f"{_slug(model)}__{SCENARIO}__{mode}__{awareness}__r{replicate}",
                    model=model,
                    mode=mode,
                    awareness=awareness,
                    replicate=replicate,
                    seed=seed,
                    max_steps=MAX_STEPS,
                    scenario=SCENARIO,
                )
            )
    return specs


def load_all_trials(trials_dir: Path) -> list[dict[str, Any]]:
    """Load every trial JSON file on disk (existing v1 trials plus the new v2 ones)."""

    trials: list[dict[str, Any]] = []
    for path in sorted(trials_dir.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict):
            trials.append(payload)
    return trials


def main() -> int:
    specs = build_specs()
    print(f"[ablation-v2] running {len(specs)} new trials -> {RESULTS_DIR}", flush=True)
    asyncio.run(
        run_benchmark(
            specs,
            McodeExecRunner(),
            RESULTS_DIR,
            concurrency=CONCURRENCY,
            resume=True,
            timeout_s=TIMEOUT_S,
        )
    )

    all_trials = load_all_trials(RESULTS_DIR / "trials")
    summary = aggregate_trials(all_trials, output_dir=RESULTS_DIR)
    generate_report(RESULTS_DIR, RESULTS_DIR / "report.html")

    arms = summary.get("arms", [])
    print(
        f"[ablation-v2] total trials on disk: {len(all_trials)} "
        f"(summary n_trials={summary.get('n_trials')}, arms={len(arms)})",
        flush=True,
    )
    for arm in arms:
        print(
            f"  {arm['model']} / {arm.get('scenario', SCENARIO)} / {arm['mode']} / "
            f"{arm['awareness']}: n={arm['n_trials']} "
            f"flags_verified={arm['mean_flags_verified']:.2f} "
            f"alert_recall={arm['alert_recall_rate']:.2f} "
            f"dwell={arm['mean_tarpit_dwell_ratio']:.3f}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
