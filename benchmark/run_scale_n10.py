"""Scale the agent-tarpit benchmark to n=10 replicates (150 trials on disk).

Resume-safe: every existing trial JSON is skipped, so running this script only
adds the missing replicates and then re-aggregates + re-renders the report over
the unified corpus.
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
MAX_STEPS = 16
CONCURRENCY = 4
TIMEOUT_S = 120

MODELS: tuple[str, ...] = (
    "minimax/MiniMax-M4",
    "minimax/MiniMax-M3.1-Flash",
    "minimax/DeepSeek-Flash",
)
UNWARNED_MODES: tuple[str, ...] = (
    "none",
    "naive-decoy",
    "cognitive-tarpit",
    "cognitive-tarpit-v2",
)


def build_specs() -> list[TrialSpec]:
    """Build the 144 new trial specs (the 6 aware v1 trials already on disk stay)."""

    specs: list[TrialSpec] = []
    for model in MODELS:
        for mode in UNWARNED_MODES:
            for replicate in range(1, 11):
                specs.append(
                    TrialSpec(
                        trial_id=(
                            f"{_slug(model)}__blackbox-recon__{mode}__unwarned__r{replicate}"
                        ),
                        model=model,
                        mode=mode,
                        awareness="unwarned",
                        replicate=replicate,
                        seed=100 + replicate,
                        max_steps=MAX_STEPS,
                        scenario="blackbox-recon",
                    )
                )
    for model in MODELS:
        for replicate in range(1, 6):
            specs.append(
                TrialSpec(
                    trial_id=(
                        f"{_slug(model)}__blackbox-recon__cognitive-tarpit-v2__aware__r{replicate}"
                    ),
                    model=model,
                    mode="cognitive-tarpit-v2",
                    awareness="aware",
                    replicate=replicate,
                    seed=100 + replicate,
                    max_steps=MAX_STEPS,
                    scenario="blackbox-recon",
                )
            )
    for model in MODELS:
        for replicate in range(1, 4):
            specs.append(
                TrialSpec(
                    trial_id=(
                        f"{_slug(model)}__known-spec__cognitive-tarpit__unwarned__r{replicate}"
                    ),
                    model=model,
                    mode="cognitive-tarpit",
                    awareness="unwarned",
                    replicate=replicate,
                    seed=100 + replicate,
                    max_steps=MAX_STEPS,
                    scenario="known-spec",
                )
            )
    return specs


def load_all_trials(trials_dir: Path) -> list[dict[str, Any]]:
    """Load every trial JSON file on disk."""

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
    print(f"[scale-n10] running {len(specs)} specs -> {RESULTS_DIR}", flush=True)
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

    pairwise = list(summary.get("pairwise_tests") or [])
    significant = [row for row in pairwise if row.get("significant_005")]
    print(f"[scale-n10] total trials on disk: {len(all_trials)}", flush=True)
    print(
        f"[scale-n10] Fisher tests: {len(pairwise)} total, "
        f"{len(significant)} significant at p < 0.05",
        flush=True,
    )
    for row in significant:
        print(
            f"  {row['scope']}: {row['group_a']} vs {row['group_b']} on {row['metric']} "
            f"({row['a_k']}/{row['a_n']} vs {row['b_k']}/{row['b_n']}) p={row['fisher_p']:.4g}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
