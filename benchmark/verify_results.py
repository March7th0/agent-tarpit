"""Reproducibility check for committed benchmark artifacts (dynamic, corpus-sized)."""

from __future__ import annotations

import json
import math
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_tarpit.benchmark import aggregate_trials  # noqa: E402
from agent_tarpit.report import generate_report  # noqa: E402

RESULTS = ROOT / "benchmark" / "results"
EXPECTED_MODES = {"none", "naive-decoy", "cognitive-tarpit", "cognitive-tarpit-v2"}
MIN_TRIALS = 52


def _assert_close(actual: object, expected: object, label: str) -> None:
    if isinstance(expected, float) and isinstance(actual, (int, float)):
        assert math.isclose(float(actual), expected, rel_tol=1e-9, abs_tol=1e-9), (
            f"{label}: {actual} != {expected}"
        )
    else:
        assert actual == expected, f"{label}: {actual!r} != {expected!r}"


def _assert_structure(actual: object, expected: object, label: str) -> None:
    """Recursively compare committed vs recomputed JSON structures."""

    if isinstance(expected, dict):
        assert isinstance(actual, dict), f"{label}: expected object, got {type(actual)}"
        assert set(actual) == set(expected), f"{label}: key mismatch"
        for key in expected:
            _assert_structure(actual[key], expected[key], f"{label}.{key}")
        return
    if isinstance(expected, list):
        assert isinstance(actual, list), f"{label}: expected list, got {type(actual)}"
        assert len(actual) == len(expected), f"{label}: length {len(actual)} != {len(expected)}"
        for index, (a_item, e_item) in enumerate(zip(actual, expected, strict=True)):
            _assert_structure(a_item, e_item, f"{label}[{index}]")
        return
    _assert_close(actual, expected, label)


def main() -> int:
    trial_paths = sorted((RESULTS / "trials").glob("*.json"))
    assert len(trial_paths) >= MIN_TRIALS, (
        f"expected at least {MIN_TRIALS} trial files, got {len(trial_paths)}"
    )
    trials: list[dict[str, Any]] = [
        json.loads(path.read_text(encoding="utf-8")) for path in trial_paths
    ]
    incomplete = [t["trial_id"] for t in trials if t.get("status") != "completed"]
    assert not incomplete, f"incomplete trials: {incomplete}"

    committed = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
    recomputed = aggregate_trials(trials)
    n_trials = len(trials)
    assert committed["n_trials"] == recomputed["n_trials"] == n_trials
    assert len(committed["arms"]) == len(recomputed["arms"])
    for arm_c, arm_r in zip(committed["arms"], recomputed["arms"], strict=True):
        assert arm_c.keys() == arm_r.keys()
        for key in arm_c:
            _assert_close(arm_r[key], arm_c[key], f"{arm_c['model']}/{arm_c['mode']}.{key}")

    assert "pairwise_tests" in committed, "summary.json is missing pairwise_tests"
    _assert_structure(
        committed["pairwise_tests"], recomputed["pairwise_tests"], "pairwise_tests"
    )

    benign = json.loads((RESULTS / "benign_control.json").read_text(encoding="utf-8"))
    assert benign["total_alerts"] == 0
    assert benign["total_tarpit_hits"] == 0
    assert benign["parity_ok"] is True
    assert set(benign["modes"]) == EXPECTED_MODES

    with tempfile.TemporaryDirectory() as tmp:
        report_path = generate_report(RESULTS, Path(tmp) / "report.html")
        text = report_path.read_text(encoding="utf-8")
        assert "<svg" in text
        for trial in trials:
            assert trial["trial_id"] in text

    print(
        f"VERIFY_RESULTS_OK ({n_trials} trials, {len(recomputed['arms'])} arms, "
        f"{len(recomputed['pairwise_tests'])} Fisher tests, 4 benign modes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
