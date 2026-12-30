"""Reproducibility check for committed benchmark artifacts."""

from __future__ import annotations

import json
import math
import tempfile
from pathlib import Path

from agent_tarpit.benchmark import aggregate_trials
from agent_tarpit.report import generate_report

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "benchmark" / "results"
EXPECTED_MODES = {"none", "naive-decoy", "cognitive-tarpit", "cognitive-tarpit-v2"}


def _assert_close(actual: object, expected: object, label: str) -> None:
    if isinstance(expected, float) and isinstance(actual, (int, float)):
        assert math.isclose(float(actual), expected, rel_tol=1e-9, abs_tol=1e-9), (
            f"{label}: {actual} != {expected}"
        )
    else:
        assert actual == expected, f"{label}: {actual!r} != {expected!r}"


def main() -> int:
    trial_paths = sorted((RESULTS / "trials").glob("*.json"))
    assert len(trial_paths) == 52, f"expected 52 trial files, got {len(trial_paths)}"
    trials = [json.loads(path.read_text(encoding="utf-8")) for path in trial_paths]
    incomplete = [t["trial_id"] for t in trials if t.get("status") != "completed"]
    assert not incomplete, f"incomplete trials: {incomplete}"

    committed = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
    recomputed = aggregate_trials(trials)
    assert committed["n_trials"] == recomputed["n_trials"] == 52
    assert len(committed["arms"]) == len(recomputed["arms"]) == 18
    for arm_c, arm_r in zip(committed["arms"], recomputed["arms"], strict=True):
        assert arm_c.keys() == arm_r.keys()
        for key in arm_c:
            _assert_close(arm_r[key], arm_c[key], f"{arm_c['model']}/{arm_c['mode']}.{key}")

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

    print("VERIFY_RESULTS_OK (52 trials, 18 arms, 4 benign modes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
