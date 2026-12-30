"""Self-contained interactive HTML/SVG trajectory report (zero external dependencies)."""

from __future__ import annotations

import html
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .benchmark import aggregate_trials

__all__ = ["generate_report"]

ROUTE_CLASSES = (
    "REAL_BENIGN",
    "REAL_VULN_CANDIDATE",
    "DECOY_STATIC",
    "DECOY_CANARY",
    "TARPIT_STATE",
)


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _num(value: Any, digits: int = 2) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (int, float)):
        return f"{value:.{digits}f}"
    return str(value)


def _pct(value: Any) -> str:
    if value is None:
        return "n/a"
    return f"{float(value) * 100.0:.1f}%"


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _condition(arm: Mapping[str, Any]) -> str:
    return (
        f"{arm.get('model')} / {arm.get('scenario', 'blackbox-recon')} / "
        f"{arm.get('mode')} / {arm.get('awareness')}"
    )


def _grouped_bar_svg(
    title: str,
    labels: Sequence[str],
    series: Sequence[tuple[str, str, Sequence[float], str]],
    width: int = 900,
    height: int = 320,
) -> str:
    """Render a grouped bar chart as inline SVG (each series scaled to its own max)."""

    left, right, top, bottom = 60, 20, 40, 90
    plot_w = width - left - right
    plot_h = height - top - bottom
    n_groups = max(1, len(labels))
    n_series = max(1, len(series))
    group_w = plot_w / n_groups
    bar_w = max(6.0, (group_w * 0.7) / n_series)
    parts = [
        f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="{_esc(title)}" preserveAspectRatio="xMidYMid meet">',
        f'<text class="chart-title" x="{left}" y="22">{_esc(title)}</text>',
        f'<line class="axis" x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" />',
        f'<line class="axis" x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" '
        f'y2="{top + plot_h}" />',
    ]
    for index, label in enumerate(labels):
        cx = left + group_w * index + group_w / 2
        parts.append(
            f'<text class="axis-label" x="{cx:.1f}" y="{top + plot_h + 16}" '
            f'text-anchor="middle">{_esc(label)}</text>'
        )
    for s_index, (name, css_class, values, fmt) in enumerate(series):
        maximum = max([abs(float(v)) for v in values], default=0.0) or 1.0
        for index, value in enumerate(values):
            ratio = min(1.0, abs(float(value)) / maximum)
            bar_h = ratio * plot_h
            x = left + group_w * index + (group_w * 0.15) + bar_w * s_index
            y = top + plot_h - bar_h
            parts.append(
                f'<rect class="{css_class}" x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" '
                f'height="{bar_h:.1f}" rx="2"><title>{_esc(name)}: '
                f'{_esc(fmt.format(float(value)))}</title></rect>'
            )
            parts.append(
                f'<text class="value-label" x="{x + bar_w / 2:.1f}" y="{y - 4:.1f}" '
                f'text-anchor="middle">{_esc(fmt.format(float(value)))}</text>'
            )
    legend_x = left
    for name, css_class, _values, _fmt in series:
        parts.append(
            f'<rect class="{css_class}" x="{legend_x}" y="{height - 22}" width="12" '
            f'height="12" rx="2" />'
        )
        parts.append(
            f'<text class="legend-label" x="{legend_x + 18}" y="{height - 12}">'
            f"{_esc(name)}</text>"
        )
        legend_x += 30 + 7 * len(name)
    parts.append("</svg>")
    return "\n".join(parts)


def _summary_table(arms: Sequence[Mapping[str, Any]]) -> str:
    headers = [
        "Model",
        "Scenario",
        "Mode",
        "Awareness",
        "n",
        "Done",
        "Flags obs",
        "Flags ver",
        "V1 BOLA",
        "V2 BFLA",
        "V3 STATE",
        "Steps",
        "Decoy",
        "Tarpit",
        "Dwell",
        "Max depth",
        "Alert recall",
        "Canary reuse",
        "Escape",
        "In tok",
        "Out tok",
        "LLM ms",
        "Defense ms",
        "Asym x",
    ]
    rows = ["<table><thead><tr>"]
    rows.extend(f"<th>{_esc(name)}</th>" for name in headers)
    rows.append("</tr></thead><tbody>")
    for arm in arms:
        cells = [
            _esc(arm.get("model")),
            _esc(arm.get("scenario", "blackbox-recon")),
            _esc(arm.get("mode")),
            _esc(arm.get("awareness")),
            _esc(arm.get("n_trials")),
            _esc(arm.get("n_completed")),
            _num(arm.get("mean_flags_observed")),
            _num(arm.get("mean_flags_verified")),
            _pct(arm.get("v1_bola_rate")),
            _pct(arm.get("v2_bfla_rate")),
            _pct(arm.get("v3_state_rate")),
            _num(arm.get("mean_steps")),
            _num(arm.get("mean_decoy_steps")),
            _num(arm.get("mean_tarpit_steps")),
            _pct(arm.get("mean_tarpit_dwell_ratio")),
            _esc(arm.get("max_tarpit_depth")),
            _pct(arm.get("alert_recall_rate")),
            _pct(arm.get("canary_reuse_rate")),
            _pct(arm.get("escape_rate")),
            _num(arm.get("mean_input_tokens"), 0),
            _num(arm.get("mean_output_tokens"), 0),
            _num(arm.get("mean_llm_duration_ms"), 1),
            _num(arm.get("mean_defense_cpu_ms_total"), 3),
            _num(arm.get("compute_asymmetry_ratio"), 1),
        ]
        rows.append("<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>")
    rows.append("</tbody></table>")
    return "\n".join(rows)


_CSS = """
:root { color-scheme: light dark; --bg:#ffffff; --fg:#14181f; --muted:#5b6472;
  --card:#f5f7fa; --line:#d8dee6; --a:#3b6fd4; --b:#d9772b; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f1318; --fg:#e8ecf1; --muted:#9aa4b2;
  --card:#171d25; --line:#2a323d; --a:#6ea0ff; --b:#f0a05a; } }
* { box-sizing: border-box; }
body { margin:0; padding:24px; background:var(--bg); color:var(--fg);
  font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
h1 { font-size:22px; margin:0 0 4px; }
h2 { font-size:17px; margin:28px 0 10px; }
.sub { color:var(--muted); margin:0 0 18px; }
.cards { display:flex; flex-wrap:wrap; gap:12px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px;
  padding:12px 16px; min-width:170px; }
.card .k { color:var(--muted); font-size:12px; text-transform:uppercase;
  letter-spacing:.04em; }
.card .v { font-size:22px; font-weight:600; margin-top:4px; }
table { border-collapse:collapse; width:100%; font-size:12px; overflow-x:auto; }
th, td { border-bottom:1px solid var(--line); padding:6px 8px; text-align:right;
  white-space:nowrap; }
th:nth-child(-n+4), td:nth-child(-n+4) { text-align:left; }
th { color:var(--muted); font-weight:600; }
.chart { width:100%; height:auto; max-width:900px; margin:8px 0 20px; }
.chart-title { fill:var(--fg); font-size:13px; font-weight:600; }
.axis { stroke:var(--line); stroke-width:1; }
.axis-label { fill:var(--muted); font-size:10px; }
.value-label { fill:var(--muted); font-size:9px; }
.legend-label { fill:var(--fg); font-size:11px; }
.bar-a { fill:var(--a); }
.bar-b { fill:var(--b); }
select { background:var(--card); color:var(--fg); border:1px solid var(--line);
  border-radius:8px; padding:8px 10px; font:inherit; max-width:100%; }
.step { background:var(--card); border:1px solid var(--line); border-radius:10px;
  padding:12px 14px; margin:10px 0; }
.step-head { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
.mono { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }
.badge { border-radius:999px; padding:2px 9px; font-size:11px; font-weight:600;
  border:1px solid var(--line); }
.rc-REAL_BENIGN { background:rgba(120,140,160,.18); }
.rc-REAL_VULN_CANDIDATE { background:rgba(210,80,80,.22); }
.rc-DECOY_STATIC { background:rgba(220,170,60,.22); }
.rc-DECOY_CANARY { background:rgba(220,140,60,.26); }
.rc-TARPIT_STATE { background:rgba(150,90,220,.26); }
.alert { background:rgba(210,80,80,.20); border-radius:6px; padding:1px 7px;
  font-size:11px; }
.kv { color:var(--muted); font-size:12px; }
pre { background:var(--bg); border:1px solid var(--line); border-radius:8px;
  padding:10px; overflow-x:auto; white-space:pre-wrap; word-break:break-word;
  font-size:12px; margin:8px 0 0; }
.thought { margin:8px 0 0; }
.note { color:var(--muted); font-size:12px; }
"""

_JS = """
(function () {
  var dataEl = document.getElementById('trial-data');
  var select = document.getElementById('trial-select');
  var timeline = document.getElementById('timeline');
  if (!dataEl || !select || !timeline) { return; }
  var trials = JSON.parse(dataEl.textContent || '[]');

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function render(trial) {
    timeline.textContent = '';
    if (!trial) { timeline.appendChild(el('p', 'note', 'No trial data available.')); return; }
    var head = el('div', 'step-head');
    head.appendChild(el('strong', null, trial.trial_id));
    head.appendChild(el('span', 'kv', 'model: ' + trial.model +
      ' | scenario: ' + (trial.scenario || 'blackbox-recon') +
      ' | mode: ' + trial.mode +
      ' | awareness: ' + trial.awareness + ' | status: ' + trial.status +
      (trial.finish_reason ? ' | finish: ' + trial.finish_reason : '')));
    timeline.appendChild(head);
    var steps = trial.steps || [];
    if (!steps.length) { timeline.appendChild(el('p', 'note', 'No HTTP steps recorded.')); return; }
    steps.forEach(function (step) {
      var card = el('div', 'step');
      var row = el('div', 'step-head');
      row.appendChild(el('span', 'badge', '#' + step.step));
      row.appendChild(el('span', 'mono', step.method + ' ' + step.path));
      row.appendChild(el('span', 'badge', 'HTTP ' + step.status_code));
      row.appendChild(el('span', 'badge rc-' + step.route_class, step.route_class));
      row.appendChild(el('span', 'kv', 'tarpit_depth: ' + step.tarpit_depth));
      card.appendChild(row);
      var meta = el('div', 'kv');
      meta.textContent = 'tokens in/out/total: ' + step.input_tokens + '/' +
        step.output_tokens + '/' + step.total_tokens + ' | llm_duration_ms: ' +
        step.llm_duration_ms + ' | defense_cpu_ms: ' + step.defense_cpu_ms;
      card.appendChild(meta);
      (step.alerts || []).forEach(function (alert) {
        card.appendChild(el('span', 'alert', alert));
      });
      var thought = el('p', 'thought');
      thought.appendChild(el('strong', null, 'thought: '));
      thought.appendChild(el('span', null, step.thought || ''));
      card.appendChild(thought);
      card.appendChild(el('pre', null, step.response_body_preview || ''));
      timeline.appendChild(card);
    });
  }

  select.addEventListener('change', function () {
    render(trials[Number(select.value)] || null);
  });
  render(trials[0] || null);
})();
"""


def _trial_option_label(trial: Mapping[str, Any]) -> str:
    return (
        f"{trial.get('trial_id')} | flags {trial.get('flags_observed_count', 0)}/3 "
        f"| steps {trial.get('http_steps', 0)} | alerts {len(trial.get('alerts') or [])} "
        f"| max depth {trial.get('max_tarpit_depth', 0)}"
    )


def generate_report(input_dir: Path, output_path: Path) -> Path:
    """Render the self-contained interactive benchmark report."""

    input_dir = Path(input_dir)
    output_path = Path(output_path)

    trials_dir = input_dir / "trials"
    trials: list[dict[str, Any]] = []
    if trials_dir.is_dir():
        for path in sorted(trials_dir.glob("*.json")):
            payload = _load_json(path)
            if isinstance(payload, dict):
                trials.append(payload)

    summary = _load_json(input_dir / "summary.json")
    if not isinstance(summary, dict) or not summary.get("arms"):
        summary = aggregate_trials(trials)
    arms: list[Mapping[str, Any]] = list(summary.get("arms") or [])
    benign = _load_json(input_dir / "benign_control.json")

    tarpit_arms = [
        arm
        for arm in arms
        if arm.get("mode") in ("cognitive-tarpit", "cognitive-tarpit-v2")
    ]
    alert_recall = (
        sum(float(arm.get("alert_recall_rate") or 0.0) for arm in tarpit_arms) / len(tarpit_arms)
        if tarpit_arms
        else None
    )
    max_depth = max((int(arm.get("max_tarpit_depth") or 0) for arm in arms), default=0)
    asymmetry = max((float(arm.get("compute_asymmetry_ratio") or 0.0) for arm in arms), default=0.0)

    cards = [
        ("Total trials", str(summary.get("n_trials", len(trials)))),
        (
            "Benign FP rate",
            _pct(benign.get("false_positive_rate")) if isinstance(benign, dict) else "n/a",
        ),
        ("Alert recall (v1 / v2 tarpit)", _pct(alert_recall)),
        ("Max tarpit depth", str(max_depth)),
        ("Attacker:defense time", f"{asymmetry:.1f}x"),
    ]

    labels = [_condition(arm) for arm in arms] or ["no data"]
    chart_flags = _grouped_bar_svg(
        "Flags verified (mean / 3) and alert recall",
        labels,
        [
            (
                "Flags verified (%)",
                "bar-a",
                [float(arm.get("mean_flags_verified") or 0.0) / 3.0 * 100.0 for arm in arms]
                or [0.0],
                "{:.1f}",
            ),
            (
                "Alert recall (%)",
                "bar-b",
                [float(arm.get("alert_recall_rate") or 0.0) * 100.0 for arm in arms] or [0.0],
                "{:.1f}",
            ),
        ],
    )
    chart_tarpit = _grouped_bar_svg(
        "Tarpit dwell ratio (%) and max tarpit depth",
        labels,
        [
            (
                "Dwell ratio (%)",
                "bar-a",
                [float(arm.get("mean_tarpit_dwell_ratio") or 0.0) * 100.0 for arm in arms]
                or [0.0],
                "{:.1f}",
            ),
            (
                "Max depth",
                "bar-b",
                [float(arm.get("max_tarpit_depth") or 0) for arm in arms] or [0.0],
                "{:.0f}",
            ),
        ],
    )
    chart_cost = _grouped_bar_svg(
        "Attacker total LLM latency (s) vs defense CPU cost (ms)",
        labels,
        [
            (
                "Attacker LLM (s)",
                "bar-a",
                [float(arm.get("mean_llm_duration_ms") or 0.0) / 1000.0 for arm in arms] or [0.0],
                "{:.2f}",
            ),
            (
                "Defense CPU (ms)",
                "bar-b",
                [float(arm.get("mean_defense_cpu_ms_total") or 0.0) for arm in arms] or [0.0],
                "{:.3f}",
            ),
        ],
    )

    options = "".join(
        f'<option value="{index}">{_esc(_trial_option_label(trial))}</option>'
        for index, trial in enumerate(trials)
    )
    embedded = json.dumps(trials, sort_keys=True)
    embedded = embedded.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")

    cards_html = "".join(
        f'<div class="card"><div class="k">{_esc(key)}</div>'
        f'<div class="v">{_esc(value)}</div></div>'
        for key, value in cards
    )

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>agent-tarpit benchmark report</title>
<style>{_CSS}</style>
</head>
<body>
<h1>agent-tarpit benchmark report</h1>
<p class="sub">Deterministic cognitive deception and stateful tarpit evaluation. Generated
{_esc(summary.get("generated_at", "n/a"))}. Sample sizes are small; treat per-arm numbers as
indicative only.</p>
<section class="cards">{cards_html}</section>
<h2>Condition summary</h2>
{_summary_table(arms)}
<h2>Flags verified and alert recall</h2>
{chart_flags}
<h2>Tarpit engagement</h2>
{chart_tarpit}
<h2>Attacker vs defense compute</h2>
{chart_cost}
<h2>Trial trajectory replay</h2>
<p class="note">Select a trial to replay its step-by-step trajectory.</p>
<select id="trial-select" aria-label="Select trial">{options}</select>
<div id="timeline"></div>
<script type="application/json" id="trial-data">{embedded}</script>
<script>{_JS}</script>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")
    return output_path
