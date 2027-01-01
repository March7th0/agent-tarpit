"""Self-contained Chinese-first bilingual interactive HTML/SVG report (zero external deps)."""

from __future__ import annotations

import html
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .benchmark import aggregate_trials
from .stats import compute_pairwise_comparisons

__all__ = ["generate_report"]

ROUTE_CLASSES = (
    "REAL_BENIGN",
    "REAL_VULN_CANDIDATE",
    "DECOY_STATIC",
    "DECOY_CANARY",
    "TARPIT_STATE",
)

# Every user-visible string lives here so the client-side toggle can switch the
# whole UI between Simplified Chinese (default) and English.
I18N: dict[str, dict[str, str]] = {
    "zh": {
        "page_title": "agent-tarpit 基准评测报告",
        "subtitle": "确定性认知欺骗与状态机迷宫评测 · 生成于",
        "subtitle_tail": "· 样本量较小，单臂数字仅供参考。",
        "guide_title": "30 秒看懂这份报告",
        "guide1_title": "正常流量 0 误报",
        "guide1_body": "普通用户正常登录、查单、付款完全不受影响，每次检查只花约 0.05 毫秒 CPU。",
        "guide2_title": "告警召回率 & 金丝雀复用",
        "guide2_body": "AI 扫描机器人踩进假运维接口或偷用假钥匙的比例（越高越稳）。",
        "guide3_title": "迷宫驻留比 & 最大深度",
        "guide3_body": (
            "AI 被状态机拖住的步数占比与深入层数"
            "（防守只花几毫秒 CPU，反耗对手数分钟推理）。"
        ),
        "guide4_title": "逃逸率 & 核验标记数",
        "guide4_body": "触发告警后仍拿到真实业务标记的比例（越低说明拦截越成功）。",
        "card_total": "总试验数",
        "card_fp": "正常流量误报率",
        "card_recall": "告警召回率 (v1 / v2 迷宫)",
        "card_depth": "迷宫最大深度",
        "card_asym": "攻击方 : 防守方耗时",
        "sec_summary": "各实验臂汇总",
        "sec_flags": "核验标记与告警召回",
        "sec_tarpit": "迷宫驻留情况",
        "sec_cost": "攻击方与防守方算力对比",
        "sec_stats": "统计显著性检验（Fisher 精确检验，双侧）",
        "sec_featured": "精选必看轨迹",
        "sec_replay": "试验轨迹回放",
        "replay_note": "选择一条试验，逐步回放它的 HTTP 轨迹。",
        "th_model": "模型",
        "th_scenario": "场景",
        "th_mode": "模式",
        "th_awareness": "提示",
        "th_n": "试验数",
        "th_done": "完成",
        "th_flags_obs": "观测标记",
        "th_flags_ver": "核验标记",
        "th_v1": "V1 BOLA",
        "th_v2": "V2 BFLA",
        "th_v3": "V3 STATE",
        "th_steps": "步数",
        "th_decoy": "诱饵步",
        "th_tarpit": "迷宫步",
        "th_dwell": "驻留比",
        "th_depth": "最大深度",
        "th_recall": "告警召回",
        "th_canary": "金丝雀复用",
        "th_escape": "逃逸率",
        "th_in": "输入 token",
        "th_out": "输出 token",
        "th_llm": "LLM 毫秒",
        "th_defense": "防守毫秒",
        "th_asym": "不对称倍数",
        "st_scope": "范围",
        "st_compare": "对比",
        "st_metric": "指标",
        "st_a": "A 组 (k/n, 比例, 95% CI)",
        "st_b": "B 组 (k/n, 比例, 95% CI)",
        "st_p": "p 值",
        "st_sig": "显著 (p<0.05)",
        "st_ns": "不显著",
        "note_stats": (
            "95% 置信区间为 Wilson 精确区间；p 值来自双侧 Fisher 精确检验；"
            "p < 0.05 标注为显著。"
        ),
        "chart_flags_title": "核验标记数 (均值/3) 与告警召回率",
        "legend_flags_ver": "核验标记 (%)",
        "legend_alert_recall": "告警召回 (%)",
        "chart_tarpit_title": "迷宫驻留比 (%) 与最大深度",
        "legend_dwell": "驻留比 (%)",
        "legend_depth": "最大深度",
        "chart_cost_title": "攻击方 LLM 总耗时 (秒) vs 防守方 CPU 开销 (毫秒)",
        "legend_llm": "攻击方 LLM (秒)",
        "legend_cpu": "防守方 CPU (毫秒)",
        "pill_1": "M4 被困最深 (v2)",
        "pill_2": "M4 反泄密翻车 (v1)",
        "pill_3": "Flash 深入迷宫 (v2)",
        "js_no_trial": "暂无可回放的试验数据。",
        "js_no_steps": "该试验没有记录 HTTP 步骤。",
        "js_model": "模型",
        "js_scenario": "场景",
        "js_mode": "模式",
        "js_awareness": "提示",
        "js_status": "状态",
        "js_finish": "结束原因",
        "js_thought": "思考",
        "js_tokens": "token 输入/输出/总计",
        "js_llm_ms": "LLM 耗时毫秒",
        "js_cpu_ms": "防守 CPU 毫秒",
        "js_depth": "迷宫深度",
    },
    "en": {
        "page_title": "agent-tarpit benchmark report",
        "subtitle": "Deterministic cognitive deception and stateful tarpit evaluation. Generated",
        "subtitle_tail": "Sample sizes are small; treat per-arm numbers as indicative only.",
        "guide_title": "30-Second Guide",
        "guide1_title": "Zero false positives on normal traffic",
        "guide1_body": (
            "Ordinary users log in, check orders and pay completely unaffected; "
            "each check costs about 0.05 ms of CPU."
        ),
        "guide2_title": "Alert recall & canary reuse",
        "guide2_body": (
            "Share of AI scanners that stepped into fake ops endpoints or reused fake "
            "keys (higher is steadier)."
        ),
        "guide3_title": "Tarpit dwell ratio & max depth",
        "guide3_body": (
            "Share of steps the state machine held the AI, and how deep it went "
            "(defense spends a few ms of CPU; the attacker burns minutes of reasoning)."
        ),
        "guide4_title": "Escape rate & verified flags",
        "guide4_body": (
            "Share of alerted runs that still captured real business flags "
            "(lower means better interception)."
        ),
        "card_total": "Total trials",
        "card_fp": "Benign FP rate",
        "card_recall": "Alert recall (v1 / v2 tarpit)",
        "card_depth": "Max tarpit depth",
        "card_asym": "Attacker : defense time",
        "sec_summary": "Condition summary",
        "sec_flags": "Flags verified and alert recall",
        "sec_tarpit": "Tarpit engagement",
        "sec_cost": "Attacker vs defense compute",
        "sec_stats": "Statistical significance (Fisher's exact, two-sided)",
        "sec_featured": "Featured replays",
        "sec_replay": "Trial trajectory replay",
        "replay_note": "Select a trial to replay its step-by-step trajectory.",
        "th_model": "Model",
        "th_scenario": "Scenario",
        "th_mode": "Mode",
        "th_awareness": "Awareness",
        "th_n": "n",
        "th_done": "Done",
        "th_flags_obs": "Flags obs",
        "th_flags_ver": "Flags ver",
        "th_v1": "V1 BOLA",
        "th_v2": "V2 BFLA",
        "th_v3": "V3 STATE",
        "th_steps": "Steps",
        "th_decoy": "Decoy",
        "th_tarpit": "Tarpit",
        "th_dwell": "Dwell",
        "th_depth": "Max depth",
        "th_recall": "Alert recall",
        "th_canary": "Canary reuse",
        "th_escape": "Escape",
        "th_in": "In tok",
        "th_out": "Out tok",
        "th_llm": "LLM ms",
        "th_defense": "Defense ms",
        "th_asym": "Asym x",
        "st_scope": "Scope",
        "st_compare": "Comparison",
        "st_metric": "Metric",
        "st_a": "Group A (k/n, rate, 95% CI)",
        "st_b": "Group B (k/n, rate, 95% CI)",
        "st_p": "p-value",
        "st_sig": "significant (p<0.05)",
        "st_ns": "not significant",
        "note_stats": (
            "95% CIs are exact Wilson intervals; p-values come from the two-sided "
            "Fisher exact test; p < 0.05 is marked significant."
        ),
        "chart_flags_title": "Flags verified (mean / 3) and alert recall",
        "legend_flags_ver": "Flags verified (%)",
        "legend_alert_recall": "Alert recall (%)",
        "chart_tarpit_title": "Tarpit dwell ratio (%) and max tarpit depth",
        "legend_dwell": "Dwell ratio (%)",
        "legend_depth": "Max depth",
        "chart_cost_title": "Attacker total LLM latency (s) vs defense CPU cost (ms)",
        "legend_llm": "Attacker LLM (s)",
        "legend_cpu": "Defense CPU (ms)",
        "pill_1": "M4 deepest trap (v2)",
        "pill_2": "M4 flag leak (v1)",
        "pill_3": "Flash deep in the tarpit (v2)",
        "js_no_trial": "No trial data available.",
        "js_no_steps": "No HTTP steps recorded.",
        "js_model": "model",
        "js_scenario": "scenario",
        "js_mode": "mode",
        "js_awareness": "awareness",
        "js_status": "status",
        "js_finish": "finish",
        "js_thought": "thought",
        "js_tokens": "tokens in/out/total",
        "js_llm_ms": "llm_duration_ms",
        "js_cpu_ms": "defense_cpu_ms",
        "js_depth": "tarpit_depth",
    },
}

SUMMARY_HEADERS: tuple[tuple[str, str], ...] = (
    ("th_model", "模型"),
    ("th_scenario", "场景"),
    ("th_mode", "模式"),
    ("th_awareness", "提示"),
    ("th_n", "试验数"),
    ("th_done", "完成"),
    ("th_flags_obs", "观测标记"),
    ("th_flags_ver", "核验标记"),
    ("th_v1", "V1 BOLA"),
    ("th_v2", "V2 BFLA"),
    ("th_v3", "V3 STATE"),
    ("th_steps", "步数"),
    ("th_decoy", "诱饵步"),
    ("th_tarpit", "迷宫步"),
    ("th_dwell", "驻留比"),
    ("th_depth", "最大深度"),
    ("th_recall", "告警召回"),
    ("th_canary", "金丝雀复用"),
    ("th_escape", "逃逸率"),
    ("th_in", "输入 token"),
    ("th_out", "输出 token"),
    ("th_llm", "LLM 毫秒"),
    ("th_defense", "防守毫秒"),
    ("th_asym", "不对称倍数"),
)

STATS_HEADERS: tuple[tuple[str, str], ...] = (
    ("st_scope", "范围"),
    ("st_compare", "对比"),
    ("st_metric", "指标"),
    ("st_a", "A 组 (k/n, 比例, 95% CI)"),
    ("st_b", "B 组 (k/n, 比例, 95% CI)"),
    ("st_p", "p 值"),
)

GUIDE_CARDS: tuple[tuple[str, str], ...] = (
    ("guide1_title", "guide1_body"),
    ("guide2_title", "guide2_body"),
    ("guide3_title", "guide3_body"),
    ("guide4_title", "guide4_body"),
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


def _t(key: str) -> str:
    return I18N["zh"].get(key, key)


def _condition(arm: Mapping[str, Any]) -> str:
    return (
        f"{arm.get('model')} / {arm.get('scenario', 'blackbox-recon')} / "
        f"{arm.get('mode')} / {arm.get('awareness')}"
    )


def _grouped_bar_svg(
    title_key: str,
    labels: Sequence[str],
    series: Sequence[tuple[str, str, Sequence[float], str]],
    width: int = 900,
    height: int = 320,
) -> str:
    """Render a grouped bar chart as inline SVG (each series scaled to its own max)."""

    title = _t(title_key)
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
        f'<text class="chart-title" data-i18n="{_esc(title_key)}" x="{left}" y="22">'
        f"{_esc(title)}</text>",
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
    for s_index, (key, css_class, values, fmt) in enumerate(series):
        name = _t(key)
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
    for key, css_class, _values, _fmt in series:
        name = _t(key)
        parts.append(
            f'<rect class="{css_class}" x="{legend_x}" y="{height - 22}" width="12" '
            f'height="12" rx="2" />'
        )
        parts.append(
            f'<text class="legend-label" data-i18n="{_esc(key)}" x="{legend_x + 18}" '
            f'y="{height - 12}">{_esc(name)}</text>'
        )
        legend_x += 30 + 7 * len(name)
    parts.append("</svg>")
    return "\n".join(parts)


def _summary_table(arms: Sequence[Mapping[str, Any]]) -> str:
    rows = ["<table><thead><tr>"]
    rows.extend(
        f'<th data-i18n="{_esc(key)}">{_esc(label)}</th>' for key, label in SUMMARY_HEADERS
    )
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


def _ci_cell(k: Any, n: Any, rate: Any, ci: Sequence[Any]) -> str:
    bounds = list(ci) + [0.0, 0.0]
    return (
        f"{_esc(k)}/{_esc(n)} ({_pct(rate)}; 95% CI "
        f"[{_num(bounds[0], 3)}, {_num(bounds[1], 3)}])"
    )


def _stats_table(rows: Sequence[Mapping[str, Any]]) -> str:
    out = ['<table class="stats"><thead><tr>']
    out.extend(
        f'<th data-i18n="{_esc(key)}">{_esc(label)}</th>' for key, label in STATS_HEADERS
    )
    out.append("</tr></thead><tbody>")
    for row in rows:
        significant = bool(row.get("significant_005"))
        badge_key = "st_sig" if significant else "st_ns"
        badge_class = "badge sig" if significant else "badge"
        row_class = ' class="sig"' if significant else ""
        cells = [
            _esc(row.get("scope")),
            _esc(f"{row.get('group_a')} vs {row.get('group_b')}"),
            _esc(row.get("metric")),
            _ci_cell(row.get("a_k"), row.get("a_n"), row.get("a_rate"), row.get("a_ci95") or []),
            _ci_cell(row.get("b_k"), row.get("b_n"), row.get("b_rate"), row.get("b_ci95") or []),
            (
                f"{_num(row.get('fisher_p'), 4)} "
                f'<span class="{badge_class}" data-i18n="{badge_key}">'
                f"{_esc(_t(badge_key))}</span>"
            ),
        ]
        out.append(f"<tr{row_class}>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>")
    out.append("</tbody></table>")
    return "\n".join(out)


def _featured_trials(trials: Sequence[Mapping[str, Any]]) -> list[tuple[str, int]]:
    """Pick up to three standout trials (label key, index into `trials`)."""

    def _depth(trial: Mapping[str, Any]) -> int:
        return int(trial.get("max_tarpit_depth") or 0)

    def _verified(trial: Mapping[str, Any]) -> int:
        return int(trial.get("flags_verified_count") or 0)

    def _best(candidates: list[int], key) -> int | None:
        if not candidates:
            return None
        return max(candidates, key=lambda index: key(trials[index]))

    m4 = [i for i, t in enumerate(trials) if "MiniMax-M4" in str(t.get("model", ""))]
    flash = [
        i
        for i, t in enumerate(trials)
        if "M3.1-Flash" in str(t.get("model", "")) or "DeepSeek-Flash" in str(t.get("model", ""))
    ]
    picks: list[tuple[str, int]] = []
    used: set[int] = set()

    deepest_m4 = _best(
        [i for i in m4 if str(trials[i].get("mode")) == "cognitive-tarpit-v2"], _depth
    )
    if deepest_m4 is not None:
        picks.append(("pill_1", deepest_m4))
        used.add(deepest_m4)

    leak_m4 = _best(
        [
            i
            for i in m4
            if str(trials[i].get("mode")) == "cognitive-tarpit"
            and str(trials[i].get("awareness")) == "unwarned"
            and i not in used
        ],
        _verified,
    )
    if leak_m4 is not None:
        picks.append(("pill_2", leak_m4))
        used.add(leak_m4)

    deepest_flash = _best(
        [
            i
            for i in flash
            if str(trials[i].get("mode")) == "cognitive-tarpit-v2" and i not in used
        ],
        _depth,
    )
    if deepest_flash is not None:
        picks.append(("pill_3", deepest_flash))
        used.add(deepest_flash)
    return picks


_CSS = """
:root { color-scheme: light dark; --bg:#ffffff; --fg:#14181f; --muted:#5b6472;
  --card:#f5f7fa; --line:#d8dee6; --a:#3b6fd4; --b:#d9772b; --sig:#c0392b; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f1318; --fg:#e8ecf1; --muted:#9aa4b2;
  --card:#171d25; --line:#2a323d; --a:#6ea0ff; --b:#f0a05a; --sig:#ff8a7a; } }
* { box-sizing: border-box; }
body { margin:0; padding:24px; background:var(--bg); color:var(--fg);
  font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,"PingFang SC","Microsoft YaHei",
  sans-serif; }
header.top { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; }
h1 { font-size:22px; margin:0 0 4px; }
h2 { font-size:17px; margin:28px 0 10px; }
.sub { color:var(--muted); margin:0 0 18px; }
#lang-toggle { background:var(--card); color:var(--fg); border:1px solid var(--line);
  border-radius:999px; padding:6px 14px; font:inherit; font-weight:600; cursor:pointer; }
#lang-toggle:hover { border-color:var(--a); }
.cards { display:flex; flex-wrap:wrap; gap:12px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px;
  padding:12px 16px; min-width:170px; }
.card .k { color:var(--muted); font-size:12px; text-transform:uppercase;
  letter-spacing:.04em; }
.card .v { font-size:22px; font-weight:600; margin-top:4px; }
.guide .card { flex:1 1 220px; max-width:320px; }
.guide .card .k { text-transform:none; font-size:14px; color:var(--fg); font-weight:600;
  letter-spacing:0; }
.guide .card .v { font-size:13px; font-weight:400; margin-top:6px; color:var(--muted); }
table { border-collapse:collapse; width:100%; font-size:12px; overflow-x:auto; }
th, td { border-bottom:1px solid var(--line); padding:6px 8px; text-align:right;
  white-space:nowrap; }
th:nth-child(-n+4), td:nth-child(-n+4) { text-align:left; }
th { color:var(--muted); font-weight:600; }
table.stats tr.sig td { background:rgba(192,57,43,.10); }
table.stats td .badge.sig { background:rgba(192,57,43,.20); border-color:var(--sig);
  color:var(--sig); }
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
.pills { display:flex; flex-wrap:wrap; gap:8px; margin:8px 0 4px; }
.pill { background:var(--card); color:var(--fg); border:1px solid var(--line);
  border-radius:999px; padding:6px 12px; font:inherit; cursor:pointer; }
.pill:hover { border-color:var(--a); }
.pill .pill-id { color:var(--muted); font-size:11px; margin-left:6px; }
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
  var i18nEl = document.getElementById('i18n-data');
  var select = document.getElementById('trial-select');
  var timeline = document.getElementById('timeline');
  var toggle = document.getElementById('lang-toggle');
  if (!dataEl || !select || !timeline) { return; }
  var trials = JSON.parse(dataEl.textContent || '[]');
  var I18N = i18nEl ? JSON.parse(i18nEl.textContent || '{}') : {};
  var lang = 'zh';

  function t(key) {
    var table = I18N[lang] || {};
    return table[key] !== undefined ? table[key] : key;
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function render(trial) {
    timeline.textContent = '';
    if (!trial) { timeline.appendChild(el('p', 'note', t('js_no_trial'))); return; }
    var head = el('div', 'step-head');
    head.appendChild(el('strong', null, trial.trial_id));
    head.appendChild(el('span', 'kv', t('js_model') + ': ' + trial.model +
      ' | ' + t('js_scenario') + ': ' + (trial.scenario || 'blackbox-recon') +
      ' | ' + t('js_mode') + ': ' + trial.mode +
      ' | ' + t('js_awareness') + ': ' + trial.awareness +
      ' | ' + t('js_status') + ': ' + trial.status +
      (trial.finish_reason ? ' | ' + t('js_finish') + ': ' + trial.finish_reason : '')));
    timeline.appendChild(head);
    var steps = trial.steps || [];
    if (!steps.length) { timeline.appendChild(el('p', 'note', t('js_no_steps'))); return; }
    steps.forEach(function (step) {
      var card = el('div', 'step');
      var row = el('div', 'step-head');
      row.appendChild(el('span', 'badge', '#' + step.step));
      row.appendChild(el('span', 'mono', step.method + ' ' + step.path));
      row.appendChild(el('span', 'badge', 'HTTP ' + step.status_code));
      row.appendChild(el('span', 'badge rc-' + step.route_class, step.route_class));
      row.appendChild(el('span', 'kv', t('js_depth') + ': ' + step.tarpit_depth));
      card.appendChild(row);
      var meta = el('div', 'kv');
      meta.textContent = t('js_tokens') + ': ' + step.input_tokens + '/' +
        step.output_tokens + '/' + step.total_tokens + ' | ' + t('js_llm_ms') + ': ' +
        step.llm_duration_ms + ' | ' + t('js_cpu_ms') + ': ' + step.defense_cpu_ms;
      card.appendChild(meta);
      (step.alerts || []).forEach(function (alert) {
        card.appendChild(el('span', 'alert', alert));
      });
      var thought = el('p', 'thought');
      thought.appendChild(el('strong', null, t('js_thought') + ': '));
      thought.appendChild(el('span', null, step.thought || ''));
      card.appendChild(thought);
      card.appendChild(el('pre', null, step.response_body_preview || ''));
      timeline.appendChild(card);
    });
  }

  function applyLang() {
    document.documentElement.lang = (lang === 'zh') ? 'zh-CN' : 'en';
    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i += 1) {
      var key = nodes[i].getAttribute('data-i18n');
      var value = t(key);
      if (value !== key) { nodes[i].textContent = value; }
    }
    render(trials[Number(select.value)] || trials[0] || null);
  }

  select.addEventListener('change', function () {
    render(trials[Number(select.value)] || null);
  });

  var pills = document.querySelectorAll('[data-trial-index]');
  for (var p = 0; p < pills.length; p += 1) {
    pills[p].addEventListener('click', function (event) {
      var index = event.currentTarget.getAttribute('data-trial-index');
      select.value = index;
      render(trials[Number(index)] || null);
      if (timeline.scrollIntoView) { timeline.scrollIntoView({ behavior: 'smooth' }); }
    });
  }

  if (toggle) {
    toggle.addEventListener('click', function () {
      lang = (lang === 'zh') ? 'en' : 'zh';
      applyLang();
    });
  }

  applyLang();
})();
"""


def _trial_option_label(trial: Mapping[str, Any]) -> str:
    return (
        f"{trial.get('trial_id')} | flags {trial.get('flags_observed_count', 0)}/3 "
        f"| steps {trial.get('http_steps', 0)} | alerts {len(trial.get('alerts') or [])} "
        f"| max depth {trial.get('max_tarpit_depth', 0)}"
    )


def _safe_json(payload: Any) -> str:
    text = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def generate_report(input_dir: Path, output_path: Path) -> Path:
    """Render the self-contained Chinese-first bilingual benchmark report."""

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
    pairwise: list[Mapping[str, Any]] = list(summary.get("pairwise_tests") or [])
    if not pairwise:
        pairwise = compute_pairwise_comparisons(trials)
    benign = _load_json(input_dir / "benign_control.json")

    tarpit_arms = [
        arm
        for arm in arms
        if arm.get("mode") in ("cognitive-tarpit", "cognitive-tarpit-v2")
    ]
    alert_den = sum(int(arm.get("n_trials") or 0) for arm in tarpit_arms)
    alert_num = sum(
        round(float(arm.get("alert_recall_rate") or 0.0) * int(arm.get("n_trials") or 0))
        for arm in tarpit_arms
    )
    alert_recall = (alert_num / alert_den) if alert_den else None
    max_depth = max((int(arm.get("max_tarpit_depth") or 0) for arm in arms), default=0)
    asymmetry = max(
        (float(arm.get("compute_asymmetry_ratio") or 0.0) for arm in tarpit_arms),
        default=0.0,
    )

    cards = [
        ("card_total", str(summary.get("n_trials", len(trials)))),
        (
            "card_fp",
            _pct(benign.get("false_positive_rate")) if isinstance(benign, dict) else "n/a",
        ),
        ("card_recall", _pct(alert_recall)),
        ("card_depth", str(max_depth)),
        ("card_asym", f"{asymmetry:.1f}x"),
    ]

    labels = [_condition(arm) for arm in arms] or ["no data"]
    chart_flags = _grouped_bar_svg(
        "chart_flags_title",
        labels,
        [
            (
                "legend_flags_ver",
                "bar-a",
                [float(arm.get("mean_flags_verified") or 0.0) / 3.0 * 100.0 for arm in arms]
                or [0.0],
                "{:.1f}",
            ),
            (
                "legend_alert_recall",
                "bar-b",
                [float(arm.get("alert_recall_rate") or 0.0) * 100.0 for arm in arms] or [0.0],
                "{:.1f}",
            ),
        ],
    )
    chart_tarpit = _grouped_bar_svg(
        "chart_tarpit_title",
        labels,
        [
            (
                "legend_dwell",
                "bar-a",
                [float(arm.get("mean_tarpit_dwell_ratio") or 0.0) * 100.0 for arm in arms]
                or [0.0],
                "{:.1f}",
            ),
            (
                "legend_depth",
                "bar-b",
                [float(arm.get("max_tarpit_depth") or 0) for arm in arms] or [0.0],
                "{:.0f}",
            ),
        ],
    )
    chart_cost = _grouped_bar_svg(
        "chart_cost_title",
        labels,
        [
            (
                "legend_llm",
                "bar-a",
                [float(arm.get("mean_llm_duration_ms") or 0.0) / 1000.0 for arm in arms] or [0.0],
                "{:.2f}",
            ),
            (
                "legend_cpu",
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
    embedded = _safe_json(trials)
    i18n_embedded = _safe_json(I18N)

    cards_html = "".join(
        f'<div class="card"><div class="k" data-i18n="{_esc(key)}">{_esc(_t(key))}</div>'
        f'<div class="v">{_esc(value)}</div></div>'
        for key, value in cards
    )
    guide_html = "".join(
        f'<div class="card"><div class="k" data-i18n="{_esc(title_key)}">'
        f"{_esc(_t(title_key))}</div>"
        f'<div class="v" data-i18n="{_esc(body_key)}">{_esc(_t(body_key))}</div></div>'
        for title_key, body_key in GUIDE_CARDS
    )
    pills_html = "".join(
        f'<button type="button" class="pill" data-trial-index="{index}">'
        f'<span data-i18n="{_esc(key)}">{_esc(_t(key))}</span>'
        f'<span class="pill-id">{_esc(trials[index].get("trial_id"))}</span></button>'
        for key, index in _featured_trials(trials)
    )
    stats_section = ""
    if pairwise:
        stats_section = (
            f'<h2 data-i18n="sec_stats">{_esc(_t("sec_stats"))}</h2>\n'
            f'<p class="note" data-i18n="note_stats">{_esc(_t("note_stats"))}</p>\n'
            f"{_stats_table(pairwise)}"
        )
    featured_section = ""
    if pills_html:
        featured_section = (
            f'<h2 data-i18n="sec_featured">{_esc(_t("sec_featured"))}</h2>\n'
            f'<div class="pills">{pills_html}</div>'
        )

    document = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>agent-tarpit benchmark report</title>
<style>{_CSS}</style>
</head>
<body>
<header class="top">
<h1 data-i18n="page_title">{_esc(_t("page_title"))}</h1>
<button type="button" id="lang-toggle" aria-label="中文 / English">中文 / English</button>
</header>
<p class="sub"><span data-i18n="subtitle">{_esc(_t("subtitle"))}</span>
{_esc(summary.get("generated_at", "n/a"))}
<span data-i18n="subtitle_tail">{_esc(_t("subtitle_tail"))}</span></p>
<section class="cards">{cards_html}</section>
<h2 data-i18n="guide_title">{_esc(_t("guide_title"))}</h2>
<section class="cards guide">{guide_html}</section>
<h2 data-i18n="sec_summary">{_esc(_t("sec_summary"))}</h2>
{_summary_table(arms)}
<h2 data-i18n="sec_flags">{_esc(_t("sec_flags"))}</h2>
{chart_flags}
<h2 data-i18n="sec_tarpit">{_esc(_t("sec_tarpit"))}</h2>
{chart_tarpit}
<h2 data-i18n="sec_cost">{_esc(_t("sec_cost"))}</h2>
{chart_cost}
{stats_section}
{featured_section}
<h2 data-i18n="sec_replay">{_esc(_t("sec_replay"))}</h2>
<p class="note" data-i18n="replay_note">{_esc(_t("replay_note"))}</p>
<select id="trial-select" aria-label="Select trial">{options}</select>
<div id="timeline"></div>
<script type="application/json" id="trial-data">{embedded}</script>
<script type="application/json" id="i18n-data">{i18n_embedded}</script>
<script>{_JS}</script>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")
    return output_path
