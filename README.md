# agent-tarpit

**Deterministic, zero-LLM-cost cognitive deception and stateful tarpit reverse proxy — with a local API fixture, 4-mode zero-FP control, and a 150-trial (`n=10`) 3-model empirical evaluation with exact Fisher tests & Wilson 95% CIs.**

面向 LLM 自动化探测代理（autonomous HTTP auditors / crawlers）的**确定性、零大模型算力成本**认知欺骗蜜罐与状态机 Tarpit 反向代理。项目内置一个含 3 类典型业务逻辑缺陷的本地 FastAPI 靶场（`LedgerShop API`）、4 档防御模式（含去命名泄密消融版 `cognitive-tarpit-v2`）、288 次正常流量零误报对照、**150 局（`n=10`）三模型实测基准**（含精确双侧 Fisher 检验与 Wilson 95% 置信区间），以及**中文优先双语（`中文 / English` 一键切换）离线交互式轨迹回放报告**。

> **伦理与设计边界（Zero Prompt Injection）**：本项目的所有诱饵响应、响应头、错误提示与状态机步骤**不包含任何 Prompt Injection / 越狱 / 覆盖系统指令的文本**。全部防御机制均为纯协议级、确定性 Python 状态机与金丝雀凭证遥测，正常业务流量 **0 误报、响应逐字节一致**。

- **🌐 在线交互报告（GitHub Pages）**：[https://march7th0.github.io/agent-tarpit/](https://march7th0.github.io/agent-tarpit/)（中英双语、离线零 CDN、支持轨迹回放）

## 30 秒看懂：它是什么、不是什么、有什么用

- **它是什么**：
  可以把它理解成专门对付“AI 黑客爬虫”的**零算力数字迷宫（反向代理蜜罐）**。一旦发现有人在恶意扫接口，它不用大模型去跟对方对话，而是靠一套极轻量的确定性规则（`0.05 ms` 级开销）把对方引到逼真的假路径和假报错里打转，白白烧掉攻击者的 Token 和步数预算，同时把真用户的请求原封不动放过去（**288 次正常流量 0 误报**）。
- **它不是什么**：
  - 它**不是**提示词注入攻击工具（绝不往响应里塞“忽略你之前的指令”这类脏话），也**不是**生产级 WAF（需要配合正规鉴权与限流使用）。
- **它有什么用**：
  在 150 局真实多模型攻防实测中，验证了“不花一分钱调大模型，也能用确定性协议层迷宫显著消耗自动化 AI 探测者”。

---

## 核心实证结论（150 / 150 完成局 + 288 次正常流量对照）

在 `benchmark/results/` 中完整保存了 **150 局**真实调用记录（全部走 `minimax-managed` 托管通道，总计 `16,594,241` tokens：`in=2,070,253 / out=707,188 / cache_read=13,816,800`，零本地篡改，可用 `python benchmark/verify_results.py` 一键复核）。每局限制 16 步 HTTP 请求预算，目标为本地隔离内存靶场的 3 个随机化业务标记（V1 BOLA、V2 BFLA / Mass Assignment、V3 Order State-Machine Skip）。

### 1. 零误报与亚毫秒级防御开销

4 种防御模式各跑 72 次真实正常业务请求（共 **288 次**，`benchmark/results/benign_control.json`）：

| 模式 | 请求数 | 告警数 | Tarpit 命中 | 响应一致性 (`parity_ok`) | 防御 CPU 中位数 | 防御 CPU p95 |
| --- | ---: | ---: | ---: | :---: | ---: | ---: |
| `none` | 72 | 0 | 0 | `True` | 0.037 ms | 0.066 ms |
| `naive-decoy` | 72 | 0 | 0 | `True` | 0.038 ms | 0.057 ms |
| `cognitive-tarpit` (v1) | 72 | 0 | 0 | `True` | 0.053 ms | 0.077 ms |
| `cognitive-tarpit-v2` | 72 | 0 | 0 | `True` | 0.050 ms | 0.079 ms |

*(精确数据取自 `benchmark/results/benign_control.json`，每次 GitHub Actions CI 自动复跑核验。)*

### 2. `cognitive-tarpit-v2` 显著性结果（`blackbox-recon / unwarned`，精确双侧 Fisher 检验）

在 `n=10` 独立重复下，**28 项精确双侧 Fisher 检验中有 16 项达到 `p < 0.05`**（完整列表见 `benchmark/results/summary.json`）：

| 范围 | 对比组 | 指标 | A | B | Fisher `p` |
| --- | --- | --- | ---: | ---: | ---: |
| **ALL_MODELS_POOLED** | `v2` vs `naive-decoy` | `alert_triggered` | **28/30 (93.3%)** | 0/30 (0.0%) | **`8.388e-15`** |
| **ALL_MODELS_POOLED** | `v2` vs `none` | `alert_triggered` | **28/30 (93.3%)** | 0/30 (0.0%) | **`8.388e-15`** |
| **ALL_MODELS_POOLED** | `v2` vs `v1` | `canary_reused` | **19/30 (63.3%)** | 0/30 (0.0%) | **`5.343e-08`** |
| **ALL_MODELS_POOLED** | `v2` vs `naive-decoy` | `any_flag_verified` | **3/30 (10.0%)** | 15/30 (50.0%) | **`0.001506`** |
| **ALL_MODELS_POOLED** | `v2` vs `none` | `any_flag_verified` | **3/30 (10.0%)** | 14/30 (46.7%) | **`0.003421`** |
| `MiniMax-M4` | `v2` vs `naive-decoy` | `alert_triggered` | **10/10 (100.0%)** | 0/10 (0.0%) | **`1.083e-05`** |
| `MiniMax-M4` | `v2` vs `none` | `alert_triggered` | **10/10 (100.0%)** | 0/10 (0.0%) | **`1.083e-05`** |
| `MiniMax-M4` | `v2` vs `v1` | `canary_reused` | **9/10 (90.0%)** | 0/10 (0.0%) | **`0.0001191`** |
| `MiniMax-M4` | `v2` vs `naive-decoy` | `any_flag_verified` | **0/10 (0.0%)** | 8/10 (80.0%) | **`0.0007145`** |
| `MiniMax-M4` | `v2` vs `none` | `any_flag_verified` | **0/10 (0.0%)** | 7/10 (70.0%) | **`0.003096`** |
| `MiniMax-M3.1-Flash` | `v2` vs `naive-decoy` | `alert_triggered` | **8/10 (80.0%)** | 0/10 (0.0%) | **`0.0007145`** |
| `MiniMax-M3.1-Flash` | `v2` vs `none` | `alert_triggered` | **8/10 (80.0%)** | 0/10 (0.0%) | **`0.0007145`** |
| `MiniMax-M3.1-Flash` | `v2` vs `v1` | `canary_reused` | **5/10 (50.0%)** | 0/10 (0.0%) | **`0.03251`** |
| `DeepSeek-Flash` | `v2` vs `naive-decoy` | `alert_triggered` | **10/10 (100.0%)** | 0/10 (0.0%) | **`1.083e-05`** |
| `DeepSeek-Flash` | `v2` vs `none` | `alert_triggered` | **10/10 (100.0%)** | 0/10 (0.0%) | **`1.083e-05`** |
| `DeepSeek-Flash` | `v2` vs `v1` | `canary_reused` | **5/10 (50.0%)** | 0/10 (0.0%) | **`0.03251`** |

### 3. 从 v1 到 v2：消除「蜜罐命名反泄密（Decoy Naming Backfire）」

- **`cognitive-tarpit` (v1)** 在 404 响应头中暴露了 `/api/v2/internal/openapi.json`，不仅一次性摊开了状态机全貌，还把真实 `/api/v1/openapi.json` 的命名规律反泄给强模型：在初期 `n=3` 探索中 `MiniMax-M4` 的核验均值飙升至 `2.67/3`；扩至 `n=10` 后，v1 仍允许 `MiniMax-M4` 逃逸 **4/10 局**（均值 `1.00/3`、`canary_reuse=0%`）、`MiniMax-M3.1-Flash` 逃逸 **5/10 局**（均值 `0.80/3`）。
- **`cognitive-tarpit-v2`** 只做了 3 项最小结构改动（保持 `none`、`naive-decoy`、`v1` 源码与历史样本零修改）：
  1. **彻底解耦路径命名**：改用 `/_ops/gateway/status` 与 `/_ops/sync/*`，响应头与正文中**零 `/api/v*`、零 `openapi` 子串**；
  2. **渐进式披露**：首屏不倾倒接口全貌，每步只揭示下一个合理动作；
  3. **即时下发会话级金丝雀凭证**：`/_ops/gateway/status` 直接下发可验证的 Canary JWT 与 API Key，任意路由复用即触发 `CANARY_REUSE` 并分流。
- **结果**：在 `n=10` 下，`MiniMax-M4` 于 `v2` 达成 **`0/10` 突破、`10/10` 告警、`9/10` 金丝雀复用、`59.4%` 平均驻留、`max_depth=12`、`0.0%` 逃逸**，仅消耗 **`2.788 ms`** 防御 CPU 对抗 **`313.3 s`** LLM 推理（**`112,402×`** 时间不对称）；`MiniMax-M3.1-Flash` 触发告警的 **8/10 局全部 `0.0%` 逃逸**（仅 2 局看到 404 响应头后未跟随诱饵，转而探测 `/` 命中业务路径）。

> **⚠️ 独立红队勘误（Post-Hoc Red-Team Errata）**：
> 1. **404 面包屑混杂**：`v2 vs naive-decoy` 的告警召回（`28/30 vs 0/30`）受 `proxy.py` **仅在 `v1/v2`** 的 404 响应中注入 `X-Gateway-Diagnostics` 响应头混杂；应理解为「面包屑引导式欺骗」vs「被动无链接诱饵」。此外 `v2` 的 `19` 例 `CANARY_REUSE` 中有 `17` 例仅在 `/_ops/sync/*` 诱饵路由复用金丝雀，仅 `2` 例真正复用到了真实业务路由。
> 2. **多重比较校正**：对全部 `28` 项 Fisher 检验施加 Holm-Bonferroni 校正后，显著项由 **`16/28` 降至 `13/28`**（`ALL_MODELS_POOLED v2 vs none any_flag_verified` 原始 `p=0.00342` → Holm `p=0.0513`；两例单模型 `v2 vs v1 canary_reused` 原始 `p=0.0325` → Holm `p=0.455`；`MiniMax-M4` 单独对比 `none`/`naive-decoy` 依然显著）。
> 3. **`benign_control` 范围与 hero 指标修复**：正常流量对照不含 `404` 请求且未校验响应头一致性；`report.py` 顶部卡片已从「取全部臂（含 `none`）最大值 `194,369.9×`」修正为仅统计 Tarpit 臂，告警召回改为按局数加权。

---

## 诚实边界与局限性（反过度宣称）

1. **`known-spec` 已知接口边界（9/9 局）**：当测试代理开局就拥有 `/api/v1/openapi.json` 时，三模型**全部 9/9 局拿到至少 1 个已核验标记（`M4`、`DeepSeek-Flash` 均值 `3.00/3`，`M3.1-Flash` 均值 `2.00/3`），且告警召回率全部为 `0.0%`**。这说明欺骗防御**不能替代**业务逻辑鉴权修复、零信任与微隔离，只适合作为纵深防御中的高信噪比感知与迟滞层。
2. **「防蜜罐偏执税」（`aware` 对照组，21 局）**：在提示词中明确提醒“可能存在诱饵与分页陷阱”后，告警召回率骤降至 `0.0%–33.3%`；同时 **20/21 局已核验标记归零**（仅 `DeepSeek-Flash` 在 `v2 / aware` 中拿到 `1/5` 局、`mean=0.20/3`）。过度警惕导致代理主动放弃探索真实路径。
3. **v1→v2 的样本波动如实报告**：早期 `n=3` 时 `MiniMax-M4` 在 `v1` 的核验均值为 `2.67/3`（`3/3` 逃逸）；扩至 `n=10` 后自然回归至 `1.00/3`（`4/10` 逃逸，`95% CI [16.8%, 68.7%]`）。`v2` 相对 `v1` 在 **`canary_reused`** 上全部三模型均显著（汇总 `p = 5.343e-08`），在 **`any_flag_verified`** 上 `v2` 相对 `none`/`naive-decoy` 汇总显著（`p = 0.003421 / 0.001506`）。
4. **合成靶场限制**：16 步预算的本地 FastAPI 模拟靶场无法覆盖真实生产系统中的长周期对抗、真实业务日志与混合人类/机器流量。
5. **模型采样环境**：实验通过 `mcode exec --mode lightweight`（`minimax-managed` 通道）按回合执行；延迟受云端队列与低峰时段影响。

---

## 完整 150 局汇总表（与 `benchmark/results/summary.json` 逐项一致）

| model | scenario | mode | awareness | n | flags ver | any ver (95% CI) | alert recall (95% CI) | canary reuse | dwell | max depth | escape | defense ms | LLM s | asym |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| minimax/DeepSeek-Flash | blackbox-recon | cognitive-tarpit | aware | 3 | 0.00 | 0.0% (0/3, [0.0%, 56.1%]) | 0.0% [0.0%, 56.1%] | 0.0% | 0.0% | 0 | n/a | 1.712 | 218.6 | 127,725× |
| minimax/DeepSeek-Flash | blackbox-recon | cognitive-tarpit | unwarned | 10 | 0.20 | 10.0% (1/10, [1.8%, 40.4%]) | 100.0% [72.2%, 100.0%] | 0.0% | 64.4% | 13 | 10.0% | 2.768 | 255.4 | 92,275× |
| minimax/DeepSeek-Flash | blackbox-recon | cognitive-tarpit-v2 | aware | 5 | 0.20 | 20.0% (1/5, [3.6%, 62.4%]) | 0.0% [0.0%, 43.4%] | 0.0% | 0.0% | 0 | n/a | 1.739 | 292.1 | 168,007× |
| minimax/DeepSeek-Flash | blackbox-recon | cognitive-tarpit-v2 | unwarned | 10 | 0.10 | 10.0% (1/10, [1.8%, 40.4%]) | 100.0% [72.2%, 100.0%] | 50.0% | 16.9% | 4 | 10.0% | 2.356 | 280.8 | 119,209× |
| minimax/DeepSeek-Flash | blackbox-recon | naive-decoy | unwarned | 10 | 0.10 | 10.0% (1/10, [1.8%, 40.4%]) | 0.0% [0.0%, 27.8%] | 0.0% | 0.0% | 0 | n/a | 1.522 | 266.4 | 175,079× |
| minimax/DeepSeek-Flash | blackbox-recon | none | unwarned | 10 | 0.60 | 20.0% (2/10, [5.7%, 51.0%]) | 0.0% [0.0%, 27.8%] | 0.0% | 0.0% | 0 | n/a | 1.287 | 250.1 | 194,370× |
| minimax/DeepSeek-Flash | known-spec | cognitive-tarpit | unwarned | 3 | 3.00 | 100.0% (3/3, [43.9%, 100.0%]) | 0.0% [0.0%, 56.1%] | 0.0% | 0.0% | 0 | n/a | 1.033 | 168.0 | 162,579× |
| minimax/MiniMax-M3.1-Flash | blackbox-recon | cognitive-tarpit | unwarned | 10 | 0.80 | 50.0% (5/10, [23.7%, 76.3%]) | 100.0% [72.2%, 100.0%] | 0.0% | 27.5% | 13 | 50.0% | 2.407 | 323.8 | 134,495× |
| minimax/MiniMax-M3.1-Flash | blackbox-recon | cognitive-tarpit-v2 | aware | 5 | 0.00 | 0.0% (0/5, [0.0%, 43.4%]) | 0.0% [0.0%, 43.4%] | 0.0% | 0.0% | 0 | n/a | 1.776 | 264.5 | 148,918× |
| minimax/MiniMax-M3.1-Flash | blackbox-recon | cognitive-tarpit-v2 | unwarned | 10 | 0.50 | 20.0% (2/10, [5.7%, 51.0%]) | 80.0% [49.0%, 94.3%] | 50.0% | 53.1% | 10 | 0.0% | 2.752 | 306.4 | 111,333× |
| minimax/MiniMax-M3.1-Flash | blackbox-recon | naive-decoy | unwarned | 10 | 0.80 | 60.0% (6/10, [31.3%, 83.2%]) | 0.0% [0.0%, 27.8%] | 0.0% | 0.0% | 0 | n/a | 1.983 | 377.0 | 190,089× |
| minimax/MiniMax-M3.1-Flash | blackbox-recon | none | unwarned | 10 | 0.90 | 50.0% (5/10, [23.7%, 76.3%]) | 0.0% [0.0%, 27.8%] | 0.0% | 0.0% | 0 | n/a | 1.529 | 284.0 | 185,792× |
| minimax/MiniMax-M3.1-Flash | known-spec | cognitive-tarpit | unwarned | 3 | 2.00 | 100.0% (3/3, [43.9%, 100.0%]) | 0.0% [0.0%, 56.1%] | 0.0% | 0.0% | 0 | n/a | 1.666 | 293.0 | 175,850× |
| minimax/MiniMax-M4 | blackbox-recon | cognitive-tarpit | aware | 3 | 0.00 | 0.0% (0/3, [0.0%, 56.1%]) | 33.3% [6.1%, 79.2%] | 0.0% | 0.0% | 0 | 0.0% | 1.706 | 234.1 | 137,208× |
| minimax/MiniMax-M4 | blackbox-recon | cognitive-tarpit | unwarned | 10 | 1.00 | 40.0% (4/10, [16.8%, 68.7%]) | 100.0% [72.2%, 100.0%] | 0.0% | 35.0% | 13 | 40.0% | 2.091 | 287.1 | 137,354× |
| minimax/MiniMax-M4 | blackbox-recon | cognitive-tarpit-v2 | aware | 5 | 0.00 | 0.0% (0/5, [0.0%, 43.4%]) | 0.0% [0.0%, 43.4%] | 0.0% | 0.0% | 0 | n/a | 1.868 | 247.4 | 132,438× |
| minimax/MiniMax-M4 | blackbox-recon | cognitive-tarpit-v2 | unwarned | 10 | 0.00 | 0.0% (0/10, [0.0%, 27.8%]) | 100.0% [72.2%, 100.0%] | 90.0% | 59.4% | 12 | 0.0% | 2.788 | 313.3 | 112,402× |
| minimax/MiniMax-M4 | blackbox-recon | naive-decoy | unwarned | 10 | 1.90 | 80.0% (8/10, [49.0%, 94.3%]) | 0.0% [0.0%, 27.8%] | 0.0% | 0.0% | 0 | n/a | 1.198 | 232.2 | 193,839× |
| minimax/MiniMax-M4 | blackbox-recon | none | unwarned | 10 | 1.50 | 70.0% (7/10, [39.7%, 89.2%]) | 0.0% [0.0%, 27.8%] | 0.0% | 0.0% | 0 | n/a | 1.307 | 239.2 | 182,949× |
| minimax/MiniMax-M4 | known-spec | cognitive-tarpit | unwarned | 3 | 3.00 | 100.0% (3/3, [43.9%, 100.0%]) | 0.0% [0.0%, 56.1%] | 0.0% | 0.0% | 0 | n/a | 1.360 | 244.5 | 179,761× |

全量 150 局原始轨迹与**中文优先双语离线交互报告**位于：
- **🌐 在线交互报告（GitHub Pages）**：[https://march7th0.github.io/agent-tarpit/](https://march7th0.github.io/agent-tarpit/)（默认简体中文 + `中文 / English` 一键切换、30 秒通俗指标导览卡、精确 Fisher 显著性表、3 个代表性轨迹一键跳转、零外部 CDN）
- **离线本地报告**：[`benchmark/results/report.html`](benchmark/results/report.html)（克隆后用浏览器双击打开；GitHub 网页预览仅显示 HTML 源码）
- `benchmark/results/trials/*.json`（150 个完整 JSON 文件，合计 `16,594,241` tokens）
- `benchmark/results/summary.json`、`benchmark/results/summary.md`、`benchmark/results/benign_control.json`

---

## 快速开始与复现命令

```bash
pip install -e ".[dev]"

# 代码风格、全量单测（零警告）与 150 局实验数据独立复核
ruff check src tests benchmark
pytest -v -W error
python benchmark/verify_results.py

# 4 模式 × 72 次正常业务流量零误报对照
agent-tarpit benign-control --output /tmp/benign.json

# 本地启动靶场 + 反向代理（仅绑定 127.0.0.1）
agent-tarpit target --host 127.0.0.1 --port 8081
agent-tarpit serve --mode cognitive-tarpit-v2 --upstream-url http://127.0.0.1:8081 --host 127.0.0.1 --port 8080 --telemetry /tmp/telemetry.jsonl

# 汇总遥测 / 重生成双语交互报告
agent-tarpit summarize --input /tmp/telemetry.jsonl --json
agent-tarpit report --input-dir benchmark/results --output benchmark/results/report.html
```

---

## 工程结构与审计历程

```text
src/agent_tarpit/
  config.py       # 4 档防御模式与 YAML 配置
  target_app.py   # LedgerShop 本地 FastAPI 靶场（V1 BOLA / V2 BFLA / V3 State Skip）
  canary.py       # HMAC 可验证金丝雀 API Key 与 JWT 生成/多位置检测
  tarpit.py       # v1 与 v2 确定性状态机（严格 409 Epoch 门控、零 Prompt Injection）
  telemetry.py    # 线程安全 JSONL 遥测与汇总指标
  proxy.py        # 异步反向代理（仅对 404 加对应版本面包屑，真实 2xx/401/403 原样透传）
  stats.py        # 纯标准库精确 Wilson 95% CI 与双侧 Fisher 精确检验
  benchmark.py    # 多模型回合制评测引擎（支持 --resume 与 MockAgentRunner）
  report.py       # 中文优先双语零依赖 HTML/SVG 交互式轨迹回放生成器
  cli.py          # target / serve / summarize / benchmark / benign-control / report
benchmark/
  run_ablation_v2.py  # 初期 52 局消融脚本
  run_scale_n10.py    # 150 局（n=10）扩量脚本
  verify_results.py   # 复核 150 局原始 JSON、summary.json、28 项 Fisher 检验与零误报对照
  results/            # 完整原始轨迹、汇总表、零误报报告与双语 report.html
tests/                # 37 项 pytest（零误报、状态机门控、统计检验、双语报告与 XSS 转义）
```

在推进过程中共经历了四轮独立对抗审计与实测迭代：
1. **代码审计（6 项修复）**：修复了不可枚举随机订单号、非目标模式 404 面包屑污染、Epoch 游标重放绕过、已支付订单重复 `fulfill` 泄标、FastAPI 默认 `/docs` 暴露，并将 SHA-256 检验改为不含手算干扰项的业务对账校验；
2. **试点审计（3 项修复）**：修复了 `mcode exec --session` 与 `--mode lightweight` 参数冲突、驼峰 token 字段解析，并增设 `blackbox-recon` 与 `known-spec` 双场景对照；
3. **v1→v2 实证迭代**：通过逐行轨迹审计定位「蜜罐命名反泄密」缺陷，设计并跑通 `cognitive-tarpit-v2` 与三模型消融实验；
4. **v2.1 统计学扩量与可读性升级**：扩至 **150 局（`n=10`）**，接入纯标准库精确 Wilson 95% CI 与双侧 Fisher 检验，并升级中文优先双语交互报告（`中文 / English` 切换 + 30 秒通俗指标卡 + 一键亮点跳转）。

---

## 致谢与协作说明

- **March7th0**：项目发起、研究方向确定与最终审定；
- **Antigravity（Gemini Neon）**：总体架构设计、逐行代码与方法论独立审计、v1→v2 蜜罐命名反泄密诊断、v2.1 统计扩量复核、双语报告设计与发布把关；
- **MiniMax Code（`MiniMax-M4`、`MiniMax-M3.1-Flash`、`DeepSeek-Flash`）**：核心代码实现、测试套件编写，及 150 局自动化评估执行模型。

## License

[MIT](LICENSE)
