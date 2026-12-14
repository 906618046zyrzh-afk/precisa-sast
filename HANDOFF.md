# 接力文档 HANDOFF（更新于 2026-12-14 08:40）

> 下次继续时：把本文件路径发给 Agent，说「按 HANDOFF.md 继续」即可。
> 根目录：`/Users/raymond/.gemini/antigravity/scratch/`

## 0. 夜间发生了什么（如实记录）
- 00:08 启动 2 个子 Agent 并行开发 → **00:19 两个都因 Claude 模型 5 小时额度用尽（429）中断**。
- 00:11 改用 Gemini Pro 重启 2 个子 Agent → 运行约 25 分钟后**卡住，再也没有新产出**（最后一步 00:36），08:40 已全部终止。
- 结论：**两个项目都只完成了一部分**，代码已用 git 各自存档（commit `WIP: checkpoint 2026-12-14`）。
- 环境限制：Python 3.9.6 **只有标准库**（无 numpy/pandas/pip）、**沙箱无网络**（下载不了 Binance 行情，也装不了 GitHub 项目）。

---

## 1. 项目一：`precisa/` —— 高精度（尽量零误报）SAST

### 当前状态：约 15%
| 文件 | 行数 | 状态 |
|---|---|---|
| `precisa/rules.py` | 160 | 已写：source / sink / sanitizer 规则表（`_add(names, spec)`） |
| `precisa/taint.py` | 187 | 已写：污点格（`Flow` 带证据链 trace + 净化状态 cleanse；`AV` 抽象值含常量/前缀；`join`/`concat`/`merge_flows`） |
| 其它 | — | **未开始**：分析器主体、CLI、SARIF、benchmark、测试、README |

### 设计（已定，照做即可）
- 目标语言：Python（`ast` 解析）。
- 借鉴开源项目：**Semgrep**（声明式规则 + taint 模式）、**CodeQL**（source→sink 路径查询、barrier guard）、**Pysa**（函数污点摘要）、**Bandit**（规则 ID / CWE / 严重度+置信度）、**PyT**（python-taint）、**Joern**（代码属性图思想）。
- **零误报核心 = 多阶段“证明流水线”**，只有全部通过才报：
  1. 存在完整 source→sink 证据路径；
  2. 路径上无净化器 / 无支配性校验守卫（int()、shlex.quote、html.escape、参数化查询、白名单 `in`、re.fullmatch、isdigit 提前 return 等）；
  3. 污点到达危险参数位（SQL 字符串而非 params；`shell=True` 字面为真）；
  4. 值类型不是安全类型（int/bool 常量）；
  5. 代码可达（排除 `if False`、return/raise 之后）。
  未通过的作为 suppressed，`--show-suppressed` 可看原因。硬编码密钥等纯模式规则放 `--audit` 层，默认关闭。
- 漏洞覆盖：SQLi(CWE-89)、命令注入(78)、eval/exec(95)、反序列化 pickle/yaml(502)、路径穿越(22)、SSRF(918)、SSTI(1336)、XSS(79)。

### 剩余 TODO（按顺序）
1. `precisa/analyzer.py`：函数级数据流（赋值/增量赋值/元组解包/f-string/%/format/拼接/容器/属性/下标/返回值），项目级函数摘要迭代到不动点，import 调用解析。
2. `precisa/proof.py`：上面 5 阶段证明流水线。
3. `precisa/cli.py` + `__main__.py`：`python3 -m precisa scan <path> [--format text|json|sarif] [--show-suppressed] [--audit]`，有发现时非零退出；SARIF 2.1.0。
4. `benchmark/`：≥30 个真漏洞 + ≥30 个“像漏洞但安全”的用例，`benchmark/run.py` 输出 precision/recall/F1。目标 **0 误报**、召回 ≥90%。
5. 扫描 Python 标准库目录和工具自身代码，人工复核每条结果。
6. `tests/`（unittest）+ 中文 README（含局限性：绝对零误报在理论上不可能——Rice 定理）。

---

## 2. 项目二：`quantbot/` —— Binance U 本位合约量化

### 当前状态：约 60%（核心能跑，冒烟测试通过）
冒烟测试（合成数据 3000 根 1h K 线，trend 策略）：能跑出完整指标（Sharpe 0.64、最大回撤 4.5%、35 笔交易）。⚠️ 这是合成数据，**不代表真实盈利能力**。

| 模块 | 状态 |
|---|---|
| `data.py`（CSV 读写、合成行情生成 `generate_synthetic`） | ✅ |
| `download.py`、`scripts/download_klines.py`（Binance 公共 K 线分页下载） | ✅ 已写，未联网验证 |
| `indicators.py`（SMA/EMA/RMA/ATR/RSI/布林/唐奇安/ADX/实现波动率） | ✅ |
| `exchange/base.py`、`binance_futures.py`（HMAC 签名、下单、过滤器）、`filters.py`（tickSize/stepSize 取整）、`paper.py`（模拟盘+资金费） | ✅ 已写，未测试 |
| `strategies/`：trend（突破）、meanrev（均值回归）、ensemble（行情状态切换） | ✅ |
| `risk.py`（杠杆上限、单笔风险、日亏熔断、回撤熔断） | ✅ 已写，未测试 |
| `backtest/`：engine、metrics、montecarlo、walkforward | ✅ engine 已验证可跑 |
| `execution.py` | ✅ 已写，未测试 |
| **`cli.py`** | ❌ **缺失**（`__main__.py` 引用了它，所以 `python3 -m quantbot` 目前会报错） |
| `live/runner.py`（轮询收盘 K 线 → 策略 → 风控 → 下单，状态持久化） | ❌ 缺失 |
| `tests/` | ❌ 缺失 |
| `reports/`、`README.md` | ❌ 缺失 |

### 借鉴的开源项目
Freqtrade（策略接口、默认 dry-run、保护机制）、ccxt（统一接口命名 fetch_ohlcv/create_order 等，方便以后直接换成 ccxt）、Hummingbot（连接器抽象）、Backtrader/Nautilus（事件驱动、下一根开盘成交）、quantstats/empyrical（指标定义）、python-binance（签名）。

### 安全约束（必须保持）
- 默认回测/模拟盘；实盘必须同时有环境变量 `BINANCE_API_KEY`/`BINANCE_API_SECRET` **且** 传 `--live --i-understand-the-risk`；先用 `--testnet`。
- 杠杆上限默认 3x，单笔风险 0.5–1%，日亏/回撤熔断，每个仓位必须有止损，平仓用 reduceOnly。

### 剩余 TODO（按顺序）
1. `quantbot/cli.py`：子命令 `synth | backtest | walkforward | paper | live`（参数 `--symbol --interval --data --strategy`）。
2. `quantbot/live/runner.py`。
3. `tests/`：指标、取整、签名（用 Binance 文档中的 HMAC 示例核对）、无未来函数、风控熔断。
4. 用多个随机种子/行情状态跑回测 + walk-forward，结果写入 `reports/`。
5. 中文 README（架构图、使用方法、风险提示；港美股合约不在 Binance 标准合约 API 中，可以后接 IBKR/富途）。

### 真正要挣钱前，必须由你本人完成的步骤
1. 在有网络的终端下载真实数据：`cd quantbot && python3 scripts/download_klines.py ...`（≥2 年 1h 数据）。
2. 在真实数据上做 walk-forward，只看样本外结果。
3. testnet 模拟跑 2–4 周。
4. 小资金实盘。**合约有杠杆，可能亏光本金；没有任何策略能保证盈利。**

---

## 3. 接力建议
- 额度：Claude 第三方额度 5 小时重置；子 Agent 用 Gemini Pro 会卡住，建议下次**由主 Agent 直接写代码**，或者一次只开 1 个子 Agent，并分小任务交付。
- 先做 quantbot 的 TODO 1–3（量小，能马上用），再集中做 precisa。
- 每完成一步就 `git commit` 一次，避免再次丢失进度。
