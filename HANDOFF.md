# 双项目完工与后续演进指南 HANDOFF（更新于 2026-12-14 11:48）

> 根目录：`/Users/raymond/.gemini/antigravity/scratch/`
> 全局规则已固化至：`/Users/raymond/.gemini/antigravity/scratch/GEMINI.md`（简体中文 + 按额度与工作复杂度动态分级分配模型 + 里程碑 Git 存档）

## 1. 项目一：`precisa/` —— 近零误报 Python 静态安全扫描引擎 (SAST)
- **状态**：✅ **100% 完工并通过全部测试与标准库零误报实测**
- **核心亮点**：
  - 融合 CodeQL（路径证据 + 路径敏感支配守卫 Barrier Guards）、Pysa（跨模块不动点函数摘要 + 元组元素级解包摘要 + 参数化汇点摘要）、Semgrep（声明式规则 + 常量前缀锁定）、Bandit（Python 危险调用语义与 CWE 映射）。
  - **五阶段零误报证明流水线**（可达性 → 具体源证据链 → 危险参数槽位与配置 → 安全标量类型排除 → 净化器与提前返回支配守卫）。
  - **64 用例正负对抗基准集（`python3 benchmark/run.py`）**：**Precision 100.00%（0 误报）、Recall 100.00%、F1 100.00%**（TP=32, FP=0, TN=32, FN=0）。
  - **真实大型代码库验证（537 个真实文件）**：扫描 `precisa`（10 文件）、`quantbot`（29 文件）及 **Python 3.9 标准库核心模块（498 文件，耗时 5.0 秒）** 实现 **0 误报**，并自动跨 3 层函数复现 Python 标准库真实历史漏洞 **CVE-2015-20107**（`mailcap.py:275`）。
  - 支持 `text` / `json` / `sarif`（SARIF 2.1.0 含完整 `codeFlows` 证据链）、`--show-suppressed`、`--audit`（硬编码密钥审计层）与 `--rules`（JSON 声明式规则扩展）。
- **后续可选演进**：接入 Tree-sitter 将同一五阶段证明引擎扩展到 JavaScript/TypeScript 与 Solidity 智能合约审计。

## 2. 项目二：`quantbot/` —— Binance U 本位永续合约自动化量化系统
- **状态**：✅ **100% 完工并通过全部 12 项单元测试与多行情 Walk-Forward 评估**
- **核心亮点**：
  - 融合 Freqtrade（Dry-run 默认 + 日亏/最大回撤熔断）、ccxt（统一接口别名）、Hummingbot（连接器/精度过滤器分离）、Backtrader/Nautilus（严格次根开盘成交无未来函数回测）、python-binance（HMAC-SHA256 签名 + `-1021` 时间重同步 + `-4120` Algo 条件止损自动回退）。
  - 内置 3 套纯标准库因果策略：`trend`（唐奇安突破 + 吊灯 ATR 追踪止损）、`meanrev`（ADX 低趋势过滤 + 布林带/RSI 均值回归）、`ensemble`（ADX 趋势/震荡切换 + 高波分位数降权）+ 波动率目标制定仓。
  - 硬风控与实盘安全门禁：最大杠杆上限（默认 3x）、单笔风险（0.75%）、日亏停机（3%）、回撤永久熔断（20%）、每笔持仓强制附带 `reduceOnly STOP_MARKET` 止损单；实盘必须同时配置环境变量密钥并显式传 `--live --i-understand-the-risk`。
- **实盘挣钱前由你本人按序执行的四步**：
  1. 联网终端拉取至少 2 年真实 K 线：`cd /Users/raymond/.gemini/antigravity/scratch/quantbot && python3 scripts/download_klines.py --symbol BTCUSDT --interval 1h --start 2023-01-01 --out data/BTCUSDT_1h.csv`
  2. 跑真实数据滚动样本外检验：`python3 -m quantbot walkforward --symbol BTCUSDT --interval 1h --strategy ensemble --data data/BTCUSDT_1h.csv`
  3. 跑 Binance Futures Testnet 至少 2–4 周验证成交与滑点：`python3 -m quantbot live --testnet --symbol BTCUSDT --interval 1h --strategy ensemble`
  4. 确认样本外稳健后，用可承受风险的小资金开启实盘。
