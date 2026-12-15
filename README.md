<p align="center">
  <img src="precisa/web/logo.svg" width="96" alt="Precisa 精盾 SAST Logo" />
</p>

# Precisa（精盾 SAST）—— 近零误报多语言静态安全分析与三档深度审计引擎

> **零第三方依赖（纯 Python 3.9+ 标准库） · Python / Java / JavaScript / TypeScript 多语言支持 · 五阶段零误报证明流水线 · 商业级全链路调用栈与上下文复原 · 三档按需扫描（0 成本 CI 门禁 / AI 复核 / 多轮双 Agent 深度审计） · GitLab / Jenkins / n8n / Jira Cloud 一站式企业适配**

---

## 1. 核心设计理念：轻可毫秒卡 CI，重可多轮深挖业务越权

**Precisa** 融合了 **CodeQL**（路径证据 + 支配守卫）、**Pysa**（跨文件不动点函数摘要）、**Semgrep**（声明式规则 + 常量前缀锁定）、**Bandit**（危险语义知识库）与 **CodeScan-Artex**（资产攻击面测绘 + 多轮工具探索 + 独立黑盒对抗复核）的核心架构思想，采用清晰的三档分层：

| 运行档位 | 命令开关 | Token 成本 | 核心定位与能力 |
|---|---|---:|---|
| **轻量档（默认）** | `precisa scan .` | **0** | 毫秒～秒级确定性跨文件污点分析 + 五阶段零误报证明 + 全链路调用栈与上下文 + 增量基线差分（`--baseline`），专打 **MR/PR CI 硬门禁** |
| **中度档** | `--ai-review` | 低 | 单轮结构化对抗复核（`confirmed`/`refuted`/`inconclusive`）+ 未授权接口审查 + **本地指纹缓存（`--ai-cache`）** + **私有净化器自沉淀（`--learn-rules`）** |
| **重量档** | `--deep-audit` | 按预算可控 | **多轮 ReAct 自主翻代码 Explorer Agent + 独立黑盒对抗 Reviewer Agent** + 只读工具箱 + **Java JAR 按需反编译（CFR/`javap`）** + 完整 **Exploration Graph**，专挖 IDOR 越权、认证绕过与复杂跨模块业务链 |

---

## 2. 多语言引擎与覆盖规则矩阵

通过 `precisa/languages/` 可插拔多语言架构，所有语言共享同一套抽象值模型 `AV(flows, frags, prefix, const)`、五阶段零误报证明流水线与全链路证据复原引擎：

| 语言 | 支持后缀 | 规则数 | 核心覆盖框架与企业级能力 |
|---|---|---:|---|
| **Java** | `.java`（+ MyBatis `.xml`） | 10 类 | Spring MVC/Boot、Servlet、JAX-RS、JDBC、`JdbcTemplate`、JPA、**MyBatis XML & `@Select/@Update`（精准区分 `${}` 注入与 `#{}` 参数化）**、**DTO/POJO/Lombok getter-setter（含安全原语类型排除）**、**`Interface → Impl` 多态解析**、XXE 加固检测、SpEL `SimpleEvaluationContext`、SnakeYAML `SafeConstructor`、Jackson DefaultTyping、**静态 HTTP 攻击面与鉴权层级测绘（`--surface`）**、JAR 按需反编译 |
| **Python** | `.py` | 9 类 | Flask、Django、FastAPI、SQLAlchemy、Jinja2、YAML、Pickle、`subprocess` 等，含跨模块不动点摘要与元组元素级解包精度 |
| **JavaScript / TypeScript** | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` | 9 类 | Express、Koa、Fastify、Node.js `child_process` / `fs` / `axios` / `fetch` / `ejs` / `pug` / DOM `innerHTML`、模板字符串与解构、TS 安全原语类型标注 |

### 覆盖漏洞类型（共 28 条内置规则）
- **注入与执行**：SQL 注入（`*-SQLI` / CWE-89）、OS 命令注入（`*-CMDI` / CWE-78）、代码/表达式注入（`*-CODEI` / CWE-94, CWE-95）、服务端模板注入（`*-SSTI` / CWE-1336）
- **反序列化与 XML**：不安全反序列化（`*-DESER` / CWE-502）、XML 外部实体注入（`JAVA-XXE` / CWE-611）
- **文件与网络**：路径穿越（`*-PATH` / CWE-22）、服务端请求伪造（`*-SSRF` / CWE-918）、跨站脚本（`*-XSS` / CWE-79）
- **审计层与深挖层**：硬编码密钥（`*-SECRET` / CWE-798，`--audit` 可选开启）；缺失认证（CWE-306）与水平/垂直越权 IDOR（CWE-639，通过 `--surface` + `--ai-review` / `--deep-audit` 审计）

---

## 3. 五阶段“零误报证明流水线”与全链路复原

```mermaid
flowchart TD
    SRC["多语言源码树 (.py / .java / .xml / .js / .ts)"] --> IDX["AST 解析 + 跨文件不动点摘要 + HTTP 攻击面测绘"]
    IDX --> P1{"Stage 1: 可达性证明\n非 if False / 非 return·throw 之后"}
    P1 -- 不可达 --> SUP["归入 Suppressed (--show-suppressed 可查原因)"]
    P1 -- 可达 --> P2{"Stage 2: 源到汇证据链证明\n具体不可信源 & 匹配威胁模型"}
    P2 -- 越界 --> SUP
    P2 -- 连通 --> P3{"Stage 3: 危险槽位与安全配置证明\n非 PreparedStatement / 非 #{bind} / 非 SafeConstructor / 非 XXE 加固"}
    P3 -- 安全配置 --> SUP
    P3 -- 危险配置 --> P4{"Stage 4: 类型约束证明\n非 int/Long/UUID/BigDecimal/number 等安全原语"}
    P4 -- 安全原语 --> SUP
    P4 -- 可注入类型 --> P5{"Stage 5: 净化器与支配守卫证明\n无转义净化 / 无白名单·正则·Canonical 路径守卫"}
    P5 -- 已净化 --> SUP
    P5 -- 全部证成 --> EV["商业级全链路复原\n指纹 + HTTP 入口/鉴权 + 逐帧调用栈(含类/方法签名 & ±4行高亮上下文)"]
    EV --> OUT["Text / JSON / n8n / SARIF 2.1.0 / GitLab SAST v15 / JUnit XML / Jira Cloud"]
```

---

## 4. 基准测试与真实代码库实测

### 4.1 130 用例多语言正负对抗基准（`python3 benchmark/run.py`）

- **总体表现**：`TP = 65` | `FP = 0` | `TN = 65` | `FN = 0`
- **Precision**：**`100.00%`（0 误报）** · **Recall**：**`100.00%`** · **F1 Score**：**`100.00%`**

| 语言 | 用例数 | TP | FP | TN | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Python** | 64 | 32 | 0 | 32 | 0 | **100%** | **100%** |
| **Java**（含 MyBatis / DTO / Interface→Impl / XXE） | 42 | 21 | 0 | 21 | 0 | **100%** | **100%** |
| **JavaScript / TypeScript** | 24 | 12 | 0 | 12 | 0 | **100%** | **100%** |
| **合计** | **130** | **65** | **0** | **65** | **0** | **100%** | **100%** |

### 4.2 真实代码库零误报验证与单元测试
- **Python 3.9 标准库核心模块（498 文件，5.0 s）**：**0 误报**，并跨 3 层函数自动复现真实历史漏洞 **CVE-2015-20107**（`mailcap.py:275`）。
- **Precisa 自身全量源码（35 文件）**：**0 误报**。
- **单元测试（`python3 -m unittest discover -s tests -v`）**：**15/15 全部通过**（覆盖多语言污点、MyBatis XML、Spring 攻击面、全链路复原、增量基线、GitLab/Jenkins/Jira Cloud/n8n 离线集成、AI 缓存与多轮双 Agent 闭环）。

---

## 5. 企业级生态集成（本地 GitLab / Jenkins / n8n + SaaS Jira Cloud）

### 5.1 n8n Execute Command CLI 直扫 GitLab 仓库并推 Jira Cloud（推荐）
无需编写额外拉代码脚本，在 n8n 的 **Execute Command** 节点直接调用 `precisa`：
- `--git-url` / `--git-ref` / `--git-cache-dir`：原生拉取或增量更新本地 GitLab 仓库；
- `--format n8n`：输出扁平 JSON，每条漏洞预渲染好 `jira_summary`、`jira_priority`、`jira_labels`、`jira_dedup_jql`、`jira_description`（含完整调用栈与高亮源码上下文），直接拖拽映射至 n8n Jira Cloud 节点；
- `--exit-zero`：扫出漏洞依然返回退出码 `0`，确保 n8n 工作流平稳流转。
- 开箱即用工作流模板见：[docs/n8n-precisa-workflow.json](docs/n8n-precisa-workflow.json)。

```bash
# 增量 MR 扫描（只输出新增漏洞）
GITLAB_TOKEN="$GITLAB_TOKEN" python3 -m precisa scan \
  --git-url "http://gitlab.local/fin/core-service.git" \
  --git-ref "feature/pay-v2" \
  --git-cache-dir /tmp/precisa-repos \
  --baseline /tmp/precisa-baselines/core-service.json \
  --format n8n --exit-zero

# 定时全量深度扫描（更新基线 + AI 复核 + 指纹缓存省 Token）
GITLAB_TOKEN="$GITLAB_TOKEN" PRECISA_AI_API_KEY="$AI_KEY" python3 -m precisa scan \
  --git-url "http://gitlab.local/fin/core-service.git" \
  --git-ref main \
  --git-cache-dir /tmp/precisa-repos \
  --save-baseline /tmp/precisa-baselines/core-service.json \
  --surface --ai-review --ai-cache /tmp/precisa-ai-cache.json \
  --format n8n --exit-zero
```

### 5.2 本地 GitLab / Jenkins 一键接入与 Jira Cloud 直连

```bash
# 1. 一键在仓库生成本地 .gitlab-ci.yml 与 Jenkinsfile（含增量 MR 门禁 + 夜间全量 Cron）
python3 -m precisa init-ci /path/to/repo --gitlab --jenkins --no-github

# 2. 输出 GitLab SAST v15 报告 / Jenkins JUnit XML / SARIF 2.1.0
python3 -m precisa scan /path/to/repo --format gitlab --out gl-sast-report.json
python3 -m precisa scan /path/to/repo --format junit --out precisa-junit.xml
python3 -m precisa scan /path/to/repo --format sarif --out precisa.sarif

# 3. 命令行直接查看全链路调用栈 + HTTP 攻击面 + 零误报拦截详情
python3 -m precisa scan /path/to/repo --lang java --full-chain --surface --show-suppressed

# 4. 重量档：多轮 ReAct 双 Agent 深度审计 + JAR 按需反编译 + 私有规则沉淀
PRECISA_AI_API_KEY="$AI_KEY" python3 -m precisa scan /path/to/java-repo \
  --lang java --surface --deep-audit --deep-steps 12 \
  --cfr-jar /path/to/cfr.jar --learn-rules corp_rules.json \
  --format json --out deep_report.json

# 5. 启动生产 Web 控制台 & 异步任务 API（支持 POST /api/jobs 供 n8n 异步编排）
python3 -m precisa serve --host 0.0.0.0 --port 8080 --root /path/to/repos
```

---

## 6. 诚实的理论边界 (Limitations)

1. **Rice 定理与静态分析边界**：任何图灵完备语言的非平凡语义属性在理论上均不可判定，不存在同时 100% 零误报且 100% 零漏报的纯静态分析器。Precisa 轻量档优先保证**近零误报**，复杂业务逻辑与越权问题建议在发版前或夜间全量开启 `--ai-review` 或 `--deep-audit`。
2. **源码级解析与企业私有框架**：当前解析器零依赖免编译，暂未内置全字节码级指针/别名分析；企业自定义安全封装可通过 `--rules` 或 `--learn-rules` 沉淀到本地 JSON 规则库永久零成本复用。

---

## 7. English Summary

**Precisa** is a zero-dependency, multi-language (**Python / Java / JavaScript / TypeScript**) proof-driven SAST engine featuring a **5-stage Zero-FP Proof Pipeline**, commercial-grade **full-chain call stack & code context reconstruction**, incremental baseline diffing, and three execution tiers: deterministic CI gating (0 LLM), single-pass `--ai-review` with fingerprint caching & rule learning, and heavy `--deep-audit` multi-turn ReAct dual-agent auditing with on-demand Java JAR decompilation. It ships with native adapters for **GitLab (SAST v15 + MR comments + CI)**, **Jenkins (JUnit XML + Jenkinsfile)**, **n8n (CLI `--git-url`/`--format n8n`/`--exit-zero` + async `/api/jobs` + ready workflow)**, and **Jira Cloud (REST API v3 ADF + JQL deduplication)**, achieving **100% precision (0 FP) and 100% recall** across its 130-case multi-language benchmark.
