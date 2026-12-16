<p align="center">
  <img src="precisa/web/logo.svg" width="110" alt="Precisa 精盾 SAST Logo" />
</p>

<h1 align="center">Precisa</h1>

<p align="center">
  <strong>基于五阶段证明流水线的近零误报多语言静态安全分析与双智能体深度审计引擎</strong>
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md"><strong>简体中文</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/零第三方依赖-纯%20Python%20标准库-10B981?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/支持语言-Python%20%7C%20Java%20%7C%20JS%20%7C%20TS-38BDF8?style=flat-square" alt="Languages" />
  <img src="https://img.shields.io/badge/对抗基准-100%25%20Precision%20%7C%20100%25%20Recall-6366F1?style=flat-square" alt="Benchmark" />
  <img src="https://img.shields.io/badge/企业生态-GitLab%20%7C%20Jenkins%20%7C%20n8n%20%7C%20Jira%20Cloud-F59E0B?style=flat-square" alt="Integrations" />
  <img src="https://img.shields.io/badge/License-MIT-slate?style=flat-square" alt="License" />
</p>

---

**Precisa（精盾）** 是一款**零外部依赖、以“漏洞证明”为核心**的现代多语言静态安全分析（SAST）与深度代码审计引擎，专为解决“**日常 CI 门禁要极快零误报，专项审计要极深能挖越权**”的工程矛盾而设计。

不同于传统纯正则或浅层 AST 扫描器的告警噪音，Precisa 通过跨文件不动点污点分析与**五阶段零误报证明流水线**，确保每条上报漏洞都具备完整的**全链路调用栈、类/方法签名、±4 行高亮源码上下文与 HTTP 入口鉴权信息**；并支持按需无缝切换至**中度 AI 复核**与**重度多轮 ReAct 双智能体深度审计**。

---

## 核心亮点

- **极致轻量、零外部依赖**：纯 Python 3.9+ 标准库实现，免编译、免数据库、支持完全离线内网与金融隔离环境开箱即用。
- **多语言可插拔内核**：内置 **Python**、**Java**（含 MyBatis XML/注解 `${}` vs `#{}`、DTO/Lombok getter-setter、`Interface → Impl` 多态、XXE 加固识别、静态 HTTP 攻击面测绘与 JAR 按需反编译）、**JavaScript** 与 **TypeScript** 完整引擎。
- **一机三档，轻重自如**：日常 MR/PR 门禁 0 Token 毫秒级出结果；发版前或夜间全量一键开启 AI 对抗复核与双 Agent 深挖。
- **商业级全链路证据、因果图攻击链与三档分流**：自动生成 20 位 SHA-256 稳定指纹、**全局白名单前后台定级（前台 `Pre-Auth` vs 后台 `Post-Auth`）**、关联 **前端请求（Vue/React/TS）→ 网关路由 → Controller → Service → Mapper/XML → 危险 Sink** 全栈调用链（含 Mermaid 与 Web UI SVG 图谱）、非武器化安全验证契约、**基于状态读写集的因果图复合攻击链**（`writes: session_auth/filesystem` → 下游消费接口）与 **三档分流机制**（`Confirmed` CI 阻断 / `Needs-Review` 待复审池 / `Suppressed` 证伪归档）。
- **企业 SecOps 一站式适配**：原生适配本地 **GitLab**（SAST v15 + MR 去重评论 + `.gitlab-ci.yml`）、本地 **Jenkins**（JUnit XML + `Jenkinsfile`）、本地 **n8n**（CLI `--git-url`/`--format n8n`/`--exit-zero` + 异步 `/api/jobs` + 可导入工作流）与 SaaS **Jira Cloud**（REST API v3 ADF + JQL 指纹去重）。

---

## 三档运行架构

| 运行档位 | 命令行开关 | Token 成本 | 适用场景与核心能力 |
|---|---|---:|---|
| **轻量档（默认）** | `precisa scan .` | **0** | 确定性跨文件污点分析 + 五阶段零误报证明 + 增量基线差分（`--baseline`），专打 **MR/PR CI 硬门禁** |
| **中度档** | `--ai-review` | 低 | 单轮对抗复核（`confirmed` / `refuted` / `inconclusive`）+ 未授权端点审查 + **本地指纹缓存（`--ai-cache`）** + **私有净化器自沉淀（`--learn-rules`）** |
| **重量档** | `--deep-audit` | 预算可控 | **多轮 ReAct 自主翻代码 Explorer Agent + 独立黑盒对抗 Reviewer Agent** + 沙箱化只读代码工具 + **Java JAR 按需反编译（CFR / `javap`）** + 完整 **Exploration Graph**，专挖 IDOR（CWE-639）与认证绕过（CWE-306） |

---

## 架构图与五阶段“零误报证明流水线”

```mermaid
flowchart TD
    SRC["多语言源码树 (.py / .java / .xml / .js / .ts)"] --> IDX["AST 索引 + 跨文件不动点函数摘要 + HTTP 攻击面测绘"]
    IDX --> P1{"Stage 1: 可达性证明\n非 if False / 非 return·throw 之后死代码"}
    P1 -- 不可达 --> SUP["归入 Suppressed (--show-suppressed 可查原因)"]
    P1 -- 可达 --> P2{"Stage 2: 源到汇证据链证明\n具体不可信源 & 匹配威胁模型"}
    P2 -- 越界 --> SUP
    P2 -- 连通 --> P3{"Stage 3: 危险槽位与配置证明\n非 PreparedStatement / 非 #{bind} / 非 SafeLoader / 非 XXE 加固"}
    P3 -- 安全配置 --> SUP
    P3 -- 危险槽位 --> P4{"Stage 4: 类型约束证明\n未被 int / Long / UUID / number 等安全原语锁定"}
    P4 -- 安全原语 --> SUP
    P4 -- 可注入类型 --> P5{"Stage 5: 净化器与支配守卫证明\n无转义净化 / 无白名单·正则·Canonical 路径守卫"}
    P5 -- 已被净化 --> SUP
    P5 -- 五阶段全部证成 --> EV["商业级全链路证据复原\nSHA-256 指纹 + HTTP 入口/鉴权 + 逐帧调用栈(含签名 & ±4行上下文)"]
    EV --> OUT["Text / JSON / n8n / SARIF 2.1.0 / GitLab SAST v15 / JUnit XML / Jira Cloud"]
```

---

## 支持语言与安全覆盖

| 语言 | 支持后缀 | 规则数 | 核心覆盖框架与企业能力 |
|---|---|---:|---|
| **Java** | `.java`、MyBatis `.xml` | 15 类 | Spring MVC/Boot、Servlet、JAX-RS、JDBC、`JdbcTemplate`、JPA、**私有业务 SQL 封装语义自发现**、**MyBatis `${}` vs `#{}`**、**DTO/Lombok**、**`Interface → Impl` 与内部类局部解析**、XXE/SpEL/SnakeYAML/Jackson、**全局白名单前后台定级**、**鉴权/Filter URI 绕过/CORS/JWT（`JAVA-AUTH`）**、**SSO 任意登录绕过（`JAVA-SSO-BYPASS`）**、**越权 IDOR（`JAVA-IDOR`）**、**批量赋值提权（`JAVA-MASS-ASSIGN`）**、**金融逻辑与 TOCTOU（`JAVA-BIZ-LOGIC`）**、CFR/`javap` JAR 反编译 |
| **Python** | `.py` | 9 类 | Flask、Django、FastAPI、SQLAlchemy、Jinja2、YAML、Pickle、`subprocess`，含元组元素敏感跨模块函数摘要 |
| **JavaScript / TypeScript** | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` | 9 类 | Express、Koa、Fastify、Node `child_process`/`fs`/`axios`/`fetch`、EJS/Pug、DOM `innerHTML`、模板字符串与解构、TS 安全原语类型 |
| **Android（APK / AAB / 源码）** | `.apk`, `.aab`, `AndroidManifest.xml`, `.kt`, `.java` | 7 类 | 纯 Python **AXML 二进制清单解析**、**DEX 字符串池**、**ELF32/64 `.so` PIE/NX/RELRO 检测**、v1 签名 Janus 漏洞（`CVE-2017-13156`）、`network_security_config` 明文与用户 CA 信任、导出组件/ContentProvider 越权、WebView JS Bridge、破损 `X509TrustManager`/`onReceivedSslError`、可选 `jadx` 反编译 |
| **iOS（IPA / Mach-O / 源码）** | `.ipa`, `Info.plist`, `.swift`, `.m`, `.mm` | 7 类 | 纯 Python **二进制/XML `Info.plist` 与 `embedded.mobileprovision` 解析**（`get-task-allow`、ATS 弱化、`UIFileSharingEnabled`）、**Mach-O 32/64/Fat**（`MH_PIE`、栈执行、`UIWebView`、不安全 C API）、Swift/ObjC TLS 绕过、`UserDefaults`/Keychain 弱存储、Deep-Link 劫持 |

**内置 47 条高置信度规则**（33 条服务端/Web + 14 条移动端）：SQL 注入含私有 SDK 封装（CWE-89）、OS 命令注入（CWE-78）、代码/表达式注入（CWE-94/95）、反序列化（CWE-502）、XXE（CWE-611）、路径穿越（CWE-22）、SSRF（CWE-918）、SSTI（CWE-1336）、XSS（CWE-79）、鉴权/Filter URI 绕过/CORS/JWT（CWE-306/942/347）、SSO 任意登录绕过（CWE-287）、越权 IDOR（CWE-639）、批量赋值（CWE-915）、金融逻辑与 TOCTOU（CWE-840/362）、Android APK/AXML/DEX/ELF 与 iOS IPA/Mach-O/ATS/Keychain/WebView/TLS（`MOB-AND-*`、`MOB-IOS-*`）及密钥审计层（CWE-798）。

---

## 基准评测与真实代码库实测

### 142 用例多语言正负对抗基准（`python3 benchmark/run.py`）

| 语言 | 用例数 | TP | FP | TN | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Python** | 64 | 32 | 0 | 32 | 0 | **100%** | **100%** |
| **Java**（含私有 SQL 封装 / MyBatis / SSO / 鉴权 / IDOR / 批量赋值 / 金融逻辑） | 54 | 27 | 0 | 27 | 0 | **100%** | **100%** |
| **JavaScript / TypeScript** | 24 | 12 | 0 | 12 | 0 | **100%** | **100%** |
| **合计** | **142** | **71** | **0** | **71** | **0** | **100.00%** | **100.00%** |

### 权威第三方靶场盲测与真实代码库零误报实测

| 评测仓库 / 权威基准 | 规模 | 解析错误 | 耗时 | 实测表现 |
|---|---|---:|---:|---|
| **OWASP BenchmarkJava** (v1.2 完整 `src/main/java`，`cmdi`/`xss`/`pathtraver`/`sqli`) | **2,766 个 Java 文件**（1,478 评测用例） | **0** | 33.41 s | **0.00% 误报率（0 误报）** · **100.0% TPR（777/777）** · **100.0% Youden**（`cmdi` / `xss` / `pathtraver` / `sqli` 全部 100%） |
| **JoyChou93/java-sec-code**（Spring Boot + MyBatis） | **80 文件** | **0** | < 0.25 s | **检出 51 个真漏洞**（覆盖 9 大类：MyBatis `${}`、8/8 XXE 且 `/sec` 0 误报、XStream、QLExpress、JDBC Attack、CORS/Auth）+ 自动识别全局前后台暴露面 |
| **Spring PetClinic**（健康 Spring Boot 标杆） | **50 文件** | **0** | < 0.1 s | **0 误报** + 0 条误报利用链 + 17 个端点测绘 |
| **Python 3.9 标准库核心模块** | **498 文件** | **0** | 5.00 s | **0 误报**，自动跨 3 层复现 **CVE-2015-20107**（`mailcap.py:275`） |
| **RuoYi-Vue & macrozheng/mall**（真实企业级 Spring Boot + MyBatis-Plus/RuoYi 项目） | **790 文件** | **0** | < 3.1 s | **RuoYi-Vue 0 条高危误报**（自动识别 `@DataScope`/MyBatis-Plus）· **`mall` 精准命中 3/3 真实高危**（2× CORS `*+credentials` + C 端 `/order/paySuccess` 越权，自动排除后台管理接口） |
| **Precisa 自身源码与测试集** | **44 文件** | **0** | < 0.2 s | **0 误报**，**25/25 单元测试全部通过**（含分组交互式 HTML/MD 报告、企业零误报回归用例与 APK/IPA 二进制实测） |

---

## 快速上手与企业落地

```bash
# 0. 0.1 秒安装全局 `precisa` 命令（纯 Python 3.6.8+ 零依赖，免 pip / 免 Docker）
git clone https://github.com/906618046zyrzh-afk/precisa-sast.git
cd precisa-sast && sudo bash install.sh

# 1. 最简一键扫描（实时显示进度 + 自动生成按规则分组折叠的交互式 HTML 报告 precisa-report.html！）
precisa /你的代码目录
precisa /你的代码目录 -o report.html      # 指定 HTML 报告文件名
precisa /你的代码目录 -o report.md        # 输出带 Mermaid 链路的 Markdown 报告
precisa /path/to/app.apk                  # 一键审计安卓 APK / 苹果 IPA 二进制包
precisa /你的代码目录 -l java             # 仅扫描 Java 代码
precisa serve -p 9090                     # 启动零依赖 Web 控制台（支持自定义端口）
precisa --help                            # 查看快捷示例（precisa scan --help 查看全部高级参数）

# 可选：VPS Docker 一键傻瓜式部署（自动挂载宿主机 /data/repos -> /workspace:ro）
curl -fsSL https://raw.githubusercontent.com/906618046zyrzh-afk/precisa-sast/main/scripts/deploy-docker.sh | bash

# 2. 增量 MR 门禁（基于基线仅阻断新增漏洞，输出 GitLab SAST v15 报告）
precisa scan /path/to/repo --baseline .precisa-baseline.json -f gitlab -o gl-sast-report.json

# 3. n8n Execute Command 直扫本地 GitLab 仓库并输出 Jira 就绪 JSON
GITLAB_TOKEN="$GITLAB_TOKEN" precisa scan \
  --git-url "http://gitlab.local/org/service.git" --git-ref main \
  --git-cache-dir /tmp/precisa-repos -f n8n --exit-zero

# 4. 重量档：多轮 ReAct 双智能体深度审计 + JAR 按需反编译 + 规则自沉淀
PRECISA_AI_API_KEY="$AI_KEY" precisa scan /path/to/java-repo \
  -l java --surface --deep-audit --deep-steps 12 \
  --cfr-jar /path/to/cfr.jar --learn-rules corp_rules.json

# 5. 一键生成本地 GitLab CI / Jenkinsfile / Git pre-commit
precisa init-ci /path/to/repo --gitlab --jenkins

# 6. 运行 142 用例多语言基准与 25 项单元测试
python3 benchmark/run.py
python3 -m unittest discover -s tests -v
```

### 开箱即用的 n8n 工作流模板
直接导入 [`docs/n8n-precisa-workflow.json`](docs/n8n-precisa-workflow.json) 到本地 n8n，即可串联 **GitLab MR Webhook + 凌晨 2 点全量 Cron → Precisa CLI（`--format n8n --exit-zero`）→ SaaS Jira Cloud 自动建单**。

---

## 诚实的理论边界 (Limitations)

1. **Rice 定理与静态分析边界**：对于图灵完备语言，不存在同时做到 100% 零误报且 100% 零漏报的纯静态分析器。Precisa 轻量档优先保证**近零误报**以无痛落地 CI 门禁；复杂越权与业务逻辑推荐通过中/重档 AI 推理补齐。
2. **免编译源码级解析**：轻量档为追求零依赖与秒级速度，暂未内置全字节码级指针/别名分析；企业自定义净化器可通过 `--rules` 或 `--learn-rules` 沉淀到本地 JSON 规则库实现永久零成本复用。

---

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
