<p align="center">
  <img src="precisa/web/logo.svg" width="110" alt="Precisa SAST Logo" />
</p>

<h1 align="center">Precisa</h1>

<p align="center">
  <strong>Proof-Driven, Near-Zero-FP Multi-Language SAST & Dual-Agent Deep Security Audit Engine</strong>
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/dependencies-zero%20(Python%20stdlib)-10B981?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/languages-Python%20%7C%20Java%20%7C%20JS%20%7C%20TS-38BDF8?style=flat-square" alt="Languages" />
  <img src="https://img.shields.io/badge/benchmark-100%25%20Precision%20%7C%20100%25%20Recall-6366F1?style=flat-square" alt="Benchmark" />
  <img src="https://img.shields.io/badge/outputs-SARIF%202.1%20%7C%20GitLab%20v15%20%7C%20JUnit%20%7C%20n8n-F59E0B?style=flat-square" alt="Outputs" />
  <img src="https://img.shields.io/badge/license-MIT-slate?style=flat-square" alt="License" />
</p>

---

**Precisa** is a dependency-free, proof-driven Static Application Security Testing (SAST) engine designed to be **blazingly fast and deterministic in CI/CD**, yet **deeply analytical for enterprise security audits**.

Instead of alerting on noisy syntactic patterns, Precisa runs cross-file fixpoint taint analysis and requires every candidate finding to survive a **5-Stage Zero-FP Proof Pipeline**—reconstructing full-chain call stacks, enclosing symbols, highlighted source context, and HTTP attack surface metadata. When deeper business-logic or authorization auditing is needed, Precisa scales smoothly from **0-token CI gating** to **multi-turn ReAct dual-agent auditing**.

---

## Key Highlights

- **Zero External Dependencies**: Pure Python 3.6.8+ standard library. No build/compilation required, no database required, runs in air-gapped financial or enterprise environments out of the box.
- **Multi-Language Engine**: Native AST & dataflow backends for **Python**, **Java** (including MyBatis XML/annotations, DTO/POJO getters, `Interface → Impl` polymorphism, XXE hardening, and on-demand JAR decompilation), **JavaScript**, and **TypeScript**.
- **3-Tier Execution Model**: Light enough for millisecond `pre-commit`/MR gates, deep enough for adversarial IDOR & broken-auth discovery.
- **Commercial-Grade Full-Chain Evidence, Causal Attack Chains & 3-Tier Triage**: Every finding ships with a stable SHA-256 fingerprint, **Pre-Auth vs Post-Auth** exposure classification (parsed from Spring Security / Interceptor / Shiro global whitelists), **Frontend → Gateway → Controller → Service → Mapper/XML → Sink** cross-layer lineage (Mermaid + Web UI SVG), `±4`-line highlighted context, non-weaponized **Safe Verification Contracts**, **Causal State-Graph Attack Chains** (`writes: session_auth/filesystem` → `reads`), and **3-Tier Triage** (`Confirmed` CI gate / `Needs-Review` security queue / `Suppressed`).
- **Enterprise SecOps Ready**: Native support for **GitLab** (SAST v15 + MR comments + `.gitlab-ci.yml`), **Jenkins** (JUnit XML + `Jenkinsfile`), **n8n** (`--git-url` + `--format n8n` + `--exit-zero` + async `/api/jobs` + importable workflow), and **Jira Cloud** (REST API v3 ADF + JQL fingerprint deduplication).

---

## Three-Tier Architecture

| Tier | Mode | Token Cost | Purpose & Capabilities |
|---|---|---:|---|
| **Tier 1 (Default)** | `precisa scan .` | **$0** | Deterministic cross-file taint + 5-Stage Zero-FP Proof + incremental baseline diff (`--baseline`). Built for **PR/MR CI hard gates**. |
| **Tier 2 (Assisted)** | `--ai-review` | Low | Single-pass adversarial verification (`confirmed` / `refuted` / `inconclusive`), unannotated endpoint auth review, **local fingerprint caching (`--ai-cache`)**, and **custom sanitizer rule learning (`--learn-rules`)**. |
| **Tier 3 (Deep Audit)** | `--deep-audit` | Budgeted | **Multi-turn ReAct Explorer Agent + independent Black-Hat Adversarial Reviewer Agent** with sandboxed read-only code tools, **on-demand Java JAR decompilation (CFR / `javap`)**, and full **Exploration Graph** lineage for IDOR (CWE-639) & auth bypass (CWE-306). |

---

## Architecture & 5-Stage Zero-FP Proof Pipeline

```mermaid
flowchart TD
    SRC["Source Repository (.py / .java / .xml / .js / .ts)"] --> IDX["AST Indexing + Fixpoint Function Summaries + HTTP Surface Mapper"]
    IDX --> P1{"Stage 1: Reachability\nNot dead code (if False / post-return·throw)"}
    P1 -- Unreachable --> SUP["Suppressed (--show-suppressed explains exact reason)"]
    P1 -- Reachable --> P2{"Stage 2: Concrete Witness\nReal untrusted source & matching threat scope"}
    P2 -- Out of scope --> SUP
    P2 -- Witness proven --> P3{"Stage 3: Sink Slot & Config\nExecutable slot (not PreparedStatement / #{bind} / SafeLoader / XXE-hardened)"}
    P3 -- Safe config --> SUP
    P3 -- Dangerous slot --> P4{"Stage 4: Type Constraint\nNot constrained to safe primitive (int / Long / UUID / number)"}
    P4 -- Safe primitive --> SUP
    P4 -- Injectable --> P5{"Stage 5: Sanitizers & Barrier Guards\nNo sanitizer or dominating allowlist / regex / canonical path guard"}
    P5 -- Cleansed --> SUP
    P5 -- Proven --> EV["Full-Chain Evidence Reconstruction\nSHA-256 Fingerprint + Entrypoint/Auth + Call Stack + +/-4-Line Context"]
    EV --> OUT["Text / JSON / n8n / SARIF 2.1.0 / GitLab SAST v15 / JUnit XML / Jira Cloud"]
```

---

## Supported Languages & Security Coverage

| Language | Extensions | Rules | Enterprise Capabilities |
|---|---|---:|---|
| **Java** | `.java`, MyBatis `.xml` | 15 | Spring MVC/Boot, Servlet, JAX-RS, JDBC, `JdbcTemplate`, JPA, **Private SDK SQL Wrapper Auto-Discovery**, **MyBatis `${}` vs `#{}`**, **DTO/Lombok getters**, **`Interface → Impl` & inner-class resolution**, XXE hardening, SpEL/SnakeYAML/Jackson, **Global Whitelist Pre-Auth/Post-Auth Modeling**, **Auth/CORS/JWT/Filter-URI (`JAVA-AUTH`)**, **SSO Auto-Login Bypass (`JAVA-SSO-BYPASS`)**, **IDOR (`JAVA-IDOR`)**, **Mass Assignment (`JAVA-MASS-ASSIGN`)**, **Financial Logic & TOCTOU (`JAVA-BIZ-LOGIC`)**, CFR/`javap` JAR decompilation |
| **Python** | `.py` | 9 | Flask, Django, FastAPI, SQLAlchemy, Jinja2, YAML, Pickle, `subprocess`, tuple-element-sensitive inter-procedural summaries |
| **JavaScript / TypeScript** | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` | 9 | Express, Koa, Fastify, Node `child_process`/`fs`/`axios`/`fetch`, EJS/Pug, DOM `innerHTML`, template literals, destructuring, TS safe primitive annotations |
| **Android (APK / AAB / Source)** | `.apk`, `.aab`, `AndroidManifest.xml`, `.kt`, `.java` | 7 | Pure-Python **AXML binary manifest parser**, **DEX string pool**, **ELF32/64 `.so` PIE/NX/RELRO**, v1-only Janus signing (`CVE-2017-13156`), `network_security_config` user CA/cleartext, Exported Components/ContentProvider, WebView JS Bridge, broken `X509TrustManager`/`onReceivedSslError`, optional `jadx` decompile |
| **iOS (IPA / Mach-O / Source)** | `.ipa`, `Info.plist`, `.swift`, `.m`, `.mm` | 7 | Pure-Python **binary/XML `Info.plist` & `embedded.mobileprovision`** (`get-task-allow`, ATS, `UIFileSharingEnabled`), **Mach-O 32/64/Fat** (`MH_PIE`, `MH_ALLOW_STACK_EXECUTION`, `UIWebView`, unsafe C APIs), Swift/ObjC TLS bypass, `UserDefaults`/Keychain storage, Deep-Link URL hijack |

**47 Built-In Rules** (33 Backend/Web + 14 Mobile): SQL Injection incl. private SDK wrappers (`CWE-89`), Command Injection (`CWE-78`), Code/Expression Injection (`CWE-94`/`CWE-95`), Unsafe Deserialization (`CWE-502`), XXE (`CWE-611`), Path Traversal (`CWE-22`), SSRF (`CWE-918`), SSTI (`CWE-1336`), XSS (`CWE-79`), Missing Auth / Filter URI Bypass / CORS / JWT (`CWE-306`/`CWE-942`/`CWE-347`), SSO Auto-Login Bypass (`CWE-287`), IDOR (`CWE-639`), Mass Assignment (`CWE-915`), Financial Business Logic & TOCTOU (`CWE-840`/`CWE-362`), Android APK/AXML/DEX/ELF & iOS IPA/Mach-O/ATS/Keychain/WebView/TLS (`MOB-AND-*`, `MOB-IOS-*`), and opt-in Audit Secrets (`CWE-798`).

---

## Benchmarks & Real-World Verification

### 142-Case Multi-Language Adversarial Benchmark (`python3 benchmark/run.py`)

| Language | Cases | TP | FP | TN | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Python** | 64 | 32 | 0 | 32 | 0 | **100%** | **100%** |
| **Java** (incl. Private SQL SDK / MyBatis / SSO / Auth / IDOR / Mass-Assign / Biz-Logic) | 54 | 27 | 0 | 27 | 0 | **100%** | **100%** |
| **JavaScript / TypeScript** | 24 | 12 | 0 | 12 | 0 | **100%** | **100%** |
| **Total** | **142** | **71** | **0** | **71** | **0** | **100.00%** | **100.00%** |

### Third-Party Java Benchmarks & Real-World Zero-FP Validation

| Repository / Benchmark | Scale | Parse Errors | Time | Result |
|---|---|---:|---:|---|
| **OWASP BenchmarkJava** (v1.2 full `src/main/java`, 4 covered categories: `cmdi`, `xss`, `pathtraver`, `sqli`) | **2,766 Java files** (1,478 scored cases) | **0** | 33.41 s | **0.00% FPR (0 False Positives)** · **100.0% TPR (777/777)** · **100.0% Youden** (`cmdi` 100%, `xss` 100%, `pathtraver` 100%, `sqli` 100%) |
| **JoyChou93/java-sec-code** (Spring Boot + MyBatis) | **80 files** | **0** | < 0.25 s | **51 proven findings** across 9 categories (incl. `${}` MyBatis SQLi, 8/8 XXE with 0 FP on `/sec`, XStream, QLExpress, JDBC Attack, CORS/Auth) + **post-auth exposure tagging** |
| **Spring PetClinic** (Healthy Spring Boot app) | **50 files** | **0** | < 0.1 s | **0 False Positives** + 0 false chains + 17 endpoints mapped |
| **Python 3.9 Standard Library** | **498 modules** | **0** | 5.00 s | **0 False Positives**, rediscovered **CVE-2015-20107** (`mailcap.py:275`) |
| **RuoYi-Vue & macrozheng/mall** (Real enterprise Spring Boot + MyBatis-Plus/RuoYi repos) | **790 Java files** | **0** | < 3.1 s | **0 High FP on RuoYi-Vue** (`@DataScope`/MyBatis-Plus filtered) · **3/3 real Highs on `mall`** (2× CORS `*+credentials` + C-end `/order/paySuccess` IDOR; admin endpoints excluded) |
| **Precisa Self-Scan & Test Suite** | **44 files** | **0** | < 0.2 s | **0 False Positives**, **25/25** unit & integration tests passing (incl. grouped HTML/MD, enterprise 0-FP guards & binary APK/IPA tests) |

---

## Quick Start

```bash
# 0. Install global `precisa` command in 0.1s (no pip / no Docker needed)
git clone https://github.com/906618046zyrzh-afk/precisa-sast.git
cd precisa-sast && sudo bash install.sh

# 1. One-word scan -> auto-generates grouped interactive HTML report (`precisa-report.html`) with live progress!
precisa /path/to/code
precisa /path/to/code -o report.html      # Custom HTML report path
precisa /path/to/code -o report.md        # Markdown report with Mermaid diagrams
precisa /path/to/app.apk                  # Android APK / iOS IPA binary audit
precisa /path/to/code -l java             # Scan Java only
precisa serve -p 9090                     # Launch Web Console & Async Job API
precisa --help                            # Quick examples (`precisa scan --help` for full flags)

# Optional: One-click VPS Docker deployment (mounts host /data/repos -> /workspace:ro)
curl -fsSL https://raw.githubusercontent.com/906618046zyrzh-afk/precisa-sast/main/scripts/deploy-docker.sh | bash

# 2. Incremental MR gate (blocks only NEW findings against baseline)
precisa scan /path/to/repo --baseline .precisa-baseline.json -f gitlab -o gl-sast-report.json

# 3. Direct GitLab repo scan for n8n Execute Command -> Jira Cloud workflows
GITLAB_TOKEN="$GITLAB_TOKEN" precisa scan \
  --git-url "http://gitlab.local/org/service.git" --git-ref main \
  --git-cache-dir /tmp/precisa-repos -f n8n --exit-zero

# 4. Heavy Tier-3 Deep Audit (Dual-Agent ReAct + JAR decompile + rule learning)
PRECISA_AI_API_KEY="$AI_KEY" precisa scan /path/to/java-repo \
  -l java --surface --deep-audit --deep-steps 12 \
  --cfr-jar /path/to/cfr.jar --learn-rules corp_rules.json

# 5. One-click CI generation (GitLab CI + Jenkinsfile + Git pre-commit)
precisa init-ci /path/to/repo --gitlab --jenkins

# 6. Run 142-case benchmark & 25-test suite
python3 benchmark/run.py
python3 -m unittest discover -s tests -v
```

### Ready-to-Import n8n Workflow
Import [`docs/n8n-precisa-workflow.json`](docs/n8n-precisa-workflow.json) directly into your self-hosted n8n instance to connect **GitLab MR Webhooks + Nightly Full Cron → Precisa CLI (`--format n8n --exit-zero`) → Jira Cloud Ticket Creation**.

---

## Honest Limitations

1. **Rice's Theorem**: No static analyzer can achieve simultaneous 100% zero false positives and 100% zero false negatives on arbitrary Turing-complete programs. Precisa's Tier-1 engine prioritizes **near-zero false positives** for frictionless CI adoption, while Tier-2/3 bring LLM reasoning for authorization and business-logic depth.
2. **Source-Level Analysis**: Precisa intentionally requires zero compilation for speed and portability; full bytecode pointer/alias analysis is out of scope for Tier-1. Custom corporate sanitizers can be added via `--rules` or auto-learned via `--learn-rules`.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
