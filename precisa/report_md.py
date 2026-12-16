"""Commercial-grade Standalone Markdown Report Generator (`--format md`)."""
import os
import time

from precisa import __version__


def _rel(path, base_dir=None):
    if base_dir and path:
        try:
            r = os.path.relpath(path, base_dir)
            if not r.startswith(".."):
                return r.replace(os.sep, "/")
        except ValueError:
            pass
    return str(path or "").replace(os.sep, "/")


def to_markdown_report(scan_result, active_findings=None, base_dir=None, target_label=None):
    """Render a clean, executive-ready Markdown security audit report with Mermaid graphs."""
    findings = list(scan_result.get("findings", [])) if active_findings is None else list(active_findings)
    f_dicts = [f.to_dict() if hasattr(f, "to_dict") else dict(f) for f in findings]
    chains = list(scan_result.get("attack_chains") or [])
    needs_review = list(scan_result.get("needs_review") or [])
    surface = list(scan_result.get("attack_surface") or [])
    suppressed = list(scan_result.get("suppressed") or [])
    files_by_lang = scan_result.get("files_by_language") or {}

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "audit": 0}
    by_rule = {}
    pre_auth_cnt = 0
    for fd in f_dicts:
        s = fd.get("severity", "medium").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1
        by_rule[fd["rule_id"]] = by_rule.get(fd["rule_id"], 0) + 1
        if (fd.get("entrypoint") or {}).get("exposure") == "pre_auth":
            pre_auth_cnt += 1

    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    target = target_label or base_dir or "."
    lines = [
        "# Precisa SAST 安全审计报告",
        "",
        "> **扫描目标**: `%s`  " % target,
        "> **生成时间**: %s · **引擎版本**: `Precisa v%s`" % (now_str, __version__),
        "",
        "## 1. 执行摘要 (Executive Summary)",
        "",
        "| 指标 | 数值 |",
        "|---|---:|",
        "| 扫描文件总数 | **%d** (%s) |" % (
            scan_result.get("files_scanned", 0),
            ", ".join("%s: %d" % (k, v) for k, v in sorted(files_by_lang.items())) or "n/a",
        ),
        "| 已证成漏洞 (Confirmed) | **%d** (Critical: %d / High: %d / Medium: %d / Audit: %d) |" % (
            len(f_dicts), sev_counts["critical"], sev_counts["high"], sev_counts["medium"], sev_counts["audit"]
        ),
        "| 前台未授权暴露漏洞 (Pre-Auth) | **%d** |" % pre_auth_cnt,
        "| 复合利用链 (Attack Chains) | **%d** |" % len(chains),
        "| 待复审池 (Needs-Review) | **%d** |" % len(needs_review),
        "| HTTP 接口攻击面 | **%d** |" % len(surface),
        "| 五阶段零误报拦截 (Suppressed) | **%d** |" % len(suppressed),
        "",
    ]

    if by_rule:
        lines.extend([
            "### 漏洞分布（按规则）",
            "",
            "| 规则 ID | 数量 |",
            "|---|---:|",
        ])
        for rid, cnt in sorted(by_rule.items(), key=lambda x: (-x[1], x[0])):
            lines.append("| `%s` | %d |" % (rid, cnt))
        lines.append("")

    if chains:
        lines.extend(["## 2. 复合攻击链分析 (Compound Attack Chains)", ""])
        for ch in chains:
            lines.append("### [%s] %s (`%s` | `%s`)" % (
                ch["chain_id"], ch["title"], ch["severity"].upper(), ch["category"]
            ))
            lines.append("")
            lines.append("- **危害评估**: %s" % ch.get("impact_summary", ""))
            if ch.get("causal_edge"):
                ce = ch["causal_edge"]
                lines.append("- **状态因果边**: `%s` (`%s` → `%s`)" % (ce["resource"], ce["writer"], ce["reader"]))
            lines.append("")
            if ch.get("mermaid_chain"):
                lines.append("```mermaid")
                lines.append(ch["mermaid_chain"])
                lines.append("```")
                lines.append("")
            for st in ch.get("steps", []):
                lines.append("- **Step %d [%s]**: %s (`%s:%s`) — %s" % (
                    st["order"], st["stage"].upper(), st["label"], _rel(st.get("file"), base_dir), st.get("line", 1), st.get("detail", "")
                ))
            if ch.get("safe_verification_plan"):
                lines.append("")
                lines.append("**防御性验证与修复优先级**:")
                for vp in ch["safe_verification_plan"]:
                    lines.append("- %s" % vp)
            lines.append("")

    lines.extend(["## 3. 已证成漏洞明细 (Proven Findings)", ""])
    if not f_dicts:
        lines.append("✅ **0 漏洞**：本次扫描未发现通过五阶段零误报证明流水线的真实漏洞。")
        lines.append("")
    else:
        for idx, fd in enumerate(f_dicts, 1):
            rel_f = _rel(fd.get("file"), base_dir)
            ep = fd.get("entrypoint") or {}
            exp = ep.get("exposure", "")
            exp_tag = " · 🔥 **前台 PRE-AUTH**" if exp == "pre_auth" else (" · 🔒 后台 POST-AUTH" if exp == "post_auth" else "")
            lines.append("### %d. [%s] %s (`%s` | `%s`%s)" % (
                idx, fd["severity"].upper(), fd["title"], fd["rule_id"], fd["cwe"], exp_tag
            ))
            lines.append("")
            lines.append("- **位置**: `%s:%s` → `%s`" % (rel_f, fd.get("line", 1), fd.get("sink", "")))
            lines.append("- **指纹**: `%s`" % fd.get("fingerprint", ""))
            lines.append("- **污点源**: `[%s]` `%s`" % (fd.get("source_kind", ""), fd.get("source", "")))
            if ep:
                lines.append("- **HTTP 入口**: `%s %s` (`%s.%s`, auth=`%s`)" % (
                    ep.get("http_method"), ep.get("path"), ep.get("controller"), ep.get("handler"), ep.get("auth_level")
                ))
            lines.append("")
            snip = (fd.get("sink_context") or {}).get("snippet")
            if snip:
                lines.append("```")
                lines.append(snip)
                lines.append("```")
                lines.append("")
            elif fd.get("code"):
                lines.append("```")
                lines.append(fd["code"])
                lines.append("```")
                lines.append("")
            if fd.get("mermaid_graph"):
                lines.append("<details><summary>展开全栈调用链 Mermaid 图</summary>")
                lines.append("")
                lines.append("```mermaid")
                lines.append(fd["mermaid_graph"])
                lines.append("```")
                lines.append("</details>")
                lines.append("")
            stack = fd.get("call_stack") or []
            if stack:
                lines.append("| 帧 | 角色 | 源码位置 | 符号 | 说明 |")
                lines.append("|---:|---|---|---|---|")
                for fr in stack:
                    lines.append("| #%d | `%s` | `%s:%s` | `%s` | %s |" % (
                        fr["frame"], fr["role"], _rel(fr["file"], base_dir), fr["line"], fr["symbol"], fr["step"]
                    ))
                lines.append("")
            vc = fd.get("verification_contract") or {}
            if vc.get("safe_request_skeleton"):
                lines.append("**安全验证契约（非武器化）**:")
                lines.append("```http")
                lines.append(vc["safe_request_skeleton"])
                lines.append("```")
                lines.append("")
            lines.append("**修复建议**: %s" % fd.get("help", ""))
            lines.append("")

    if needs_review:
        lines.extend(["## 4. 待复审池 (Needs-Review, 不阻断 CI)", ""])
        lines.append("| 优先级 | 类型 | 标题 | 位置 | 原因 |")
        lines.append("|---|---|---|---|---|")
        for it in needs_review:
            lines.append("| `%s` | `%s` | %s | `%s:%s` | %s |" % (
                it.get("priority", "medium").upper(), it.get("category", ""), it.get("title", ""),
                _rel(it.get("file"), base_dir), it.get("line", 1), it.get("reason", "")
            ))
        lines.append("")

    if surface:
        lines.extend(["## 5. HTTP 攻击面与鉴权台账 (Top %d)" % min(len(surface), 100), ""])
        lines.append("| 暴露面 | Method | Path | Handler | 鉴权状态 |")
        lines.append("|---|---|---|---|---|")
        for ep in surface[:100]:
            lines.append("| `%s` | `%s` | `%s` | `%s.%s` | `%s` |" % (
                ep.get("exposure", "unknown_review"), ep.get("http_method"), ep.get("path"),
                ep.get("controller"), ep.get("handler"), ep.get("auth_level")
            ))
        lines.append("")

    return "\n".join(lines)
