"""Command-line interface for Precisa (`python3 -m precisa scan ...`)."""
import argparse
import json
import os
import sys

from precisa.ai_review import AIReviewer
from precisa.analyzer import ProjectAnalyzer
from precisa.baseline import diff_against_baseline, load_baseline, save_baseline
from precisa.custom_rules import load_custom_rules
from precisa.daemon import SecuritySentinel, init_ci
from precisa.deep_audit import DeepAuditor
from precisa.integrations import (
    GitLabClient,
    JiraCloudClient,
    build_n8n_event,
    prepare_git_repo,
    send_n8n_webhook,
    to_gitlab_sast,
    to_junit_xml,
    to_n8n_cli_json,
)
from precisa.report_html import to_html_report
from precisa.report_md import to_markdown_report
from precisa.sarif import to_sarif
from precisa.server import run_server


def _fmt_text(result, show_suppressed=False, show_surface=False, full_chain=False,
              diff=None, ai_report=None, deep_report=None, base_dir=None):
    lines = []
    findings = diff["new_findings"] if diff is not None else result["findings"]
    suppressed = result["suppressed"]
    surface = result.get("attack_surface", [])

    def rel(p):
        if base_dir:
            try:
                r = os.path.relpath(p, base_dir)
                if not r.startswith(".."):
                    return r
            except ValueError:
                pass
        return p

    if diff is not None:
        lines.append(
            "Precisa Incremental Diff: %d NEW | %d existing | %d resolved (across %d file(s))"
            % (len(diff["new_findings"]), len(diff["existing_findings"]),
               len(diff["resolved_fingerprints"]), result["files_scanned"])
        )
    elif not findings:
        lines.append("Precisa: 0 proven vulnerabilities found across %d file(s)." % result["files_scanned"])
    else:
        lines.append("Precisa: %d proven vulnerability finding(s) across %d file(s):" % (
            len(findings), result["files_scanned"]
        ))

    if findings:
        lines.append("")
        for idx, f in enumerate(findings, 1):
            lines.append("[%d] %s (%s | %s | confidence=%s | fp=%s)" % (
                idx, f.rule_id, f.cwe, f.severity.upper(), f.confidence, getattr(f, "fingerprint", "")
            ))
            lines.append("    Location : %s:%d:%d -> %s" % (rel(f.file), f.line, f.col, f.sink_name))
            if getattr(f, "entrypoint", None):
                ep = f.entrypoint
                exp_tag = str(ep.get("exposure", "unknown_review")).upper()
                lines.append("    Entry    : [%s] %s %s (%s.%s | auth=%s)" % (
                    exp_tag, ep.get("http_method"), ep.get("path"), ep.get("controller"),
                    ep.get("handler"), ep.get("auth_level")
                ))
            if f.sink_code:
                lines.append("    Code     : %s" % f.sink_code)
            lines.append("    Source   : [%s] %s" % (f.source_kind, f.source_origin))
            if full_chain and getattr(f, "full_stack_chain", None) and f.full_stack_chain.get("nodes"):
                lines.append("    FullStack:")
                for n in f.full_stack_chain["nodes"]:
                    lines.append("      [%s] %s (%s)" % (n["layer"].upper(), n["label"], n["detail"]))
            if full_chain and getattr(f, "call_stack", None):
                lines.append("    CallStack:")
                for fr in f.call_stack:
                    lines.append("      #%d [%s] %s:%d (%s) — %s" % (
                        fr["frame"], fr["role"], fr["file"], fr["line"], fr["symbol"], fr["step"]
                    ))
                    snip = fr.get("context", {}).get("snippet")
                    if snip:
                        for sl in snip.splitlines():
                            lines.append("         %s" % sl)
            else:
                lines.append("    Witness  :")
                for s in f.trace:
                    lines.append("      -> %s:%d:%d  %s" % (rel(s.file), s.line, s.col, s.msg))
            if full_chain and getattr(f, "verification_contract", None):
                vc = f.verification_contract
                lines.append("    Verify   : %s" % vc.get("safe_request_skeleton", "").replace("\n", " | "))
            lines.append("    Fix      : %s" % f.help)
            lines.append("")

    if show_suppressed and suppressed:
        lines.append("--- Suppressed Candidates (%d rejected by Zero-FP Proof Pipeline) ---" % len(suppressed))
        for s in suppressed:
            lines.append("  [SUPPRESSED %s @ %s:%d] stage=%s | %s" % (
                s.rule_id, rel(s.file), s.line, s.failed_stage, s.reason
            ))

    if show_surface and surface:
        lines.append("")
        lines.append("--- HTTP Attack Surface & Auth Inventory (%d endpoint(s)) ---" % len(surface))
        for ep in surface:
            auth_tag = ep["auth_level"]
            anns = (" " + ",".join(ep["auth_annotations"])) if ep["auth_annotations"] else ""
            lines.append("  [%s] %-6s %-28s -> %s.%s (%s:%d)%s" % (
                auth_tag, ep["http_method"], ep["path"], ep["controller"], ep["handler"],
                rel(ep["file"]), ep["line"], anns
            ))

    chains = result.get("attack_chains") or []
    if chains and (full_chain or show_surface or any(c["category"] != "CHAIN-PREAUTH-INJ" for c in chains)):
        lines.append("")
        lines.append("--- Compound Vulnerability Attack Chains (%d chain(s)) ---" % len(chains))
        for ch in chains[:15]:
            lines.append("  [%s | %s | %s] %s" % (
                ch["chain_id"], ch["severity"].upper(), ch["category"], ch["title"]
            ))
            lines.append("    Impact : %s" % ch["impact_summary"])
            for st in ch.get("steps", []):
                lines.append("      Step %d [%s]: %s (%s:%s)" % (
                    st["order"], st["stage"].upper(), st["label"], rel(st["file"]), st["line"]
                ))
            for vp in ch.get("safe_verification_plan", []):
                lines.append("    Verify : %s" % vp)

    nr = result.get("needs_review") or []
    if nr and (full_chain or show_surface or show_suppressed):
        lines.append("")
        lines.append("--- Needs-Review Queue (%d non-blocking candidate(s) for security/LLM triage) ---" % len(nr))
        for item in nr[:20]:
            lines.append("  [%s | %s] %s (%s:%s) — %s" % (
                item["priority"].upper(), item["category"], item["title"],
                rel(item["file"]), item["line"], item["reason"]
            ))

    if ai_report is not None:
        lines.append("")
        if not ai_report.get("enabled"):
            lines.append("--- AI Review Skipped: %s ---" % ai_report.get("error", "not configured"))
        else:
            lines.append("--- AI Adversarial Review (model=%s) ---" % ai_report.get("model", ""))
            for rv in ai_report.get("finding_reviews", []):
                lines.append("  [%s | sev=%s] %s @ %s:%d — %s" % (
                    rv["verdict"].upper(), rv["adjusted_severity"], rv["rule_id"],
                    rel(rv["file"]), rv["line"], rv["reason"]
                ))
                if rv.get("poc_sketch"):
                    lines.append("    PoC: %s" % rv["poc_sketch"])
            for iss in ai_report.get("auth_issues", []):
                if "error" in iss:
                    lines.append("  [AUTH-AUDIT ERROR] %s" % iss["error"])
                else:
                    lines.append("  [AUTH/%s | %s] %s %s (%s) — %s" % (
                        iss.get("cwe", "CWE-306"), str(iss.get("severity", "medium")).upper(),
                        iss.get("http_method", ""), iss.get("path", ""),
                        iss.get("handler", ""), iss.get("risk_summary", "")
                    ))
            if ai_report.get("learned_sanitizers"):
                lines.append("  [LEARNED] %d private sanitizer(s) discovered" % len(ai_report["learned_sanitizers"]))

    if deep_report is not None:
        lines.append("")
        if not deep_report.get("enabled"):
            lines.append("--- Deep Audit Skipped: %s ---" % deep_report.get("error", "not configured"))
        else:
            lines.append(
                "--- Deep Multi-Turn Dual-Agent Audit (model=%s | explorer_steps=%d | reviewer_steps=%d) ---"
                % (
                    deep_report.get("model", ""),
                    deep_report.get("explorer_steps", 0),
                    deep_report.get("reviewer_steps", 0),
                )
            )
            lines.append(
                "  Summary: confirmed=%d | refuted=%d | inconclusive=%d | graph_nodes=%d"
                % (
                    len(deep_report.get("confirmed", [])),
                    len(deep_report.get("refuted", [])),
                    len(deep_report.get("inconclusive", [])),
                    len(deep_report.get("exploration_graph", {}).get("nodes", [])),
                )
            )
            for c in deep_report.get("confirmed", []):
                lines.append("  [CONFIRMED | %s | %s] %s @ %s:%s — %s" % (
                    c.get("adjusted_severity", "").upper(), c.get("cwe", ""),
                    c.get("title", ""), c.get("file", ""), c.get("line", ""), c.get("review_reason", "")
                ))
                if c.get("poc_sketch"):
                    lines.append("    PoC: %s" % c["poc_sketch"])
            for r in deep_report.get("refuted", []):
                lines.append("  [REFUTED] %s @ %s:%s — %s" % (
                    r.get("title", ""), r.get("file", ""), r.get("line", ""), r.get("review_reason", "")
                ))
    return "\n".join(lines)


def _parse_langs(lang_arg):
    if not lang_arg:
        return None
    parts = [p.strip() for p in str(lang_arg).split(",") if p.strip()]
    return parts or None


def cmd_scan(args):
    import time as _time
    t_start = _time.time()
    custom = load_custom_rules(args.rules) if args.rules else None
    langs = _parse_langs(getattr(args, "lang", None))
    show_prog = bool(getattr(args, "progress", False)) or (not getattr(args, "quiet", False) and sys.stderr.isatty())

    def _progress(msg):
        if show_prog:
            sys.stderr.write("[Precisa +%5.1fs] %s\n" % (_time.time() - t_start, msg))
            sys.stderr.flush()

    analyzer = ProjectAnalyzer(audit=args.audit, custom_rules=custom, languages=langs, progress_cb=_progress if show_prog else None)

    repo_meta = None
    cleanup_repo = None
    if getattr(args, "git_url", None):
        target, repo_meta, cleanup_repo = prepare_git_repo(
            args.git_url,
            ref=getattr(args, "git_ref", None),
            token=getattr(args, "git_token", None),
            cache_dir=getattr(args, "git_cache_dir", None),
        )
        base_dir = target
    else:
        if not getattr(args, "path", None):
            raise ValueError("either <path> or --git-url must be provided")
        target = os.path.abspath(args.path)
        base_dir = target if os.path.isdir(target) else os.path.dirname(target)

    try:
        res = analyzer.scan_path(target)

        # Incremental baseline diff vs full scan
        diff = None
        scan_mode = "full"
        if getattr(args, "baseline", None):
            scan_mode = "incremental"
            base_fps = load_baseline(args.baseline)
            diff = diff_against_baseline(res["findings"], base_fps)
        if getattr(args, "save_baseline", None):
            save_baseline(args.save_baseline, res["findings"], base_dir=base_dir)

        active_findings = diff["new_findings"] if diff is not None else res["findings"]
        resolved_fps = diff["resolved_fingerprints"] if diff is not None else []

        ai_report = None
        deep_report = None
        if getattr(args, "deep_audit", False):
            auditor = DeepAuditor(
                base_url=getattr(args, "ai_base_url", None),
                model=getattr(args, "ai_model", None),
                max_explorer_steps=getattr(args, "deep_steps", 10),
                cfr_jar=getattr(args, "cfr_jar", None),
            )
            deep_report = auditor.run_deep_audit(base_dir, res, learn_rules_path=getattr(args, "learn_rules", None))
        elif getattr(args, "ai_review", False):
            reviewer = AIReviewer(
                base_url=getattr(args, "ai_base_url", None),
                model=getattr(args, "ai_model", None),
                cache_path=getattr(args, "ai_cache", None),
            )
            ai_report = reviewer.run_full_review(res, learn_rules_path=getattr(args, "learn_rules", None))

        # Optional enterprise outbound notifications (n8n, GitLab MR, Jira Cloud)
        if getattr(args, "n8n_webhook", None):
            ev = build_n8n_event(
                "scan.completed", res, scan_mode=scan_mode, diff=diff,
                ai_report=ai_report, deep_report=deep_report, meta=repo_meta,
            )
            send_n8n_webhook(args.n8n_webhook, ev, secret=getattr(args, "n8n_secret", None))

        if getattr(args, "gitlab_url", None) and getattr(args, "gitlab_token", None) and getattr(args, "gitlab_project_id", None) and getattr(args, "gitlab_mr_iid", None):
            gl = GitLabClient(args.gitlab_url, args.gitlab_token)
            gl.post_mr_report(args.gitlab_project_id, args.gitlab_mr_iid, active_findings, scan_mode=scan_mode, base_dir=base_dir)

        if getattr(args, "jira_url", None) and getattr(args, "jira_email", None) and getattr(args, "jira_token", None) and getattr(args, "jira_project", None):
            jc = JiraCloudClient(args.jira_url, args.jira_email, args.jira_token, args.jira_project)
            jc.sync_findings(active_findings, resolved_fingerprints=resolved_fps, base_dir=base_dir)

        # Smart auto-format detection from --out extension when user left --format at default 'text'
        fmt = args.format
        if fmt == "text" and args.out:
            ext = os.path.splitext(args.out)[1].lower()
            fmt = {
                ".html": "html", ".htm": "html",
                ".md": "md", ".markdown": "md",
                ".json": "json",
                ".sarif": "sarif",
                ".xml": "junit",
            }.get(ext, fmt)

        if fmt == "text":
            out_str = _fmt_text(
                res,
                show_suppressed=args.show_suppressed,
                show_surface=getattr(args, "surface", False),
                full_chain=getattr(args, "full_chain", False),
                diff=diff,
                ai_report=ai_report,
                deep_report=deep_report,
                base_dir=base_dir,
            )
        elif fmt == "html":
            out_str = to_html_report(
                res, active_findings=active_findings, base_dir=base_dir,
                target_label=getattr(args, "git_url", None) or getattr(args, "path", None) or base_dir,
            )
        elif fmt == "md":
            out_str = to_markdown_report(
                res, active_findings=active_findings, base_dir=base_dir,
                target_label=getattr(args, "git_url", None) or getattr(args, "path", None) or base_dir,
            )
        elif fmt == "json":
            payload = {
                "scan_mode": scan_mode,
                "repo": repo_meta or {},
                "files_scanned": res["files_scanned"],
                "files_by_language": res.get("files_by_language", {}),
                "findings": [f.to_dict() for f in active_findings],
                "attack_chains": res.get("attack_chains", []),
                "needs_review": res.get("needs_review", []),
                "mobile_meta": res.get("mobile_meta", {}),
            }
            if diff is not None:
                payload["baseline_diff"] = {
                    "new_count": len(diff["new_findings"]),
                    "existing_count": len(diff["existing_findings"]),
                    "resolved_count": len(diff["resolved_fingerprints"]),
                    "resolved_fingerprints": diff["resolved_fingerprints"],
                }
            if args.show_suppressed:
                payload["suppressed"] = [s.to_dict() for s in res["suppressed"]]
            if getattr(args, "surface", False):
                payload["attack_surface"] = res.get("attack_surface", [])
                payload["fullstack_topology"] = res.get("fullstack_topology", {})
            if ai_report is not None:
                payload["ai_review"] = ai_report
            if deep_report is not None:
                payload["deep_audit"] = deep_report
            out_str = json.dumps(payload, indent=2, ensure_ascii=False)
        elif fmt == "n8n":
            out_str = json.dumps(
                to_n8n_cli_json(
                    res, active_findings=active_findings, scan_mode=scan_mode, diff=diff,
                    ai_report=ai_report, deep_report=deep_report, base_dir=base_dir, repo_meta=repo_meta,
                ),
                indent=2, ensure_ascii=False,
            )
        elif fmt == "sarif":
            out_str = json.dumps(to_sarif(active_findings, base_dir=base_dir), indent=2, ensure_ascii=False)
        elif fmt == "gitlab":
            out_str = json.dumps(to_gitlab_sast(active_findings, base_dir=base_dir), indent=2, ensure_ascii=False)
        elif fmt == "junit":
            out_str = to_junit_xml(active_findings, files_scanned=res["files_scanned"], base_dir=base_dir)
        else:
            raise ValueError("unsupported format %r" % fmt)

        if args.out:
            d = os.path.dirname(args.out)
            if d:
                os.makedirs(d, exist_ok=True)
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(out_str + "\n")
            _progress("Scan complete: %d finding(s), %d chain(s) -> Report saved to %s (%s)" % (
                len(active_findings), len(res.get("attack_chains", [])), os.path.abspath(args.out), fmt.upper()
            ))
        else:
            _progress("Scan complete: %d finding(s), %d chain(s)" % (
                len(active_findings), len(res.get("attack_chains", []))
            ))
            print(out_str)

        if getattr(args, "exit_zero", False):
            return 0
        return 1 if active_findings else 0
    finally:
        if cleanup_repo is not None:
            cleanup_repo()


def cmd_watch(args):
    sentinel = SecuritySentinel(
        target_path=args.path,
        report_dir=args.report_dir,
        interval=args.interval,
        audit=args.audit,
        rules_path=args.rules,
        webhook_url=args.webhook,
    )
    sentinel.run(max_cycles=args.max_cycles)
    return 0


def cmd_init_ci(args):
    created = init_ci(
        args.path,
        install_hook=not args.no_hook,
        install_github_actions=not args.no_github,
        install_gitlab=bool(getattr(args, "gitlab", False)),
        install_jenkins=bool(getattr(args, "jenkins", False)),
    )
    if not created:
        print("No CI/hook files created (check whether .git/hooks exists).")
        return 1
    for p in created:
        print("Installed: %s" % p)
    return 0


def cmd_serve(args):
    run_server(host=args.host, port=args.port, scan_root=args.root)
    return 0


def cmd_install(args):
    """Install global `precisa` command into /usr/local/bin/precisa (or --bin-dir)."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bin_dir = getattr(args, "bin_dir", "/usr/local/bin")
    target = os.path.join(bin_dir, "precisa")
    py_exe = sys.executable or "python3"
    script = (
        "#!/usr/bin/env bash\n"
        "export PYTHONPATH=\"%s${PYTHONPATH:+:$PYTHONPATH}\"\n"
        "exec \"%s\" -m precisa \"$@\"\n"
    ) % (repo_root, py_exe)
    try:
        os.makedirs(bin_dir, exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(script)
        os.chmod(target, 0o755)
    except OSError as exc:
        sys.stderr.write("安装失败 (%s): %s\n请尝试使用 sudo 运行: sudo %s -m precisa install\n" % (target, exc, py_exe))
        return 1
    print("已安装全局命令: %s" % target)
    print("现在在任意目录直接运行即可:")
    print("  precisa /你的代码目录")
    print("  precisa --help")
    return 0


def build_parser():
    epilog = (
        "快捷用法 (Quick Examples):\n"
        "  precisa /path/to/code                    # 一键扫描源码/APK/IPA，自动生成 precisa-report.html\n"
        "  precisa /path/to/code -o report.html     # 指定输出 HTML 报告路径\n"
        "  precisa /path/to/code -o report.md       # 输出 Markdown 报告\n"
        "  precisa /path/to/code -l java            # 仅扫描 Java 代码\n"
        "  precisa serve -p 9090                    # 启动可视化 Web 控制台 (默认端口 8080)\n"
        "  precisa scan --help                      # 查看全部高级参数 (GitLab/n8n/Jira/LLM)\n"
        "  sudo python3 -m precisa install          # 安装全局 `precisa` 命令到 /usr/local/bin\n"
    )
    ap = argparse.ArgumentParser(
        prog="precisa",
        description="Precisa 精盾 SAST — 零误报多语言代码与移动端(APK/IPA)安全审计引擎",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = ap.add_subparsers(dest="cmd")

    p_scan = sub.add_parser("scan", help="Scan a file, directory, APK/IPA, or Git repo URL")
    p_scan.add_argument("path", nargs="?", default=None,
                        help="Target local source file, directory, .apk or .ipa (omit when using --git-url)")
    p_scan.add_argument("--git-url", default=None,
                        help="Clone/update a local GitLab/Git repository URL directly before scanning")
    p_scan.add_argument("--git-ref", default=None,
                        help="Git branch, tag, or commit SHA to scan with --git-url")
    p_scan.add_argument("--git-token", default=None,
                        help="GitLab access token (or set PRECISA_GIT_TOKEN / GITLAB_TOKEN)")
    p_scan.add_argument("--git-cache-dir", default=None,
                        help="Reusable local directory to cache Git clones for fast repeated scans")
    p_scan.add_argument("-l", "--lang", default=None,
                        help="Comma-separated languages to scan (e.g. java, python, javascript; default: all)")
    p_scan.add_argument("-f", "--format", default="text", choices=["text", "html", "md", "json", "n8n", "sarif", "gitlab", "junit"],
                        help="Output format (default: text; auto-detected from -o/--out .html/.md/.json/.sarif)")
    p_scan.add_argument("--progress", action="store_true",
                        help="Always show live scan progress stages on stderr")
    p_scan.add_argument("-q", "--quiet", action="store_true",
                        help="Suppress stderr progress messages")
    p_scan.add_argument("--exit-zero", action="store_true",
                        help="Always exit 0 even when findings exist (recommended for n8n Execute Command nodes)")
    p_scan.add_argument("--full-chain", action="store_true",
                        help="Render full call stack frames, enclosing symbols, and +/-4-line code context")
    p_scan.add_argument("--baseline", default=None,
                        help="Baseline JSON file for incremental MR/PR gating (only report/block new findings)")
    p_scan.add_argument("--save-baseline", default=None,
                        help="Write/update baseline JSON snapshot from this scan")
    p_scan.add_argument("--show-suppressed", action="store_true",
                        help="Show candidates rejected by the 5-stage Zero-FP Proof Pipeline and why")
    p_scan.add_argument("--surface", action="store_true",
                        help="Print static HTTP attack surface & endpoint auth annotation inventory")
    p_scan.add_argument("--ai-review", action="store_true",
                        help="Enable single-pass LLM adversarial review, IDOR/auth audit & sanitizer learning")
    p_scan.add_argument("--ai-cache", default=None,
                        help="Local JSON fingerprint cache for --ai-review (avoids re-spending tokens on unchanged findings)")
    p_scan.add_argument("--deep-audit", action="store_true",
                        help="Enable heavy multi-turn ReAct Explorer + independent Adversarial Reviewer dual-agent audit")
    p_scan.add_argument("--deep-steps", type=int, default=10,
                        help="Max ReAct tool-calling turns for --deep-audit explorer (default: 10)")
    p_scan.add_argument("--cfr-jar", default=None,
                        help="Optional path to cfr.jar for on-demand Java dependency JAR decompilation")
    p_scan.add_argument("--ai-model", default=None,
                        help="LLM model for --ai-review (default: PRECISA_AI_MODEL or gpt-4o-mini)")
    p_scan.add_argument("--ai-base-url", default=None,
                        help="OpenAI-compatible base URL (supports OpenAI/Gemini/DeepSeek/Ollama)")
    p_scan.add_argument("--learn-rules", default=None,
                        help="Save AI-discovered private sanitizers into a Precisa JSON rules file")
    p_scan.add_argument("--n8n-webhook", default=None, help="Self-hosted n8n webhook URL to receive scan events")
    p_scan.add_argument("--n8n-secret", default=None, help="Optional HMAC-SHA256 secret for n8n webhook signature")
    p_scan.add_argument("--gitlab-url", default=None, help="Self-hosted GitLab base URL (e.g. http://gitlab.local)")
    p_scan.add_argument("--gitlab-token", default=None, help="GitLab API private token")
    p_scan.add_argument("--gitlab-project-id", default=None, help="GitLab project ID or URL-encoded path")
    p_scan.add_argument("--gitlab-mr-iid", default=None, help="GitLab Merge Request IID for inline/summary comments")
    p_scan.add_argument("--jira-url", default=None, help="Jira Cloud SaaS base URL (e.g. https://org.atlassian.net)")
    p_scan.add_argument("--jira-email", default=None, help="Jira Cloud account email")
    p_scan.add_argument("--jira-token", default=None, help="Jira Cloud API token")
    p_scan.add_argument("--jira-project", default=None, help="Jira Cloud project key (e.g. SEC)")
    p_scan.add_argument("--audit", action="store_true",
                        help="Enable audit-tier pattern checks (e.g. hardcoded secrets)")
    p_scan.add_argument("--rules", default=None,
                        help="Optional path to custom declarative JSON rules file")
    p_scan.add_argument("-o", "--out", default=None, help="Write report to file (e.g. -o report.html / report.md)")
    p_scan.set_defaults(func=cmd_scan)

    p_watch = sub.add_parser("watch", help="Continuous file-watching security sentinel with differential alerts")
    p_watch.add_argument("path", help="Target repository directory to watch")
    p_watch.add_argument("--report-dir", default="precisa_reports", help="Directory for SARIF & baseline state")
    p_watch.add_argument("--interval", type=float, default=5.0, help="Polling interval in seconds")
    p_watch.add_argument("--audit", action="store_true")
    p_watch.add_argument("--rules", default=None)
    p_watch.add_argument("--webhook", default=None, help="Webhook URL (Feishu/DingTalk/Slack/Discord)")
    p_watch.add_argument("--max-cycles", type=int, default=None)
    p_watch.set_defaults(func=cmd_watch)

    p_ci = sub.add_parser("init-ci", help="One-click install Git pre-commit hook & GitHub/GitLab/Jenkins CI configs")
    p_ci.add_argument("path", nargs="?", default=".", help="Target Git repository path")
    p_ci.add_argument("--no-hook", action="store_true", help="Skip .git/hooks/pre-commit")
    p_ci.add_argument("--no-github", action="store_true", help="Skip .github/workflows/precisa-sast.yml")
    p_ci.add_argument("--gitlab", action="store_true", help="Generate .gitlab-ci.yml (MR incremental + nightly full)")
    p_ci.add_argument("--jenkins", action="store_true", help="Generate Jenkinsfile (PR incremental + nightly cron)")
    p_ci.set_defaults(func=cmd_init_ci)

    p_srv = sub.add_parser("serve", help="Start production Web UI & HTTP REST API server")
    p_srv.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    p_srv.add_argument("-p", "--port", type=int, default=8080, help="HTTP port (default: 8080)")
    p_srv.add_argument("--root", default=".", help="Allowed root directory for /api/scan/path")
    p_srv.set_defaults(func=cmd_serve)

    p_inst = sub.add_parser("install", help="Install global `precisa` shortcut command into /usr/local/bin")
    p_inst.add_argument("--bin-dir", default="/usr/local/bin", help="Target bin directory (default: /usr/local/bin)")
    p_inst.set_defaults(func=cmd_install)

    return ap


_KNOWN_SUBCMDS = {"scan", "watch", "init-ci", "serve", "install"}


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Human-friendly shorthand: `precisa /path/to/code` -> auto-routes to `scan` and generates HTML report by default
    if raw_argv and not raw_argv[0].startswith("-") and raw_argv[0] not in _KNOWN_SUBCMDS:
        has_out = any(a in ("-o", "--out") or a.startswith("--out=") for a in raw_argv)
        has_fmt = any(a in ("-f", "--format") or a.startswith("--format=") for a in raw_argv)
        raw_argv = ["scan"] + raw_argv
        if not has_out and not has_fmt:
            raw_argv.extend(["--out", "precisa-report.html", "--exit-zero", "--progress"])

    ap = build_parser()
    args = ap.parse_args(raw_argv)
    if not getattr(args, "cmd", None):
        ap.print_help()
        return 2
    return args.func(args)
