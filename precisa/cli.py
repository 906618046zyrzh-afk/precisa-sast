"""Command-line interface for Precisa (`python3 -m precisa scan ...`)."""
import argparse
import json
import os
import sys

from precisa.ai_review import AIReviewer
from precisa.analyzer import ProjectAnalyzer
from precisa.custom_rules import load_custom_rules
from precisa.daemon import SecuritySentinel, init_ci
from precisa.deep_audit import DeepAuditor
from precisa.sarif import to_sarif
from precisa.server import run_server


def _fmt_text(result, show_suppressed=False, show_surface=False, ai_report=None, deep_report=None, base_dir=None):
    lines = []
    findings = result["findings"]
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

    if not findings:
        lines.append("Precisa: 0 proven vulnerabilities found across %d file(s)." % result["files_scanned"])
    else:
        lines.append("Precisa: %d proven vulnerability finding(s) across %d file(s):" % (
            len(findings), result["files_scanned"]
        ))
        lines.append("")
        for idx, f in enumerate(findings, 1):
            lines.append("[%d] %s (%s | %s | confidence=%s)" % (
                idx, f.rule_id, f.cwe, f.severity.upper(), f.confidence
            ))
            lines.append("    Location : %s:%d:%d -> %s" % (rel(f.file), f.line, f.col, f.sink_name))
            if f.sink_code:
                lines.append("    Code     : %s" % f.sink_code)
            lines.append("    Source   : [%s] %s" % (f.source_kind, f.source_origin))
            lines.append("    Witness  :")
            for s in f.trace:
                lines.append("      -> %s:%d:%d  %s" % (rel(s.file), s.line, s.col, s.msg))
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
    custom = load_custom_rules(args.rules) if args.rules else None
    langs = _parse_langs(getattr(args, "lang", None))
    analyzer = ProjectAnalyzer(audit=args.audit, custom_rules=custom, languages=langs)
    target = os.path.abspath(args.path)
    base_dir = target if os.path.isdir(target) else os.path.dirname(target)
    res = analyzer.scan_path(target)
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
        )
        ai_report = reviewer.run_full_review(res, learn_rules_path=getattr(args, "learn_rules", None))

    if args.format == "text":
        out_str = _fmt_text(
            res,
            show_suppressed=args.show_suppressed,
            show_surface=getattr(args, "surface", False),
            ai_report=ai_report,
            deep_report=deep_report,
            base_dir=base_dir,
        )
    elif args.format == "json":
        payload = {
            "files_scanned": res["files_scanned"],
            "files_by_language": res.get("files_by_language", {}),
            "findings": [f.to_dict() for f in res["findings"]],
        }
        if args.show_suppressed:
            payload["suppressed"] = [s.to_dict() for s in res["suppressed"]]
        if getattr(args, "surface", False):
            payload["attack_surface"] = res.get("attack_surface", [])
        if ai_report is not None:
            payload["ai_review"] = ai_report
        if deep_report is not None:
            payload["deep_audit"] = deep_report
        out_str = json.dumps(payload, indent=2, ensure_ascii=False)
    elif args.format == "sarif":
        out_str = json.dumps(to_sarif(res["findings"], base_dir=base_dir), indent=2, ensure_ascii=False)
    else:
        raise ValueError("unsupported format %r" % args.format)

    if args.out:
        d = os.path.dirname(args.out)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(out_str + "\n")
    else:
        print(out_str)

    return 1 if res["findings"] else 0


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


def build_parser():
    ap = argparse.ArgumentParser(
        prog="precisa",
        description="Precisa: Proof-driven multi-language SAST scanner (Python / Java / JS / TS)",
    )
    sub = ap.add_subparsers(dest="cmd")

    p_scan = sub.add_parser("scan", help="Scan a file or directory for proven security vulnerabilities")
    p_scan.add_argument("path", help="Target source file or directory (.py, .java, .js, .ts, .jsx, .tsx)")
    p_scan.add_argument("--lang", default=None,
                        help="Comma-separated languages to scan (e.g. java, python, javascript; default: all)")
    p_scan.add_argument("--format", default="text", choices=["text", "json", "sarif"],
                        help="Output format (default: text)")
    p_scan.add_argument("--show-suppressed", action="store_true",
                        help="Show candidates rejected by the 5-stage Zero-FP Proof Pipeline and why")
    p_scan.add_argument("--surface", action="store_true",
                        help="Print static HTTP attack surface & endpoint auth annotation inventory")
    p_scan.add_argument("--ai-review", action="store_true",
                        help="Enable single-pass LLM adversarial review, IDOR/auth audit & sanitizer learning")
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
    p_scan.add_argument("--audit", action="store_true",
                        help="Enable audit-tier pattern checks (e.g. hardcoded secrets)")
    p_scan.add_argument("--rules", default=None,
                        help="Optional path to custom declarative JSON rules file")
    p_scan.add_argument("--out", default=None, help="Write output to file instead of stdout")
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

    p_ci = sub.add_parser("init-ci", help="One-click install Git pre-commit hook & GitHub Actions SARIF workflow")
    p_ci.add_argument("path", nargs="?", default=".", help="Target Git repository path")
    p_ci.add_argument("--no-hook", action="store_true", help="Skip .git/hooks/pre-commit")
    p_ci.add_argument("--no-github", action="store_true", help="Skip .github/workflows/precisa-sast.yml")
    p_ci.set_defaults(func=cmd_init_ci)

    p_srv = sub.add_parser("serve", help="Start production Web UI & HTTP REST API server")
    p_srv.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    p_srv.add_argument("--port", type=int, default=8080, help="HTTP port (default: 8080)")
    p_srv.add_argument("--root", default=".", help="Allowed root directory for /api/scan/path")
    p_srv.set_defaults(func=cmd_serve)

    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "cmd", None):
        ap.print_help()
        return 2
    return args.func(args)
