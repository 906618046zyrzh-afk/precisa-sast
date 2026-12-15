"""Command-line interface for Precisa (`python3 -m precisa scan ...`)."""
import argparse
import json
import os
import sys

from precisa.analyzer import ProjectAnalyzer
from precisa.custom_rules import load_custom_rules
from precisa.daemon import SecuritySentinel, init_ci
from precisa.sarif import to_sarif
from precisa.server import run_server


def _fmt_text(result, show_suppressed=False, base_dir=None):
    lines = []
    findings = result["findings"]
    suppressed = result["suppressed"]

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

    if args.format == "text":
        out_str = _fmt_text(res, show_suppressed=args.show_suppressed, base_dir=base_dir)
    elif args.format == "json":
        payload = {
            "files_scanned": res["files_scanned"],
            "files_by_language": res.get("files_by_language", {}),
            "findings": [f.to_dict() for f in res["findings"]],
        }
        if args.show_suppressed:
            payload["suppressed"] = [s.to_dict() for s in res["suppressed"]]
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
