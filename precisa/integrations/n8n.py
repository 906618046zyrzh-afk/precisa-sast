"""Self-hosted n8n Webhook event publisher & HMAC-SHA256 signing helper."""
import hashlib
import hmac
import json
import os
import time
import urllib.request

from precisa import __version__

N8N_JIRA_PRIORITY = {
    "critical": "Highest",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "audit": "Low",
}


def _rel_file(path, base_dir=None):
    if base_dir:
        try:
            r = os.path.relpath(path, base_dir)
            if not r.startswith(".."):
                return r.replace(os.sep, "/")
        except ValueError:
            pass
    return str(path).replace(os.sep, "/")


def _render_jira_markdown(f_dict, rel_path, repo_meta=None, ai_item=None):
    lines = [
        "### Precisa SAST Finding",
        "- **Rule**: `%s` (%s | %s)" % (f_dict["rule_id"], f_dict["cwe"], f_dict["severity"].upper()),
        "- **Fingerprint**: `%s`" % f_dict.get("fingerprint", ""),
        "- **Location**: `%s:%d:%d` -> `%s`" % (rel_path, f_dict["line"], f_dict["col"], f_dict["sink"]),
        "- **Source**: `[%s]` %s" % (f_dict["source_kind"], f_dict["source"]),
    ]
    if repo_meta:
        lines.append("- **Repository**: %s (ref: `%s`, commit: `%s`)" % (
            repo_meta.get("git_url", ""), repo_meta.get("git_ref", ""), repo_meta.get("commit_short", "")
        ))
    ep = f_dict.get("entrypoint")
    if ep:
        lines.append("- **HTTP Entrypoint**: `%s %s` (`%s.%s` | auth=`%s`)" % (
            ep.get("http_method"), ep.get("path"), ep.get("controller"),
            ep.get("handler"), ep.get("auth_level")
        ))
    fchain = f_dict.get("full_stack_chain") or {}
    if fchain.get("nodes"):
        lines.append("")
        lines.append("### Full-Stack Lineage (Frontend -> Gateway -> Backend -> Sink)")
        for n in fchain["nodes"]:
            lines.append("- `[%s]` **%s** (%s)" % (n["layer"].upper(), n["label"], n["detail"]))
    stack = f_dict.get("call_stack") or []
    if stack:
        lines.append("")
        lines.append("### Full-Chain Call Stack & Code Context")
        for fr in stack:
            lines.append("**Frame #%d [%s]** `%s:%d` (`%s`) — %s" % (
                fr["frame"], fr["role"], fr["file"], fr["line"], fr["symbol"], fr["step"]
            ))
            snip = fr.get("context", {}).get("snippet")
            if snip:
                lines.append("```")
                lines.append(snip)
                lines.append("```")
    vc = f_dict.get("verification_contract")
    if vc and vc.get("safe_request_skeleton"):
        lines.append("")
        lines.append("### Verification Request Contract (Non-Weaponized)")
        lines.append("```http")
        lines.append(vc["safe_request_skeleton"])
        lines.append("```")
    if ai_item:
        lines.append("")
        lines.append("### AI Adversarial Review")
        lines.append("- **Verdict**: `%s` (severity: `%s`)" % (
            ai_item.get("verdict", ""), ai_item.get("adjusted_severity", "")
        ))
        if ai_item.get("reason") or ai_item.get("review_reason"):
            lines.append("- **Analysis**: %s" % (ai_item.get("reason") or ai_item.get("review_reason")))
        if ai_item.get("poc_sketch"):
            lines.append("```bash")
            lines.append(ai_item["poc_sketch"])
            lines.append("```")
    lines.append("")
    lines.append("### Remediation")
    lines.append(f_dict.get("help", ""))
    return "\n".join(lines)


def to_n8n_cli_json(scan_result, active_findings=None, scan_mode="full", diff=None,
                    ai_report=None, deep_report=None, base_dir=None, repo_meta=None):
    """Build a flat, Jira-ready JSON payload for n8n Execute Command -> Split Out -> Jira Cloud."""
    findings = list(scan_result.get("findings", [])) if active_findings is None else list(active_findings)
    ai_by_fp = {}
    if ai_report and ai_report.get("finding_reviews"):
        for rv in ai_report["finding_reviews"]:
            if rv.get("fingerprint"):
                ai_by_fp[rv["fingerprint"]] = rv
    if deep_report and deep_report.get("confirmed"):
        for c in deep_report["confirmed"]:
            if c.get("fingerprint"):
                ai_by_fp[c["fingerprint"]] = c

    items = []
    for f in findings:
        fd = f.to_dict() if hasattr(f, "to_dict") else dict(f)
        rel = _rel_file(fd["file"], base_dir)
        fp = fd.get("fingerprint", "")
        ai_item = ai_by_fp.get(fp)
        labels = ["precisa-sast", fd["rule_id"], fd["cwe"]]
        if fp:
            labels.append("precisa-fp-%s" % fp)
        items.append({
            "fingerprint": fp,
            "rule_id": fd["rule_id"],
            "cwe": fd["cwe"],
            "severity": fd["severity"],
            "title": fd["title"],
            "file": rel,
            "line": fd["line"],
            "col": fd["col"],
            "sink": fd["sink"],
            "source_kind": fd["source_kind"],
            "source": fd["source"],
            "exposure": (fd.get("entrypoint") or {}).get("exposure", "unknown_review"),
            "entrypoint": fd.get("entrypoint"),
            "call_stack": fd.get("call_stack", []),
            "full_stack_chain": fd.get("full_stack_chain"),
            "mermaid_graph": fd.get("mermaid_graph", ""),
            "verification_contract": fd.get("verification_contract"),
            "sink_context": fd.get("sink_context"),
            "proof": fd.get("proof", {}),
            "ai_review": ai_item,
            # Ready-to-map fields for n8n Jira Cloud node (zero JS expression needed!)
            "jira_summary": "[Precisa SAST][%s] %s in %s:%d" % (
                fd["cwe"], fd["title"], os.path.basename(rel), fd["line"]
            ),
            "jira_priority": N8N_JIRA_PRIORITY.get(fd["severity"], "Medium"),
            "jira_labels": labels,
            "jira_dedup_jql": 'labels = "precisa-fp-%s" AND statusCategory != Done' % fp if fp else "",
            "jira_description": _render_jira_markdown(fd, rel, repo_meta=repo_meta, ai_item=ai_item),
        })

    # Include any extra confirmed deep-audit findings (e.g., IDOR / CWE-639 / CWE-306)
    if deep_report and deep_report.get("confirmed"):
        for c in deep_report["confirmed"]:
            if c.get("origin") == "deep_explorer":
                fp = c.get("id", "deep")
                rel = str(c.get("file", ""))
                items.append({
                    "fingerprint": fp,
                    "rule_id": c.get("rule_id") or "DEEP-AUDIT",
                    "cwe": c.get("cwe", "CWE-639"),
                    "severity": c.get("adjusted_severity", c.get("severity", "high")),
                    "title": c.get("title", "Deep Audit Finding"),
                    "file": rel,
                    "line": c.get("line", 1),
                    "col": 1,
                    "sink": c.get("endpoint", ""),
                    "source_kind": "deep_audit",
                    "source": c.get("endpoint", ""),
                    "entrypoint": None,
                    "call_stack": [],
                    "sink_context": None,
                    "proof": {},
                    "ai_review": c,
                    "jira_summary": "[Precisa Deep][%s] %s (%s:%s)" % (
                        c.get("cwe", "CWE-639"), c.get("title", ""), os.path.basename(rel), c.get("line", 1)
                    ),
                    "jira_priority": N8N_JIRA_PRIORITY.get(c.get("adjusted_severity", "high"), "High"),
                    "jira_labels": ["precisa-sast", "precisa-deep", c.get("cwe", "CWE-639")],
                    "jira_dedup_jql": "",
                    "jira_description": "%s\n\n**Verification**: %s\n\n**PoC**:\n```bash\n%s\n```" % (
                        c.get("summary", ""), c.get("review_reason", ""), c.get("poc_sketch", "")
                    ),
                })

    out = {
        "schema": "precisa-n8n-cli/v1",
        "scan_mode": scan_mode,
        "timestamp_ms": int(time.time() * 1000),
        "repo": repo_meta or {},
        "summary": {
            "files_scanned": scan_result.get("files_scanned", 0),
            "files_by_language": scan_result.get("files_by_language", {}),
            "actionable_count": len(items),
            "total_findings": len(scan_result.get("findings", [])),
            "suppressed_count": len(scan_result.get("suppressed", [])),
            "attack_surface_count": len(scan_result.get("attack_surface", [])),
        },
        "items": items,
        "resolved_fingerprints": diff["resolved_fingerprints"] if diff is not None else [],
        "attack_surface": scan_result.get("attack_surface", []),
        "fullstack_topology": scan_result.get("fullstack_topology", {}),
        "attack_chains": scan_result.get("attack_chains", []),
        "needs_review": scan_result.get("needs_review", []),
    }
    if deep_report is not None:
        out["exploration_graph"] = deep_report.get("exploration_graph", {})
    return out


def build_n8n_event(event_type, scan_result, scan_mode="full", diff=None, ai_report=None,
                    deep_report=None, meta=None):
    """Build a structured, n8n-friendly JSON event payload with full-chain evidence."""
    findings = scan_result.get("findings", [])
    f_dicts = [f.to_dict() if hasattr(f, "to_dict") else dict(f) for f in findings]
    sev_counts = {}
    for fd in f_dicts:
        sev = fd.get("severity", "medium")
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    payload = {
        "schema": "precisa-n8n-event/v1",
        "event": event_type,
        "timestamp_ms": int(time.time() * 1000),
        "scanner_version": __version__,
        "scan_mode": scan_mode,
        "meta": dict(meta or {}),
        "summary": {
            "files_scanned": scan_result.get("files_scanned", 0),
            "files_by_language": scan_result.get("files_by_language", {}),
            "total_findings": len(f_dicts),
            "severity_counts": sev_counts,
            "suppressed_count": len(scan_result.get("suppressed", [])),
            "attack_surface_count": len(scan_result.get("attack_surface", [])),
            "attack_chains_count": len(scan_result.get("attack_chains", [])),
        },
        "findings": f_dicts,
        "attack_surface": scan_result.get("attack_surface", []),
        "attack_chains": scan_result.get("attack_chains", []),
        "needs_review": scan_result.get("needs_review", []),
    }
    if diff is not None:
        payload["baseline_diff"] = {
            "new_count": len(diff["new_findings"]),
            "existing_count": len(diff["existing_findings"]),
            "resolved_count": len(diff["resolved_fingerprints"]),
            "new_findings": [f.to_dict() for f in diff["new_findings"]],
            "resolved_fingerprints": diff["resolved_fingerprints"],
        }
    if ai_report is not None:
        payload["ai_review"] = ai_report
    if deep_report is not None:
        payload["deep_audit"] = deep_report
    return payload


def send_n8n_webhook(webhook_url, payload, secret=None, timeout=15, opener=None):
    """POST a Precisa event to a self-hosted n8n Webhook URL (with optional HMAC-SHA256 signature)."""
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "precisa-n8n/%s" % __version__,
        "X-Precisa-Event": str(payload.get("event", "scan.completed")),
    }
    if secret:
        sig = hmac.new(str(secret).encode("utf-8"), raw, hashlib.sha256).hexdigest()
        headers["X-Precisa-Signature"] = "sha256=" + sig
    req = urllib.request.Request(webhook_url, data=raw, method="POST", headers=headers)
    fn = opener or urllib.request.urlopen
    with fn(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        return {"status": getattr(resp, "status", 200), "body": body[:500]}
