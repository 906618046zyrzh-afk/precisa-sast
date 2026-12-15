"""Self-hosted n8n Webhook event publisher & HMAC-SHA256 signing helper."""
import hashlib
import hmac
import json
import time
import urllib.request

from precisa import __version__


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
        },
        "findings": f_dicts,
        "attack_surface": scan_result.get("attack_surface", []),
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
