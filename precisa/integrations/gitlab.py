"""Self-hosted GitLab SAST v15 formatter, MR Commenter API client, and .gitlab-ci.yml generator."""
import datetime
import json
import os
import urllib.parse
import urllib.request

from precisa import __version__

GITLAB_SEVERITY = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "audit": "Info",
}


def _rel_path(path, base_dir=None):
    if base_dir:
        try:
            r = os.path.relpath(path, base_dir)
            if not r.startswith(".."):
                return r.replace(os.sep, "/")
        except ValueError:
            pass
    return path.replace(os.sep, "/")


def _format_stack_markdown(f):
    lines = []
    if getattr(f, "entrypoint", None):
        ep = f.entrypoint
        lines.append("**HTTP Entrypoint**: `%s %s` (`%s.%s`, auth=`%s`)" % (
            ep.get("http_method"), ep.get("path"), ep.get("controller"),
            ep.get("handler"), ep.get("auth_level")
        ))
    if getattr(f, "call_stack", None):
        lines.append("**Call Stack & Context**:")
        for fr in f.call_stack:
            lines.append("- Frame %d `[%s]` `%s:%d` (`%s`): %s" % (
                fr["frame"], fr["role"], fr["file"], fr["line"], fr["symbol"], fr["step"]
            ))
            snip = fr.get("context", {}).get("snippet")
            if snip:
                lines.append("```\n%s\n```" % snip)
    return "\n".join(lines)


def to_gitlab_sast(findings, base_dir=None):
    """Export findings in GitLab SAST Report Schema v15.0.7 (`gl-sast-report.json`)."""
    now = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S")
    vulns = []
    for f in findings:
        rel = _rel_path(f.file, base_dir)
        cwe_num = f.cwe.replace("CWE-", "") if f.cwe.startswith("CWE-") else f.cwe
        fp = getattr(f, "fingerprint", "") or ("%s:%s:%d" % (f.rule_id, rel, f.line))
        vulns.append({
            "id": fp,
            "category": "sast",
            "name": "%s (%s)" % (f.title, f.rule_id),
            "message": "%s (%s) at %s:%d" % (f.title, f.cwe, rel, f.line),
            "description": "%s\n\n%s\n\nRemediation: %s" % (
                f.description, _format_stack_markdown(f), f.help
            ),
            "cve": fp,
            "severity": GITLAB_SEVERITY.get(f.severity, "Medium"),
            "confidence": "High" if f.confidence == "high" else "Medium",
            "scanner": {"id": "precisa", "name": "Precisa SAST"},
            "location": {
                "file": rel,
                "start_line": max(1, f.line),
                "end_line": max(1, f.line),
            },
            "identifiers": [
                {
                    "type": "precisa_rule_id",
                    "name": f.rule_id,
                    "value": f.rule_id,
                },
                {
                    "type": "cwe",
                    "name": f.cwe,
                    "value": cwe_num,
                    "url": "https://cwe.mitre.org/data/definitions/%s.html" % cwe_num,
                },
            ],
            "tracking": {
                "type": "source",
                "items": [{
                    "file": rel,
                    "start_line": max(1, f.line),
                    "end_line": max(1, f.line),
                    "signatures": [{"algorithm": "scope_offset_compressed", "value": fp}],
                }],
            },
        })

    return {
        "version": "15.0.7",
        "vulnerabilities": vulns,
        "scan": {
            "analyzer": {
                "id": "precisa",
                "name": "Precisa Zero-FP SAST",
                "version": __version__,
                "vendor": {"name": "Precisa"},
            },
            "scanner": {
                "id": "precisa",
                "name": "Precisa Zero-FP SAST",
                "version": __version__,
                "vendor": {"name": "Precisa"},
            },
            "type": "sast",
            "start_time": now,
            "end_time": now,
            "status": "success",
        },
    }


class GitLabClient(object):
    """Self-hosted GitLab REST API v4 client for MR SAST comments (with fingerprint deduplication)."""

    def __init__(self, base_url, token, timeout=15, opener=None):
        self.base_url = str(base_url).rstrip("/")
        self.token = str(token)
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen

    def _req(self, method, path, payload=None):
        url = self.base_url + "/api/v4" + path
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        headers = {
            "PRIVATE-TOKEN": self.token,
            "Content-Type": "application/json",
            "User-Agent": "precisa-gitlab/%s" % __version__,
        }
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        with self._opener(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

    def post_mr_report(self, project_id, mr_iid, findings, scan_mode="incremental", base_dir=None):
        """Post or update a deduplicated full-chain SAST report note on a GitLab Merge Request."""
        pid = urllib.parse.quote(str(project_id), safe="")
        notes_path = "/projects/%s/merge_requests/%s/notes" % (pid, mr_iid)
        existing = self._req("GET", notes_path)
        existing_bodies = [n.get("body", "") for n in (existing if isinstance(existing, list) else [])]

        new_to_post = []
        for f in findings:
            fp = getattr(f, "fingerprint", "")
            marker = "precisa-fp:%s" % fp
            if fp and any(marker in b for b in existing_bodies):
                continue
            new_to_post.append(f)

        if not new_to_post:
            return {"posted": False, "skipped_duplicates": len(findings)}

        lines = [
            "<!-- precisa-sast-report -->",
            "### Precisa SAST (%s) — %d Proven Finding(s)" % (scan_mode, len(new_to_post)),
            "",
        ]
        for idx, f in enumerate(new_to_post, 1):
            rel = _rel_path(f.file, base_dir)
            fp = getattr(f, "fingerprint", "")
            lines.append("<!-- precisa-fp:%s -->" % fp)
            lines.append("#### %d. `[%s | %s]` %s (`%s:%d`)" % (
                idx, f.severity.upper(), f.cwe, f.title, rel, f.line
            ))
            lines.append(_format_stack_markdown(f))
            lines.append("**Remediation**: %s" % f.help)
            lines.append("")

        res = self._req("POST", notes_path, {"body": "\n".join(lines)})
        return {"posted": True, "count": len(new_to_post), "note_id": res.get("id")}


GITLAB_CI_TEMPLATE = """# Installed by `precisa init-ci --gitlab` (Financial Enterprise Incremental + Scheduled Full SAST)
stages:
  - security

variables:
  PRECISA_BASELINE: ".precisa-baseline.json"

precisa_mr_incremental:
  stage: security
  image: python:3.11-slim
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - python3 -m precisa scan . --baseline "$PRECISA_BASELINE" --format gitlab --out gl-sast-report.json
  artifacts:
    when: always
    reports:
      sast: gl-sast-report.json
    paths:
      - gl-sast-report.json

precisa_nightly_full_scan:
  stage: security
  image: python:3.11-slim
  rules:
    - if: '$CI_PIPELINE_SOURCE == "schedule"'
  script:
    - python3 -m precisa scan . --surface --format sarif --out precisa-full.sarif
    - python3 -m precisa scan . --format gitlab --out gl-sast-report.json
  artifacts:
    when: always
    reports:
      sast: gl-sast-report.json
    paths:
      - precisa-full.sarif
      - gl-sast-report.json
"""
