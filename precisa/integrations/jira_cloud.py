"""Jira Cloud (SaaS) REST API v3 adapter with Atlassian Document Format (ADF) & fingerprint deduplication."""
import base64
import json
import os
import urllib.parse
import urllib.request

from precisa import __version__

JIRA_PRIORITY_MAP = {
    "critical": "Highest",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "audit": "Low",
}


def _adf_paragraph(text):
    return {"type": "paragraph", "content": [{"type": "text", "text": str(text)}]}


def _adf_heading(text, level=3):
    return {"type": "heading", "attrs": {"level": level}, "content": [{"type": "text", "text": str(text)}]}


def _adf_code_block(code, lang="java"):
    return {
        "type": "codeBlock",
        "attrs": {"language": lang},
        "content": [{"type": "text", "text": str(code)}],
    }


def _guess_code_lang(filepath):
    ext = os.path.splitext(str(filepath or ""))[1].lower()
    return {".py": "python", ".java": "java", ".js": "javascript", ".ts": "typescript", ".xml": "xml"}.get(ext, "text")


def build_jira_adf_description(finding, base_dir=None, ai_review=None):
    """Build rich Atlassian Document Format (ADF) issue description with full call stack & context."""
    rel = finding.file
    if base_dir:
        try:
            r = os.path.relpath(finding.file, base_dir)
            if not r.startswith(".."):
                rel = r.replace(os.sep, "/")
        except ValueError:
            pass

    content = [
        _adf_heading("Vulnerability Summary", 3),
        _adf_paragraph(
            "Rule: %s | CWE: %s | Severity: %s | Fingerprint: %s"
            % (finding.rule_id, finding.cwe, finding.severity.upper(), getattr(finding, "fingerprint", ""))
        ),
        _adf_paragraph("Location: %s:%d:%d -> %s" % (rel, finding.line, finding.col, finding.sink_name)),
        _adf_paragraph("Source: [%s] %s" % (finding.source_kind, finding.source_origin)),
    ]

    if getattr(finding, "entrypoint", None):
        ep = finding.entrypoint
        content.append(_adf_paragraph(
            "HTTP Entrypoint: %s %s (%s.%s | auth=%s)" % (
                ep.get("http_method"), ep.get("path"), ep.get("controller"),
                ep.get("handler"), ep.get("auth_level")
            )
        ))

    if getattr(finding, "call_stack", None):
        content.append(_adf_heading("Full-Chain Call Stack & Code Context", 3))
        for fr in finding.call_stack:
            content.append(_adf_paragraph(
                "Frame #%d [%s] %s:%d (%s) — %s" % (
                    fr["frame"], fr["role"], fr["file"], fr["line"], fr["symbol"], fr["step"]
                )
            ))
            snip = fr.get("context", {}).get("snippet")
            if snip:
                content.append(_adf_code_block(snip, _guess_code_lang(fr["file"])))

    if ai_review:
        content.append(_adf_heading("AI Adversarial Review", 3))
        content.append(_adf_paragraph("Verdict: %s | Reason: %s" % (
            ai_review.get("verdict", ""), ai_review.get("reason", ai_review.get("review_reason", ""))
        )))
        if ai_review.get("poc_sketch"):
            content.append(_adf_code_block(ai_review["poc_sketch"], "bash"))

    content.append(_adf_heading("Remediation", 3))
    content.append(_adf_paragraph(finding.help))
    return {"type": "doc", "version": 1, "content": content}


class JiraCloudClient(object):
    """Jira Cloud (SaaS) REST API v3 client using Basic Auth (email + API token)."""

    def __init__(self, base_url, email, api_token, project_key, issue_type="Bug", timeout=15, opener=None):
        self.base_url = str(base_url).rstrip("/")
        self.email = str(email)
        self.api_token = str(api_token)
        self.project_key = str(project_key)
        self.issue_type = str(issue_type)
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen

    def _auth_header(self):
        raw = ("%s:%s" % (self.email, self.api_token)).encode("utf-8")
        return "Basic " + base64.b64encode(raw).decode("ascii")

    def _req(self, method, path, payload=None):
        url = self.base_url + path
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": self._auth_header(),
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "precisa-jira-cloud/%s" % __version__,
        }
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        with self._opener(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

    def find_issue_by_fingerprint(self, fingerprint):
        """Query Jira Cloud JQL for an existing ticket carrying `precisa-fp-<fingerprint>`."""
        label = "precisa-fp-%s" % fingerprint
        jql = 'project = "%s" AND labels = "%s" AND statusCategory != Done' % (self.project_key, label)
        res = self._req("POST", "/rest/api/3/search/jql", {"jql": jql, "maxResults": 1, "fields": ["summary", "status"]})
        issues = res.get("issues") or []
        return issues[0]["key"] if issues else None

    def create_finding_issue(self, finding, base_dir=None, ai_review=None):
        fp = getattr(finding, "fingerprint", "")
        if fp:
            existing = self.find_issue_by_fingerprint(fp)
            if existing:
                return {"action": "skipped_duplicate", "issue_key": existing, "fingerprint": fp}

        rel = finding.file
        if base_dir:
            try:
                r = os.path.relpath(finding.file, base_dir)
                if not r.startswith(".."):
                    rel = r.replace(os.sep, "/")
            except ValueError:
                pass

        summary = "[Precisa SAST][%s] %s in %s:%d" % (finding.cwe, finding.title, os.path.basename(rel), finding.line)
        labels = ["precisa-sast", finding.rule_id, finding.cwe]
        if fp:
            labels.append("precisa-fp-%s" % fp)

        payload = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": summary[:250],
                "issuetype": {"name": self.issue_type},
                "priority": {"name": JIRA_PRIORITY_MAP.get(finding.severity, "Medium")},
                "labels": labels,
                "description": build_jira_adf_description(finding, base_dir=base_dir, ai_review=ai_review),
            }
        }
        res = self._req("POST", "/rest/api/3/issue", payload)
        return {"action": "created", "issue_key": res.get("key", ""), "fingerprint": fp}

    def comment_resolved(self, fingerprint):
        key = self.find_issue_by_fingerprint(fingerprint)
        if not key:
            return {"action": "not_found", "fingerprint": fingerprint}
        body = {
            "body": {
                "type": "doc",
                "version": 1,
                "content": [_adf_paragraph(
                    "Precisa SAST verified that finding %s is no longer present in the latest scan." % fingerprint
                )],
            }
        }
        self._req("POST", "/rest/api/3/issue/%s/comment" % urllib.parse.quote(key), body)
        return {"action": "commented_resolved", "issue_key": key, "fingerprint": fingerprint}

    def sync_findings(self, findings, resolved_fingerprints=(), base_dir=None):
        created, skipped, resolved = [], [], []
        for f in findings:
            r = self.create_finding_issue(f, base_dir=base_dir)
            if r["action"] == "created":
                created.append(r)
            else:
                skipped.append(r)
        for fp in resolved_fingerprints:
            r = self.comment_resolved(fp)
            if r["action"] == "commented_resolved":
                resolved.append(r)
        return {"created": created, "skipped_duplicates": skipped, "resolved": resolved}
