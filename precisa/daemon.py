"""Full-auto continuous security sentinel (`precisa watch`) and one-click CI/hook installer (`precisa init-ci`).

`watch`:
  * Monitors a repository for `.py` additions/modifications/deletions (zero external deps).
  * Re-runs Precisa automatically on every change, writes latest SARIF 2.1.0 + JSON reports,
    and performs differential tracking against the baseline so ONLY newly introduced proven
    vulnerabilities trigger Webhook alerts (zero alert fatigue!).

`init-ci`:
  * Installs a `.git/hooks/pre-commit` gate that blocks commits introducing proven findings.
  * Generates `.github/workflows/precisa-sast.yml` that runs Precisa on every push/PR and
    uploads SARIF 2.1.0 directly to GitHub Code Scanning.
"""
import json
import os
import signal as sig_mod
import stat
import time
import urllib.request

from precisa.analyzer import ProjectAnalyzer
from precisa.custom_rules import load_custom_rules
from precisa.integrations.gitlab import GITLAB_CI_TEMPLATE
from precisa.integrations.jenkins import JENKINSFILE_TEMPLATE
from precisa.languages import collect_source_files
from precisa.sarif import to_sarif


def _fingerprint(f):
    return "%s|%s|%d|%s" % (f.rule_id, os.path.abspath(f.file), f.line, f.sink_name)


def _snapshot_mtimes(target_path):
    by_lang, _ = collect_source_files(target_path)
    snap = {}
    for files in by_lang.values():
        for fp in files:
            try:
                st = os.stat(fp)
                snap[fp] = (st.st_mtime_ns, st.st_size)
            except OSError:
                pass
    return snap


def _send_webhook(webhook_url, title, lines, opener=None):
    if not webhook_url:
        return False
    msg = "%s\n%s" % (title, "\n".join(lines))
    u = webhook_url.lower()
    if "feishu" in u or "larksuite" in u:
        payload = {"msg_type": "text", "content": {"text": msg}}
    elif "dingtalk" in u:
        payload = {"msgtype": "text", "text": {"content": msg}}
    elif "discord" in u:
        payload = {"content": msg}
    else:
        payload = {"text": msg, "title": title, "findings": lines}
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        webhook_url, data=data, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "precisa-watch/0.1"},
    )
    fn = opener or urllib.request.urlopen
    try:
        with fn(req, timeout=8) as resp:
            resp.read()
        return True
    except Exception:
        return False


class SecuritySentinel(object):
    def __init__(self, target_path, report_dir="precisa_reports", interval=5.0, audit=False,
                 rules_path=None, webhook_url=None, opener=None):
        self.target = os.path.abspath(target_path)
        self.base_dir = self.target if os.path.isdir(self.target) else os.path.dirname(self.target)
        self.report_dir = os.path.abspath(report_dir)
        self.interval = interval
        self.audit = audit
        self.rules_path = rules_path
        self.webhook_url = webhook_url or os.environ.get("PRECISA_WEBHOOK_URL")
        self._opener = opener
        self.stop_requested = False
        self.last_snapshot = None
        self.known_fingerprints = set()
        self.alerts_sent = []
        os.makedirs(self.report_dir, exist_ok=True)
        self.baseline_file = os.path.join(self.report_dir, "baseline.json")
        if os.path.exists(self.baseline_file):
            with open(self.baseline_file, "r", encoding="utf-8") as f:
                self.known_fingerprints = set(json.load(f).get("fingerprints", []))

    def scan_if_changed(self, force=False):
        snap = _snapshot_mtimes(self.target)
        if not force and snap == self.last_snapshot:
            return None
        self.last_snapshot = snap
        custom = load_custom_rules(self.rules_path) if self.rules_path else None
        pa = ProjectAnalyzer(audit=self.audit, custom_rules=custom)
        res = pa.scan_path(self.target)
        findings = res["findings"]
        cur_fps = {_fingerprint(f) for f in findings}
        new_findings = [f for f in findings if _fingerprint(f) not in self.known_fingerprints]
        resolved_count = len(self.known_fingerprints - cur_fps)
        self.known_fingerprints = cur_fps

        # Persist SARIF, JSON, and baseline atomically
        sarif_path = os.path.join(self.report_dir, "latest.sarif")
        with open(sarif_path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(to_sarif(findings, base_dir=self.base_dir), f, indent=2, ensure_ascii=False)
        os.replace(sarif_path + ".tmp", sarif_path)

        with open(self.baseline_file + ".tmp", "w", encoding="utf-8") as f:
            json.dump({
                "updated_ms": int(time.time() * 1000),
                "files_scanned": res["files_scanned"],
                "total_findings": len(findings),
                "fingerprints": sorted(cur_fps),
            }, f, indent=2)
        os.replace(self.baseline_file + ".tmp", self.baseline_file)

        if new_findings:
            lines = [
                "- [%s | %s] %s:%d (%s <- %s)" % (
                    f.rule_id, f.cwe, os.path.relpath(f.file, self.base_dir), f.line, f.sink_name, f.source_origin
                )
                for f in new_findings
            ]
            title = "Precisa Alert: %d new proven vulnerability finding(s)" % len(new_findings)
            self.alerts_sent.append((title, lines))
            _send_webhook(self.webhook_url, title, lines, opener=self._opener)

        return {
            "files_scanned": res["files_scanned"],
            "total": len(findings),
            "new": len(new_findings),
            "resolved": resolved_count,
            "sarif_path": sarif_path,
        }

    def request_stop(self, *_args):
        self.stop_requested = True

    def run(self, max_cycles=None, install_signals=True):
        if install_signals:
            try:
                sig_mod.signal(sig_mod.SIGINT, self.request_stop)
                sig_mod.signal(sig_mod.SIGTERM, self.request_stop)
            except ValueError:
                pass
        cycles = 0
        last_summary = None
        while not self.stop_requested:
            if max_cycles is not None and cycles >= max_cycles:
                break
            cycles += 1
            out = self.scan_if_changed(force=(cycles == 1))
            if out is not None:
                last_summary = out
                print("[precisa-watch] scanned=%d total=%d new=%d resolved=%d sarif=%s" % (
                    out["files_scanned"], out["total"], out["new"], out["resolved"], out["sarif_path"]
                ), flush=True)
            if not self.stop_requested and (max_cycles is None or cycles < max_cycles) and self.interval > 0:
                time.sleep(self.interval)
        return last_summary


PRE_COMMIT_TEMPLATE = """#!/usr/bin/env bash
# Installed automatically by `precisa init-ci`
set -euo pipefail
PYTHONPATH="{precisa_root}:${{PYTHONPATH:-}}" python3 -m precisa scan .
"""

GITHUB_ACTIONS_TEMPLATE = """name: Precisa Zero-FP SAST

on:
  push:
    branches: [ main, master ]
  pull_request:
  schedule:
    - cron: '0 2 * * *'

permissions:
  contents: read
  security-events: write

jobs:
  precisa-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - name: Run Precisa SAST (SARIF 2.1.0)
        run: |
          python3 -m precisa scan . --format sarif --out precisa.sarif
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: precisa.sarif
"""


def init_ci(repo_path, install_hook=True, install_github_actions=True,
            install_gitlab=False, install_jenkins=False):
    repo = os.path.abspath(repo_path)
    precisa_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    created = []
    if install_hook:
        hooks_dir = os.path.join(repo, ".git", "hooks")
        if os.path.isdir(hooks_dir):
            hook_path = os.path.join(hooks_dir, "pre-commit")
            with open(hook_path, "w", encoding="utf-8") as f:
                f.write(PRE_COMMIT_TEMPLATE.format(precisa_root=precisa_root))
            st = os.stat(hook_path)
            os.chmod(hook_path, st.st_mode | stat.S_IEXEC)
            created.append(hook_path)
    if install_github_actions:
        wf_dir = os.path.join(repo, ".github", "workflows")
        os.makedirs(wf_dir, exist_ok=True)
        wf_path = os.path.join(wf_dir, "precisa-sast.yml")
        with open(wf_path, "w", encoding="utf-8") as f:
            f.write(GITHUB_ACTIONS_TEMPLATE)
        created.append(wf_path)
    if install_gitlab:
        gl_path = os.path.join(repo, ".gitlab-ci.yml")
        with open(gl_path, "w", encoding="utf-8") as f:
            f.write(GITLAB_CI_TEMPLATE)
        created.append(gl_path)
    if install_jenkins:
        jk_path = os.path.join(repo, "Jenkinsfile")
        with open(jk_path, "w", encoding="utf-8") as f:
            f.write(JENKINSFILE_TEMPLATE)
        created.append(jk_path)
    return created
