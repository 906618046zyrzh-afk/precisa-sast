"""Self-hosted Jenkins JUnit XML formatter and declarative Jenkinsfile generator."""
import os
from xml.sax.saxutils import escape, quoteattr


def _rel_path(path, base_dir=None):
    if base_dir:
        try:
            r = os.path.relpath(path, base_dir)
            if not r.startswith(".."):
                return r.replace(os.sep, "/")
        except ValueError:
            pass
    return path.replace(os.sep, "/")


def to_junit_xml(findings, files_scanned=0, base_dir=None, suite_name="Precisa SAST"):
    """Export findings as standard JUnit XML for Jenkins Test Results / Warnings NG."""
    tests = max(1, len(findings))
    failures = len(findings)
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<testsuites name=%s tests="%d" failures="%d">' % (quoteattr(suite_name), tests, failures),
        '  <testsuite name=%s tests="%d" failures="%d" properties_files_scanned="%d">' % (
            quoteattr(suite_name), tests, failures, int(files_scanned)
        ),
    ]
    if not findings:
        lines.append('    <testcase classname="precisa.sast" name="zero_proven_vulnerabilities"/>')
    else:
        for f in findings:
            rel = _rel_path(f.file, base_dir)
            cname = "precisa.%s" % f.rule_id
            tname = "%s:%d (%s)" % (rel, f.line, f.sink_name)
            msg = "%s (%s | %s): %s -> %s" % (f.title, f.cwe, f.severity.upper(), f.source_origin, f.sink_name)
            body_parts = [
                "Fingerprint : %s" % getattr(f, "fingerprint", ""),
                "Rule        : %s (%s | %s)" % (f.rule_id, f.cwe, f.severity.upper()),
                "Location    : %s:%d:%d" % (rel, f.line, f.col),
            ]
            if getattr(f, "entrypoint", None):
                ep = f.entrypoint
                body_parts.append("Entrypoint  : %s %s (%s.%s | auth=%s)" % (
                    ep.get("http_method"), ep.get("path"), ep.get("controller"),
                    ep.get("handler"), ep.get("auth_level")
                ))
            body_parts.append("\nFull Call Stack:")
            for fr in (getattr(f, "call_stack", None) or []):
                body_parts.append("  #%d [%s] %s:%d (%s) — %s" % (
                    fr["frame"], fr["role"], fr["file"], fr["line"], fr["symbol"], fr["step"]
                ))
                snip = fr.get("context", {}).get("snippet")
                if snip:
                    body_parts.append(snip)
            body_parts.append("\nRemediation: %s" % f.help)

            lines.append('    <testcase classname=%s name=%s>' % (quoteattr(cname), quoteattr(tname)))
            lines.append('      <failure message=%s type=%s>%s</failure>' % (
                quoteattr(msg), quoteattr(f.cwe), escape("\n".join(body_parts))
            ))
            lines.append('    </testcase>')

    lines.append("  </testsuite>")
    lines.append("</testsuites>")
    return "\n".join(lines)


JENKINSFILE_TEMPLATE = """// Installed by `precisa init-ci --jenkins` (Incremental PR Gate + Scheduled Full SAST)
pipeline {
    agent any

    triggers {
        // Nightly full-repository SAST scan at 02:00 AM
        cron('H 2 * * *')
    }

    environment {
        PRECISA_BASELINE = '.precisa-baseline.json'
        // Optional: configure in Jenkins Credentials for SaaS Jira Cloud & local n8n
        // JIRA_URL = 'https://your-org.atlassian.net'
        // N8N_WEBHOOK = 'http://localhost:5678/webhook/precisa-sast'
    }

    stages {
        stage('Precisa SAST Scan') {
            steps {
                script {
                    def isNightly = currentBuild.getBuildCauses('hudson.triggers.TimerTrigger$TimerTriggerCause').size() > 0
                    if (isNightly) {
                        echo 'Running Scheduled Full-Repository SAST Scan...'
                        sh '''
                            python3 -m precisa scan . --surface --format sarif --out precisa-full.sarif || true
                            python3 -m precisa scan . --format junit --out precisa-junit.xml || true
                            python3 -m precisa scan . --surface --format json --out precisa-full.json || true
                        '''
                    } else {
                        echo 'Running Incremental MR/PR Baseline SAST Gate...'
                        sh '''
                            python3 -m precisa scan . --baseline "$PRECISA_BASELINE" --format junit --out precisa-junit.xml
                        '''
                    }
                }
            }
        }
    }

    post {
        always {
            junit allowEmptyResults: true, testResults: 'precisa-junit.xml'
            archiveArtifacts artifacts: 'precisa-*.sarif, precisa-*.json, precisa-junit.xml', allowEmptyArchive: true
        }
    }
}
"""
