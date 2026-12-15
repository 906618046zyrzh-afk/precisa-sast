"""SARIF 2.1.0 formatter with full codeFlows witness traces."""
import os

from precisa import __version__
from precisa.rules import RULES

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "audit": "note",
}


def _rel_uri(path, base_dir=None):
    if base_dir:
        try:
            rel = os.path.relpath(path, base_dir)
            if not rel.startswith(".."):
                return rel.replace(os.sep, "/")
        except ValueError:
            pass
    return path.replace(os.sep, "/")


def to_sarif(findings, base_dir=None):
    used_rules = sorted({f.rule_id for f in findings})
    rules_arr = []
    rule_idx = {}
    for idx, rid in enumerate(used_rules):
        meta = RULES[rid]
        rule_idx[rid] = idx
        rules_arr.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": "%s (%s)" % (meta["title"], meta["cwe"])},
            "fullDescription": {"text": meta["desc"]},
            "help": {"text": meta["help"]},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(meta["severity"], "warning")},
            "properties": {
                "tags": ["security", meta["cwe"]],
                "precision": "very-high" if meta["severity"] != "audit" else "medium",
                "security-severity": {
                    "critical": "9.5", "high": "8.0", "medium": "6.0", "low": "3.5", "audit": "4.0"
                }.get(meta["severity"], "6.0"),
            },
        })

    results = []
    for f in findings:
        uri = _rel_uri(f.file, base_dir)
        thread_locs = []
        if getattr(f, "call_stack", None):
            for fr in f.call_stack:
                region = {"startLine": max(1, fr["line"]), "startColumn": max(1, fr["col"])}
                if fr.get("context", {}).get("snippet"):
                    region["snippet"] = {"text": fr["context"]["snippet"]}
                thread_locs.append({
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": fr["file"]},
                            "region": region,
                        },
                        "message": {"text": "[%s] %s — %s" % (fr["role"], fr["symbol"], fr["step"])},
                    }
                })
        else:
            for s in f.trace:
                thread_locs.append({
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _rel_uri(s.file, base_dir)},
                            "region": {"startLine": max(1, s.line), "startColumn": max(1, s.col)},
                        },
                        "message": {"text": s.msg},
                    }
                })
        res = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_idx[f.rule_id],
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "partialFingerprints": {"primaryLocationLineHash": getattr(f, "fingerprint", "")},
            "message": {
                "text": "%s (%s): untrusted %s data from %s reaches %s. Remediation: %s" % (
                    f.title, f.cwe, f.source_kind, f.source_origin, f.sink_name, f.help
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {
                        "startLine": max(1, f.line),
                        "startColumn": max(1, f.col),
                        "snippet": {"text": (f.sink_context.get("snippet", f.sink_code) if getattr(f, "sink_context", None) else f.sink_code)},
                    },
                }
            }],
            "properties": {
                "cwe": f.cwe,
                "confidence": f.confidence,
                "fingerprint": getattr(f, "fingerprint", ""),
                "entrypoint": getattr(f, "entrypoint", None),
                "proof": f.proof,
            },
        }
        if thread_locs:
            res["codeFlows"] = [{"threadFlows": [{"locations": thread_locs}]}]
        results.append(res)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "precisa",
                    "version": __version__,
                    "informationUri": "https://local/precisa",
                    "rules": rules_arr,
                }
            },
            "results": results,
        }],
    }
