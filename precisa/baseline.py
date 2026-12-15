"""Incremental vs. Full Scan Baseline Diff Engine (`--baseline` / `--save-baseline`).

Essential for financial & enterprise CI/CD adoption:
  * Incremental MR/PR gate : only blocks on newly introduced findings (`new_findings`),
    never stalling unrelated feature PRs over legacy security debt.
  * Scheduled Full Scan    : reports total debt + newly introduced + resolved findings,
    and updates the baseline snapshot cleanly.
"""
import json
import os
import time


def load_baseline(path):
    """Load baseline fingerprints from JSON file. Returns set[str]."""
    if not path or not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        fps = data.get("fingerprints") or []
        if not fps and "items" in data:
            fps = [x.get("fingerprint") for x in data["items"] if isinstance(x, dict) and x.get("fingerprint")]
        return set(str(x) for x in fps if x)
    if isinstance(data, list):
        return set(str(x) for x in data if x)
    return set()


def save_baseline(path, findings, base_dir=None):
    """Atomically write current findings fingerprints to `path`."""
    d = os.path.dirname(os.path.abspath(path))
    if d:
        os.makedirs(d, exist_ok=True)
    items = []
    fps = []
    for f in findings:
        fp = getattr(f, "fingerprint", "") or ""
        if not fp:
            continue
        fps.append(fp)
        rel = f.file
        if base_dir:
            try:
                r = os.path.relpath(f.file, base_dir)
                if not r.startswith(".."):
                    rel = r
            except ValueError:
                pass
        items.append({
            "fingerprint": fp,
            "rule_id": f.rule_id,
            "cwe": f.cwe,
            "severity": f.severity,
            "file": rel.replace(os.sep, "/"),
            "line": f.line,
            "sink": f.sink_name,
        })
    payload = {
        "schema": "precisa-baseline/v1",
        "updated_ms": int(time.time() * 1000),
        "total": len(items),
        "fingerprints": sorted(set(fps)),
        "items": items,
    }
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    return payload


def diff_against_baseline(findings, baseline_fps):
    """Partition findings into `new_findings`, `existing_findings`, and `resolved_fingerprints`."""
    cur_fps = set()
    new_findings = []
    existing_findings = []
    for f in findings:
        fp = getattr(f, "fingerprint", "") or ""
        cur_fps.add(fp)
        if fp and fp in baseline_fps:
            existing_findings.append(f)
        else:
            new_findings.append(f)
    resolved = sorted(baseline_fps - cur_fps)
    return {
        "new_findings": new_findings,
        "existing_findings": existing_findings,
        "resolved_fingerprints": resolved,
    }
