#!/usr/bin/env python3
"""Evaluate Precisa on the multi-language labeled benchmark corpus (Python 64 + Java 36 + JS/TS 24 = 124 cases)."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from precisa.analyzer import ProjectAnalyzer  # noqa: E402

MANIFESTS = [
    ("Python", "cases.json"),
    ("Java", "java_cases.json"),
    ("JavaScript/TypeScript", "js_cases.json"),
]


def evaluate():
    bench_dir = os.path.dirname(os.path.abspath(__file__))

    total_tp = total_fp = total_tn = total_fn = 0
    per_lang = {}
    per_rule = {}
    failures = []
    total_cases = 0

    for lang_label, mfile in MANIFESTS:
        mpath = os.path.join(bench_dir, mfile)
        if not os.path.exists(mpath):
            continue
        with open(mpath, "r", encoding="utf-8") as f:
            cases = json.load(f)
        lstats = per_lang[lang_label] = {"cases": len(cases), "tp": 0, "fp": 0, "tn": 0, "fn": 0}
        total_cases += len(cases)

        for c in cases:
            fpath = os.path.join(bench_dir, c["file"])
            expected_vuln = bool(c.get("vulnerable", c.get("expected", False)))
            rule = c["rule"]
            cid = c.get("id", c["file"])
            rstats = per_rule.setdefault(rule, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})

            analyzer = ProjectAnalyzer(audit=False)
            res = analyzer.scan_path(fpath)
            findings = res["findings"]
            matched_rules = {x.rule_id for x in findings}

            if expected_vuln:
                if rule in matched_rules:
                    total_tp += 1
                    lstats["tp"] += 1
                    rstats["tp"] += 1
                else:
                    total_fn += 1
                    lstats["fn"] += 1
                    rstats["fn"] += 1
                    failures.append(("FN", cid, rule, [x.rule_id for x in findings], [s.to_dict() for s in res["suppressed"]]))
            else:
                if not findings:
                    total_tn += 1
                    lstats["tn"] += 1
                    rstats["tn"] += 1
                else:
                    total_fp += 1
                    lstats["fp"] += 1
                    rstats["fp"] += 1
                    failures.append(("FP", cid, rule, [x.to_dict() for x in findings], []))

    precision = total_tp / float(total_tp + total_fp) if (total_tp + total_fp) else 1.0
    recall = total_tp / float(total_tp + total_fn) if (total_tp + total_fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    print("=== Precisa Multi-Language Benchmark Evaluation (%d labeled cases) ===" % total_cases)
    print("TP=%d | FP=%d | TN=%d | FN=%d" % (total_tp, total_fp, total_tn, total_fn))
    print("Precision : %.2f%% (target: 100.00%% / 0 FP)" % (precision * 100))
    print("Recall    : %.2f%% (target: >= 90.00%%)" % (recall * 100))
    print("F1 Score  : %.2f%%" % (f1 * 100))
    print("")
    print("| Language | Cases | TP | FP | TN | FN | Precision | Recall |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for lang_label, s in per_lang.items():
        pr = s["tp"] / float(s["tp"] + s["fp"]) if (s["tp"] + s["fp"]) else 1.0
        rc = s["tp"] / float(s["tp"] + s["fn"]) if (s["tp"] + s["fn"]) else 0.0
        print("| %s | %d | %d | %d | %d | %d | %.0f%% | %.0f%% |" % (
            lang_label, s["cases"], s["tp"], s["fp"], s["tn"], s["fn"], pr * 100, rc * 100
        ))
    print("")
    print("| Rule | TP | FP | TN | FN | Precision | Recall |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for r in sorted(per_rule):
        s = per_rule[r]
        pr = s["tp"] / float(s["tp"] + s["fp"]) if (s["tp"] + s["fp"]) else 1.0
        rc = s["tp"] / float(s["tp"] + s["fn"]) if (s["tp"] + s["fn"]) else 0.0
        print("| `%s` | %d | %d | %d | %d | %.0f%% | %.0f%% |" % (
            r, s["tp"], s["fp"], s["tn"], s["fn"], pr * 100, rc * 100
        ))

    if failures:
        print("\n--- Mismatches (%d) ---" % len(failures))
        for kind, cid, rule, got, sup in failures:
            print("  [%s] %s (expected %s): got=%s suppressed=%s" % (kind, cid, rule, got, sup))

    return {
        "tp": total_tp, "fp": total_fp, "tn": total_tn, "fn": total_fn,
        "precision": precision, "recall": recall, "f1": f1, "failures": failures,
    }


if __name__ == "__main__":
    r = evaluate()
    sys.exit(0 if (r["fp"] == 0 and r["recall"] >= 0.90) else 1)
