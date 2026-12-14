#!/usr/bin/env python3
"""Evaluate Precisa on the 64-case labeled benchmark corpus (TP/FP/FN/TN, Precision, Recall, F1)."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from precisa.analyzer import ProjectAnalyzer  # noqa: E402


def evaluate():
    bench_dir = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(bench_dir, "cases.json"), "r", encoding="utf-8") as f:
        cases = json.load(f)

    tp = fp = tn = fn = 0
    per_rule = {}
    failures = []

    for c in cases:
        fpath = os.path.join(bench_dir, c["file"])
        expected_vuln = bool(c["vulnerable"])
        rule = c["rule"]
        stats = per_rule.setdefault(rule, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})

        analyzer = ProjectAnalyzer(audit=False)
        res = analyzer.scan_path(fpath)
        findings = res["findings"]
        matched_rules = {x.rule_id for x in findings}

        if expected_vuln:
            if rule in matched_rules:
                tp += 1
                stats["tp"] += 1
            else:
                fn += 1
                stats["fn"] += 1
                failures.append(("FN", c["id"], rule, [x.rule_id for x in findings], [s.to_dict() for s in res["suppressed"]]))
        else:
            if not findings:
                tn += 1
                stats["tn"] += 1
            else:
                fp += 1
                stats["fp"] += 1
                failures.append(("FP", c["id"], rule, [x.to_dict() for x in findings], []))

    precision = tp / float(tp + fp) if (tp + fp) else 1.0
    recall = tp / float(tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    print("=== Precisa Benchmark Evaluation (%d labeled cases) ===" % len(cases))
    print("TP=%d | FP=%d | TN=%d | FN=%d" % (tp, fp, tn, fn))
    print("Precision : %.2f%% (target: 100.00%% / 0 FP)" % (precision * 100))
    print("Recall    : %.2f%% (target: >= 90.00%%)" % (recall * 100))
    print("F1 Score  : %.2f%%" % (f1 * 100))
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

    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": precision, "recall": recall, "f1": f1, "failures": failures}


if __name__ == "__main__":
    r = evaluate()
    sys.exit(0 if (r["fp"] == 0 and r["recall"] >= 0.90) else 1)
