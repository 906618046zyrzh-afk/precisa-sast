"""Audit-tier hardcoded secret detector (enabled only with `--audit`).

Uses high-specificity credential format signatures + Shannon entropy + placeholder exclusions
to avoid noisy false positives on test fixtures, UUIDs, or hashes.
"""
import ast
import math
import re

from precisa.proof import Finding, get_source_line
from precisa.taint import Step

KNOWN_SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{24,128}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,99}\b")),
]

SECRET_VAR_RE = re.compile(r"(?:^|_)(secret|api_?key|passwd|password|private_?key|access_?token)(?:$|_)", re.I)
PLACEHOLDER_RE = re.compile(
    r"(example|sample|dummy|placeholder|changeme|your[_-]|xxx+|test|mock|fake|none|null|empty|todo)",
    re.I,
)
HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")


def shannon_entropy(s):
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log(c / n, 2) for c in counts.values())


def _ast_str_value(node):
    if hasattr(ast, "Constant") and isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return node.s
    return None


def scan_ast_secrets(tree, filepath):
    findings = []
    for node in ast.walk(tree):
        # 1) Known unambiguous credential signatures in string literals
        sval = _ast_str_value(node)
        if sval is not None:
            val = sval
            if len(val) < 16 or PLACEHOLDER_RE.search(val):
                continue
            for label, pat in KNOWN_SECRET_PATTERNS:
                if pat.search(val):
                    line = getattr(node, "lineno", 1)
                    col = getattr(node, "col_offset", 0)
                    step = Step(filepath, line, col + 1, "hardcoded %s literal" % label)
                    findings.append(Finding(
                        rule_id="PY-SECRET",
                        file=filepath,
                        line=line,
                        col=col + 1,
                        sink_name=label,
                        sink_code=get_source_line(filepath, line),
                        source_kind="audit",
                        source_origin="literal (%s)" % label,
                        trace=(step,),
                        proof_summary={"audit_tier": "matched known credential format: %s" % label},
                    ))
                    break

        # 2) High-entropy assignment to secret-named variable
        elif isinstance(node, ast.Assign) and _ast_str_value(node.value) is not None:
            val = _ast_str_value(node.value).strip()
            if len(val) < 20 or len(val) > 200 or " " in val or "/" in val[:4]:
                continue
            if PLACEHOLDER_RE.search(val) or HEX_HASH_RE.match(val):
                continue
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if not any(SECRET_VAR_RE.search(n) for n in names):
                continue
            if any(pat.search(val) for _, pat in KNOWN_SECRET_PATTERNS):
                continue  # already caught above
            ent = shannon_entropy(val)
            if ent >= 4.2:
                line = getattr(node, "lineno", 1)
                col = getattr(node, "col_offset", 0)
                step = Step(filepath, line, col + 1, "high-entropy literal (H=%.2f) assigned to %s" % (ent, names[0]))
                findings.append(Finding(
                    rule_id="PY-SECRET",
                    file=filepath,
                    line=line,
                    col=col + 1,
                    sink_name="hardcoded credential variable `%s`" % names[0],
                    sink_code=get_source_line(filepath, line),
                    source_kind="audit",
                    source_origin="high-entropy literal (%.2f bits/char)" % ent,
                    trace=(step,),
                    proof_summary={"audit_tier": "variable name + entropy %.2f >= 4.2" % ent},
                ))
    return findings


_STR_LITERAL_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"|\'([^\'\\]*(?:\\.[^\'\\]*)*)\'')
_ASSIGN_SECRET_RE = re.compile(
    r'\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|\'([^\'\\]*(?:\\.[^\'\\]*)*)\')'
)


def scan_text_secrets(src, filepath, rule_id="JAVA-SECRET"):
    """Language-agnostic audit-tier secret scanner for non-Python source files."""
    findings = []
    seen = set()
    lines = src.splitlines()
    for lineno, line in enumerate(lines, 1):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*"):
            continue
        # 1) Known unambiguous credential signatures
        for m in _STR_LITERAL_RE.finditer(line):
            val = m.group(1) if m.group(1) is not None else m.group(2)
            if not val or len(val) < 16 or PLACEHOLDER_RE.search(val):
                continue
            for label, pat in KNOWN_SECRET_PATTERNS:
                if pat.search(val):
                    col = m.start() + 1
                    key = (lineno, label)
                    if key in seen:
                        break
                    seen.add(key)
                    step = Step(filepath, lineno, col, "hardcoded %s literal" % label)
                    findings.append(Finding(
                        rule_id=rule_id,
                        file=filepath,
                        line=lineno,
                        col=col,
                        sink_name=label,
                        sink_code=line.strip(),
                        source_kind="audit",
                        source_origin="literal (%s)" % label,
                        trace=(step,),
                        proof_summary={"audit_tier": "matched known credential format: %s" % label},
                    ))
                    break

        # 2) High-entropy assignment to secret-named variable
        for m in _ASSIGN_SECRET_RE.finditer(line):
            var_name = m.group(1)
            val = (m.group(2) if m.group(2) is not None else m.group(3) or "").strip()
            if len(val) < 20 or len(val) > 200 or " " in val or "/" in val[:4]:
                continue
            if PLACEHOLDER_RE.search(val) or HEX_HASH_RE.match(val):
                continue
            if not SECRET_VAR_RE.search(var_name):
                continue
            if any(pat.search(val) for _, pat in KNOWN_SECRET_PATTERNS):
                continue
            ent = shannon_entropy(val)
            if ent >= 4.2:
                col = m.start() + 1
                key = (lineno, var_name)
                if key in seen:
                    continue
                seen.add(key)
                step = Step(filepath, lineno, col, "high-entropy literal (H=%.2f) assigned to %s" % (ent, var_name))
                findings.append(Finding(
                    rule_id=rule_id,
                    file=filepath,
                    line=lineno,
                    col=col,
                    sink_name="hardcoded credential variable `%s`" % var_name,
                    sink_code=line.strip(),
                    source_kind="audit",
                    source_origin="high-entropy literal (%.2f bits/char)" % ent,
                    trace=(step,),
                    proof_summary={"audit_tier": "variable name + entropy %.2f >= 4.2" % ent},
                ))
    return findings
