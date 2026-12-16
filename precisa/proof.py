"""Five-stage Zero-FP Proof Pipeline for Precisa.

Every candidate sink reach must pass ALL five proof obligations before being reported:
  Stage 1 (reachability)     : Sink statement is statically reachable (not after return/raise/exit, not in `if False`).
  Stage 2 (witness_path)     : Concrete source->sink witness Flow exists (`remote` or `local`, matching rule threat scope).
  Stage 3 (sink_position)    : Taint reaches the dangerous argument slot with dangerous sink config (e.g. shell=True, unsafe YAML Loader, HTML response, SQL query not bind params).
  Stage 4 (type_constraint)  : Value is not constrained to a safe non-injectable primitive type (int/float/bool/UUID).
  Stage 5 (sanitizer_guard)  : No category sanitizer or dominating path-sensitive barrier guard cleanses the flow.

Candidates failing any stage are converted into `SuppressedFinding` records with the exact
failed stage and explanation (inspectable via `--show-suppressed`).
"""
import linecache
import re

from precisa.rules import LOCAL_RULES, RULES
from precisa.taint import ALL

SQL_KEYWORD_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|WHERE|FROM|UNION|EXEC)\b",
    re.IGNORECASE,
)


class Finding(object):
    def __init__(self, rule_id, file, line, col, sink_name, sink_code, source_kind, source_origin,
                 trace, proof_summary):
        meta = RULES[rule_id]
        self.rule_id = rule_id
        self.name = meta["name"]
        self.title = meta["title"]
        self.cwe = meta["cwe"]
        self.severity = meta["severity"]
        self.confidence = "audit" if meta["severity"] == "audit" else "high"
        self.description = meta["desc"]
        self.help = meta["help"]
        self.file = file
        self.line = line
        self.col = col
        self.sink_name = sink_name
        self.sink_code = sink_code
        self.source_kind = source_kind
        self.source_origin = source_origin
        self.trace = list(trace)
        self.proof = proof_summary
        # Populated by precisa.evidence.enrich_finding_evidence & precisa.fullstack
        self.fingerprint = ""
        self.entrypoint = None
        self.call_stack = []
        self.sink_context = None
        self.full_stack_chain = None
        self.mermaid_graph = ""
        self.verification_contract = None

    def key(self):
        return (self.rule_id, self.file, self.line, self.col, self.sink_name)

    def to_dict(self):
        out = {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "name": self.name,
            "title": self.title,
            "cwe": self.cwe,
            "severity": self.severity,
            "confidence": self.confidence,
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "sink": self.sink_name,
            "code": self.sink_code,
            "source_kind": self.source_kind,
            "source": self.source_origin,
            "message": "%s (%s): untrusted %s input from %s reaches %s" % (
                self.title, self.cwe, self.source_kind, self.source_origin, self.sink_name
            ),
            "help": self.help,
            "trace": [
                {"file": s.file, "line": s.line, "col": s.col, "step": s.msg}
                for s in self.trace
            ],
            "proof": self.proof,
        }
        if self.entrypoint:
            out["entrypoint"] = self.entrypoint
        if self.call_stack:
            out["call_stack"] = self.call_stack
        if self.sink_context:
            out["sink_context"] = self.sink_context
        if self.full_stack_chain:
            out["full_stack_chain"] = self.full_stack_chain
        if self.mermaid_graph:
            out["mermaid_graph"] = self.mermaid_graph
        if self.verification_contract:
            out["verification_contract"] = self.verification_contract
        return out


class SuppressedFinding(object):
    def __init__(self, rule_id, file, line, col, sink_name, sink_code, failed_stage, reason, trace=()):
        meta = RULES[rule_id]
        self.rule_id = rule_id
        self.title = meta["title"]
        self.cwe = meta["cwe"]
        self.file = file
        self.line = line
        self.col = col
        self.sink_name = sink_name
        self.sink_code = sink_code
        self.failed_stage = failed_stage
        self.reason = reason
        self.trace = list(trace)

    def key(self):
        return (self.rule_id, self.file, self.line, self.col, self.failed_stage, self.reason)

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "cwe": self.cwe,
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "sink": self.sink_name,
            "code": self.sink_code,
            "failed_stage": self.failed_stage,
            "reason": self.reason,
            "trace": [
                {"file": s.file, "line": s.line, "col": s.col, "step": s.msg}
                for s in self.trace
            ],
        }


def get_source_line(filepath, lineno):
    if not filepath or "!" in str(filepath) or str(filepath).lower().endswith((".apk", ".aab", ".ipa", ".jar", ".war", ".dex", ".so", ".zip")):
        return ""
    try:
        line = linecache.getline(filepath, lineno)
        return line.strip() if line else ""
    except Exception:
        return ""


def verify_candidate(rule_id, file, line, col, sink_name, target_av, reachable=True,
                     position_error=None, extra_tainted_args=False):
    """Run the 5-stage proof pipeline on a candidate sink evaluation.

    Returns (findings_list, suppressed_list).
    """
    code = get_source_line(file, line)

    # Stage 1: Reachability proof
    if not reachable:
        if (target_av is not None and target_av.tainted) or extra_tainted_args:
            return [], [SuppressedFinding(
                rule_id, file, line, col, sink_name, code,
                failed_stage="1:reachability",
                reason="Sink is in statically unreachable dead code (after terminator or inside constant-false branch).",
            )]
        return [], []

    # Stage 3 check when the sink configuration itself is safe (e.g., shell=False, SafeLoader, parameterized SQL)
    if position_error is not None:
        if (target_av is not None and any(f.kind in ("remote", "local") for f in target_av.flows)) or extra_tainted_args:
            sample_trace = ()
            if target_av and target_av.flows:
                sample_trace = target_av.flows[0].trace
            return [], [SuppressedFinding(
                rule_id, file, line, col, sink_name, code,
                failed_stage="3:sink_position",
                reason=position_error,
                trace=sample_trace,
            )]
        return [], []

    if target_av is None:
        return [], []

    # If target argument is purely a constant literal, never vulnerable
    if target_av.const is not None and not target_av.tainted:
        if extra_tainted_args:
            return [], [SuppressedFinding(
                rule_id, file, line, col, sink_name, code,
                failed_stage="3:sink_position",
                reason="Dangerous sink argument is a constant literal; user data only passed in non-executable parameters.",
            )]
        return [], []

    # Filter to concrete (non-symbolic-param) flows
    concrete = [f for f in target_av.flows if f.kind in ("remote", "local")]
    if not concrete:
        if extra_tainted_args:
            return [], [SuppressedFinding(
                rule_id, file, line, col, sink_name, code,
                failed_stage="3:sink_position",
                reason="Dangerous argument slot is untainted; tainted data stays in safe parameter slot.",
            )]
        return [], []

    findings = []
    suppressed = []
    for flow in concrete:
        # Stage 2: Source witness & threat-model scope proof
        if not flow.trace:
            suppressed.append(SuppressedFinding(
                rule_id, file, line, col, sink_name, code,
                failed_stage="2:witness_path",
                reason="Missing concrete source->sink witness trace.",
            ))
            continue
        if flow.kind == "local" and rule_id not in LOCAL_RULES:
            suppressed.append(SuppressedFinding(
                rule_id, file, line, col, sink_name, code,
                failed_stage="2:source_scope",
                reason="Local CLI/stdin input (%s) is outside remote threat model for %s." % (flow.origin, rule_id),
                trace=flow.trace,
            ))
            continue

        # Stage 4 & 5: Check recorded cleansing reasons on the flow
        if flow.blocked(rule_id):
            reasons = flow.blocking_reasons(rule_id)
            if reasons:
                r0 = reasons[0]
                stage_label = {
                    "type": "4:type_constraint",
                    "position": "3:sink_position",
                    "sanitizer": "5:sanitizer_or_guard",
                    "guard": "5:sanitizer_or_guard",
                }.get(r0.stage, "5:sanitizer_or_guard")
                why = "; ".join(r.text for r in reasons)
            else:
                stage_label = "5:sanitizer_or_guard"
                why = "Flow cleansed before reaching sink"
            suppressed.append(SuppressedFinding(
                rule_id, file, line, col, sink_name, code,
                failed_stage=stage_label,
                reason=why,
                trace=flow.trace,
            ))
            continue

        proof_summary = {
            "1_reachability": "verified reachable statement",
            "2_witness_path": "%d-step trace from %s source (%s)" % (len(flow.trace), flow.kind, flow.origin),
            "3_sink_position": "tainted value occupies executable sink slot of %s" % sink_name,
            "4_type_constraint": "value is unconstrained string/bytes/object (not safe primitive)",
            "5_sanitizer_or_guard": "no sanitizer or dominating barrier guard along witness path",
        }
        findings.append(Finding(
            rule_id=rule_id,
            file=file,
            line=line,
            col=col,
            sink_name=sink_name,
            sink_code=code,
            source_kind=flow.kind,
            source_origin=str(flow.origin),
            trace=flow.trace,
            proof_summary=proof_summary,
        ))
    return findings, suppressed
