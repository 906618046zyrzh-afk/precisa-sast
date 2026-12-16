"""Commercial-grade Full-Chain Evidence Reconstruction (Call Stack, Enclosing Symbols, Context Windows, Entrypoint & Fingerprint)."""
import hashlib
import linecache
import os
import re

_SYMBOL_PATTERNS = [
    # Python def / async def / class
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\))"),
    re.compile(r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)"),
    # Java method / class / interface
    re.compile(
        r"^\s*(?:public|private|protected|static|final|synchronized|abstract|default|\s)+"
        r"(?:<[^>]+>\s+)?[A-Za-z0-9_<>\[\], ?]+\s+([A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\))"
    ),
    re.compile(r"^\s*(?:public|private|protected|abstract|final|\s)*(?:class|interface|record|enum)\s+([A-Za-z_][A-Za-z0-9_]*)"),
    # JS / TS function / route / arrow
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*\s*\([^)]*\))"),
    re.compile(r"^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?\([^)]*\)\s*=>"),
    re.compile(r"^\s*[A-Za-z_$][A-Za-z0-9_$.]*\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]"),
    # MyBatis XML statement tag
    re.compile(r'^\s*<(select|insert|update|delete)\b[^>]*\bid\s*=\s*["\']([^"\']+)["\']', re.I),
]


def compute_fingerprint(finding, base_dir=None):
    """Stable SHA-256 fingerprint for baseline diffing, GitLab MR dedup, and Jira Cloud dedup."""
    rel = finding.file
    if base_dir:
        try:
            r = os.path.relpath(finding.file, base_dir)
            if not r.startswith(".."):
                rel = r
        except ValueError:
            pass
    rel = rel.replace(os.sep, "/")
    code_norm = " ".join((finding.sink_code or "").split())
    raw = "%s|%s|%s|%s|%s" % (
        finding.rule_id, rel, finding.sink_name, finding.source_origin, code_norm
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def _safe_getline(filepath, lineno):
    if not filepath or "!" in str(filepath) or str(filepath).lower().endswith((".apk", ".aab", ".ipa", ".jar", ".war", ".dex", ".so", ".zip")):
        return ""
    try:
        return linecache.getline(filepath, lineno)
    except Exception:
        return ""


def resolve_enclosing_symbol(filepath, lineno, max_lookback=60):
    """Walk backwards from `lineno` to identify the enclosing function/method/XML statement."""
    if not filepath or not lineno:
        return ""
    if "!" in str(filepath) or str(filepath).lower().endswith((".apk", ".aab", ".ipa", ".jar", ".war", ".dex", ".so", ".zip")):
        return os.path.basename(str(filepath))
    enclosing_fn = ""
    enclosing_cls = ""
    start = max(1, int(lineno) - max_lookback)
    for ln in range(int(lineno), start - 1, -1):
        line = _safe_getline(filepath, ln)
        if not line:
            continue
        if not enclosing_fn:
            # Check XML statement tag first
            m_xml = _SYMBOL_PATTERNS[7].search(line)
            if m_xml:
                return "<%s id=%r>" % (m_xml.group(1).lower(), m_xml.group(2))
            # Check JS route
            m_rt = _SYMBOL_PATTERNS[6].search(line)
            if m_rt:
                return "%s %s" % (m_rt.group(1).upper(), m_rt.group(2))
            for pat in (_SYMBOL_PATTERNS[0], _SYMBOL_PATTERNS[2], _SYMBOL_PATTERNS[4], _SYMBOL_PATTERNS[5]):
                m = pat.search(line)
                if m:
                    sig = " ".join(m.group(1).split())
                    if not sig.startswith(("if ", "if(", "for ", "for(", "while ", "while(", "switch", "catch")):
                        enclosing_fn = sig
                        break
        if not enclosing_cls:
            for pat in (_SYMBOL_PATTERNS[1], _SYMBOL_PATTERNS[3]):
                m = pat.search(line)
                if m:
                    enclosing_cls = m.group(1)
                    break
        if enclosing_fn and enclosing_cls:
            break
    if enclosing_cls and enclosing_fn:
        return "%s.%s" % (enclosing_cls, enclosing_fn)
    return enclosing_fn or enclosing_cls or os.path.basename(filepath)


def build_context_window(filepath, lineno, radius=4):
    """Extract numbered source lines around `lineno` with exact target highlight."""
    if not filepath or not lineno:
        return {"start_line": 1, "end_line": 1, "highlight_line": 1, "lines": [], "snippet": ""}
    s = max(1, int(lineno) - radius)
    e = int(lineno) + radius
    rows = []
    formatted = []
    for ln in range(s, e + 1):
        raw = _safe_getline(filepath, ln)
        if not raw:
            if ln > lineno:
                break
            continue
        txt = raw.rstrip("\n")
        is_hit = (ln == lineno)
        rows.append({"line": ln, "code": txt, "highlight": is_hit})
        formatted.append("%s %4d | %s" % (">>" if is_hit else "  ", ln, txt))
    return {
        "start_line": rows[0]["line"] if rows else s,
        "end_line": rows[-1]["line"] if rows else s,
        "highlight_line": int(lineno),
        "lines": rows,
        "snippet": "\n".join(formatted),
    }


def match_entrypoint(finding, attack_surface):
    """Find the HTTP entrypoint (route + auth level) associated with a finding's source or sink."""
    if not attack_surface:
        return None
    # Check trace origin first, then sink file
    cand_locs = []
    if finding.trace:
        cand_locs.append((os.path.abspath(finding.trace[0].file), finding.trace[0].line))
    cand_locs.append((os.path.abspath(finding.file), finding.line))

    best = None
    best_dist = 10**9
    for c_file, c_line in cand_locs:
        for ep in attack_surface:
            if os.path.abspath(ep.get("file", "")) != c_file:
                continue
            ep_line = int(ep.get("line", 0))
            if ep_line <= c_line and (c_line - ep_line) < best_dist and (c_line - ep_line) <= 120:
                best = ep
                best_dist = c_line - ep_line
        if best is not None:
            break
    if best is None:
        return None
    return {
        "http_method": best.get("http_method"),
        "path": best.get("path"),
        "controller": best.get("controller"),
        "handler": best.get("handler"),
        "auth_level": best.get("auth_level"),
        "exposure": best.get("exposure", "unknown_review"),
        "whitelist_match": best.get("whitelist_match"),
        "auth_annotations": best.get("auth_annotations", []),
    }


def enrich_finding_evidence(finding, attack_surface=(), base_dir=None, context_radius=4):
    """Attach commercial-grade full-chain reconstruction metadata to a `Finding`."""
    finding.fingerprint = compute_fingerprint(finding, base_dir=base_dir)
    finding.entrypoint = match_entrypoint(finding, attack_surface)

    frames = []
    steps = list(finding.trace)
    total = len(steps)
    for idx, st in enumerate(steps):
        if idx == 0:
            role = "source"
        elif idx == total - 1 and os.path.abspath(st.file) == os.path.abspath(finding.file) and st.line == finding.line:
            role = "sink"
        else:
            role = "propagation"
        rel_f = st.file
        if base_dir:
            try:
                r = os.path.relpath(st.file, base_dir)
                if not r.startswith(".."):
                    rel_f = r
            except ValueError:
                pass
        frames.append({
            "frame": idx + 1,
            "role": role,
            "file": rel_f.replace(os.sep, "/"),
            "line": st.line,
            "col": st.col,
            "symbol": resolve_enclosing_symbol(st.file, st.line),
            "step": st.msg,
            "context": build_context_window(st.file, st.line, radius=context_radius),
        })

    # Always ensure the exact sink frame is the final frame in the call stack
    if not frames or frames[-1]["role"] != "sink":
        rel_sink = finding.file
        if base_dir:
            try:
                r = os.path.relpath(finding.file, base_dir)
                if not r.startswith(".."):
                    rel_sink = r
            except ValueError:
                pass
        frames.append({
            "frame": len(frames) + 1,
            "role": "sink",
            "file": rel_sink.replace(os.sep, "/"),
            "line": finding.line,
            "col": finding.col,
            "symbol": resolve_enclosing_symbol(finding.file, finding.line),
            "step": "sink `%s`" % finding.sink_name,
            "context": build_context_window(finding.file, finding.line, radius=context_radius),
        })

    finding.call_stack = frames
    finding.sink_context = frames[-1]["context"]
    return finding
