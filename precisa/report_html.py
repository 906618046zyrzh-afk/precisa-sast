"""Commercial-grade Self-Contained Interactive HTML Security Audit Report (`--format html`).

Zero external CDN/JS/CSS dependencies — opens cleanly offline in air-gapped enterprise environments
and supports Ctrl+P print-to-PDF.
"""
import html
import json
import os
import time

from precisa import __version__


def _rel(path, base_dir=None):
    if base_dir and path:
        try:
            r = os.path.relpath(path, base_dir)
            if not r.startswith(".."):
                return r.replace(os.sep, "/")
        except ValueError:
            pass
    return str(path or "").replace(os.sep, "/")


def _build_global_graph(f_dicts, chains, surface, base_dir=None):
    """Build a deduplicated global code-association & attack-chain graph for 2D/3D interactive rendering."""
    nodes = {}
    edges = []
    edge_keys = set()

    layer_order = {
        "frontend": 0, "gateway": 1, "entrypoint": 2, "entry": 2,
        "controller": 3, "bypass": 3, "service": 4, "escalate": 4,
        "pivot": 4, "mapper": 5, "sink": 6, "impact": 6,
    }

    def add_node(nid, label, layer, file_path="", line=0, detail="", vuln=False, pre_auth=False, severity="", finding_idx=-1):
        rel_f = _rel(file_path, base_dir) if file_path else ""
        if nid not in nodes:
            nodes[nid] = {
                "id": nid,
                "label": str(label or nid)[:36],
                "layer": layer,
                "col": layer_order.get(layer, 4),
                "file": rel_f,
                "line": int(line or 0),
                "detail": str(detail or "")[:160],
                "vuln": bool(vuln),
                "pre_auth": bool(pre_auth),
                "severity": severity or "",
                "finding_idx": finding_idx,
            }
        else:
            nd = nodes[nid]
            if vuln:
                nd["vuln"] = True
            if pre_auth:
                nd["pre_auth"] = True
            if severity and not nd["severity"]:
                nd["severity"] = severity
            if finding_idx >= 0 and nd["finding_idx"] < 0:
                nd["finding_idx"] = finding_idx
        return nid

    def add_edge(src, dst, kind="call", label="", vuln=False):
        if not src or not dst or src == dst:
            return
        k = (src, dst, kind)
        if k in edge_keys:
            return
        edge_keys.add(k)
        edges.append({"source": src, "target": dst, "kind": kind, "label": str(label or "")[:40], "vuln": bool(vuln)})

    # 1) All findings -> full_stack_chain or call_stack -> connected code lineage
    for idx, f in enumerate(f_dicts[:200]):
        ep = f.get("entrypoint") or {}
        is_pa = ep.get("exposure") == "pre_auth"
        sev = f.get("severity") or "medium"
        chain_nodes = (f.get("full_stack_chain") or {}).get("nodes") or []
        prev_id = None
        if chain_nodes:
            for cn in chain_nodes:
                layer = cn.get("layer") or "service"
                lbl = cn.get("label") or cn.get("detail") or layer
                fp = cn.get("file") or f.get("file") or ""
                ln = cn.get("line") or f.get("line") or 0
                nid = "%s::%s::%s" % (layer, lbl, _rel(fp, base_dir))
                add_node(
                    nid, lbl, layer, fp, ln,
                    detail=cn.get("detail") or f.get("title") or "",
                    vuln=True, pre_auth=(is_pa and layer in ("entrypoint", "controller", "sink")),
                    severity=sev if layer == "sink" else "",
                    finding_idx=idx,
                )
                if prev_id:
                    add_edge(prev_id, nid, kind="taint", label=f.get("rule_id") or "", vuln=True)
                prev_id = nid
        else:
            # Fallback: Entrypoint -> CallStack -> Sink
            if ep.get("path"):
                ep_lbl = "%s %s" % (ep.get("http_method") or "HTTP", ep.get("path"))
                prev_id = add_node(
                    "entrypoint::%s" % ep_lbl, ep_lbl, "entrypoint",
                    ep.get("file") or f.get("file"), ep.get("line") or 0,
                    detail="%s.%s (%s)" % (ep.get("controller") or "", ep.get("handler") or "", ep.get("auth_level") or ""),
                    vuln=True, pre_auth=is_pa, finding_idx=idx,
                )
            for fr in (f.get("call_stack") or []):
                role = fr.get("role") or "service"
                layer = "sink" if role == "sink" else ("controller" if role == "source" else "service")
                lbl = fr.get("symbol") or os.path.basename(fr.get("file") or "") or role
                nid = "%s::%s::%s" % (layer, lbl, _rel(fr.get("file") or "", base_dir))
                add_node(nid, lbl, layer, fr.get("file") or "", fr.get("line") or 0,
                         detail=fr.get("step") or "", vuln=True, severity=sev if layer == "sink" else "", finding_idx=idx)
                if prev_id:
                    add_edge(prev_id, nid, kind="taint", label=f.get("rule_id") or "", vuln=True)
                prev_id = nid
            sink_id = add_node(
                "sink::%s::%s:%s" % (f.get("rule_id"), _rel(f.get("file"), base_dir), f.get("line")),
                "%s (%s)" % (f.get("rule_id"), f.get("sink") or ""),
                "sink", f.get("file") or "", f.get("line") or 0,
                detail=f.get("title") or "", vuln=True, pre_auth=is_pa, severity=sev, finding_idx=idx,
            )
            if prev_id:
                add_edge(prev_id, sink_id, kind="taint", label=f.get("rule_id") or "", vuln=True)

    # 2) Causal Attack Chains (connect cross-endpoint exploitation paths)
    for ch in (chains or [])[:40]:
        prev_id = None
        ce = ch.get("causal_edge") or {}
        edge_lbl = ce.get("resource") or ch.get("category") or "chain"
        for st in ch.get("steps") or []:
            stage = st.get("stage") or "impact"
            lbl = st.get("label") or stage
            nid = "chain::%s::%s" % (stage, lbl)
            add_node(nid, lbl, stage, st.get("file") or "", st.get("line") or 0,
                     detail=ch.get("impact_summary") or ch.get("title") or "",
                     vuln=True, pre_auth=(stage == "entry"), severity=ch.get("severity") or "high")
            if prev_id:
                add_edge(prev_id, nid, kind="causal", label=edge_lbl, vuln=True)
            prev_id = nid

    # 3) Attack Surface (API -> Controller architecture context, capped for crisp rendering)
    for ep in (surface or [])[:80]:
        ep_lbl = "%s %s" % (ep.get("http_method") or "HTTP", ep.get("path") or "/")
        ctrl_lbl = ep.get("controller") or "Controller"
        is_pa = ep.get("exposure") == "pre_auth"
        ep_id = add_node(
            "entrypoint::%s" % ep_lbl, ep_lbl, "entrypoint",
            ep.get("file") or "", ep.get("line") or 0,
            detail="auth=%s | exposure=%s" % (ep.get("auth_level") or "", ep.get("exposure") or ""),
            vuln=False, pre_auth=is_pa,
        )
        ctrl_id = add_node(
            "controller::%s" % ctrl_lbl, ctrl_lbl, "controller",
            ep.get("file") or "", ep.get("line") or 0,
            detail="Controller %s.%s" % (ctrl_lbl, ep.get("handler") or ""),
            vuln=False,
        )
        add_edge(ep_id, ctrl_id, kind="route", label=ep.get("http_method") or "", vuln=False)

    return {"nodes": list(nodes.values()), "edges": edges}


def to_html_report(scan_result, active_findings=None, base_dir=None, target_label=None):
    """Build a standalone, offline-ready, commercial-grade interactive HTML SAST report."""
    findings = list(scan_result.get("findings", [])) if active_findings is None else list(active_findings)
    f_dicts = []
    for f in findings:
        d = f.to_dict() if hasattr(f, "to_dict") else dict(f)
        d["rel_file"] = _rel(d.get("file"), base_dir)
        for fr in d.get("call_stack") or []:
            fr["rel_file"] = _rel(fr.get("file"), base_dir)
        f_dicts.append(d)

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "audit": 4}
    f_dicts.sort(key=lambda fd: (
        0 if (fd.get("entrypoint") or {}).get("exposure") == "pre_auth" else 1,
        sev_order.get((fd.get("severity") or "medium").lower(), 3),
        fd.get("rule_id") or "",
        fd.get("rel_file") or "",
        fd.get("line") or 0,
    ))

    chains = list(scan_result.get("attack_chains") or [])
    needs_review = []
    for it in scan_result.get("needs_review") or []:
        cp = dict(it)
        cp["rel_file"] = _rel(cp.get("file"), base_dir)
        needs_review.append(cp)

    surface = list(scan_result.get("attack_surface") or [])
    suppressed = []
    for s in scan_result.get("suppressed") or []:
        sd = s.to_dict() if hasattr(s, "to_dict") else dict(s)
        sd["rel_file"] = _rel(sd.get("file"), base_dir)
        suppressed.append(sd)

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "audit": 0}
    rule_counts = {}
    pre_auth = 0
    for fd in f_dicts:
        sv = fd.get("severity", "medium").lower()
        sev_counts[sv] = sev_counts.get(sv, 0) + 1
        rule_counts[fd["rule_id"]] = rule_counts.get(fd["rule_id"], 0) + 1
        if (fd.get("entrypoint") or {}).get("exposure") == "pre_auth":
            pre_auth += 1

    payload = {
        "version": __version__,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "target": target_label or base_dir or ".",
        "files_scanned": scan_result.get("files_scanned", 0),
        "files_by_language": scan_result.get("files_by_language", {}),
        "sev_counts": sev_counts,
        "rule_counts": sorted(rule_counts.items(), key=lambda x: (-x[1], x[0])),
        "pre_auth_count": pre_auth,
        "findings": f_dicts,
        "attack_chains": chains,
        "needs_review": needs_review,
        "attack_surface": surface[:500],
        "suppressed": suppressed[:300],
        "global_graph": _build_global_graph(f_dicts, chains, surface, base_dir=base_dir),
    }
    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    title_esc = html.escape("Precisa SAST 安全审计报告 — %s" % payload["target"])

    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>""" + title_esc + """</title>
<style>
  :root {
    --bg: #0B1120; --panel: #111827; --card: #162032; --border: #1F2D45;
    --text: #E2E8F0; --muted: #94A3B8; --cyan: #38BDF8; --indigo: #818CF8;
    --emerald: #34D399; --amber: #FBBF24; --rose: #FB7185; --red: #EF4444;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif; line-height: 1.55; }
  header { background: linear-gradient(135deg, #0F172A, #172554); border-bottom: 1px solid var(--border); padding: 20px 28px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
  .brand h1 { font-size: 20px; font-weight: 700; letter-spacing: .3px; }
  .brand h1 span { color: var(--cyan); font-weight: 500; font-size: 14px; margin-left: 8px; }
  .brand p { color: var(--muted); font-size: 12px; margin-top: 4px; }
  .meta-pill { background: rgba(56,189,248,0.12); border: 1px solid rgba(56,189,248,0.3); color: var(--cyan); padding: 6px 12px; border-radius: 999px; font-size: 12px; }
  main { max-width: 1360px; margin: 0 auto; padding: 22px 24px 60px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
  .kpi .lbl { color: var(--muted); font-size: 12px; }
  .kpi .val { font-size: 28px; font-weight: 700; margin-top: 4px; }
  .kpi.crit .val { color: var(--red); } .kpi.high .val { color: var(--rose); }
  .kpi.med .val { color: var(--amber); } .kpi.ok .val { color: var(--emerald); }
  .kpi.info .val { color: var(--cyan); }
  .chart-box { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; margin-bottom: 18px; }
  .chart-title { font-size: 13px; font-weight: 600; color: var(--muted); margin-bottom: 10px; }
  .bar-row { display: flex; align-items: center; gap: 10px; margin: 4px 0; padding: 4px 6px; border-radius: 6px; font-size: 12px; cursor: pointer; transition: background .15s; }
  .bar-row:hover { background: rgba(56,189,248,0.08); }
  .bar-row.active { background: rgba(56,189,248,0.18); outline: 1px solid var(--cyan); }
  .bar-name { width: 155px; font-family: ui-monospace, monospace; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .bar-track { flex: 1; height: 10px; background: #090E1A; border-radius: 6px; overflow: hidden; }
  .bar-fill { height: 100%; background: linear-gradient(90deg, var(--indigo), var(--cyan)); border-radius: 6px; }
  .bar-cnt { width: 40px; text-align: right; color: var(--cyan); font-weight: 600; }
  .grp-box { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 12px; overflow: hidden; }
  .grp-hdr { display: flex; justify-content: space-between; align-items: center; padding: 12px 16px; cursor: pointer; background: #0F172A; user-select: none; }
  .grp-hdr:hover { background: #142038; }
  .grp-body { padding: 8px 12px 12px; border-top: 1px solid var(--border); }
  .row-item { border: 1px solid var(--border); border-left: 3px solid var(--cyan); border-radius: 8px; margin: 6px 0; background: var(--card); }
  .row-item.sev-critical { border-left-color: var(--red); }
  .row-item.sev-high { border-left-color: var(--rose); }
  .row-item.sev-medium { border-left-color: var(--amber); }
  .row-item > summary { list-style: none; padding: 9px 12px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; color: var(--text); font-size: 13px; }
  .row-item > summary::-webkit-details-marker { display: none; }
  .row-item > summary:hover { background: rgba(56,189,248,0.06); }
  .row-detail { padding: 10px 14px 14px; border-top: 1px solid var(--border); }
  .view-bar { display: flex; gap: 6px; align-items: center; }
  .graph-shell { display: grid; grid-template-columns: 1fr 310px; gap: 14px; }
  @media (max-width: 960px) { .graph-shell { grid-template-columns: 1fr; } }
  .graph-stage { position: relative; background: radial-gradient(circle at 50% 45%, #111D35 0%, #070C17 100%); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; height: 580px; }
  .graph-toolbar { position: absolute; top: 10px; left: 10px; right: 10px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 6px; z-index: 4; pointer-events: none; }
  .graph-toolbar > div { display: flex; gap: 6px; flex-wrap: wrap; pointer-events: auto; }
  .gbtn { background: rgba(15,23,42,0.88); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 5px 10px; font-size: 12px; cursor: pointer; backdrop-filter: blur(4px); }
  .gbtn:hover, .gbtn.active { border-color: var(--cyan); color: var(--cyan); background: rgba(56,189,248,0.16); }
  .graph-legend { position: absolute; bottom: 10px; left: 12px; display: flex; gap: 10px; flex-wrap: wrap; font-size: 11px; color: var(--muted); background: rgba(7,12,23,0.78); padding: 5px 10px; border-radius: 8px; border: 1px solid var(--border); z-index: 4; }
  .leg-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 4px; vertical-align: middle; }
  .graph-side { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px; height: 580px; overflow-y: auto; font-size: 12px; }
  .graph-side h3 { font-size: 14px; margin-bottom: 8px; color: var(--cyan); }
  .kv { margin: 6px 0; color: var(--muted); } .kv strong { color: var(--text); }
  .nav { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
  .tabs { display: flex; gap: 8px; flex-wrap: wrap; }
  .tab { background: var(--panel); color: var(--muted); border: 1px solid var(--border); padding: 7px 14px; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 500; }
  .tab.active { background: rgba(56,189,248,0.16); color: var(--cyan); border-color: var(--cyan); }
  .filters { display: flex; gap: 8px; flex-wrap: wrap; }
  .filters input, .filters select { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px; font-size: 13px; }
  .card { background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--cyan); border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; }
  .card.sev-critical { border-left-color: var(--red); }
  .card.sev-high { border-left-color: var(--rose); }
  .card.sev-medium { border-left-color: var(--amber); }
  .card.sev-low, .card.sev-audit { border-left-color: var(--indigo); }
  .card-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; flex-wrap: wrap; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 600; margin-right: 4px; }
  .b-crit { background: rgba(239,68,68,0.2); color: #FCA5A5; border: 1px solid rgba(239,68,68,0.45); }
  .b-high { background: rgba(251,113,133,0.18); color: #FDA4AF; border: 1px solid rgba(251,113,133,0.4); }
  .b-med { background: rgba(251,191,36,0.16); color: #FDE68A; border: 1px solid rgba(251,191,36,0.4); }
  .b-safe { background: rgba(52,211,153,0.16); color: #6EE7B7; border: 1px solid rgba(52,211,153,0.4); }
  .b-cwe { background: rgba(129,140,248,0.16); color: #C7D2FE; border: 1px solid rgba(129,140,248,0.35); }
  .sub { font-size: 12px; color: var(--muted); margin-top: 6px; }
  pre.code { background: #070B14; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #CBD5E1; margin: 10px 0; white-space: pre; }
  .svg-wrap { overflow-x: auto; background: #080D1A; border: 1px solid var(--border); border-radius: 8px; padding: 6px; margin: 10px 0; }
  .proof-row { display: flex; flex-wrap: wrap; gap: 6px; margin: 8px 0; }
  .proof-chip { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: rgba(52,211,153,0.12); color: #A7F3D0; border: 1px solid rgba(52,211,153,0.28); }
  details { margin: 6px 0; }
  summary { cursor: pointer; font-size: 12px; color: var(--cyan); }
  .fix { margin-top: 8px; padding: 8px 12px; background: rgba(56,189,248,0.08); border-radius: 8px; font-size: 12px; color: #BAE6FD; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; background: var(--panel); border-radius: 10px; overflow: hidden; }
  th, td { padding: 9px 12px; text-align: left; border-bottom: 1px solid var(--border); }
  th { background: #0F172A; color: var(--muted); font-weight: 600; }
  .empty { text-align: center; padding: 40px; color: var(--muted); background: var(--panel); border: 1px solid var(--border); border-radius: 12px; }
  .btn { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 5px 10px; font-size: 12px; cursor: pointer; }
  .btn:hover { border-color: var(--cyan); color: var(--cyan); }
  @media print {
    body { background: #fff; color: #111; }
    .nav, .filters, .btn { display: none !important; }
    .card, .kpi, .chart-box { border: 1px solid #ccc; background: #fff; color: #111; break-inside: avoid; }
    pre.code { background: #f5f5f5; color: #111; border: 1px solid #ddd; }
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>Precisa 精盾 SAST <span>企业级安全审计报告</span></h1>
    <p id="hdrMeta"></p>
  </div>
  <div style="display:flex;gap:8px;align-items:center">
    <span class="meta-pill" id="verPill"></span>
    <button class="btn" onclick="window.print()">打印 / 导出 PDF</button>
  </div>
</header>
<main>
  <section class="kpis" id="kpiGrid"></section>
  <section class="chart-box" id="chartBox" style="display:none">
    <div class="chart-title" style="display:flex;justify-content:space-between;align-items:center">
      <span>漏洞规则分布统计（点击规则条可快速筛选）</span>
      <button class="btn" id="clearRuleBtn" style="display:none" onclick="toggleRuleFilter('')">清除规则筛选</button>
    </div>
    <div id="barChart"></div>
  </section>
  <div class="nav">
    <div class="tabs">
      <button class="tab active" onclick="setTab('findings', this)">已证成漏洞 (<span id="cFnd">0</span>)</button>
      <button class="tab" onclick="setTab('graph', this)">🌐 全局关联图谱 (<span id="cGrp">0</span>)</button>
      <button class="tab" onclick="setTab('chains', this)">复合攻击链 (<span id="cChn">0</span>)</button>
      <button class="tab" onclick="setTab('review', this)">待复审池 (<span id="cRev">0</span>)</button>
      <button class="tab" onclick="setTab('surface', this)">HTTP 攻击面 (<span id="cSrf">0</span>)</button>
      <button class="tab" onclick="setTab('suppressed', this)">零误报拦截 (<span id="cSup">0</span>)</button>
    </div>
    <div class="filters" id="filterBar">
      <input id="qSearch" type="text" placeholder="搜索文件 / 规则 / 路径 / 代码..." oninput="render()">
      <select id="qSev" onchange="render()">
        <option value="">全部级别</option>
        <option value="critical">CRITICAL</option>
        <option value="high">HIGH</option>
        <option value="medium">MEDIUM</option>
        <option value="low">LOW</option>
        <option value="audit">AUDIT</option>
      </select>
      <select id="qExp" onchange="render()">
        <option value="">全部暴露面</option>
        <option value="pre_auth">仅前台 Pre-Auth</option>
        <option value="post_auth">仅后台 Post-Auth</option>
      </select>
      <div class="view-bar">
        <button class="btn" id="btnViewMode" onclick="toggleViewMode()">切换视图</button>
      </div>
    </div>
  </div>
  <div id="content"></div>
</main>
<script>
const REPORT = """ + data_json + """;
let curTab = "findings";
let activeRule = "";
let viewMode = (REPORT.findings && REPORT.findings.length > 10) ? "grouped" : "cards";

function toggleRuleFilter(r){
  activeRule = (activeRule === r) ? "" : r;
  document.getElementById("clearRuleBtn").style.display = activeRule ? "inline-block" : "none";
  document.querySelectorAll(".bar-row").forEach(el=>{
    el.classList.toggle("active", el.getAttribute("data-rule") === activeRule);
  });
  if(curTab !== "findings"){
    const firstTab = document.querySelector(".tab");
    if(firstTab) setTab("findings", firstTab);
    return;
  }
  render();
}

function toggleViewMode(){
  viewMode = (viewMode === "grouped") ? "cards" : "grouped";
  updateViewBtn();
  render();
}

function updateViewBtn(){
  const b = document.getElementById("btnViewMode");
  if(b) b.textContent = (viewMode === "grouped") ? "当前：按规则分组（切详细卡片）" : "当前：详细卡片（切分组汇总）";
}

function renderFindingDetail(f){
  const svg = (f.full_stack_chain&&f.full_stack_chain.nodes)?renderSvg(f.full_stack_chain.nodes):"";
  const snip = (f.sink_context&&f.sink_context.snippet) || f.code || "";
  const proofs = Object.keys(f.proof||{}).map(k=>`<span class="proof-chip">✓ ${esc(k)}</span>`).join("");
  const stack = (f.call_stack||[]).map(fr=>`<details ${fr.role==="sink"?"open":""}><summary>#${fr.frame} [${esc(fr.role)}] ${esc(fr.rel_file||fr.file)}:${fr.line} (${esc(fr.symbol)}) — ${esc(fr.step)}</summary>${fr.context&&fr.context.snippet?`<pre class="code">${esc(fr.context.snippet)}</pre>`:""}</details>`).join("");
  const vc = f.verification_contract && f.verification_contract.safe_request_skeleton
    ? `<details><summary>安全验证契约（非武器化请求骨架）</summary><pre class="code">${esc(f.verification_contract.safe_request_skeleton)}</pre></details>` : "";
  return `<div class="sub">汇点：<code>${esc(f.sink)}</code> · 污点源：<code>[${esc(f.source_kind)}] ${esc(f.source)}</code>${f.entrypoint?` · 入口：<code>${esc(f.entrypoint.http_method)} ${esc(f.entrypoint.path)}</code>`:""}</div>
    ${svg}${snip?`<pre class="code">${esc(snip)}</pre>`:""}<div class="proof-row">${proofs}</div>${stack}${vc}
    <div class="fix"><strong>修复建议：</strong>${esc(f.help)}</div>`;
}

function esc(s){return String(s||"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}

const COLORS = {
  frontend:{bg:"#172554",st:"#38BDF8",t:"前端 UI"}, gateway:{bg:"#3B0764",st:"#C084FC",t:"网关路由"},
  entrypoint:{bg:"#1E1B4B",st:"#818CF8",t:"入口端点"}, controller:{bg:"#0F172A",st:"#60A5FA",t:"控制层"},
  service:{bg:"#064E3B",st:"#34D399",t:"服务层"}, mapper:{bg:"#451A03",st:"#FBBF24",t:"映射层"},
  sink:{bg:"#4C0519",st:"#FB7185",t:"危险汇点"}, entry:{bg:"#1E1B4B",st:"#818CF8",t:"入口突破"},
  bypass:{bg:"#3B0764",st:"#C084FC",t:"权限绕过"}, escalate:{bg:"#451A03",st:"#FBBF24",t:"链式提权"},
  pivot:{bg:"#172554",st:"#38BDF8",t:"内网横向"}, impact:{bg:"#4C0519",st:"#FB7185",t:"最终危害"}
};

function renderSvg(nodes){
  if(!nodes||!nodes.length) return "";
  const w=164,h=54,gap=24,pad=8;
  const W=pad*2+nodes.length*w+(nodes.length-1)*gap, H=h+pad*2+4;
  const defs=`<defs><marker id="arw" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#64748B"/></marker></defs>`;
  const body=nodes.map((n,i)=>{
    const x=pad+i*(w+gap), y=pad, c=COLORS[n.layer||n.stage]||COLORS.service;
    const lbl=esc((n.label||"").slice(0,22)), det=esc((n.file||"").split("/").pop()+":"+(n.line||""));
    const ar=i<nodes.length-1?`<line x1="${x+w}" y1="${y+h/2}" x2="${x+w+gap-2}" y2="${y+h/2}" stroke="#64748B" stroke-width="1.6" marker-end="url(#arw)"/>`:"";
    return `<g><title>${esc(n.label)} — ${esc(n.detail)}</title>
      <rect x="${x}" y="${y}" rx="8" ry="8" width="${w}" height="${h}" fill="${c.bg}" stroke="${c.st}" stroke-width="1.4"/>
      <text x="${x+8}" y="${y+15}" fill="${c.st}" font-size="10" font-weight="700">${esc(c.t)}</text>
      <text x="${x+8}" y="${y+31}" fill="#E2E8F0" font-size="11" font-family="ui-monospace,monospace">${lbl}</text>
      <text x="${x+8}" y="${y+45}" fill="#94A3B8" font-size="10">${det}</text>
    </g>${ar}`;
  }).join("");
  return `<div class="svg-wrap"><svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">${defs}${body}</svg></div>`;
}

function setTab(t, el){
  curTab = t;
  document.querySelectorAll(".tab").forEach(x=>x.classList.remove("active"));
  el.classList.add("active");
  document.getElementById("filterBar").style.display = (t==="findings"||t==="surface") ? "flex" : "none";
  render();
}

let gState = { mode: "3d", vulnOnly: false, yaw: 0.45, pitch: 0.25, zoom: 1.0, panX: 0, panY: 0, selId: null, raf: null };

function renderGlobalGraph(box){
  const raw = REPORT.global_graph || {nodes:[], edges:[]};
  if(!raw.nodes.length){ box.innerHTML='<div class="empty">当前扫描未提取到代码调用或 API 拓扑节点。</div>'; return; }
  box.innerHTML = `<div class="graph-shell">
    <div class="graph-stage" id="gStage">
      <div class="graph-toolbar">
        <div>
          <button class="gbtn ${gState.mode==='3d'?'active':''}" onclick="setGMode('3d')">🌌 3D 立体视图</button>
          <button class="gbtn ${gState.mode==='layered'?'active':''}" onclick="setGMode('layered')">🏛️ 2D 分层架构</button>
          <button class="gbtn ${gState.mode==='force'?'active':''}" onclick="setGMode('force')">🕸️ 2D 力导向星云</button>
        </div>
        <div>
          <button class="gbtn ${gState.vulnOnly?'active':''}" onclick="toggleGVuln()">${gState.vulnOnly?'✓ 仅漏洞链路':'全部代码拓扑'}</button>
          <button class="gbtn" onclick="resetGView()">重置视角</button>
        </div>
      </div>
      <canvas id="gCanvas" style="width:100%;height:100%;display:block;cursor:grab"></canvas>
      <div class="graph-legend">
        <span><i class="leg-dot" style="background:#38BDF8"></i>前端/横向</span>
        <span><i class="leg-dot" style="background:#818CF8"></i>API 入口</span>
        <span><i class="leg-dot" style="background:#60A5FA"></i>控制层</span>
        <span><i class="leg-dot" style="background:#34D399"></i>服务层</span>
        <span><i class="leg-dot" style="background:#FBBF24"></i>映射层</span>
        <span><i class="leg-dot" style="background:#FB7185"></i>漏洞汇点</span>
        <span style="color:#64748B">| 拖拽旋转/平移 · 滚轮缩放 · 点击节点高亮链路</span>
      </div>
    </div>
    <div class="graph-side" id="gSide">
      <h3>节点关联详情</h3>
      <p class="sub">点击左侧图谱中的任意节点，查看其完整上游/下游调用关系与漏洞定位。</p>
      <div class="kv">节点总数：<strong>${raw.nodes.length}</strong> · 关联边数：<strong>${raw.edges.length}</strong></div>
      <div class="kv">交互提示：3D 模式下按住左键拖动即可 360° 立体旋转；2D 力导向模式下可直接拖拽单个节点。</div>
    </div>
  </div>`;
  initGraphCanvas();
}

function setGMode(m){ gState.mode = m; gState.panX = 0; gState.panY = 0; gState.zoom = 1.0; render(); }
function toggleGVuln(){ gState.vulnOnly = !gState.vulnOnly; render(); }
function resetGView(){ gState.yaw = 0.45; gState.pitch = 0.25; gState.zoom = 1.0; gState.panX = 0; gState.panY = 0; gState.selId = null; render(); }
function jumpToFinding(idx){
  if(idx < 0 || !REPORT.findings[idx]) return;
  const f = REPORT.findings[idx];
  document.getElementById("qSearch").value = f.rel_file || f.sink || "";
  const firstTab = document.querySelector(".tab");
  if(firstTab) setTab("findings", firstTab);
}

function initGraphCanvas(){
  if(gState.raf) cancelAnimationFrame(gState.raf);
  const cvs = document.getElementById("gCanvas");
  if(!cvs) return;
  const dpr = window.devicePixelRatio || 1;
  const W = cvs.clientWidth || 860, H = cvs.clientHeight || 580;
  cvs.width = W * dpr; cvs.height = H * dpr;
  const ctx = cvs.getContext("2d");
  ctx.scale(dpr, dpr);

  const raw = REPORT.global_graph || {nodes:[], edges:[]};
  const nodes = raw.nodes.filter(n => !gState.vulnOnly || n.vuln).map((n, i) => Object.assign({}, n, { idx: i, x: 0, y: 0, z: 0, vx: 0, vy: 0, sx: 0, sy: 0, sr: 10 }));
  const byId = new Map(nodes.map(n => [n.id, n]));
  const edges = raw.edges.filter(e => byId.has(e.source) && byId.has(e.target));

  // Compute initial positions by architectural column
  const cols = new Map();
  for(const n of nodes){
    if(!cols.has(n.col)) cols.set(n.col, []);
    cols.get(n.col).push(n);
  }
  const colKeys = Array.from(cols.keys()).sort((a,b)=>a-b);
  const colCount = Math.max(1, colKeys.length);
  colKeys.forEach((ck, ci) => {
    const arr = cols.get(ck);
    const nx = (ci / Math.max(1, colCount - 1) - 0.5) * 620;
    arr.forEach((n, ri) => {
      const spread = Math.min(460, Math.max(140, arr.length * 46));
      const ny = arr.length === 1 ? 0 : (ri / (arr.length - 1) - 0.5) * spread;
      const angle = (ri / Math.max(1, arr.length)) * Math.PI * 2 + ci * 0.7;
      n.x = gState.mode === "force" ? (Math.cos(angle) * 180 + nx * 0.4) : nx;
      n.y = gState.mode === "force" ? (Math.sin(angle) * 160 + ny * 0.3) : ny;
      n.z = Math.sin(angle) * 140 + (n.vuln ? 45 : -35);
    });
  });

  function updateInspector(nd){
    const side = document.getElementById("gSide");
    if(!side) return;
    if(!nd){
      side.innerHTML = `<h3>节点关联详情</h3><p class="sub">点击左侧图谱节点查看详情。</p><div class="kv">当前显示：<strong>${nodes.length}</strong> 节点 · <strong>${edges.length}</strong> 关联边</div>`;
      return;
    }
    const c = COLORS[nd.layer] || COLORS.service;
    const outs = edges.filter(e => e.source === nd.id).map(e => byId.get(e.target)).filter(Boolean);
    const ins = edges.filter(e => e.target === nd.id).map(e => byId.get(e.source)).filter(Boolean);
    const jump = nd.finding_idx >= 0 ? `<div style="margin-top:10px"><button class="btn" style="border-color:var(--cyan);color:var(--cyan)" onclick="jumpToFinding(${nd.finding_idx})">🔍 跳转查看该漏洞详情</button></div>` : "";
    side.innerHTML = `<h3>${esc(nd.label)}</h3>
      <div><span class="badge b-cwe" style="border-color:${c.st};color:${c.st}">${esc(c.t)}</span>${nd.pre_auth?'<span class="badge b-crit">前台 PRE-AUTH</span>':''}${nd.vuln?'<span class="badge b-high">漏洞链路</span>':''}</div>
      <div class="kv" style="margin-top:8px">位置：<strong>${esc(nd.file||"n/a")}${nd.line?":"+nd.line:""}</strong></div>
      <div class="kv">说明：${esc(nd.detail||"无")}</div>
      ${jump}
      <div class="kv" style="margin-top:12px"><strong>上游调用 (${ins.length})：</strong>${ins.length?ins.map(x=>`<div class="sub">← ${esc(x.label)}</div>`).join(""):'<span class="sub">无</span>'}</div>
      <div class="kv" style="margin-top:8px"><strong>下游流向 (${outs.length})：</strong>${outs.length?outs.map(x=>`<div class="sub">→ ${esc(x.label)}</div>`).join(""):'<span class="sub">无</span>'}</div>`;
  }

  function stepForce(){
    if(gState.mode !== "force") return;
    for(let i=0;i<nodes.length;i++){
      const a = nodes[i];
      a.vx += -a.x * 0.002; a.vy += -a.y * 0.002;
      for(let j=i+1;j<nodes.length;j++){
        const b = nodes[j];
        let dx = a.x - b.x, dy = a.y - b.y;
        let d2 = dx*dx + dy*dy + 40;
        let f = 2200 / d2;
        a.vx += dx * f / Math.sqrt(d2); a.vy += dy * f / Math.sqrt(d2);
        b.vx -= dx * f / Math.sqrt(d2); b.vy -= dy * f / Math.sqrt(d2);
      }
    }
    for(const e of edges){
      const a = byId.get(e.source), b = byId.get(e.target);
      let dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx*dx + dy*dy) || 1;
      let f = (d - 110) * 0.015;
      a.vx += dx / d * f; a.vy += dy / d * f;
      b.vx -= dx / d * f; b.vy -= dy / d * f;
    }
    for(const n of nodes){
      if(dragNode === n) continue;
      n.vx *= 0.85; n.vy *= 0.85;
      n.x += Math.max(-12, Math.min(12, n.vx));
      n.y += Math.max(-12, Math.min(12, n.vy));
    }
  }

  function project(n){
    if(gState.mode === "3d"){
      const cy = Math.cos(gState.yaw), sy = Math.sin(gState.yaw);
      const cp = Math.cos(gState.pitch), sp = Math.sin(gState.pitch);
      const rx = n.x * cy - n.z * sy;
      const rz1 = n.x * sy + n.z * cy;
      const ry = n.y * cp - rz1 * sp;
      const rz = n.y * sp + rz1 * cp;
      const focal = 720;
      const sc = (focal / Math.max(180, focal + rz)) * gState.zoom;
      n.sx = W / 2 + rx * sc + gState.panX;
      n.sy = H / 2 + ry * sc + gState.panY;
      n.depth = rz;
      n.sr = Math.max(5, (n.vuln ? 11 : 8) * sc);
    } else {
      n.sx = W / 2 + n.x * gState.zoom + gState.panX;
      n.sy = H / 2 + n.y * gState.zoom + gState.panY;
      n.depth = n.vuln ? -10 : 0;
      n.sr = Math.max(5, (n.vuln ? 11 : 8) * Math.min(1.4, gState.zoom));
    }
  }

  let dragging = false, dragNode = null, lastX = 0, lastY = 0;

  function draw(){
    stepForce();
    ctx.clearRect(0, 0, W, H);
    // Subtle 3D/2D grid backdrop
    ctx.strokeStyle = "rgba(56,189,248,0.05)";
    ctx.lineWidth = 1;
    for(let gx=0; gx<W; gx+=48){ ctx.beginPath(); ctx.moveTo(gx,0); ctx.lineTo(gx,H); ctx.stroke(); }
    for(let gy=0; gy<H; gy+=48){ ctx.beginPath(); ctx.moveTo(0,gy); ctx.lineTo(W,gy); ctx.stroke(); }

    nodes.forEach(project);
    const hl = new Set();
    if(gState.selId){
      hl.add(gState.selId);
      edges.forEach(e => { if(e.source===gState.selId || e.target===gState.selId){ hl.add(e.source); hl.add(e.target); } });
    }

    // Draw directed curved edges
    for(const e of edges){
      const a = byId.get(e.source), b = byId.get(e.target);
      const active = !gState.selId || (hl.has(a.id) && hl.has(b.id));
      ctx.save();
      ctx.globalAlpha = active ? (e.vuln ? 0.9 : 0.45) : 0.1;
      ctx.strokeStyle = e.kind === "causal" ? "#F43F5E" : (e.vuln ? "#38BDF8" : "#475569");
      ctx.lineWidth = e.vuln ? 2.0 : 1.1;
      if(e.kind === "causal") ctx.setLineDash([6, 4]);
      const mx = (a.sx + b.sx) / 2, my = (a.sy + b.sy) / 2 - 18;
      ctx.beginPath(); ctx.moveTo(a.sx, a.sy); ctx.quadraticCurveTo(mx, my, b.sx, b.sy); ctx.stroke();
      // Arrowhead near target
      const ang = Math.atan2(b.sy - my, b.sx - mx);
      const ax = b.sx - Math.cos(ang) * (b.sr + 3), ay = b.sy - Math.sin(ang) * (b.sr + 3);
      ctx.setLineDash([]);
      ctx.fillStyle = ctx.strokeStyle;
      ctx.beginPath();
      ctx.moveTo(ax, ay);
      ctx.lineTo(ax - Math.cos(ang - 0.4) * 7, ay - Math.sin(ang - 0.4) * 7);
      ctx.lineTo(ax - Math.cos(ang + 0.4) * 7, ay - Math.sin(ang + 0.4) * 7);
      ctx.closePath(); ctx.fill();
      ctx.restore();
    }

    // Painter's algorithm Z-sort for crisp 3D overlap
    const sorted = nodes.slice().sort((a,b) => b.depth - a.depth);
    for(const n of sorted){
      const c = COLORS[n.layer] || COLORS.service;
      const active = !gState.selId || hl.has(n.id);
      ctx.save();
      ctx.globalAlpha = active ? 1.0 : 0.18;
      if(n.vuln || n.pre_auth){
        ctx.shadowColor = n.pre_auth ? "#EF4444" : c.st;
        ctx.shadowBlur = n.id === gState.selId ? 22 : 12;
      }
      ctx.fillStyle = c.bg;
      ctx.strokeStyle = n.id === gState.selId ? "#FFFFFF" : (n.pre_auth ? "#FB7185" : c.st);
      ctx.lineWidth = n.id === gState.selId ? 3 : (n.vuln ? 2.2 : 1.3);
      ctx.beginPath(); ctx.arc(n.sx, n.sy, n.sr, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      ctx.shadowBlur = 0;
      if(active && (n.sr >= 7 || nodes.length <= 45 || n.vuln)){
        ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, sans-serif";
        ctx.fillStyle = n.vuln ? "#F8FAFC" : "#94A3B8";
        ctx.textAlign = "center";
        ctx.fillText(n.label.slice(0, 24), n.sx, n.sy + n.sr + 13);
      }
      ctx.restore();
    }

    if(gState.mode === "3d" && !dragging){ gState.yaw += 0.0018; }
    gState.raf = requestAnimationFrame(draw);
  }

  function hitNode(mx, my){
    for(let i=nodes.length-1; i>=0; i--){
      const n = nodes[i], dx = mx - n.sx, dy = my - n.sy;
      if(dx*dx + dy*dy <= (n.sr + 5)*(n.sr + 5)) return n;
    }
    return null;
  }

  cvs.onmousedown = e => {
    const r = cvs.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
    const hit = hitNode(mx, my);
    dragging = true; lastX = e.clientX; lastY = e.clientY;
    if(hit){
      gState.selId = hit.id;
      updateInspector(hit);
      if(gState.mode === "force") dragNode = hit;
    } else {
      dragNode = null;
    }
    cvs.style.cursor = "grabbing";
  };
  window.onmousemove = e => {
    if(!dragging) return;
    const dx = e.clientX - lastX, dy = e.clientY - lastY;
    lastX = e.clientX; lastY = e.clientY;
    if(dragNode){
      dragNode.x += dx / gState.zoom; dragNode.y += dy / gState.zoom;
    } else if(gState.mode === "3d"){
      gState.yaw += dx * 0.008;
      gState.pitch = Math.max(-1.2, Math.min(1.2, gState.pitch + dy * 0.008));
    } else {
      gState.panX += dx; gState.panY += dy;
    }
  };
  window.onmouseup = () => { dragging = false; dragNode = null; if(cvs) cvs.style.cursor = "grab"; };
  cvs.onwheel = e => {
    e.preventDefault();
    gState.zoom = Math.max(0.35, Math.min(3.0, gState.zoom * (e.deltaY < 0 ? 1.12 : 0.89)));
  };
  draw();
}

function render(){
  const box = document.getElementById("content");
  const q = (document.getElementById("qSearch").value||"").toLowerCase();
  const sv = document.getElementById("qSev").value;
  const ex = document.getElementById("qExp").value;

  if(curTab==="findings"){
    const list = REPORT.findings.filter(f=>{
      if(activeRule && f.rule_id!==activeRule) return false;
      if(sv && f.severity!==sv) return false;
      if(ex && ((f.entrypoint&&f.entrypoint.exposure)||"")!==ex) return false;
      if(q && !JSON.stringify(f).toLowerCase().includes(q)) return false;
      return true;
    });
    if(!list.length){ box.innerHTML='<div class="empty">当前筛选条件下无漏洞记录。</div>'; return; }
    if(viewMode === "grouped"){
      const groups = new Map();
      for(const f of list){
        if(!groups.has(f.rule_id)) groups.set(f.rule_id, []);
        groups.get(f.rule_id).push(f);
      }
      box.innerHTML = Array.from(groups.entries()).map(([rid, items], gi)=>{
        const f0 = items[0];
        const sc = f0.severity==="critical"?"b-crit":(f0.severity==="high"?"b-high":(f0.severity==="medium"?"b-med":"b-cwe"));
        const pa = items.filter(x=>x.entrypoint&&x.entrypoint.exposure==="pre_auth").length;
        const paBadge = pa ? `<span class="badge b-crit">🔥 前台 ${pa}</span>` : "";
        const rows = items.map(f=>{
          const fsc = f.severity==="critical"?"b-crit":(f.severity==="high"?"b-high":(f.severity==="medium"?"b-med":"b-cwe"));
          const exp = f.entrypoint && f.entrypoint.exposure;
          const eb = exp==="pre_auth"?'<span class="badge b-crit">前台</span>':(exp==="post_auth"?'<span class="badge b-safe">后台</span>':'');
          const epTxt = f.entrypoint ? `<code>${esc(f.entrypoint.http_method)} ${esc(f.entrypoint.path)}</code> · ` : "";
          return `<details class="row-item sev-${esc(f.severity)}">
            <summary>
              <div><span class="badge ${fsc}">${esc(f.severity).toUpperCase()}</span>${eb}<code>${esc(f.rel_file)}:${f.line}</code> · ${epTxt}<span style="color:var(--muted)">${esc(f.sink)}</span></div>
              <span class="sub" style="margin:0">点击展开详情 ▾</span>
            </summary>
            <div class="row-detail">${renderFindingDetail(f)}</div>
          </details>`;
        }).join("");
        return `<details class="grp-box" ${gi<2?"open":""}>
          <summary class="grp-hdr">
            <div><span class="badge ${sc}">${esc(f0.severity).toUpperCase()}</span><span class="badge b-cwe">${esc(rid)} · ${esc(f0.cwe)}</span>${paBadge}<strong>${esc(f0.title)}</strong></div>
            <span class="meta-pill">${items.length} 条记录</span>
          </summary>
          <div class="grp-body">${rows}</div>
        </details>`;
      }).join("");
      return;
    }
    box.innerHTML = list.map((f,i)=>{
      const sc = f.severity==="critical"?"b-crit":(f.severity==="high"?"b-high":(f.severity==="medium"?"b-med":"b-cwe"));
      const exp = f.entrypoint && f.entrypoint.exposure;
      const eb = exp==="pre_auth"?'<span class="badge b-crit">🔥 前台 PRE-AUTH</span>':(exp==="post_auth"?'<span class="badge b-safe">🔒 后台 POST-AUTH</span>':'');
      return `<div class="card sev-${esc(f.severity)}">
        <div class="card-top">
          <div><span class="badge ${sc}">${esc(f.severity).toUpperCase()}</span><span class="badge b-cwe">${esc(f.rule_id)} · ${esc(f.cwe)}</span>${eb}<strong>${esc(f.title)}</strong></div>
          <span class="sub">${esc(f.rel_file)}:${f.line} · fp:${esc((f.fingerprint||"").slice(0,10))}</span>
        </div>
        ${renderFindingDetail(f)}
      </div>`;
    }).join("");
  } else if(curTab==="graph"){
    renderGlobalGraph(box);
  } else if(curTab==="chains"){
    if(!REPORT.attack_chains.length){ box.innerHTML='<div class="empty">本次扫描未串联出复合攻击链。</div>'; return; }
    box.innerHTML = REPORT.attack_chains.map(ch=>{
      const ce = ch.causal_edge ? `<div class="sub">状态因果边：<code>${esc(ch.causal_edge.resource)}</code> (${esc(ch.causal_edge.writer)} → ${esc(ch.causal_edge.reader)})</div>` : "";
      const ver = (ch.safe_verification_plan||[]).map(v=>`<div class="sub" style="color:#FDE68A">• ${esc(v)}</div>`).join("");
      return `<div class="card sev-${esc(ch.severity)}">
        <div class="card-top"><div><span class="badge ${ch.severity==="critical"?"b-crit":"b-high"}">${esc(ch.chain_id)}</span><span class="badge b-cwe">${esc(ch.category)}</span><strong>${esc(ch.title)}</strong></div></div>
        <div class="sub" style="color:var(--text)">${esc(ch.impact_summary)}</div>
        ${ce}
        ${renderSvg(ch.steps)}
        ${ver}
      </div>`;
    }).join("");
  } else if(curTab==="review"){
    if(!REPORT.needs_review.length){ box.innerHTML='<div class="empty">无待复审项。</div>'; return; }
    box.innerHTML = `<table><thead><tr><th>优先级</th><th>分类</th><th>标题</th><th>位置</th><th>说明</th></tr></thead><tbody>` +
      REPORT.needs_review.map(it=>`<tr><td><span class="badge ${it.priority==="high"?"b-high":"b-med"}">${esc(it.priority).toUpperCase()}</span></td><td><code>${esc(it.category)}</code></td><td>${esc(it.title)}</td><td><code>${esc(it.rel_file)}:${it.line}</code></td><td>${esc(it.reason)}</td></tr>`).join("") + `</tbody></table>`;
  } else if(curTab==="surface"){
    const eps = REPORT.attack_surface.filter(ep=>{
      if(ex && (ep.exposure||"")!==ex) return false;
      if(q && !JSON.stringify(ep).toLowerCase().includes(q)) return false;
      return true;
    });
    if(!eps.length){ box.innerHTML='<div class="empty">无匹配 HTTP 端点。</div>'; return; }
    box.innerHTML = `<table><thead><tr><th>暴露面</th><th>Method</th><th>Path</th><th>Handler</th><th>鉴权状态</th></tr></thead><tbody>` +
      eps.map(ep=>`<tr><td><span class="badge ${ep.exposure==="pre_auth"?"b-crit":(ep.exposure==="post_auth"?"b-safe":"b-med")}">${esc(ep.exposure||"unknown")}</span></td><td><code>${esc(ep.http_method)}</code></td><td><code>${esc(ep.path)}</code></td><td><code>${esc(ep.controller)}.${esc(ep.handler)}</code></td><td>${esc(ep.auth_level)}</td></tr>`).join("") + `</tbody></table>`;
  } else {
    if(!REPORT.suppressed.length){ box.innerHTML='<div class="empty">无被五阶段拦截的候选记录。</div>'; return; }
    box.innerHTML = REPORT.suppressed.map(s=>`<div class="card"><div class="card-top"><div><span class="badge b-safe">已拦截 ${esc(s.failed_stage)}</span><span class="badge b-cwe">${esc(s.rule_id)}</span></div><span class="sub">${esc(s.rel_file)}:${s.line}</span></div>${s.code?`<pre class="code">${esc(s.code)}</pre>`:""}<div class="sub" style="color:#A7F3D0">原因：${esc(s.reason)}</div></div>`).join("");
  }
}

(function init(){
  const langs = Object.entries(REPORT.files_by_language||{}).map(([k,v])=>`${k}: ${v}`).join(" · ");
  document.getElementById("hdrMeta").textContent = `扫描目标: ${REPORT.target} | 生成时间: ${REPORT.generated_at} | 语言分布: ${langs||"n/a"}`;
  document.getElementById("verPill").textContent = `Precisa v${REPORT.version} · 离线报告`;
  document.getElementById("cFnd").textContent = REPORT.findings.length;
  document.getElementById("cGrp").textContent = (REPORT.global_graph && REPORT.global_graph.nodes) ? REPORT.global_graph.nodes.length : 0;
  document.getElementById("cChn").textContent = REPORT.attack_chains.length;
  document.getElementById("cRev").textContent = REPORT.needs_review.length;
  document.getElementById("cSrf").textContent = REPORT.attack_surface.length;
  document.getElementById("cSup").textContent = REPORT.suppressed.length;
  document.getElementById("kpiGrid").innerHTML = [
    ["已证成漏洞", REPORT.findings.length, REPORT.findings.length?"high":"ok"],
    ["严重 / 高危", (REPORT.sev_counts.critical||0)+(REPORT.sev_counts.high||0), (REPORT.sev_counts.critical||0)+(REPORT.sev_counts.high||0)?"crit":"ok"],
    ["前台 Pre-Auth", REPORT.pre_auth_count, REPORT.pre_auth_count?"crit":"ok"],
    ["复合攻击链", REPORT.attack_chains.length, REPORT.attack_chains.length?"med":"ok"],
    ["扫描文件数", REPORT.files_scanned, "info"],
    ["0-FP 拦截数", REPORT.suppressed.length, "ok"],
  ].map(([l,v,c])=>`<div class="kpi ${c}"><div class="lbl">${l}</div><div class="val">${v}</div></div>`).join("");
  if(REPORT.rule_counts && REPORT.rule_counts.length){
    document.getElementById("chartBox").style.display = "block";
    const mx = REPORT.rule_counts[0][1] || 1;
    document.getElementById("barChart").innerHTML = REPORT.rule_counts.map(([r,c])=>`<div class="bar-row" data-rule="${esc(r)}" onclick="toggleRuleFilter('${esc(r)}')"><div class="bar-name">${esc(r)}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.max(4,Math.round(c/mx*100))}%"></div></div><div class="bar-cnt">${c}</div></div>`).join("");
  }
  updateViewBtn();
  render();
})();
</script>
</body>
</html>"""
