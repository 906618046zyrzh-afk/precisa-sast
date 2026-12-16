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
