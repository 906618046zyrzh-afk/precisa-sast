"""Full-Stack Cross-Layer Call-Chain Graph & Safe Verification Contract Builder.

Connects:
  Frontend API Call (.vue / .tsx / .jsx / .ts / .js)
    -> API Gateway Route (Spring Cloud Gateway YAML/Properties / Zuul / Nginx proxy_pass, with StripPrefix rewrite)
    -> Backend Controller Endpoint (attack_surface + auth hierarchy)
    -> Service / Interface -> Impl / Mapper / XML
    -> Dangerous Sink & Code Context

Generates:
  * finding.full_stack_chain      : ordered cross-layer nodes + edges
  * finding.mermaid_graph         : valid `flowchart LR` Mermaid diagram for docs/PRs/Web UI
  * finding.verification_contract : non-weaponized HTTP request contract with <UNTRUSTED_INPUT> placeholders
  * fullstack_topology            : project-wide frontend -> gateway -> backend topology map
"""
import os
import re

from precisa.evidence import resolve_enclosing_symbol
from precisa.languages.base import SKIP_DIRS

# Frontend HTTP call patterns
_FETCH_RE = re.compile(
    r"\bfetch\s*\(\s*[`'\"]((?:/|https?://)[^`'\"\s$?]+)"
)
_AXIOS_METHOD_RE = re.compile(
    r"(?:axios|\$http|\$axios|http|request)\s*\.\s*(get|post|put|delete|patch|head|options)\s*(?:<[^>]+>)?\s*\(\s*[`'\"]((?:/|https?://)[^`'\"\s$?]+)",
    re.I,
)
_AXIOS_OBJ_RE = re.compile(
    r"(?:axios|request|\$http)\s*\(\s*\{[^}]{0,220}?\burl\s*:\s*[`'\"]((?:/|https?://)[^`'\"\s$?]+)",
    re.I | re.S,
)
_OBJ_METHOD_RE = re.compile(r"\bmethod\s*:\s*['\"](GET|POST|PUT|DELETE|PATCH)['\"]", re.I)

# Gateway property & Nginx patterns
_SCG_PROP_RE = re.compile(r"^spring\.cloud\.gateway\.routes\[(\d+)\]\.([^=]+?)\s*=\s*(.+)$")
_ZUUL_PROP_RE = re.compile(r"^zuul\.routes\.([A-Za-z0-9_\-]+)\.(path|url|serviceId|stripPrefix)\s*=\s*(.+)$")
_NGINX_LOC_RE = re.compile(r"location\s+(?:=|\^~|~\*?)?\s*(/[^\s{]+)\s*\{([^}]*)\}", re.S)
_NGINX_PROXY_RE = re.compile(r"proxy_pass\s+([^;\s]+)\s*;")

FRONTEND_EXTS = (".js", ".jsx", ".ts", ".tsx", ".vue", ".mjs")


def _rel_path(path, root_dir):
    if root_dir:
        try:
            r = os.path.relpath(path, root_dir)
            if not r.startswith(".."):
                return r.replace(os.sep, "/")
        except ValueError:
            pass
    return str(path).replace(os.sep, "/")


def _normalize_url_path(raw):
    s = str(raw or "").strip()
    if s.startswith("http://") or s.startswith("https://"):
        parts = s.split("/", 3)
        s = "/" + parts[3] if len(parts) > 3 else "/"
    s = s.split("?", 1)[0].split("#", 1)[0]
    if not s.startswith("/"):
        s = "/" + s
    return s


def _strip_prefix_count(filters):
    for flt in filters:
        m = re.search(r"StripPrefix\s*=\s*(\d+)", str(flt), re.I)
        if m:
            return int(m.group(1))
    return 0


def _rewrite_gateway_path(ext_path, strip_n):
    segs = [s for s in _normalize_url_path(ext_path).split("/") if s]
    if strip_n > 0:
        segs = segs[strip_n:]
    return "/" + "/".join(segs)


def _match_gateway_prefix(ext_path, gw_pattern):
    """Match an external URL path (e.g. '/gw/pay/detail') against a gateway predicate ('/gw/**')."""
    p = _normalize_url_path(ext_path)
    g = _normalize_url_path(gw_pattern)
    if g.endswith("/**"):
        base = g[:-3] or "/"
        return p == base or p.startswith(base.rstrip("/") + "/")
    if g.endswith("/*"):
        base = g[:-2] or "/"
        return p.startswith(base.rstrip("/") + "/")
    return p == g or p.startswith(g.rstrip("/") + "/")


def _match_backend_path(candidate_path, backend_path):
    """Match rewritten path '/pay/detail' or '/orders/123' against Spring route '/orders/{id}'."""
    c_segs = [s for s in _normalize_url_path(candidate_path).split("/") if s]
    b_segs = [s for s in _normalize_url_path(backend_path).split("/") if s]
    if len(c_segs) != len(b_segs):
        return False
    for cs, bs in zip(c_segs, b_segs):
        if bs.startswith("{") and bs.endswith("}"):
            continue
        if cs.startswith("${") or cs.startswith(":"):
            continue
        if cs != bs:
            return False
    return True


def _parse_scg_yaml(filepath, root_dir):
    """Zero-dependency parser for Spring Cloud Gateway YAML route definitions."""
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return []

    routes = []
    in_routes = False
    routes_indent = -1
    cur = None

    def flush():
        if cur and (cur["predicates"] or cur["uri"]):
            preds = cur["predicates"] or ["/"]
            strip_n = _strip_prefix_count(cur["filters"])
            for pred in preds:
                routes.append({
                    "kind": "spring_cloud_gateway",
                    "id": cur["id"] or "route_%d" % (len(routes) + 1),
                    "predicate": pred,
                    "uri": cur["uri"],
                    "strip_prefix": strip_n,
                    "file": _rel_path(filepath, root_dir),
                    "line": cur["line"],
                })

    for ln, raw in enumerate(lines, 1):
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        txt = stripped.strip()

        if txt == "routes:" or txt.startswith("routes:"):
            in_routes = True
            routes_indent = indent
            continue
        if in_routes and indent <= routes_indent and not txt.startswith("-"):
            flush()
            cur = None
            in_routes = False
            continue
        if not in_routes:
            continue

        if txt.startswith("-"):
            item_txt = txt[1:].strip()
            if item_txt.startswith("id:") or (cur is None):
                flush()
                cur = {"id": "", "uri": "", "predicates": [], "filters": [], "line": ln}
                if item_txt.startswith("id:"):
                    cur["id"] = item_txt.split(":", 1)[1].strip().strip("'\"")
                    continue
            if cur is not None:
                val = item_txt.strip("'\"")
                if val.startswith("Path="):
                    for p in val[5:].split(","):
                        if p.strip():
                            cur["predicates"].append(p.strip())
                elif val.startswith("StripPrefix="):
                    cur["filters"].append(val)
                elif item_txt.startswith("uri:"):
                    cur["uri"] = item_txt.split(":", 1)[1].strip().strip("'\"")
            continue

        if cur is not None:
            if txt.startswith("id:"):
                cur["id"] = txt.split(":", 1)[1].strip().strip("'\"")
            elif txt.startswith("uri:"):
                cur["uri"] = txt.split(":", 1)[1].strip().strip("'\"")
            elif txt.startswith("Path="):
                for p in txt[5:].split(","):
                    if p.strip():
                        cur["predicates"].append(p.strip())
            elif txt.startswith("StripPrefix="):
                cur["filters"].append(txt)

    flush()
    return routes


def _parse_gateway_properties(filepath, root_dir):
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return []
    scg = {}
    zuul = {}
    for ln, raw in enumerate(lines, 1):
        txt = raw.strip()
        if not txt or txt.startswith("#") or txt.startswith("!"):
            continue
        m1 = _SCG_PROP_RE.match(txt)
        if m1:
            idx, prop, val = m1.group(1), m1.group(2).strip(), m1.group(3).strip()
            ent = scg.setdefault(idx, {"id": "route_" + idx, "uri": "", "predicates": [], "filters": [], "line": ln})
            if prop == "id":
                ent["id"] = val
            elif prop == "uri":
                ent["uri"] = val
            elif prop.startswith("predicates") and "Path=" in val:
                ent["predicates"].append(val.split("Path=", 1)[1].strip())
            elif prop.startswith("filters") and "StripPrefix=" in val:
                ent["filters"].append(val)
            continue
        m2 = _ZUUL_PROP_RE.match(txt)
        if m2:
            rid, prop, val = m2.group(1), m2.group(2), m2.group(3).strip()
            ent = zuul.setdefault(rid, {"id": rid, "uri": "", "predicates": [], "strip": True, "line": ln})
            if prop == "path":
                ent["predicates"].append(val)
            elif prop in ("url", "serviceId"):
                ent["uri"] = val
            elif prop == "stripPrefix":
                ent["strip"] = val.lower() == "true"

    routes = []
    for ent in scg.values():
        strip_n = _strip_prefix_count(ent["filters"])
        for pred in ent["predicates"]:
            routes.append({
                "kind": "spring_cloud_gateway",
                "id": ent["id"],
                "predicate": pred,
                "uri": ent["uri"],
                "strip_prefix": strip_n,
                "file": _rel_path(filepath, root_dir),
                "line": ent["line"],
            })
    for ent in zuul.values():
        for pred in ent["predicates"]:
            strip_n = 1 if ent["strip"] else 0
            routes.append({
                "kind": "zuul_gateway",
                "id": ent["id"],
                "predicate": pred,
                "uri": ent["uri"],
                "strip_prefix": strip_n,
                "file": _rel_path(filepath, root_dir),
                "line": ent["line"],
            })
    return routes


def _parse_nginx_conf(filepath, root_dir):
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return []
    if "proxy_pass" not in raw:
        return []
    routes = []
    for m in _NGINX_LOC_RE.finditer(raw):
        loc = m.group(1).strip()
        body = m.group(2)
        pm = _NGINX_PROXY_RE.search(body)
        if not pm:
            continue
        upstream = pm.group(1).strip()
        ln = raw.count("\n", 0, m.start()) + 1
        # Nginx strips prefix when proxy_pass has a trailing path/slash
        has_uri_path = bool(re.match(r"https?://[^/]+/", upstream))
        strip_n = len([s for s in loc.split("/") if s]) if has_uri_path else 0
        routes.append({
            "kind": "nginx_proxy",
            "id": "nginx:" + loc,
            "predicate": loc.rstrip("/") + "/**" if not loc.endswith("*") else loc,
            "uri": upstream,
            "strip_prefix": strip_n,
            "file": _rel_path(filepath, root_dir),
            "line": ln,
        })
    return routes


def extract_gateway_routes(root_dir):
    """Discover API Gateway routes (Spring Cloud Gateway, Zuul, Nginx) under `root_dir`."""
    if not root_dir or not os.path.isdir(root_dir):
        return []
    routes = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            low = fn.lower()
            fp = os.path.join(dirpath, fn)
            if low.endswith((".yml", ".yaml")) and ("application" in low or "gateway" in low or "bootstrap" in low):
                routes.extend(_parse_scg_yaml(fp, root_dir))
            elif low.endswith(".properties") and ("application" in low or "gateway" in low):
                routes.extend(_parse_gateway_properties(fp, root_dir))
            elif low.endswith(".conf"):
                routes.extend(_parse_nginx_conf(fp, root_dir))
    return routes


def extract_frontend_calls(root_dir):
    """Discover HTTP API calls from frontend JS/TS/Vue source files."""
    if not root_dir or not os.path.isdir(root_dir):
        return []
    calls = []
    seen = set()
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if not fn.lower().endswith(FRONTEND_EXTS):
                continue
            fp = os.path.join(dirpath, fn)
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    src = f.read()
            except OSError:
                continue
            rel = _rel_path(fp, root_dir)

            for m in _AXIOS_METHOD_RE.finditer(src):
                ln = src.count("\n", 0, m.start()) + 1
                method = m.group(1).upper()
                url_p = _normalize_url_path(m.group(2))
                key = (rel, ln, method, url_p)
                if key not in seen:
                    seen.add(key)
                    calls.append({
                        "file": rel,
                        "line": ln,
                        "http_method": method,
                        "url_path": url_p,
                        "symbol": resolve_enclosing_symbol(fp, ln),
                    })

            for m in _FETCH_RE.finditer(src):
                ln = src.count("\n", 0, m.start()) + 1
                url_p = _normalize_url_path(m.group(1))
                ctx_slice = src[m.start():m.end() + 180]
                mm = _OBJ_METHOD_RE.search(ctx_slice)
                method = mm.group(1).upper() if mm else "GET"
                key = (rel, ln, method, url_p)
                if key not in seen:
                    seen.add(key)
                    calls.append({
                        "file": rel,
                        "line": ln,
                        "http_method": method,
                        "url_path": url_p,
                        "symbol": resolve_enclosing_symbol(fp, ln),
                    })

            for m in _AXIOS_OBJ_RE.finditer(src):
                ln = src.count("\n", 0, m.start()) + 1
                url_p = _normalize_url_path(m.group(1))
                mm = _OBJ_METHOD_RE.search(m.group(0))
                method = mm.group(1).upper() if mm else "GET"
                key = (rel, ln, method, url_p)
                if key not in seen:
                    seen.add(key)
                    calls.append({
                        "file": rel,
                        "line": ln,
                        "http_method": method,
                        "url_path": url_p,
                        "symbol": resolve_enclosing_symbol(fp, ln),
                    })
    calls.sort(key=lambda c: (c["file"], c["line"]))
    return calls


def _match_gateway_and_frontend(ep_path, ep_method, gw_routes, fe_calls):
    """Find matching Gateway route and Frontend API calls for a backend endpoint."""
    matched_gw = None
    external_url = ep_path

    # 1) Match via gateway routes (direct path or rewritten path after StripPrefix)
    for gw in gw_routes:
        # Check if any frontend call hits this gateway and rewrites to ep_path
        for fe in fe_calls:
            if _match_gateway_prefix(fe["url_path"], gw["predicate"]):
                rewritten = _rewrite_gateway_path(fe["url_path"], gw.get("strip_prefix", 0))
                if _match_backend_path(rewritten, ep_path):
                    return fe, gw, fe["url_path"]
        # Even without frontend call, compute exposed gateway URL if gateway prefix matches
        if gw.get("strip_prefix", 0) > 0:
            pred_segs = [s for s in _normalize_url_path(gw["predicate"].rstrip("/*")).split("/") if s]
            gw_prefix = "/" + "/".join(pred_segs[:gw["strip_prefix"]])
            if matched_gw is None:
                matched_gw = gw
                external_url = gw_prefix.rstrip("/") + ep_path
        elif _match_backend_path(ep_path, gw["predicate"].rstrip("/*")) or _match_gateway_prefix(ep_path, gw["predicate"]):
            matched_gw = gw
            external_url = ep_path

    # 2) Direct frontend -> backend match (no gateway or transparent proxy)
    for fe in fe_calls:
        if _match_backend_path(fe["url_path"], ep_path):
            if ep_method in ("ANY", fe["http_method"]):
                return fe, matched_gw, fe["url_path"]

    return None, matched_gw, external_url


def _classify_frame_layer(fr):
    f_low = fr.get("file", "").lower()
    sym = fr.get("symbol", "")
    if f_low.endswith(".xml") or "mapper" in f_low or "mapper" in sym.lower():
        return "mapper"
    if fr.get("role") == "sink":
        return "sink"
    if "controller" in f_low or "controller" in sym.lower() or fr.get("role") == "source":
        return "controller"
    return "service"


def _safe_mermaid_id(idx):
    return "L%d" % idx


def _escape_mermaid_label(text):
    return str(text or "").replace('"', "'").replace("<", "&lt;").replace(">", "&gt;")


def _build_verification_contract(finding, matched_fe, matched_gw, external_url):
    """Build a safe, non-weaponized HTTP/CLI verification request contract with <UNTRUSTED_INPUT> placeholders."""
    ep = getattr(finding, "entrypoint", None)
    if not ep:
        return {
            "kind": "non_http_entry",
            "source_origin": finding.source_origin,
            "sink": finding.sink_name,
            "safe_request_skeleton": "Invoke `%s` supplying `<UNTRUSTED_INPUT>` at source `%s`" % (
                finding.sink_name, finding.source_origin
            ),
            "verification_notes": (
                "Non-HTTP entry point. Verify that `%s` cannot receive external untrusted values "
                "and apply parameterized/type-safe validation before `%s`."
                % (finding.source_origin, finding.sink_name)
            ),
        }

    method = ep.get("http_method", "GET")
    if method == "ANY":
        method = "GET"
    backend_path = ep.get("path", "/")
    auth_level = ep.get("auth_level", "unannotated_review")
    auth_anns = ep.get("auth_annotations", [])

    # Identify untrusted string/object parameters from endpoint metadata
    params_spec = []
    query_parts = []
    body_obj = {}
    headers_map = {}

    for p in ep.get("params", []):
        if p.get("safe_type"):
            continue
        pname = p.get("name", "input")
        anns = set(p.get("annotations", []))
        slot = "query"
        if "RequestBody" in anns:
            slot = "json_body"
            body_obj[pname] = "<UNTRUSTED_INPUT>"
        elif "RequestHeader" in anns:
            slot = "header"
            headers_map[pname] = "<UNTRUSTED_INPUT>"
        elif "PathVariable" in anns or "PathParam" in anns:
            slot = "path"
        elif "CookieValue" in anns:
            slot = "cookie"
            headers_map["Cookie"] = "%s=<UNTRUSTED_INPUT>" % pname
        else:
            query_parts.append("%s=<UNTRUSTED_INPUT>" % pname)
        params_spec.append({"name": pname, "slot": slot, "annotations": sorted(anns)})

    # Also detect servlet request.getHeader(...) / request.getCookies() / request.getParameter(...)
    src_orig = str(finding.source_origin or "")
    if not params_spec:
        if "getHeader" in src_orig:
            headers_map["X-Custom-Header"] = "<UNTRUSTED_INPUT>"
            params_spec.append({"name": "X-Custom-Header", "slot": "header", "annotations": []})
        elif "getCookies" in src_orig:
            headers_map["Cookie"] = "session=<UNTRUSTED_INPUT>"
            params_spec.append({"name": "session", "slot": "cookie", "annotations": []})
        else:
            query_parts.append("param=<UNTRUSTED_INPUT>")
            params_spec.append({"name": "param", "slot": "query", "annotations": []})

    url_with_q = external_url + (("?" + "&".join(query_parts)) if query_parts else "")
    req_lines = ["%s %s HTTP/1.1" % (method, url_with_q), "Host: <TARGET_HOST>"]
    if auth_level == "annotated_protected":
        req_lines.append("Authorization: Bearer <AUTHENTICATED_TOKEN>")
    for hk, hv in headers_map.items():
        req_lines.append("%s: %s" % (hk, hv))
    if body_obj:
        import json as _json
        req_lines.append("Content-Type: application/json")
        req_lines.append("")
        req_lines.append(_json.dumps(body_obj))

    return {
        "kind": "http_request_contract",
        "http_method": method,
        "external_url": external_url,
        "backend_path": backend_path,
        "gateway_route": matched_gw.get("id") if matched_gw else None,
        "frontend_caller": ("%s:%d" % (matched_fe["file"], matched_fe["line"])) if matched_fe else None,
        "auth_level": auth_level,
        "auth_annotations": auth_anns,
        "parameters": params_spec,
        "safe_request_skeleton": "\n".join(req_lines),
        "verification_notes": (
            "Non-weaponized verification contract: replace <UNTRUSTED_INPUT> with a benign Canary token "
            "or run a defensive unit/integration test confirming %s rejects or safely binds untrusted input."
            % finding.help
        ),
    }


def build_fullstack_topology(root_dir, scan_result):
    """Connect Frontend -> Gateway -> Backend Controller -> Service -> Mapper -> Sink for all findings."""
    gw_routes = extract_gateway_routes(root_dir)
    fe_calls = extract_frontend_calls(root_dir)
    attack_surface = scan_result.get("attack_surface", [])

    # Build project-wide topology links across all backend endpoints
    topology_links = []
    for ep in attack_surface:
        ep_path = ep.get("path", "/")
        ep_method = ep.get("http_method", "GET")
        fe, gw, ext_url = _match_gateway_and_frontend(ep_path, ep_method, gw_routes, fe_calls)
        topology_links.append({
            "frontend": fe,
            "gateway": gw,
            "external_url": ext_url,
            "backend": {
                "http_method": ep_method,
                "path": ep_path,
                "controller": ep.get("controller"),
                "handler": ep.get("handler"),
                "file": _rel_path(ep.get("file", ""), root_dir),
                "line": ep.get("line", 1),
                "auth_level": ep.get("auth_level"),
            },
        })

    # Enrich every Finding with full_stack_chain, mermaid_graph, and verification_contract
    for finding in scan_result.get("findings", []):
        ep = getattr(finding, "entrypoint", None)
        ep_path = ep.get("path", "/") if ep else None
        ep_method = ep.get("http_method", "GET") if ep else None
        matched_fe, matched_gw, ext_url = (
            _match_gateway_and_frontend(ep_path, ep_method, gw_routes, fe_calls)
            if ep_path else (None, None, "")
        )

        nodes = []
        if matched_fe:
            nodes.append({
                "layer": "frontend",
                "label": "%s %s" % (matched_fe["http_method"], matched_fe["url_path"]),
                "detail": "%s:%d (%s)" % (matched_fe["file"], matched_fe["line"], matched_fe["symbol"]),
                "file": matched_fe["file"],
                "line": matched_fe["line"],
            })
        if matched_gw:
            nodes.append({
                "layer": "gateway",
                "label": "%s (%s)" % (matched_gw["id"], matched_gw["predicate"]),
                "detail": "StripPrefix=%d -> %s" % (matched_gw.get("strip_prefix", 0), matched_gw.get("uri", "")),
                "file": matched_gw["file"],
                "line": matched_gw["line"],
            })
        if ep:
            nodes.append({
                "layer": "entrypoint",
                "label": "%s %s" % (ep.get("http_method"), ep.get("path")),
                "detail": "%s.%s [%s]" % (ep.get("controller"), ep.get("handler"), ep.get("auth_level")),
                "file": _rel_path(finding.trace[0].file, root_dir) if finding.trace else _rel_path(finding.file, root_dir),
                "line": finding.trace[0].line if finding.trace else finding.line,
            })

        for fr in (getattr(finding, "call_stack", None) or []):
            nodes.append({
                "layer": _classify_frame_layer(fr),
                "label": fr.get("symbol") or fr.get("file"),
                "detail": "%s:%d — %s" % (fr["file"], fr["line"], fr["step"]),
                "file": fr["file"],
                "line": fr["line"],
            })

        edges = [{"from": i, "to": i + 1} for i in range(max(0, len(nodes) - 1))]
        finding.full_stack_chain = {"nodes": nodes, "edges": edges}

        # Render Mermaid flowchart LR for this finding
        m_lines = ["flowchart LR"]
        for i, n in enumerate(nodes):
            nid = _safe_mermaid_id(i)
            lbl = _escape_mermaid_label("[%s] %s\\n%s" % (n["layer"].upper(), n["label"], n["detail"]))
            m_lines.append('    %s["%s"]' % (nid, lbl))
        for e in edges:
            m_lines.append("    %s --> %s" % (_safe_mermaid_id(e["from"]), _safe_mermaid_id(e["to"])))
        finding.mermaid_graph = "\n".join(m_lines)

        finding.verification_contract = _build_verification_contract(
            finding, matched_fe, matched_gw, ext_url or (ep_path or "")
        )

    # Render project-wide Mermaid overview
    ov_lines = ["flowchart LR"]
    for idx, lk in enumerate(topology_links[:30]):
        b = lk["backend"]
        be_id = "BE_%d" % idx
        ov_lines.append('    %s["%s %s\\n(%s)"]' % (
            be_id, b["http_method"], _escape_mermaid_label(b["path"]), b["auth_level"]
        ))
        if lk["gateway"]:
            gw_id = "GW_%d" % idx
            ov_lines.append('    %s["Gateway: %s"] --> %s' % (
                gw_id, _escape_mermaid_label(lk["gateway"]["predicate"]), be_id
            ))
            target_id = gw_id
        else:
            target_id = be_id
        if lk["frontend"]:
            fe_id = "FE_%d" % idx
            ov_lines.append('    %s["UI: %s:%d"] --> %s' % (
                fe_id, _escape_mermaid_label(lk["frontend"]["file"]), lk["frontend"]["line"], target_id
            ))

    return {
        "gateway_routes": gw_routes,
        "frontend_calls": fe_calls,
        "links": topology_links,
        "mermaid_overview": "\n".join(ov_lines),
    }
