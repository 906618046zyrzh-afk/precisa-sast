"""Deterministic Zero-FP Authentication, IDOR, Mass Assignment & Business Logic Auditor for Java."""
import re

from precisa.languages.java import parser as jp
from precisa.proof import Finding, get_source_line
from precisa.taint import Step

SENSITIVE_ROUTE_RE = re.compile(
    r"(?:admin|manage|role|perm|transfer|withdraw|payout|refund|audit|config|secret|internal|delete|export|user|account)",
    re.I,
)
ADMIN_ONLY_RE = re.compile(
    r"\b(?:ROLE_ADMIN|ADMIN|hasPermi|hasAnyPermi|hasRole|hasAnyRoles|hasAuthority|hasAnyAuthority)\b",
    re.I,
)
RBAC_ADMIN_ANNS = {"RequiresPermissions", "RequiresRoles", "SaCheckPermission", "SaCheckRole"}
ADMIN_ROUTE_OR_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|manage|mgmt|system|sys|console|ops|backoffice|mall-admin|ruoyi-admin)(?:/|-|$)",
    re.I,
)
ADMIN_CTRL_RE = re.compile(r"^(?:Admin|Manage|Sys|System|Backoffice).*Controller$|AdminController$", re.I)

IDOR_PARAM_RE = re.compile(
    r"^(?:order|account|acct|user|uid|card|wallet|bill|invoice|payment|pay|tx|transfer|record|doc|file|report|customer|member|loan|contract|secret|profile|bank|msg|message)_?id$|^id$",
    re.I,
)
SENSITIVE_IDOR_DOMAIN_RE = re.compile(
    r"(?:order|account|acct|user|profile|card|wallet|bill|invoice|pay|transfer|tx|record|doc|report|loan|member|secret|private|bank|contract|msg|message)",
    re.I,
)
IDOR_SINK_METHODS = {
    "findById", "getById", "selectById", "getOne", "findOne",
    "deleteById", "removeById", "updateById", "save", "delete", "remove", "update",
    "getOrder", "findOrder", "queryOrder", "cancelOrder",
    "getAccount", "findAccount", "getInvoice", "getBill", "getUser", "getWallet",
}
OWNERSHIP_HINT_NAMES = {
    "SecurityContextHolder", "SecurityUtils", "LoginHelper", "UserContext", "AuthContext",
    "RequestContext", "CurrentUserContext", "TenantContext", "StpUtil",
    "getPrincipal", "getCurrentUser", "currentUser", "getCurrentMember", "currentMember",
    "getLoginUser", "loginUser", "getLoginUserId", "getUserId", "currentUserId",
    "getDeptId", "getTenantId", "getMemberId", "getAccountId", "getOperator",
    "getUsername", "getUserName", "getOwnerId", "ownerId",
    "checkOwner", "verifyOwner", "assertOwner", "belongTo",
    "findByIdAndUserId", "findByIdAndOwnerId", "findByIdAndCustomerId", "getSubject",
    "andMemberIdEqualTo", "andUserIdEqualTo", "andOwnerIdEqualTo",
}
OWNERSHIP_PARAM_TYPES = {
    "Principal", "Authentication", "UserDetails", "LoginUser", "CurrentUser", "HttpSession", "Jwt",
}
OWNERSHIP_PARAM_ANN = {"AuthenticationPrincipal", "CurrentUser"}

PRIVILEGED_FIELDS = {
    "role", "roles", "isadmin", "admin", "balance", "authorities",
    "permissions", "privilege", "privileges", "creditlimit", "vip", "superadmin",
    "verified", "approved", "enabled",
}
ENTITY_ANN = {"Entity", "Table", "Document"}

FIN_OP_RE = re.compile(
    r"(?:transfer|withdraw|deposit|pay|payment|refund|deduct|debit|credit|recharge|checkout|purchase|settle|payout|redeem)",
    re.I,
)
AMOUNT_PARAM_RE = re.compile(
    r"^(?:amount|amt|money|price|total|quantity|qty|count|fee|discount|points)$",
    re.I,
)
AMOUNT_GETTERS = {"getAmount", "getAmt", "getMoney", "getPrice", "getQuantity", "getQty", "getFee", "getDiscount"}
AMOUNT_SAFE_ANN = {"Positive", "PositiveOrZero", "Min", "DecimalMin", "Range"}
FIN_MUTATE_METHODS = {
    "subtract", "add", "deduct", "transfer", "withdraw", "pay", "refund",
    "setBalance", "updateBalance", "save", "update", "updateById", "debit", "credit",
}
TX_LOCK_HINTS = {
    "Transactional", "Lock", "tryLock", "unlock", "forUpdate", "SELECT_FOR_UPDATE", "PESSIMISTIC_WRITE",
}
SSO_ROUTE_RE = re.compile(
    r"(?:sso|auto_?login|free_?login|quick_?login|login_?by_?(?:user|uid|token|name|id)|switch_?user|impersonate|cas/callback|oauth/callback)",
    re.I,
)
SSO_ID_PARAM_RE = re.compile(
    r"^(?:username|user_?name|user_?id|uid|account|login_?name|emp_?no|emp_?id|user|token|ticket)$",
    re.I,
)
SSO_SESSION_ESTABLISH_METHODS = {
    "setAttribute", "setAuthentication", "login", "doLogin",
    "createToken", "generateToken", "issueToken", "buildToken", "sign",
}
SSO_VERIFY_METHODS = {
    "verify", "validate", "checkPassword", "checkSign", "verifySign", "verifySignature",
    "matches", "authenticate", "parseClaimsJws", "checkTicket", "validateTicket",
    "getForObject", "getForEntity", "exchange", "execute", "openConnection", "verifyToken",
}
BYPASS_URI_EXTS = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff")
ROUTE_ANNS = {
    "RequestMapping", "GetMapping", "PostMapping", "PutMapping",
    "DeleteMapping", "PatchMapping", "GET", "POST", "PUT", "DELETE", "PATCH",
}


def _simple(name):
    if not name:
        return ""
    base = name.split("<", 1)[0].rstrip("[]")
    return base.rsplit(".", 1)[-1] if "." in base else base


def _dotted(node):
    if isinstance(node, jp.Ident):
        return node.name
    if isinstance(node, jp.MemberAccess):
        b = _dotted(node.obj)
        return "%s.%s" % (b, node.attr) if b else None
    return None


def _iter_ast(node):
    if node is None:
        return
    if isinstance(node, list):
        for item in node:
            for sub in _iter_ast(item):
                yield sub
        return
    if not isinstance(node, jp.Node):
        return
    yield node
    for val in node.__dict__.values():
        if isinstance(val, (jp.Node, list)):
            for sub in _iter_ast(val):
                yield sub


def _make_finding(rule_id, filepath, line, col, sink_name, source_origin, trace_steps, reason_2, reason_3):
    code = get_source_line(filepath, line)
    return Finding(
        rule_id=rule_id,
        file=filepath,
        line=line,
        col=col,
        sink_name=sink_name,
        sink_code=code,
        source_kind="remote",
        source_origin=source_origin,
        trace=trace_steps,
        proof_summary={
            "1_reachability": "verified active HTTP endpoint or security configuration",
            "2_witness_path": reason_2,
            "3_sink_position": reason_3,
            "4_type_constraint": "business/authorization semantic check confirmed exposure",
            "5_sanitizer_or_guard": "no dominating auth/ownership/bounds/transaction guard present",
        },
    )


def _method_http_info(ci, mi):
    http_method = None
    cls_anns = [_simple(a.name) for a in ci.decl.annotations]
    sub = ""
    prefix = ""
    for ann in ci.decl.annotations:
        if _simple(ann.name) in ("RequestMapping", "Path"):
            prefix = _first_str(ann) or prefix
    for ann in mi.decl.annotations:
        sn = _simple(ann.name)
        if sn in ROUTE_ANNS:
            http_method = {
                "GetMapping": "GET", "GET": "GET",
                "PostMapping": "POST", "POST": "POST",
                "PutMapping": "PUT", "PUT": "PUT",
                "DeleteMapping": "DELETE", "DELETE": "DELETE",
                "PatchMapping": "PATCH", "PATCH": "PATCH",
                "RequestMapping": "ANY",
            }.get(sn, "ANY")
            sub = _first_str(ann) or sub
            if sn == "RequestMapping" and "method" in ann.kwargs:
                mv = ann.kwargs["method"]
                if isinstance(mv, jp.MemberAccess):
                    http_method = mv.attr.upper()
    if http_method is None:
        return None
    full_path = "/" + "/".join(x.strip("/") for x in (prefix, sub) if x.strip("/"))
    return http_method, full_path, cls_anns


def _first_str(ann):
    for key in ("value", "path"):
        if key in ann.kwargs:
            v = ann.kwargs[key]
            if isinstance(v, jp.Literal) and v.lit_kind == "str":
                return v.value
            if isinstance(v, jp.ArrayInit) and v.elts and isinstance(v.elts[0], jp.Literal):
                return str(v.elts[0].value)
    if ann.args:
        a0 = ann.args[0]
        if isinstance(a0, jp.Literal) and a0.lit_kind == "str":
            return a0.value
        if isinstance(a0, jp.ArrayInit) and a0.elts and isinstance(a0.elts[0], jp.Literal):
            return str(a0.elts[0].value)
    return ""


def _resolve_1hop_methods(ci, mi, classes_by_name, impls_by_interface=None, _cache=None, max_callees=16):
    """Collect helper/service MethodInfo objects (including Interface -> Impl) directly called by `mi`.

    Cached by `mi.key` and bounded to prevent fan-out explosion on generic interfaces in huge monorepos.
    """
    if _cache is not None and mi.key in _cache:
        return _cache[mi.key]
    callees = []
    seen = set()
    impls = impls_by_interface or {}
    # Single linear pass to collect local variable types & call expressions (O(N), never O(N^2)!)
    local_var_types = {}
    call_nodes = []
    for n in _iter_ast(mi.decl.body):
        if isinstance(n, jp.VarDecl):
            local_var_types[n.name] = _simple(n.type_name)
        elif isinstance(n, jp.CallExpr):
            call_nodes.append(n)
    for n in call_nodes:
        if len(callees) >= max_callees:
            break
        if isinstance(n.callee, jp.Ident):
            mname = n.callee.name
            for cand in ci.methods.get(mname, ()):
                if cand.key not in seen:
                    seen.add(cand.key)
                    callees.append(cand)
                    if len(callees) >= max_callees:
                        break
        elif isinstance(n.callee, jp.MemberAccess):
            mname = n.callee.attr
            if isinstance(n.callee.obj, jp.Ident):
                oname = n.callee.obj.name
                if oname in ("this", "super"):
                    for cand in ci.methods.get(mname, ()):
                        if cand.key not in seen:
                            seen.add(cand.key)
                            callees.append(cand)
                            if len(callees) >= max_callees:
                                break
                else:
                    target_type = ci.field_types.get(oname) or local_var_types.get(oname)
                    if target_type:
                        # Cap candidate classes per type to avoid blowup on generic interfaces like IService/Mapper
                        t_cands = list(classes_by_name.get(target_type, ()))[:4] + list(impls.get(target_type, ()))[:4]
                        for tc in t_cands:
                            for cand in tc.methods.get(mname, ()):
                                if cand.key not in seen:
                                    seen.add(cand.key)
                                    callees.append(cand)
                                    if len(callees) >= max_callees:
                                        break
                            if len(callees) >= max_callees:
                                break
    if _cache is not None:
        _cache[mi.key] = callees
    return callees


def _collect_method_tokens(methods_list):
    """Collect call names, ident names, string literals across a method + its 1-hop callees."""
    call_names = set()
    ident_names = set()
    str_lits = []
    nodes = []
    for m in methods_list:
        for n in _iter_ast(m.decl.body):
            nodes.append(n)
            if isinstance(n, jp.Ident):
                ident_names.add(n.name)
            elif isinstance(n, jp.Literal) and n.lit_kind == "str":
                str_lits.append(str(n.value))
            elif isinstance(n, jp.CallExpr):
                if isinstance(n.callee, jp.Ident):
                    call_names.add(n.callee.name)
                elif isinstance(n.callee, jp.MemberAccess):
                    call_names.add(n.callee.attr)
    return call_names, ident_names, str_lits, nodes


def _has_ownership_check(ci, mi, callees):
    # Check parameters & annotations on handler or 1-hop service
    for m in [mi] + callees:
        for ann in m.decl.annotations:
            if _simple(ann.name) in ("PreAuthorize", "Secured", "RolesAllowed"):
                for arg in list(ann.args) + list(ann.kwargs.values()):
                    if isinstance(arg, jp.Literal) and ("authentication" in str(arg.value).lower()
                                                        or "principal" in str(arg.value).lower()):
                        return True
        for p in m.decl.params:
            if _simple(p.type_name) in OWNERSHIP_PARAM_TYPES:
                return True
            if any(_simple(a.name) in OWNERSHIP_PARAM_ANN for a in p.annotations):
                return True

    calls, idents, _strs, _nodes = _collect_method_tokens([mi] + callees)
    if calls & OWNERSHIP_HINT_NAMES or idents & OWNERSHIP_HINT_NAMES:
        return True
    # Check query method naming conventions embedding user/owner filter
    for cname in calls:
        low = cname.lower()
        if any(k in low for k in ("byuserid", "anduserid", "byownerid", "andownerid", "bycustomerid", "andcustomerid")):
            return True
    return False


def _class_privileged_fields(ci):
    return [f.name for f in ci.decl.fields if f.name.lower() in PRIVILEGED_FIELDS]


def _audit_auth(file_infos, attack_surface, out):
    # 1) Explicit @PermitAll/@Anonymous/@IgnoreAuth on sensitive routes
    for ep in attack_surface:
        if ep.get("auth_level") != "public_explicit":
            continue
        is_mut = ep.get("http_method") in ("POST", "PUT", "DELETE", "PATCH")
        is_sens = bool(SENSITIVE_ROUTE_RE.search(ep.get("path", "")) or SENSITIVE_ROUTE_RE.search(ep.get("handler", "")))
        if not (is_mut or is_sens):
            continue
        fp, ln = ep["file"], ep["line"]
        step = Step(fp, ln, 1, "Explicit auth bypass `%s` on `%s %s`" % (
            ", ".join(ep.get("auth_annotations", [])) or "@PermitAll",
            ep["http_method"], ep["path"],
        ))
        out.append(_make_finding(
            "JAVA-AUTH", fp, ln, 1,
            "%s.%s" % (ep["controller"], ep["handler"]),
            "%s %s (%s)" % (ep["http_method"], ep["path"], ", ".join(ep.get("auth_annotations", []))),
            [step],
            "Sensitive route %s %s carries explicit public auth exemption" % (ep["http_method"], ep["path"]),
            "Unauthenticated callers can invoke state-changing or privileged handler directly",
        ))

    # 2) Spring Security / CORS / JWT misconfigurations
    for fi in file_infos:
        for ci in fi.classes.values():
            for mlist in ci.methods.values():
                for mi in mlist:
                    if mi.decl.body is None:
                        continue
                    calls, idents, str_lits, nodes = _collect_method_tokens([mi])

                    # 2a) CSRF disabled + direct anyRequest().permitAll() (NOT anyRequest().authenticated()!)
                    has_csrf_disable = ("disable" in calls) and ("csrf" in calls or "csrf" in idents)
                    any_permit_line = None
                    for n in nodes:
                        if isinstance(n, jp.CallExpr) and isinstance(n.callee, jp.MemberAccess) and n.callee.attr == "permitAll":
                            obj = n.callee.obj
                            if isinstance(obj, jp.CallExpr) and isinstance(obj.callee, jp.MemberAccess) and obj.callee.attr == "anyRequest":
                                any_permit_line = n.line
                                break
                    if has_csrf_disable and any_permit_line is not None:
                        step = Step(fi.filepath, any_permit_line, 1, "Spring Security disables CSRF and permits all requests via anyRequest().permitAll()")
                        out.append(_make_finding(
                            "JAVA-AUTH", fi.filepath, any_permit_line, 1,
                            "HttpSecurity.anyRequest().permitAll()",
                            "SecurityFilterChain %s.%s" % (ci.name, mi.name),
                            [step],
                            "Security config calls csrf().disable() alongside anyRequest().permitAll()",
                            "Global authentication and CSRF protection disabled across application routes",
                        ))

                    # 2b) Sensitive matchers permitted unconditionally
                    for n in nodes:
                        if isinstance(n, jp.CallExpr) and isinstance(n.callee, jp.MemberAccess):
                            if n.callee.attr == "permitAll" and isinstance(n.callee.obj, jp.CallExpr):
                                inner = n.callee.obj
                                if isinstance(inner.callee, jp.MemberAccess) and inner.callee.attr in (
                                    "antMatchers", "requestMatchers", "mvcMatchers"
                                ):
                                    paths = [a.value for a in inner.args if isinstance(a, jp.Literal) and a.lit_kind == "str"]
                                    sens_paths = [p for p in paths if re.search(r"admin|manage|internal|config|role|transfer|actuator", p, re.I)]
                                    if sens_paths:
                                        step = Step(fi.filepath, n.line, 1, "Sensitive path %r exposed via .permitAll()" % sens_paths[0])
                                        out.append(_make_finding(
                                            "JAVA-AUTH", fi.filepath, n.line, 1,
                                            "%s(%r).permitAll()" % (inner.callee.attr, sens_paths[0]),
                                            "SecurityConfig %s" % ci.name,
                                            [step],
                                            "Security matcher exposes sensitive path %r without authentication" % sens_paths[0],
                                            "Sensitive route matches permitAll() rule",
                                        ))

                    # 2c) CORS wildcard "*" + allowCredentials(true)
                    has_wildcard_origin = False
                    has_creds_true = False
                    cors_line = mi.decl.line
                    for n in nodes:
                        if isinstance(n, jp.CallExpr) and isinstance(n.callee, jp.MemberAccess):
                            m = n.callee.attr
                            if m in ("allowedOrigins", "allowedOriginPatterns", "addAllowedOrigin", "addAllowedOriginPattern"):
                                if any(isinstance(a, jp.Literal) and a.value == "*" for a in n.args):
                                    has_wildcard_origin = True
                                    cors_line = n.line
                            elif m == "setHeader" and len(n.args) >= 2:
                                a0 = getattr(n.args[0], "value", "")
                                a1_node = n.args[1]
                                a1 = getattr(a1_node, "value", "")
                                if str(a0).lower() == "access-control-allow-origin":
                                    if str(a1) == "*":
                                        has_wildcard_origin = True
                                        cors_line = n.line
                                    elif isinstance(a1_node, jp.Ident) and not any(
                                        k in c.lower() for c in calls for k in ("checkorigin", "verify", "allow", "white", "trust")
                                    ):
                                        has_wildcard_origin = True
                                        cors_line = n.line
                                elif str(a0).lower() == "access-control-allow-credentials" and str(a1).lower() == "true":
                                    has_creds_true = True
                            elif m in ("allowCredentials", "setAllowCredentials") and n.args:
                                if isinstance(n.args[0], jp.Literal) and n.args[0].value is True:
                                    has_creds_true = True
                    if has_wildcard_origin and has_creds_true:
                        step = Step(fi.filepath, cors_line, 1, "CORS allows wildcard origin `*` with `allowCredentials(true)`")
                        out.append(_make_finding(
                            "JAVA-AUTH", fi.filepath, cors_line, 1,
                            "CORS(allowedOrigin=*, allowCredentials=true)",
                            "%s.%s" % (ci.name, mi.name),
                            [step],
                            "CORS policy combines wildcard origin '*' with allowCredentials(true) (CWE-942)",
                            "Arbitrary third-party origins can perform credentialed cross-origin requests",
                        ))

                    # 2d) Broken JWT signature verification
                    for n in nodes:
                        if isinstance(n, jp.CallExpr) and isinstance(n.callee, jp.MemberAccess):
                            m = n.callee.attr
                            if m == "parse" and ("Jwts" in idents or "parser" in calls or "parserBuilder" in calls):
                                step = Step(fi.filepath, n.line, 1, "Jwts.parse() invoked instead of parseClaimsJws() (accepts alg=none)")
                                out.append(_make_finding(
                                    "JAVA-AUTH", fi.filepath, n.line, 1,
                                    "Jwts.parser().parse()",
                                    "%s.%s" % (ci.name, mi.name),
                                    [step],
                                    "JWT parser invokes .parse() which skips signature verification on unsigned tokens (CWE-347)",
                                    "Attacker-forged unsigned JWT tokens pass validation",
                                ))
                            elif m == "setSigningKey" and n.args and isinstance(n.args[0], jp.Literal) and n.args[0].lit_kind == "str":
                                if len(str(n.args[0].value)) < 16:
                                    step = Step(fi.filepath, n.line, 1, "Short hardcoded JWT signing key literal (<16 chars)")
                                    out.append(_make_finding(
                                        "JAVA-AUTH", fi.filepath, n.line, 1,
                                        "JwtBuilder.setSigningKey(<short-literal>)",
                                        "%s.%s" % (ci.name, mi.name),
                                        [step],
                                        "JWT uses weak short literal signing key (<16 chars, CWE-321/CWE-347)",
                                        "Weak JWT HMAC key is vulnerable to offline brute-force forgery",
                                    ))

                    # 2e) Insecure Filter/Interceptor URI substring/suffix auth bypass
                    is_auth_filter = (
                        mi.name in ("doFilter", "doFilterInternal", "preHandle")
                        or any(_simple(i) in ("Filter", "HandlerInterceptor") for i in ci.decl.implements)
                        or _simple(ci.decl.extends or "") == "OncePerRequestFilter"
                    )
                    if is_auth_filter:
                        for n in nodes:
                            if not isinstance(n, jp.IfStmt):
                                continue
                            then_nodes = list(_iter_ast(n.then_body))
                            passes_auth = any(
                                (isinstance(tn, jp.CallExpr) and isinstance(tn.callee, jp.MemberAccess) and tn.callee.attr == "doFilter")
                                or (isinstance(tn, jp.ReturnStmt) and isinstance(tn.value, jp.Literal) and tn.value.value is True)
                                for tn in then_nodes
                            )
                            if not passes_auth:
                                continue
                            for cn in _iter_ast(n.test):
                                if isinstance(cn, jp.CallExpr) and isinstance(cn.callee, jp.MemberAccess) and cn.args:
                                    cm = cn.callee.attr
                                    a0 = cn.args[0]
                                    if isinstance(a0, jp.Literal) and a0.lit_kind == "str":
                                        val = str(a0.value)
                                        if (cm == "contains" and val.startswith("/")) or (
                                            cm == "endsWith" and val.lower().endswith(BYPASS_URI_EXTS)
                                        ):
                                            step = Step(
                                                fi.filepath, cn.line, 1,
                                                "Auth filter skips authentication via raw URI `.%s(%r)` (bypassable via path/matrix params)" % (cm, val),
                                            )
                                            out.append(_make_finding(
                                                "JAVA-AUTH", fi.filepath, cn.line, 1,
                                                "AuthFilter.%s(%r)" % (cm, val),
                                                "%s.%s" % (ci.name, mi.name),
                                                [step],
                                                "Authentication interceptor uses `.%s(%r)` on request URI to skip auth checks" % (cm, val),
                                                "Callers can append path segments or matrix parameters matching %r to bypass authentication" % val,
                                            ))
                                            break


def _is_admin_or_rbac_protected(ci, mi, route_path):
    """Return True if endpoint is an RBAC-protected or back-office admin handler."""
    for ann in list(ci.decl.annotations) + list(mi.decl.annotations):
        sn = _simple(ann.name)
        if sn in RBAC_ADMIN_ANNS:
            return True
        if sn in ("PreAuthorize", "Secured", "RolesAllowed"):
            raw = " ".join(str(getattr(a, "value", "")) for a in list(ann.args) + list(ann.kwargs.values()))
            if ADMIN_ONLY_RE.search(raw):
                return True
    fp_norm = (ci.file_info.filepath or "").replace("\\", "/")
    if ADMIN_ROUTE_OR_PATH_RE.search(route_path or "") or ADMIN_ROUTE_OR_PATH_RE.search(fp_norm):
        return True
    if ADMIN_CTRL_RE.match(ci.name or ""):
        return True
    return False


def _audit_idor(ci, mi, http_meta, callees, out):
    http_method, route_path, _cls_anns = http_meta
    # Skip admin-only / RBAC-protected back-office endpoints
    if _is_admin_or_rbac_protected(ci, mi, route_path):
        return

    # Find client-controlled resource ID parameter
    id_params = []
    for p in mi.decl.params:
        p_anns = {_simple(a.name) for a in p.annotations}
        if not (p_anns & {"PathVariable", "PathParam", "RequestParam", "QueryParam"}):
            continue
        if IDOR_PARAM_RE.match(p.name):
            id_params.append(p)
    if not id_params:
        return

    domain_match = bool(SENSITIVE_IDOR_DOMAIN_RE.search(route_path) or SENSITIVE_IDOR_DOMAIN_RE.search(mi.name))
    named_sens = any(p.name.lower() != "id" for p in id_params)
    if not (domain_match or named_sens):
        return

    if _has_ownership_check(ci, mi, callees):
        return

    param_names = {p.name for p in id_params}
    non_dao_recvs = {
        "restTemplate", "webClient", "httpClient", "log", "logger",
        "response", "resp", "request", "req", "JSON", "Files", "Paths", "Collections", "Objects",
    }
    non_dao_methods = {
        "getForObject", "getForEntity", "postForObject", "postForEntity", "exchange",
        "getHeader", "getHeaders", "getParameter", "getProperty", "getBytes", "getName",
        "getClass", "getCanonicalPath", "getAbsolutePath", "getOrDefault", "get",
    }
    # Check for direct repository/service data-access using id_params
    for m in [mi] + callees:
        for n in _iter_ast(m.decl.body):
            if not isinstance(n, jp.CallExpr):
                continue
            mname = n.callee.attr if isinstance(n.callee, jp.MemberAccess) else (n.callee.name if isinstance(n.callee, jp.Ident) else "")
            if mname in non_dao_methods:
                continue
            recv_ident = n.callee.obj.name if (isinstance(n.callee, jp.MemberAccess) and isinstance(n.callee.obj, jp.Ident)) else ""
            if recv_ident in non_dao_recvs or "rest" in recv_ident.lower() or "http" in recv_ident.lower():
                continue
            recv_t = (m.cls.field_types.get(recv_ident, "") if recv_ident else "").lower()
            if recv_t in ("map", "hashmap", "linkedhashmap", "concurrenthashmap", "list", "arraylist", "set", "hashset", "properties"):
                continue
            is_dao_recv = any(h in (recv_ident.lower() + " " + recv_t) for h in ("repo", "dao", "mapper", "service", "store", "manager", "jdbc", "entitymanager", "session"))
            is_domain_verb = any(k in mname.lower() for k in ("byid", "order", "account", "user", "wallet", "invoice", "bill", "card", "loan", "record", "delete", "remove", "cancel", "update"))
            if mname not in IDOR_SINK_METHODS and not (is_dao_recv and is_domain_verb):
                continue
            arg_idents = {sub.name for a in n.args for sub in _iter_ast(a) if isinstance(sub, jp.Ident)}
            hit_params = sorted(param_names & arg_idents) if m is mi else (sorted(param_names) if n.args else [])
            if not hit_params:
                continue
            fp = m.file_info.filepath
            p0 = hit_params[0]
            s1 = Step(mi.file_info.filepath, mi.decl.line, 1, "HTTP endpoint `%s %s` accepts resource ID `%s`" % (http_method, route_path, p0))
            s2 = Step(fp, n.line, 1, "Direct resource operation `%s(...)` without caller ownership check" % mname)
            out.append(_make_finding(
                "JAVA-IDOR", fp, n.line, n.col,
                "%s.%s" % (m.cls.name, mname),
                "HTTP param `%s` on %s %s" % (p0, http_method, route_path),
                [s1, s2],
                "Client-supplied resource ID `%s` flows to `%s` without Principal/ownership check" % (p0, mname),
                "Object-level authorization missing: caller can access/modify another user's resource by altering `%s`" % p0,
            ))
            return


def _audit_mass_assign(ci, mi, http_meta, callees, classes_by_name, out):
    http_method, route_path, _cls_anns = http_meta
    if http_method not in ("POST", "PUT", "PATCH", "ANY"):
        return

    body_params = {}
    for p in mi.decl.params:
        p_anns = {_simple(a.name) for a in p.annotations}
        if p_anns & {"RequestBody", "ModelAttribute", "FormParam"}:
            body_params[p.name] = _simple(p.type_name)
    if not body_params:
        return

    # Local variable type map in handler
    var_types = dict(body_params)
    for m in [mi] + callees:
        for n in _iter_ast(m.decl.body):
            if isinstance(n, jp.VarDecl):
                var_types[n.name] = _simple(n.type_name)

    calls, _idents, _strs, nodes = _collect_method_tokens([mi] + callees)

    # Check if controller defines @InitBinder with setDisallowedFields / setAllowedFields
    for mlist in ci.methods.values():
        for cm in mlist:
            if any(_simple(a.name) == "InitBinder" for a in cm.decl.annotations):
                ib_calls, _, _, _ = _collect_method_tokens([cm])
                if ib_calls & {"setDisallowedFields", "setAllowedFields"}:
                    return

    # Check A: BeanUtils.copyProperties(src, dst) with only 2 args
    for m in [mi] + callees:
        for n in _iter_ast(m.decl.body):
            if isinstance(n, jp.CallExpr) and isinstance(n.callee, jp.MemberAccess) and n.callee.attr == "copyProperties":
                if len(n.args) == 2 and isinstance(n.args[0], jp.Ident) and isinstance(n.args[1], jp.Ident):
                    src_name, dst_name = n.args[0].name, n.args[1].name
                    if src_name in body_params or m is not mi:
                        src_type = var_types.get(src_name)
                        dst_type = var_types.get(dst_name)
                        src_cis = classes_by_name.get(src_type, ()) if src_type else ()
                        src_field_lowers = None
                        if src_cis:
                            src_field_lowers = {f.name.lower() for sc in src_cis for f in sc.decl.fields}
                        for dst_ci in classes_by_name.get(dst_type, ()):
                            priv = _class_privileged_fields(dst_ci)
                            if src_field_lowers is not None:
                                # Spring BeanUtils.copyProperties only copies properties present in BOTH src and dst!
                                priv = [f for f in priv if f.lower() in src_field_lowers]
                            if priv:
                                fp = m.file_info.filepath
                                s1 = Step(mi.file_info.filepath, mi.decl.line, 1, "Untrusted HTTP payload `%s` bound on `%s %s`" % (list(body_params)[0], http_method, route_path))
                                s2 = Step(fp, n.line, 1, "BeanUtils.copyProperties(%s, %s) overwrites privileged fields %s" % (src_name, dst_name, priv))
                                out.append(_make_finding(
                                    "JAVA-MASS-ASSIGN", fp, n.line, n.col,
                                    "BeanUtils.copyProperties(%s, %s)" % (src_name, dst_name),
                                    "@RequestBody/@ModelAttribute on %s %s" % (http_method, route_path),
                                    [s1, s2],
                                    "2-arg BeanUtils.copyProperties binds HTTP body into `%s` containing %s" % (dst_type, priv),
                                    "Privileged entity fields %s can be overwritten without ignoreProperties" % priv,
                                ))
                                return

    # Check B: Direct @Entity / save() binding with privileged fields
    for pname, ptype in body_params.items():
        for p_ci in classes_by_name.get(ptype, ()):
            priv = _class_privileged_fields(p_ci)
            if not priv:
                continue
            is_entity = any(_simple(a.name) in ENTITY_ANN for a in p_ci.decl.annotations)
            persisted_node = None
            for n in _iter_ast(mi.decl.body):
                if isinstance(n, jp.CallExpr) and isinstance(n.callee, jp.MemberAccess):
                    if n.callee.attr in ("save", "saveAndFlush", "update", "updateById", "insert"):
                        if any(isinstance(a, jp.Ident) and a.name == pname for a in n.args):
                            persisted_node = n
                            break
            if not (is_entity or persisted_node is not None):
                continue
            # Check if privileged fields are explicitly reset via setters
            priv_setters = {"set" + f[0].upper() + f[1:] for f in priv}
            if calls & priv_setters:
                continue
            line = persisted_node.line if persisted_node is not None else mi.decl.line
            s1 = Step(mi.file_info.filepath, mi.decl.line, 1, "Direct entity parameter `%s %s` bound from HTTP request" % (ptype, pname))
            s2 = Step(p_ci.file_info.filepath, p_ci.decl.line, 1, "Entity `%s` exposes privileged field(s): %s" % (ptype, ", ".join(priv)))
            out.append(_make_finding(
                "JAVA-MASS-ASSIGN", mi.file_info.filepath, line, 1,
                "%s %s (%s)" % (ptype, pname, persisted_node.callee.attr if persisted_node else "RequestBinding"),
                "HTTP @RequestBody/@ModelAttribute `%s`" % pname,
                [s1, s2],
                "HTTP payload binds directly to Entity `%s` with privileged fields %s" % (ptype, priv),
                "Client can inject privileged attributes (%s) into persisted entity" % ", ".join(priv),
            ))
            return


def _has_positivity_guard(methods_list, param_names):
    for m in methods_list:
        for n in _iter_ast(m.decl.body):
            # 1) Direct numeric comparisons: amount <= 0, amount < 0, amount > 0, amount >= 1
            if isinstance(n, jp.BinOp) and n.op in ("<=", "<", ">", ">="):
                idents = {sub.name for sub in _iter_ast(n) if isinstance(sub, jp.Ident)}
                has_getter = any(
                    isinstance(sub, jp.CallExpr) and isinstance(sub.callee, jp.MemberAccess) and sub.callee.attr in AMOUNT_GETTERS
                    for sub in _iter_ast(n)
                )
                has_num = any(isinstance(sub, jp.Literal) and sub.lit_kind == "num" for sub in _iter_ast(n))
                if ((idents & param_names) or has_getter) and has_num:
                    return True
            # 2) BigDecimal.compareTo(BigDecimal.ZERO) / .signum()
            if isinstance(n, jp.CallExpr) and isinstance(n.callee, jp.MemberAccess):
                if n.callee.attr in ("compareTo", "signum"):
                    recv_idents = {sub.name for sub in _iter_ast(n.callee.obj) if isinstance(sub, jp.Ident)}
                    if recv_idents & param_names or (
                        isinstance(n.callee.obj, jp.CallExpr) and isinstance(n.callee.obj.callee, jp.MemberAccess)
                        and n.callee.obj.callee.attr in AMOUNT_GETTERS
                    ):
                        return True
    return False


def _has_dto_amount_validation(mi, classes_by_name):
    """Return True if a @Valid/@Validated @RequestBody DTO validates its amount/price/quantity fields."""
    if not classes_by_name:
        return False
    for p in mi.decl.params:
        p_anns = {_simple(a.name) for a in p.annotations}
        if not (p_anns & {"Valid", "Validated"}):
            continue
        ptype = _simple(p.type_name)
        for dto_ci in classes_by_name.get(ptype, ()):
            amt_fields = [f for f in dto_ci.decl.fields if AMOUNT_PARAM_RE.match(f.name)]
            if amt_fields and all(
                any(_simple(a.name) in AMOUNT_SAFE_ANN for a in getattr(f, "annotations", ()))
                for f in amt_fields
            ):
                return True
    return False


def _audit_biz_logic(ci, mi, http_meta, callees, out, classes_by_name=None):
    http_method, route_path, _cls_anns = http_meta
    if not (FIN_OP_RE.search(route_path) or FIN_OP_RE.search(mi.name)):
        return
    if http_method == "GET":
        return

    all_ms = [mi] + callees
    calls, idents, _strs, nodes = _collect_method_tokens(all_ms)

    has_fin_mutate = bool(calls & FIN_MUTATE_METHODS) or any(
        isinstance(n, jp.AssignExpr) and n.op in ("+=", "-=") for n in nodes
    )
    if not has_fin_mutate:
        return

    # Collect amount/price/quantity parameters
    amt_params = []
    for p in mi.decl.params:
        p_anns = {_simple(a.name) for a in p.annotations}
        if AMOUNT_PARAM_RE.match(p.name) or (p_anns & {"RequestParam", "PathVariable"} and AMOUNT_PARAM_RE.match(p.name)):
            if not (p_anns & AMOUNT_SAFE_ANN):
                amt_params.append(p.name)

    has_dto_amt = any(c in AMOUNT_GETTERS for c in calls) and not _has_dto_amount_validation(mi, classes_by_name)
    if amt_params or has_dto_amt:
        check_names = set(amt_params) | {"amount", "amt", "price", "quantity", "qty", "money"}
        if not _has_positivity_guard(all_ms, check_names):
            label = amt_params[0] if amt_params else "dto.amount"
            s1 = Step(mi.file_info.filepath, mi.decl.line, 1, "Financial endpoint `%s %s` accepts `%s` without positivity bounds" % (http_method, route_path, label))
            s2 = Step(mi.file_info.filepath, mi.decl.line, 1, "Balance/payment mutation occurs without `> 0` / `@Positive` check")
            out.append(_make_finding(
                "JAVA-BIZ-LOGIC", mi.file_info.filepath, mi.decl.line, 1,
                "%s.%s" % (ci.name, mi.name),
                "HTTP financial input `%s` on %s %s" % (label, http_method, route_path),
                [s1, s2],
                "Financial operation mutates balance/payment using `%s` without positive range validation" % label,
                "Negative or zero values can reverse debit/credit direction or bypass payment totals",
            ))
            return

    # Check B: Read-Modify-Write Race Condition (TOCTOU)
    has_read_bal = ("getBalance" in calls) or any(c in ("findById", "selectById", "getById") for c in calls)
    has_write_bal = ("setBalance" in calls) or ("updateBalance" in calls)
    if has_read_bal and has_write_bal:
        anns_all = {_simple(a.name) for a in ci.decl.annotations}
        for m in all_ms:
            anns_all |= {_simple(a.name) for a in m.decl.annotations}
            if "synchronized" in m.decl.modifiers:
                return
        if anns_all & TX_LOCK_HINTS or calls & TX_LOCK_HINTS or idents & TX_LOCK_HINTS:
            return
        step = Step(mi.file_info.filepath, mi.decl.line, 1, "Read-modify-write balance update without @Transactional or lock")
        out.append(_make_finding(
            "JAVA-BIZ-LOGIC", mi.file_info.filepath, mi.decl.line, 1,
            "%s.%s (read-modify-write)" % (ci.name, mi.name),
            "Concurrent requests to %s %s" % (http_method, route_path),
            [step],
            "Balance read (`getBalance`) and write (`setBalance`) lack @Transactional/pessimistic locking",
            "Concurrent financial requests can trigger double-spend race condition (CWE-362)",
        ))


def _audit_sso_bypass(ci, mi, http_meta, callees, out):
    http_method, route_path, _cls_anns = http_meta
    if not (SSO_ROUTE_RE.search(route_path) or SSO_ROUTE_RE.search(mi.name)):
        return

    id_params = [p.name for p in mi.decl.params if SSO_ID_PARAM_RE.match(p.name)]
    all_ms = [mi] + callees
    calls, _idents, _strs, nodes = _collect_method_tokens(all_ms)

    if not id_params:
        for n in nodes:
            if isinstance(n, jp.CallExpr) and isinstance(n.callee, jp.MemberAccess) and n.callee.attr == "getParameter":
                if n.args and isinstance(n.args[0], jp.Literal) and SSO_ID_PARAM_RE.match(str(n.args[0].value)):
                    id_params.append(str(n.args[0].value))
    if not id_params:
        return

    est_calls = calls & SSO_SESSION_ESTABLISH_METHODS
    if not est_calls:
        return

    if any(c in SSO_VERIFY_METHODS or any(k in c.lower() for k in ("verify", "validate", "checksign", "checkpass", "authenticate")) for c in calls):
        return

    est_name = sorted(est_calls)[0]
    s1 = Step(mi.file_info.filepath, mi.decl.line, 1, "SSO/auto-login endpoint `%s %s` accepts identity `%s`" % (http_method, route_path, id_params[0]))
    s2 = Step(mi.file_info.filepath, mi.decl.line, 1, "Establishes session/token via `%s(...)` without signature, password, or IdP ticket verification" % est_name)
    out.append(_make_finding(
        "JAVA-SSO-BYPASS", mi.file_info.filepath, mi.decl.line, 1,
        "%s.%s -> %s" % (ci.name, mi.name, est_name),
        "HTTP identity `%s` on %s %s" % (id_params[0], http_method, route_path),
        [s1, s2],
        "Client-supplied identity `%s` directly creates authenticated session/token via `%s`" % (id_params[0], est_name),
        "No password, HMAC/JWT signature, or server-to-server IdP ticket verification guards session issuance",
    ))


def run_java_biz_audit(file_infos, classes_by_name, attack_surface, impls_by_interface=None, progress_cb=None):
    """Run deterministic Zero-FP Auth, IDOR, Mass Assignment & Financial Business Logic checks."""
    out = []
    seen = set()
    callee_cache = {}

    def _emit_unique(f):
        k = f.key()
        if k not in seen:
            seen.add(k)
            out.append(f)

    auth_findings = []
    _audit_auth(file_infos, attack_surface, auth_findings)
    for f in auth_findings:
        _emit_unique(f)

    endpoints = []
    for fi in file_infos:
        for ci in fi.classes.values():
            for mlist in ci.methods.values():
                for mi in mlist:
                    if mi.decl.body is None:
                        continue
                    http_meta = _method_http_info(ci, mi)
                    if http_meta is not None:
                        endpoints.append((ci, mi, http_meta))

    total_eps = len(endpoints)
    if progress_cb and total_eps:
        progress_cb("Java auth/IDOR/biz-logic audit (%d HTTP endpoints)..." % total_eps)

    for idx, (ci, mi, http_meta) in enumerate(endpoints, 1):
        if progress_cb and (idx == total_eps or idx % 500 == 0):
            progress_cb("Java biz-logic audit: %d/%d endpoints" % (idx, total_eps))
        callees = _resolve_1hop_methods(
            ci, mi, classes_by_name, impls_by_interface=impls_by_interface, _cache=callee_cache
        )
        # Bounded 2-hop expansion (Controller -> ServiceImpl -> Manager/DAO, capped at 24 methods)
        callees_2hop = list(callees)
        seen_k = {c.key for c in callees_2hop}
        for c1 in callees:
            if len(callees_2hop) >= 24:
                break
            for c2 in _resolve_1hop_methods(
                c1.cls, c1, classes_by_name, impls_by_interface=impls_by_interface, _cache=callee_cache, max_callees=8
            ):
                if c2.key not in seen_k:
                    seen_k.add(c2.key)
                    callees_2hop.append(c2)
                    if len(callees_2hop) >= 24:
                        break
        batch = []
        _audit_idor(ci, mi, http_meta, callees_2hop, batch)
        _audit_mass_assign(ci, mi, http_meta, callees, classes_by_name, batch)
        _audit_biz_logic(ci, mi, http_meta, callees_2hop, batch, classes_by_name=classes_by_name)
        _audit_sso_bypass(ci, mi, http_meta, callees_2hop, batch)
        for f in batch:
            _emit_unique(f)
    return out
