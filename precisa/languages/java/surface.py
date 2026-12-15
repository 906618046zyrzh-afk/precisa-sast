"""Static Java HTTP Attack Surface, Global Whitelist & Pre-Auth/Post-Auth Exposure Mapper."""
import re

from precisa.languages.java import parser as jp
from precisa.languages.java.rules import JAVA_SAFE_TYPES, WEB_PARAM_ANNOTATIONS, WEB_ROUTE_ANNOTATIONS

AUTH_PROTECT_ANNOTATIONS = {
    "PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed",
    "RequiresPermissions", "RequiresRoles", "RequiresAuthentication",
    "SaCheckLogin", "SaCheckRole", "SaCheckPermission", "AuthCheck",
}

AUTH_PUBLIC_ANNOTATIONS = {
    "PermitAll", "Anonymous", "AnonymousAccess", "IgnoreAuth", "PassToken", "SaIgnore", "NoAuth",
}

HTTP_METHOD_MAP = {
    "GetMapping": "GET", "GET": "GET",
    "PostMapping": "POST", "POST": "POST",
    "PutMapping": "PUT", "PUT": "PUT",
    "DeleteMapping": "DELETE", "DELETE": "DELETE",
    "PatchMapping": "PATCH", "PATCH": "PATCH",
    "RequestMapping": "ANY", "Path": "ANY",
}


def _simple(name):
    if not name:
        return ""
    base = name.split("<", 1)[0].rstrip("[]")
    return base.rsplit(".", 1)[-1] if "." in base else base


def _first_str_arg(ann):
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


def _ann_summary(ann):
    sn = _simple(ann.name)
    s = _first_str_arg(ann)
    return "@%s(%r)" % (sn, s) if s else "@%s" % sn


def _join_paths(prefix, sub):
    p = (prefix or "").strip()
    s = (sub or "").strip()
    if not p and not s:
        return "/"
    full = "/" + "/".join(x.strip("/") for x in (p, s) if x.strip("/"))
    return full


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


def _ant_match(path, pattern):
    """Match an HTTP route path against Spring/Shiro Ant-style whitelist patterns."""
    p = "/" + str(path or "").strip("/")
    pat = "/" + str(pattern or "").strip("/")
    if pat in ("/**", "/*", "/"):
        return True if pat != "/" else (p == "/")
    rx = re.escape(pat)
    rx = rx.replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return bool(re.match("^" + rx + "$", p))


def extract_java_auth_whitelists(file_infos):
    """Extract global auth-framework presence & whitelist routes (Spring Security / Interceptor / Shiro)."""
    whitelists = []
    has_global_auth = False

    for fi in file_infos:
        for ci in fi.classes.values():
            cls_anns = {_simple(a.name) for a in ci.decl.annotations}
            if cls_anns & {"EnableWebSecurity", "EnableGlobalMethodSecurity", "EnableMethodSecurity"}:
                has_global_auth = True
            if _simple(ci.decl.extends or "") in ("WebSecurityConfigurerAdapter", "OncePerRequestFilter"):
                has_global_auth = True
            if any(_simple(i) in ("HandlerInterceptor", "Filter", "WebMvcConfigurer") for i in ci.decl.implements):
                if any(k in ci.name.lower() for k in ("auth", "login", "sec", "jwt", "token", "perm", "shiro", "interceptor")):
                    has_global_auth = True

            for mlist in ci.methods.values():
                for mi in mlist:
                    if mi.decl.body is None:
                        continue
                    for p in mi.decl.params:
                        if _simple(p.type_name) in ("HttpSecurity", "WebSecurity", "InterceptorRegistry"):
                            has_global_auth = True
                    for n in _iter_ast(mi.decl.body):
                        if not isinstance(n, jp.CallExpr) or not isinstance(n.callee, jp.MemberAccess):
                            continue
                        m = n.callee.attr
                        # 1) Spring Security: .antMatchers("/open/**", ...).permitAll() / .ignoring().antMatchers(...)
                        if m == "permitAll" and isinstance(n.callee.obj, jp.CallExpr):
                            inner = n.callee.obj
                            if isinstance(inner.callee, jp.MemberAccess) and inner.callee.attr in (
                                "antMatchers", "requestMatchers", "mvcMatchers"
                            ):
                                has_global_auth = True
                                for a in inner.args:
                                    if isinstance(a, jp.Literal) and a.lit_kind == "str":
                                        whitelists.append({
                                            "pattern": a.value,
                                            "mechanism": "spring_security_permitAll",
                                            "file": fi.filepath,
                                            "line": n.line,
                                        })
                        # 2) Spring MVC Interceptor: .excludePathPatterns("/sso/**", "/public/**")
                        elif m == "excludePathPatterns":
                            has_global_auth = True
                            for a in n.args:
                                if isinstance(a, jp.Literal) and a.lit_kind == "str":
                                    whitelists.append({
                                        "pattern": a.value,
                                        "mechanism": "spring_interceptor_exclude",
                                        "file": fi.filepath,
                                        "line": n.line,
                                    })
                        # 3) Apache Shiro: map.put("/public/**", "anon")
                        elif m == "put" and len(n.args) >= 2:
                            a0, a1 = n.args[0], n.args[1]
                            if (isinstance(a0, jp.Literal) and a0.lit_kind == "str"
                                    and isinstance(a1, jp.Literal) and a1.lit_kind == "str"):
                                if a1.value == "anon":
                                    has_global_auth = True
                                    whitelists.append({
                                        "pattern": a0.value,
                                        "mechanism": "shiro_anon",
                                        "file": fi.filepath,
                                        "line": n.line,
                                    })
                                elif a1.value in ("authc", "user", "jwt"):
                                    has_global_auth = True
    return whitelists, has_global_auth


def extract_java_attack_surface(file_infos):
    """Extract all HTTP endpoints, static auth metadata, and Pre-Auth / Post-Auth exposure."""
    whitelists, has_global_auth = extract_java_auth_whitelists(file_infos)
    endpoints = []
    for fi in file_infos:
        for ci in fi.classes.values():
            cls_prefix = ""
            cls_protect = []
            cls_public = []
            for ann in ci.decl.annotations:
                sn = _simple(ann.name)
                if sn in ("RequestMapping", "Path", "WebServlet"):
                    cls_prefix = _first_str_arg(ann) or cls_prefix
                elif sn in AUTH_PROTECT_ANNOTATIONS:
                    cls_protect.append(_ann_summary(ann))
                elif sn in AUTH_PUBLIC_ANNOTATIONS:
                    cls_public.append(_ann_summary(ann))

            for mlist in ci.methods.values():
                for mi in mlist:
                    http_method = None
                    sub_path = ""
                    m_protect = list(cls_protect)
                    m_public = list(cls_public)

                    for ann in mi.decl.annotations:
                        sn = _simple(ann.name)
                        if sn in WEB_ROUTE_ANNOTATIONS:
                            http_method = HTTP_METHOD_MAP.get(sn, "ANY")
                            sub_path = _first_str_arg(ann) or sub_path
                            if sn == "RequestMapping" and "method" in ann.kwargs:
                                mv = ann.kwargs["method"]
                                if isinstance(mv, jp.MemberAccess):
                                    http_method = mv.attr.upper()
                        elif sn in AUTH_PROTECT_ANNOTATIONS:
                            m_protect.append(_ann_summary(ann))
                        elif sn in AUTH_PUBLIC_ANNOTATIONS:
                            m_public.append(_ann_summary(ann))

                    if http_method is None and mi.decl.name in ("doGet", "doPost", "doPut", "doDelete"):
                        http_method = mi.decl.name[2:].upper()

                    if http_method is None:
                        continue

                    full_path = _join_paths(cls_prefix, sub_path)
                    wl_hit = None
                    for wl in whitelists:
                        if _ant_match(full_path, wl["pattern"]):
                            wl_hit = wl
                            break

                    if m_public:
                        auth_level = "public_explicit"
                    elif m_protect:
                        auth_level = "annotated_protected"
                    elif wl_hit is not None:
                        auth_level = "public_whitelist"
                    else:
                        auth_level = "unannotated_review"

                    if auth_level in ("public_explicit", "public_whitelist"):
                        exposure = "pre_auth"
                    elif auth_level == "annotated_protected" or has_global_auth:
                        exposure = "post_auth"
                    else:
                        exposure = "unknown_review"

                    params_meta = []
                    for p in mi.decl.params:
                        stype = _simple(p.type_name)
                        anns = [_simple(a.name) for a in p.annotations if _simple(a.name) in WEB_PARAM_ANNOTATIONS]
                        params_meta.append({
                            "name": p.name,
                            "type": stype,
                            "annotations": anns,
                            "safe_type": stype in JAVA_SAFE_TYPES,
                        })

                    endpoints.append({
                        "language": "java",
                        "http_method": http_method,
                        "path": full_path,
                        "controller": ci.qualname,
                        "handler": mi.name,
                        "file": fi.filepath,
                        "line": mi.decl.line,
                        "auth_level": auth_level,
                        "exposure": exposure,
                        "whitelist_match": wl_hit,
                        "auth_annotations": m_protect + m_public,
                        "params": params_meta,
                    })
    endpoints.sort(key=lambda e: (e["path"], e["http_method"], e["file"], e["line"]))
    return endpoints
