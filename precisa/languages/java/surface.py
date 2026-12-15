"""Static Java HTTP Attack Surface & Permission Hierarchy Mapper (Spring / JAX-RS / Servlet)."""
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


def extract_java_attack_surface(file_infos):
    """Extract all HTTP endpoints and their static authorization metadata across indexed Java files."""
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

                    if m_public:
                        auth_level = "public_explicit"
                    elif m_protect:
                        auth_level = "annotated_protected"
                    else:
                        auth_level = "unannotated_review"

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
                        "path": _join_paths(cls_prefix, sub_path),
                        "controller": ci.qualname,
                        "handler": mi.name,
                        "file": fi.filepath,
                        "line": mi.decl.line,
                        "auth_level": auth_level,
                        "auth_annotations": m_protect + m_public,
                        "params": params_meta,
                    })
    endpoints.sort(key=lambda e: (e["path"], e["http_method"], e["file"], e["line"]))
    return endpoints
