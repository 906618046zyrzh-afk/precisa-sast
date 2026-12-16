"""Intra- and inter-procedural taint & 5-stage Zero-FP Proof analyzer for Java."""
import os
import re
from collections import namedtuple

from precisa.languages.java import parser as jp
from precisa.languages.java.biz_audit import run_java_biz_audit
from precisa.languages.java.mybatis import collect_mybatis_xml_stmts, extract_mybatis_annotation_stmts
from precisa.languages.java.surface import extract_java_attack_surface
from precisa.languages.java.rules import (
    FILE_CTOR_TYPES,
    HTTP_CLIENT_METHODS,
    HTTP_CLIENT_TYPES,
    JAVA_ARG_PROPAGATORS,
    JAVA_RECEIVER_PROPAGATORS,
    JAVA_SAFE_NEW_TYPES,
    JAVA_SAFE_TYPES,
    JAVA_SANITIZERS,
    JAVA_SHELLS,
    JAVA_TERMINATORS,
    JAVA_TYPE_CAST_CALLS,
    LOCAL_SOURCE_CALLS,
    NIO_FILES_SINKS,
    REQUEST_SOURCE_METHODS,
    SQL_RECEIVER_NAMES,
    SQL_TYPES,
    WEB_CLASS_ANNOTATIONS,
    WEB_PARAM_ANNOTATIONS,
    WEB_REQUEST_TYPES,
    WEB_RESPONSE_TYPES,
    WEB_ROUTE_ANNOTATIONS,
    XXE_FACTORY_TYPES,
    XXE_SAFE_CONST_NAMES,
    XXE_SAFE_FEATURES,
)
from precisa.proof import verify_candidate
from precisa.secrets import scan_text_secrets
from precisa.taint import ALL, EMPTY, HOST_FIXED_RE, SSRF_RULES, AV, Flow, Step, concat, const_av, join, merge_flows

JavaParamSink = namedtuple("JavaParamSink", "param_idx param_flow rule_id file line col sink_name")
PRINTF_SPEC_RE = re.compile(r"%(?:(?P<pos>\d+)\$)?[-+# 0,(]*(?:\d+)?(?:\.\d+)?(?P<conv>[bBhHsScCdoxXeEfgGaAtT%n])")
STRONG_SQL_CLAUSE_RE = re.compile(
    r"\b(?:SELECT\b.+\bFROM|INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_.]+\s+SET|DELETE\s+FROM|ORDER\s+BY|GROUP\s+BY|WHERE\s+[A-Za-z0-9_.]+\s*(?:=|LIKE|IN))\b",
    re.I | re.S,
)
PRIVATE_SQL_METHOD_RE = re.compile(r"(?:sql|query|exec|select|update|delete|insert|fetch)", re.I)
NON_SQL_HELPER_METHODS = {
    "log", "info", "debug", "warn", "error", "trace", "format", "printf", "println", "print",
    "write", "append", "getForObject", "getForEntity", "postForObject", "postForEntity",
    "getParameter", "getHeader", "setHeader", "replace", "replaceAll", "matches", "startsWith",
    "endsWith", "contains", "split", "substring", "indexOf", "equals", "add", "put", "get", "remove",
}


class JavaFunctionSummary(object):
    def __init__(self, ret_av=EMPTY, param_sinks=()):
        self.ret_av = ret_av
        self.param_sinks = tuple(param_sinks)

    def signature(self):
        ps_sig = frozenset((ps.param_idx, ps.rule_id, ps.line, ps.param_flow.cleansed) for ps in self.param_sinks)
        return (self.ret_av.signature(), ps_sig)


class JavaEnv(object):
    """Path-sensitive abstract environment for Java methods."""

    def __init__(self, vars_map=None, var_types=None, map_keys=None, list_elts=None, const_vals=None,
                 request_vars=None, response_vars=None,
                 writer_vars=None, xxe_safe_vars=None, yaml_safe_vars=None,
                 default_typing_vars=None, xstream_safe_vars=None, spel_safe_ctx_vars=None,
                 qlexpress_safe=False, pb_cmds=None, response_plain=False, reachable=True):
        self.vars = dict(vars_map or {})
        self.var_types = dict(var_types or {})
        self.map_keys = {k: dict(v) for k, v in (map_keys or {}).items()}
        self.list_elts = {k: list(v) for k, v in (list_elts or {}).items()}
        self.const_vals = dict(const_vals or {})
        self.request_vars = set(request_vars or ())
        self.response_vars = set(response_vars or ())
        self.writer_vars = set(writer_vars or ())
        self.xxe_safe_vars = set(xxe_safe_vars or ())
        self.yaml_safe_vars = set(yaml_safe_vars or ())
        self.default_typing_vars = set(default_typing_vars or ())
        self.xstream_safe_vars = set(xstream_safe_vars or ())
        self.spel_safe_ctx_vars = set(spel_safe_ctx_vars or ())
        self.qlexpress_safe = qlexpress_safe
        self.pb_cmds = {k: list(v) for k, v in (pb_cmds or {}).items()}
        self.response_plain = response_plain
        self.reachable = reachable

    def clone(self):
        return JavaEnv(
            self.vars, self.var_types, self.map_keys, self.list_elts, self.const_vals,
            self.request_vars, self.response_vars,
            self.writer_vars, self.xxe_safe_vars, self.yaml_safe_vars,
            self.default_typing_vars, self.xstream_safe_vars, self.spel_safe_ctx_vars,
            self.qlexpress_safe, self.pb_cmds, self.response_plain, self.reachable,
        )

    def get(self, name, fallback=None):
        if name in self.vars:
            return self.vars[name]
        if fallback is not None and name in fallback:
            return fallback[name]
        return EMPTY

    def set(self, name, av):
        if self.reachable:
            self.vars[name] = av

    def apply_refinements(self, refinements):
        if not self.reachable or not refinements:
            return self
        for var, items in refinements.items():
            cur = self.vars.get(var)
            if cur is not None and cur.tainted:
                for cats, reason_text in items:
                    cur = cur.cleanse(cats, reason_text, "guard")
                self.vars[var] = cur
        return self

    @staticmethod
    def join_envs(e1, e2):
        if not e1.reachable and not e2.reachable:
            out = e1.clone()
            out.reachable = False
            return out
        if not e1.reachable:
            return e2.clone()
        if not e2.reachable:
            return e1.clone()
        keys = set(e1.vars) | set(e2.vars)
        merged_vars = {k: join([e1.vars.get(k, EMPTY), e2.vars.get(k, EMPTY)]) for k in keys}
        merged_types = dict(e1.var_types)
        merged_types.update(e2.var_types)
        mkeys = set(e1.map_keys) | set(e2.map_keys)
        merged_maps = {}
        for mk in mkeys:
            m1, m2 = e1.map_keys.get(mk, {}), e2.map_keys.get(mk, {})
            merged_maps[mk] = {sk: join([m1.get(sk, EMPTY), m2.get(sk, EMPTY)]) for sk in (set(m1) | set(m2))}
        lkeys = set(e1.list_elts) | set(e2.list_elts)
        merged_lists = {}
        for lk in lkeys:
            l1, l2 = e1.list_elts.get(lk, []), e2.list_elts.get(lk, [])
            max_len = max(len(l1), len(l2))
            merged_lists[lk] = [
                join([l1[i] if i < len(l1) else EMPTY, l2[i] if i < len(l2) else EMPTY])
                for i in range(max_len)
            ]
        merged_consts = {
            k: e1.const_vals[k]
            for k in (set(e1.const_vals) & set(e2.const_vals))
            if e1.const_vals[k] == e2.const_vals[k] and type(e1.const_vals[k]) is type(e2.const_vals[k])
        }
        merged_pb = dict(e1.pb_cmds)
        merged_pb.update(e2.pb_cmds)
        return JavaEnv(
            merged_vars,
            merged_types,
            merged_maps,
            merged_lists,
            merged_consts,
            e1.request_vars | e2.request_vars,
            e1.response_vars | e2.response_vars,
            e1.writer_vars | e2.writer_vars,
            e1.xxe_safe_vars & e2.xxe_safe_vars,
            e1.yaml_safe_vars & e2.yaml_safe_vars,
            e1.default_typing_vars | e2.default_typing_vars,
            e1.xstream_safe_vars & e2.xstream_safe_vars,
            e1.spel_safe_ctx_vars & e2.spel_safe_ctx_vars,
            e1.qlexpress_safe and e2.qlexpress_safe,
            merged_pb,
            e1.response_plain and e2.response_plain,
            True,
        )


class JavaFileInfo(object):
    def __init__(self, filepath, unit, src):
        self.filepath = filepath
        self.unit = unit
        self.src = src
        self.package = unit.package or ""
        self.imports = {}  # short_name -> full_qn
        for qn, _is_static, is_wild in unit.imports:
            if not is_wild and "." in qn:
                self.imports[qn.rsplit(".", 1)[1]] = qn
        self.classes = {}  # class_name -> JavaClassInfo


class JavaClassInfo(object):
    def __init__(self, file_info, decl, qualname):
        self.file_info = file_info
        self.decl = decl
        self.qualname = qualname
        self.name = decl.name
        self.field_types = {}  # field_name -> simple_type_name
        self.field_env = {}    # field_name -> AV (for constants)
        self.methods = {}      # method_name -> list[JavaMethodInfo]
        self.is_web_class = any(
            _simple_name(a.name) in WEB_CLASS_ANNOTATIONS for a in decl.annotations
        )


class JavaMethodInfo(object):
    def __init__(self, class_info, decl):
        self.cls = class_info
        self.file_info = class_info.file_info
        self.decl = decl
        self.name = decl.name
        self.arity = len(decl.params)

    @property
    def key(self):
        return (self.file_info.filepath, self.cls.qualname, self.name, self.arity)


def _simple_name(name):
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


def _step(filepath, node, msg):
    return Step(filepath, getattr(node, "line", 1), getattr(node, "col", 1), msg)


def _instantiate_flow(param_flow, caller_flow, call_step, fixed_host_prefix=None):
    trace = caller_flow.trace + (call_step,) + param_flow.trace
    if len(trace) > 48:
        trace = trace[:24] + trace[-24:]
    cleansed = caller_flow.cleansed | param_flow.cleansed
    reasons = caller_flow.reasons + param_flow.reasons
    out = Flow(caller_flow.kind, caller_flow.origin, trace, cleansed, reasons)
    if fixed_host_prefix and HOST_FIXED_RE.match(fixed_host_prefix):
        out = out.cleanse(SSRF_RULES, "URL host fixed by callee prefix %r" % fixed_host_prefix[:50], "position")
    return out


def _instantiate_av(ret_av, arg_avs, call_step):
    if not ret_av.flows:
        return ret_av
    new_flows = []
    for f in ret_av.flows:
        if f.kind == "param" and isinstance(f.origin, int):
            if 0 <= f.origin < len(arg_avs):
                for cf in arg_avs[f.origin].flows:
                    new_flows.append(_instantiate_flow(f, cf, call_step, fixed_host_prefix=ret_av.prefix))
        else:
            new_flows.append(f.extend(call_step))
    if not new_flows:
        return AV((), ret_av.frags, ret_av.prefix, None)
    return AV(merge_flows([new_flows]), ret_av.frags, ret_av.prefix, None)


class JavaProjectAnalyzer(object):
    def __init__(self, audit=False, custom_rules=None, max_fixpoint_iters=5, progress_cb=None):
        self.audit = audit
        self.custom = custom_rules
        self.max_iters = max_fixpoint_iters
        self.progress_cb = progress_cb
        self.files = []
        self.classes_by_name = {}   # simple class name -> list[JavaClassInfo]
        self.impls_by_interface = {} # interface/super simple name -> list[JavaClassInfo]
        self.mybatis_stmts = {}     # (mapper_simple_name, method_id) -> MyBatisStmt
        self.methods = {}           # key -> JavaMethodInfo
        self.summaries = {}         # key -> JavaFunctionSummary
        self.parse_errors = []

    def index_files(self, files):
        total = len(files)
        for idx, fp in enumerate(files, 1):
            if self.progress_cb and (idx == 1 or idx % 100 == 0 or idx == total):
                self.progress_cb("Java AST indexing: %d/%d files" % (idx, total))
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    src = f.read()
                unit = jp.parse_java(src, filepath=fp)
            except Exception as e:
                self.parse_errors.append((fp, str(e)))
                continue
            fi = JavaFileInfo(fp, unit, src)
            self.files.append(fi)
            for cls_decl in unit.classes:
                self._index_class(fi, cls_decl, cls_decl.name)

    def _index_class(self, fi, decl, qualname):
        ci = JavaClassInfo(fi, decl, qualname)
        fi.classes[qualname] = ci
        self.classes_by_name.setdefault(decl.name, []).append(ci)
        # Track Interface -> Impl and Subclass -> Superclass relationships
        if decl.extends:
            self.impls_by_interface.setdefault(_simple_name(decl.extends), []).append(ci)
        for iface in decl.implements:
            self.impls_by_interface.setdefault(_simple_name(iface), []).append(ci)
        # Extract MyBatis @Select/@Update/@Delete/@Insert annotations on Mapper interfaces
        mb_ann = extract_mybatis_annotation_stmts(decl, fi.filepath)
        if mb_ann:
            self.mybatis_stmts.update(mb_ann)
        for fld in decl.fields:
            ci.field_types[fld.name] = _simple_name(fld.type_name)
        for m in decl.methods:
            if m.body is None:
                continue
            mi = JavaMethodInfo(ci, m)
            ci.methods.setdefault(m.name, []).append(mi)
            self.methods[mi.key] = mi
        for inner in decl.inner_classes:
            self._index_class(fi, inner, "%s.%s" % (qualname, inner.name))

    def _resolve_in_type(self, tname, mname, arg_count, cur_cls=None):
        # 1) Direct nested inner class / same-file class priority (avoids cross-file `Test` collision)
        if cur_cls is not None:
            inner = cur_cls.file_info.classes.get("%s.%s" % (cur_cls.qualname, tname))
            if inner is not None:
                found = self._pick_method(inner, mname, arg_count)
                if found:
                    return found
            for same_cls in cur_cls.file_info.classes.values():
                if same_cls.name == tname:
                    found = self._pick_method(same_cls, mname, arg_count)
                    if found:
                        return found
            cur_pkg = cur_cls.file_info.package
            for c in self.classes_by_name.get(tname, ()):
                if c.file_info.package == cur_pkg:
                    found = self._pick_method(c, mname, arg_count)
                    if found:
                        return found
        # 2) Global direct class lookup
        for c in self.classes_by_name.get(tname, ()):
            found = self._pick_method(c, mname, arg_count)
            if found:
                return found
        # 3) Interface -> Impl / Superclass -> Subclass polymorphic lookup
        if cur_cls is not None:
            cur_pkg = cur_cls.file_info.package
            for impl_cls in self.impls_by_interface.get(tname, ()):
                if impl_cls.file_info.package == cur_pkg:
                    found = self._pick_method(impl_cls, mname, arg_count)
                    if found:
                        return found
        for impl_cls in self.impls_by_interface.get(tname, ()):
            found = self._pick_method(impl_cls, mname, arg_count)
            if found:
                return found
        return None

    def resolve_callee(self, cur_cls, callee_node, env, arg_count):
        # 1) Direct call: helper(...)
        if isinstance(callee_node, jp.Ident):
            return self._pick_method(cur_cls, callee_node.name, arg_count)
        # 2) Member call: this.helper(...) / ClassName.helper(...) / serviceField.helper(...)
        if isinstance(callee_node, jp.MemberAccess):
            mname = callee_node.attr
            obj = callee_node.obj
            if isinstance(obj, jp.Ident):
                if obj.name in ("this", "super"):
                    return self._pick_method(cur_cls, mname, arg_count)
                # Static call on class name (prioritizing cur_cls file/package)
                found = self._resolve_in_type(obj.name, mname, arg_count, cur_cls=cur_cls)
                if found:
                    return found
                # Instance call on typed local var or injected field (including Interface -> Impl!)
                tname = env.var_types.get(obj.name) or cur_cls.field_types.get(obj.name)
                if tname:
                    found = self._resolve_in_type(tname, mname, arg_count, cur_cls=cur_cls)
                    if found:
                        return found
            elif isinstance(obj, jp.NewExpr):
                tname = _simple_name(obj.type_name)
                found = self._resolve_in_type(tname, mname, arg_count, cur_cls=cur_cls)
                if found:
                    return found
            elif isinstance(obj, jp.CallExpr):
                inner_mi = self.resolve_callee(cur_cls, obj.callee, env, len(obj.args))
                if inner_mi is not None and inner_mi.decl.return_type:
                    ret_t = _simple_name(inner_mi.decl.return_type)
                    found = self._resolve_in_type(ret_t, mname, arg_count, cur_cls=cur_cls)
                    if found:
                        return found
        return None

    def resolve_dto_getter_return_type(self, recv_type, getter_name):
        """Return the declared simple return/field type of a DTO getter, if known."""
        if not recv_type or recv_type not in self.classes_by_name:
            return None
        prop = getter_name[3:]
        if not prop:
            return None
        field_name = prop[0].lower() + prop[1:]
        for ci in self.classes_by_name[recv_type]:
            # Check explicit getter method return type
            for m in ci.decl.methods:
                if m.name == getter_name and len(m.params) == 0 and m.return_type:
                    return _simple_name(m.return_type)
            # Check Lombok/POJO field type
            if field_name in ci.field_types:
                return ci.field_types[field_name]
        return None

    def _pick_method(self, cls_info, mname, arg_count):
        cands = cls_info.methods.get(mname)
        if not cands:
            return None
        for c in cands:
            if c.arity == arg_count:
                return c
        return cands[0]

    def analyze_files(self, files, root_dir):
        self.index_files(files)
        # Index MyBatis XML mappers alongside Java files
        xml_stmts = collect_mybatis_xml_stmts(root_dir)
        for k, v in xml_stmts.items():
            self.mybatis_stmts.setdefault(k, v)

        # Pre-populate class field constants
        for fi in self.files:
            for ci in fi.classes.values():
                interp = _JavaMethodInterpreter(self, ci, method_info=None, collect_findings=False)
                env = JavaEnv(var_types=ci.field_types)
                for fld in ci.decl.fields:
                    if fld.init is not None:
                        av = interp.eval_expr(fld.init, env)
                        env.set(fld.name, av)
                ci.field_env = dict(env.vars)

        # Fixpoint inter-procedural summary computation
        for _it in range(self.max_iters):
            if self.progress_cb:
                self.progress_cb("Java fixpoint summaries: iter %d/%d (%d methods)" % (_it + 1, self.max_iters, len(self.methods)))
            changed = False
            for key, mi in self.methods.items():
                summary = self._summarize_method(mi)
                old = self.summaries.get(key)
                if old is None or old.signature() != summary.signature():
                    self.summaries[key] = summary
                    changed = True
            if not changed:
                break

        # Final verification pass
        total_files = len(self.files)
        if self.progress_cb:
            self.progress_cb("Java 5-stage proof verification (%d files)..." % total_files)
        all_findings = {}
        all_suppressed = {}
        for f_idx, fi in enumerate(self.files, 1):
            if self.progress_cb and (f_idx == total_files or f_idx % 200 == 0):
                self.progress_cb("Java 5-stage proof verification: %d/%d files" % (f_idx, total_files))
            for ci in fi.classes.values():
                for mlist in ci.methods.values():
                    for mi in mlist:
                        interp = _JavaMethodInterpreter(self, ci, method_info=mi, collect_findings=True)
                        init_env = self._initial_method_env(mi, symbolic_params=False)
                        interp.exec_block(mi.decl.body, init_env)
                        for f in interp.findings:
                            all_findings.setdefault(f.key(), f)
                        for s in interp.suppressed:
                            all_suppressed.setdefault(s.key(), s)
            if self.audit:
                for af in scan_text_secrets(fi.src, fi.filepath, rule_id="JAVA-SECRET"):
                    all_findings.setdefault(af.key(), af)

        if self.progress_cb:
            self.progress_cb("Java HTTP attack surface & whitelist mapping...")
        surface = extract_java_attack_surface(self.files)
        for bf in run_java_biz_audit(
            self.files, self.classes_by_name, surface,
            impls_by_interface=self.impls_by_interface,
            progress_cb=self.progress_cb,
        ):
            all_findings.setdefault(bf.key(), bf)

        findings_list = sorted(all_findings.values(), key=lambda x: (x.file, x.line, x.col, x.rule_id))
        finding_locs = {(f.rule_id, f.file, f.line) for f in findings_list}
        suppressed_list = [
            s for s in sorted(all_suppressed.values(), key=lambda x: (x.file, x.line, x.col, x.rule_id))
            if (s.rule_id, s.file, s.line) not in finding_locs
        ]
        return {
            "files_scanned": len(self.files),
            "parse_errors": self.parse_errors,
            "findings": findings_list,
            "suppressed": suppressed_list,
            "attack_surface": surface,
        }

    def _is_web_endpoint(self, mi):
        for ann in mi.decl.annotations:
            if _simple_name(ann.name) in WEB_ROUTE_ANNOTATIONS:
                return True
        if mi.decl.name in ("doGet", "doPost", "doPut", "doDelete", "service"):
            return True
        return False

    def _produces_html(self, mi):
        for ann in mi.decl.annotations:
            if _simple_name(ann.name) in WEB_ROUTE_ANNOTATIONS:
                prod = ann.kwargs.get("produces")
                if isinstance(prod, jp.Literal) and isinstance(prod.value, str) and "html" in prod.value.lower():
                    return True
                if isinstance(prod, jp.MemberAccess) and "HTML" in prod.attr.upper():
                    return True
        return False

    def _initial_method_env(self, mi, symbolic_params=True):
        ci = mi.cls
        env = JavaEnv(vars_map=ci.field_env, var_types=ci.field_types)
        for fname, ftype in ci.field_types.items():
            if ftype in WEB_REQUEST_TYPES:
                env.request_vars.add(fname)
            elif ftype in WEB_RESPONSE_TYPES:
                env.response_vars.add(fname)
        is_route = self._is_web_endpoint(mi)
        is_main = (mi.name == "main" and "static" in mi.decl.modifiers and len(mi.decl.params) == 1)

        for idx, p in enumerate(mi.decl.params):
            stype = _simple_name(p.type_name)
            env.var_types[p.name] = stype

            if stype in WEB_REQUEST_TYPES:
                env.request_vars.add(p.name)
                continue
            if stype in WEB_RESPONSE_TYPES:
                env.response_vars.add(p.name)
                continue

            has_web_ann = any(_simple_name(a.name) in WEB_PARAM_ANNOTATIONS for a in p.annotations)

            if not symbolic_params:
                if is_main:
                    step = _step(mi.file_info.filepath, p, "CLI args parameter `%s`" % p.name)
                    env.set(p.name, AV((Flow("local", "main(String[] %s)" % p.name, (step,)),)))
                    continue
                if has_web_ann or (is_route and stype not in ("Model", "ModelMap", "HttpSession", "Principal", "Authentication", "BindingResult", "Errors", "RedirectAttributes")):
                    is_arr = str(p.type_name or "").rstrip().endswith("[]")
                    if stype in JAVA_SAFE_TYPES and not is_arr:
                        step = _step(mi.file_info.filepath, p, "typed HTTP parameter `%s %s`" % (stype, p.name))
                        f = Flow("remote", "HTTP parameter `%s`" % p.name, (step,)).cleanse(
                            (ALL,), "Java static safe primitive/value type (%s)" % stype, "type"
                        )
                        env.set(p.name, AV((f,)))
                    else:
                        step = _step(mi.file_info.filepath, p, "HTTP parameter `%s`" % p.name)
                        env.set(p.name, AV((Flow("remote", "HTTP parameter `%s`" % p.name, (step,)),)))
                    continue
            else:
                step = _step(mi.file_info.filepath, p, "parameter `%s`" % p.name)
                f = Flow("param", idx, (step,))
                if stype in JAVA_SAFE_TYPES and not str(p.type_name or "").rstrip().endswith("[]"):
                    f = f.cleanse((ALL,), "Java static safe primitive/value type (%s)" % stype, "type")
                env.set(p.name, AV((f,)))
        return env

    def _summarize_method(self, mi):
        interp = _JavaMethodInterpreter(self, mi.cls, method_info=mi, collect_findings=False)
        env = self._initial_method_env(mi, symbolic_params=True)
        interp.exec_block(mi.decl.body, env)
        ret_av = join(interp.returns) if interp.returns else EMPTY
        return JavaFunctionSummary(ret_av=ret_av, param_sinks=interp.param_sinks)


class _JavaMethodInterpreter(object):
    def __init__(self, project, cls_info, method_info=None, collect_findings=False):
        self.proj = project
        self.cls = cls_info
        self.mi = method_info
        self.fp = cls_info.file_info.filepath
        self.collect = collect_findings
        self.returns = []
        self.param_sinks = []
        self.findings = []
        self.suppressed = []
        self._loop_exits = []

    def exec_block(self, block, env):
        if block is None:
            return
        for st in block.stmts:
            self.exec_stmt(st, env)

    def exec_stmt(self, stmt, env):
        if stmt is None:
            return
        if not env.reachable:
            if self.collect:
                self._scan_dead_stmt(stmt, env)
            return

        if isinstance(stmt, jp.Block):
            self.exec_block(stmt, env)

        elif isinstance(stmt, jp.VarDecl):
            is_arr = str(stmt.type_name or "").rstrip().endswith("[]")
            stype = _simple_name(stmt.type_name)
            env.var_types[stmt.name] = (stype + "[]") if is_arr else stype
            av = self.eval_expr(stmt.init, env) if stmt.init is not None else EMPTY
            if stmt.init is not None:
                cval = self._eval_const(stmt.init, env)
                if cval is not None:
                    env.const_vals[stmt.name] = cval
                else:
                    env.const_vals.pop(stmt.name, None)
            if stype in JAVA_SAFE_TYPES and not is_arr and av.tainted:
                av = av.cleanse((ALL,), "Java safe variable type `%s`" % stype, "type")
            step = _step(self.fp, stmt, "assigned to `%s`" % stmt.name)
            env.set(stmt.name, av.step(step))
            self._track_special_var_init(stmt.name, stype, stmt.init, env)

        elif isinstance(stmt, jp.ExprStmt):
            self.eval_expr(stmt.expr, env)
            if self._expr_terminates(stmt.expr):
                env.reachable = False

        elif isinstance(stmt, jp.ReturnStmt):
            av = self.eval_expr(stmt.value, env) if stmt.value is not None else EMPTY
            self.returns.append(av)
            if self.collect and self.mi is not None and self.proj._produces_html(self.mi):
                self._emit_sink("JAVA-XSS", stmt, "HTTP HTML response return", av, reachable=True)
            env.reachable = False

        elif isinstance(stmt, jp.ThrowStmt):
            if stmt.value is not None:
                self.eval_expr(stmt.value, env)
            env.reachable = False

        elif isinstance(stmt, jp.BreakStmt):
            if self._loop_exits:
                self._loop_exits[-1].append(env.clone())
            env.reachable = False

        elif isinstance(stmt, jp.ContinueStmt):
            env.reachable = False

        elif isinstance(stmt, jp.IfStmt):
            cbool = self._const_bool(stmt.test, env)
            if cbool is False:
                if self.collect:
                    dead = env.clone()
                    dead.reachable = False
                    self.exec_block(stmt.then_body, dead)
                if stmt.else_body is not None:
                    self.exec_block(stmt.else_body, env)
                return
            if cbool is True:
                self.exec_block(stmt.then_body, env)
                if self.collect and stmt.else_body is not None:
                    dead = env.clone()
                    dead.reachable = False
                    self.exec_block(stmt.else_body, dead)
                return

            self.eval_expr(stmt.test, env)
            t_ref, f_ref = self._extract_guards(stmt.test, env)
            t_env = env.clone().apply_refinements(t_ref)
            f_env = env.clone().apply_refinements(f_ref)
            self.exec_block(stmt.then_body, t_env)
            if stmt.else_body is not None:
                self.exec_block(stmt.else_body, f_env)
            merged = JavaEnv.join_envs(t_env, f_env)
            self._copy_env(env, merged)

        elif isinstance(stmt, jp.ForEachStmt):
            it_av = self.eval_expr(stmt.iterable, env)
            b_env = env.clone()
            stype = _simple_name(stmt.type_name)
            b_env.var_types[stmt.var_name] = stype
            v_av = it_av.without_const().step(_step(self.fp, stmt, "loop variable `%s`" % stmt.var_name))
            if stype in JAVA_SAFE_TYPES and v_av.tainted:
                v_av = v_av.cleanse((ALL,), "Java safe loop type `%s`" % stype, "type")
            b_env.set(stmt.var_name, v_av)
            self._loop_exits.append([])
            self.exec_block(stmt.body, b_env)
            exits = self._loop_exits.pop()
            acc = JavaEnv.join_envs(env, b_env)
            for ex in exits:
                ex.reachable = True
                acc = JavaEnv.join_envs(acc, ex)
            self._copy_env(env, acc)

        elif isinstance(stmt, jp.ForStmt):
            b_env = env.clone()
            if stmt.init is not None:
                if isinstance(stmt.init, jp.VarDecl):
                    self.exec_stmt(stmt.init, b_env)
                elif isinstance(stmt.init, list):
                    for s in stmt.init:
                        self.exec_stmt(s, b_env)
                else:
                    self.eval_expr(stmt.init, b_env)
            if stmt.test is not None:
                self.eval_expr(stmt.test, b_env)
            self._loop_exits.append([])
            self.exec_block(stmt.body, b_env)
            exits = self._loop_exits.pop()
            acc = JavaEnv.join_envs(env, b_env)
            for ex in exits:
                ex.reachable = True
                acc = JavaEnv.join_envs(acc, ex)
            self._copy_env(env, acc)

        elif isinstance(stmt, jp.WhileStmt):
            cbool = self._const_bool(stmt.test, env)
            if cbool is False:
                if self.collect:
                    dead = env.clone()
                    dead.reachable = False
                    self.exec_block(stmt.body, dead)
                return
            self.eval_expr(stmt.test, env)
            t_ref, f_ref = self._extract_guards(stmt.test, env)
            b_env = env.clone().apply_refinements(t_ref)
            self._loop_exits.append([])
            self.exec_block(stmt.body, b_env)
            exits = self._loop_exits.pop()
            acc = JavaEnv.join_envs(env, b_env)
            for ex in exits:
                ex.reachable = True
                acc = JavaEnv.join_envs(acc, ex)
            acc.apply_refinements(f_ref)
            self._copy_env(env, acc)

        elif isinstance(stmt, jp.TryStmt):
            t_env = env.clone()
            for res in stmt.resources:
                self.exec_stmt(res, t_env)
            self.exec_block(stmt.body, t_env)
            c_envs = [t_env]
            for cname, cblock in stmt.catches:
                ce = env.clone()
                ce.set(cname, EMPTY)
                self.exec_block(cblock, ce)
                c_envs.append(ce)
            acc = c_envs[0]
            for ce in c_envs[1:]:
                acc = JavaEnv.join_envs(acc, ce)
            if stmt.finally_body is not None:
                f_env = acc.clone()
                f_env.reachable = True
                self.exec_block(stmt.finally_body, f_env)
                if not f_env.reachable:
                    acc.reachable = False
                else:
                    acc = JavaEnv.join_envs(acc, f_env)
            self._copy_env(env, acc)

        elif isinstance(stmt, jp.SwitchStmt):
            self.eval_expr(stmt.expr, env)
            if not stmt.cases:
                return
            sw_val = self._eval_const(stmt.expr, env)
            if sw_val is not None:
                match_idx = None
                default_idx = None
                for idx, sc in enumerate(stmt.cases):
                    if sc.is_default:
                        default_idx = idx
                    for lbl in sc.labels:
                        lv = self._eval_const(lbl, env)
                        if lv is not None and lv == sw_val:
                            match_idx = idx
                            break
                    if match_idx is not None:
                        break
                start_idx = match_idx if match_idx is not None else default_idx
                if start_idx is not None:
                    self._loop_exits.append([])
                    s_env = env.clone()
                    for sc in stmt.cases[start_idx:]:
                        if not s_env.reachable:
                            break
                        self.exec_block(sc.body, s_env)
                    exits = self._loop_exits.pop()
                    if exits:
                        acc = exits[0]
                        acc.reachable = True
                        for ex in exits[1:]:
                            ex.reachable = True
                            acc = JavaEnv.join_envs(acc, ex)
                        if s_env.reachable:
                            acc = JavaEnv.join_envs(acc, s_env)
                        self._copy_env(env, acc)
                    else:
                        self._copy_env(env, s_env)
                return

            c_envs = []
            for sc in stmt.cases:
                ce = env.clone()
                self._loop_exits.append([])
                self.exec_block(sc.body, ce)
                exits = self._loop_exits.pop()
                for ex in exits:
                    ex.reachable = True
                    ce = JavaEnv.join_envs(ce, ex) if ce.reachable else ex
                ce.reachable = True
                c_envs.append(ce)
            acc = c_envs[0]
            for ce in c_envs[1:]:
                acc = JavaEnv.join_envs(acc, ce)
            self._copy_env(env, acc)

    def _copy_env(self, dst, src):
        dst.vars = src.vars
        dst.var_types = src.var_types
        dst.map_keys = src.map_keys
        dst.list_elts = src.list_elts
        dst.const_vals = src.const_vals
        dst.request_vars = src.request_vars
        dst.response_vars = src.response_vars
        dst.writer_vars = src.writer_vars
        dst.xxe_safe_vars = src.xxe_safe_vars
        dst.yaml_safe_vars = src.yaml_safe_vars
        dst.default_typing_vars = src.default_typing_vars
        dst.xstream_safe_vars = src.xstream_safe_vars
        dst.spel_safe_ctx_vars = src.spel_safe_ctx_vars
        dst.qlexpress_safe = src.qlexpress_safe
        dst.pb_cmds = src.pb_cmds
        dst.response_plain = src.response_plain
        dst.reachable = src.reachable

    def _track_special_var_init(self, var_name, stype, init_expr, env):
        if init_expr is None:
            return
        # PrintWriter / ServletOutputStream from response.getWriter()
        if isinstance(init_expr, jp.CallExpr) and isinstance(init_expr.callee, jp.MemberAccess):
            m = init_expr.callee.attr
            recv = init_expr.callee.obj
            if m in ("getWriter", "getOutputStream") and isinstance(recv, jp.Ident) and recv.name in env.response_vars:
                env.writer_vars.add(var_name)
            if m in ("asList", "of"):
                env.list_elts[var_name] = [self.eval_expr(e, env) for e in init_expr.args]
            # Propagate XXE safety from factory -> parser: db = dbf.newDocumentBuilder()
            if m in ("newDocumentBuilder", "newSAXParser", "newTransformer", "createXMLStreamReader"):
                if isinstance(recv, jp.Ident) and recv.name in env.xxe_safe_vars:
                    env.xxe_safe_vars.add(var_name)
            # Propagate SimpleEvaluationContext
            if isinstance(recv, jp.Ident) and recv.name == "SimpleEvaluationContext":
                env.spel_safe_ctx_vars.add(var_name)
            if m == "forReadOnlyDataBinding" or m == "forReadWriteDataBinding":
                env.spel_safe_ctx_vars.add(var_name)

        if isinstance(init_expr, jp.ArrayInit):
            env.list_elts[var_name] = [self.eval_expr(e, env) for e in init_expr.elts]

        if isinstance(init_expr, jp.NewExpr):
            nt = _simple_name(init_expr.type_name)
            env.var_types[var_name] = nt
            if init_expr.array_elts is not None:
                env.list_elts[var_name] = [self.eval_expr(e, env) for e in init_expr.array_elts]
            if nt == "Yaml" and init_expr.args:
                if self._has_safe_yaml_ctor(init_expr.args[0]):
                    env.yaml_safe_vars.add(var_name)
            if nt == "SimpleEvaluationContext":
                env.spel_safe_ctx_vars.add(var_name)
            if nt == "ProcessBuilder":
                cmd_avs = self._extract_cmd_elements(init_expr.args, env)
                env.pb_cmds[var_name] = cmd_avs
            if nt in ("ArrayList", "LinkedList", "Vector", "CopyOnWriteArrayList"):
                env.list_elts[var_name] = []

        if stype == "SimpleEvaluationContext":
            env.spel_safe_ctx_vars.add(var_name)

    def _has_safe_yaml_ctor(self, node):
        if isinstance(node, jp.NewExpr) and _simple_name(node.type_name) == "SafeConstructor":
            return True
        if isinstance(node, jp.Ident) and "safe" in node.name.lower():
            return True
        return False

    def _scan_dead_stmt(self, stmt, env):
        dead = env.clone()
        dead.reachable = False
        self._walk_dead(stmt, dead)

    def _walk_dead(self, node, dead_env):
        if node is None:
            return
        if isinstance(node, jp.CallExpr):
            self._eval_call(node, dead_env, reachable=False)
            return
        if isinstance(node, jp.NewExpr):
            self._eval_new(node, dead_env, reachable=False)
            return
        if isinstance(node, jp.Block):
            for s in node.stmts:
                self._walk_dead(s, dead_env)
        elif isinstance(node, jp.ExprStmt):
            self._walk_dead(node.expr, dead_env)
        elif isinstance(node, jp.VarDecl):
            self._walk_dead(node.init, dead_env)
        elif isinstance(node, jp.ReturnStmt):
            self._walk_dead(node.value, dead_env)
        elif isinstance(node, jp.IfStmt):
            self._walk_dead(node.then_body, dead_env)
            self._walk_dead(node.else_body, dead_env)

    # ------------------------------------------------------------------ expressions
    def eval_expr(self, node, env):
        if node is None:
            return EMPTY
        if isinstance(node, jp.Literal):
            if node.lit_kind == "str":
                return const_av(node.value)
            if node.lit_kind == "char":
                return const_av(node.value)
            return EMPTY
        if isinstance(node, jp.Ident):
            return env.get(node.name, self.cls.field_env)
        if isinstance(node, jp.BinOp):
            if node.op == "+":
                return concat([self.eval_expr(node.left, env), self.eval_expr(node.right, env)])
            return join([self.eval_expr(node.left, env), self.eval_expr(node.right, env)]).without_const()
        if isinstance(node, jp.UnaryOp):
            return self.eval_expr(node.operand, env)
        if isinstance(node, jp.TernaryExpr):
            cbool = self._const_bool(node.test, env)
            if cbool is True:
                return self.eval_expr(node.then_expr, env)
            if cbool is False:
                return self.eval_expr(node.else_expr, env)
            self.eval_expr(node.test, env)
            return join([self.eval_expr(node.then_expr, env), self.eval_expr(node.else_expr, env)])
        if isinstance(node, jp.CastExpr):
            av = self.eval_expr(node.expr, env)
            stype = _simple_name(node.type_name)
            if stype in JAVA_SAFE_TYPES and av.tainted:
                return av.cleanse((ALL,), "Java cast to safe type `(%s)`" % stype, "type")
            return av
        if isinstance(node, jp.SubscriptExpr):
            if isinstance(node.obj, jp.Ident) and node.obj.name in env.list_elts:
                idx_val = self._eval_const(node.index, env)
                if isinstance(idx_val, int) and 0 <= idx_val < len(env.list_elts[node.obj.name]):
                    return env.list_elts[node.obj.name][idx_val]
            return self.eval_expr(node.obj, env).without_const()
        if isinstance(node, jp.ArrayInit):
            return join([self.eval_expr(e, env) for e in node.elts]).without_const()
        if isinstance(node, jp.AssignExpr):
            rhs = self.eval_expr(node.value, env)
            if isinstance(node.target, jp.Ident):
                if node.op == "+=":
                    cur = env.get(node.target.name, self.cls.field_env)
                    res = concat([cur, rhs])
                    env.const_vals.pop(node.target.name, None)
                    env.list_elts.pop(node.target.name, None)
                else:
                    res = rhs
                    cval = self._eval_const(node.value, env)
                    if cval is not None:
                        env.const_vals[node.target.name] = cval
                    else:
                        env.const_vals.pop(node.target.name, None)
                    if isinstance(node.value, jp.ArrayInit):
                        env.list_elts[node.target.name] = [self.eval_expr(e, env) for e in node.value.elts]
                    elif isinstance(node.value, jp.NewExpr) and node.value.array_elts is not None:
                        env.list_elts[node.target.name] = [self.eval_expr(e, env) for e in node.value.array_elts]
                stype = env.var_types.get(node.target.name)
                if stype in JAVA_SAFE_TYPES and res.tainted:
                    res = res.cleanse((ALL,), "Java safe variable type `%s`" % stype, "type")
                env.set(node.target.name, res.step(_step(self.fp, node.target, "assigned to `%s`" % node.target.name)))
                return res
            if isinstance(node.target, jp.SubscriptExpr) and isinstance(node.target.obj, jp.Ident):
                arr_name = node.target.obj.name
                cur = env.get(arr_name, self.cls.field_env)
                env.set(arr_name, join([cur, rhs]).without_const())
                if arr_name in env.list_elts:
                    idx_val = self._eval_const(node.target.index, env)
                    if isinstance(idx_val, int) and 0 <= idx_val < 32:
                        elts = env.list_elts[arr_name]
                        while len(elts) <= idx_val:
                            elts.append(EMPTY)
                        elts[idx_val] = rhs
                return rhs
            return rhs
        if isinstance(node, jp.MemberAccess):
            if isinstance(node.obj, jp.Ident) and node.obj.name == "this":
                return env.get(node.attr, self.cls.field_env)
            return self.eval_expr(node.obj, env).without_const()
        if isinstance(node, jp.NewExpr):
            return self._eval_new(node, env, reachable=env.reachable)
        if isinstance(node, jp.CallExpr):
            return self._eval_call(node, env, reachable=env.reachable)
        return EMPTY

    def _eval_new(self, node, env, reachable=True):
        nt = _simple_name(node.type_name)
        if node.array_elts is not None:
            return join([self.eval_expr(e, env) for e in node.array_elts]).without_const()

        arg_avs = [self.eval_expr(a, env) for a in node.args]

        # Safe numeric/value wrappers: new BigDecimal(x), new Integer(x)
        if nt in JAVA_SAFE_NEW_TYPES:
            return join(arg_avs).cleanse((ALL,), "safe Java value constructor `new %s(...)`" % nt, "type")

        # Path traversal I/O constructors: new FileInputStream(p), new FileOutputStream(p), ...
        if nt in FILE_CTOR_TYPES and nt != "File":
            target = self._combine_file_args(arg_avs)
            self._emit_sink("JAVA-PATH", node, "new %s(...)" % nt, target, reachable=reachable)
            return target.step(_step(self.fp, node, "new %s(...)" % nt))

        # File / Path propagator (does not fire until actual I/O!)
        if nt == "File":
            combined = self._combine_file_args(arg_avs)
            return combined.step(_step(self.fp, node, "new File(...)"))

        # ProcessBuilder(cmd...)
        if nt == "ProcessBuilder":
            cmd_avs = self._extract_cmd_elements(node.args, env)
            self._check_cmd_elements(node, "new ProcessBuilder(...)", cmd_avs, reachable=reachable)
            return join(cmd_avs).without_const()

        # Apache HttpClient: new HttpGet(url), new HttpPost(url), etc.
        if nt in ("HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "HttpHead") and arg_avs:
            self._emit_sink("JAVA-SSRF", node, "new %s(...)" % nt, arg_avs[0], reachable=reachable)
            return arg_avs[0]

        # FreeMarker SSTI: new Template("name", new StringReader(tainted), cfg)
        if nt == "Template" and len(arg_avs) >= 2:
            self._emit_sink("JAVA-SSTI", node, "new Template(...)", arg_avs[1], reachable=reachable)
            return arg_avs[1]

        # Propagating wrapper constructors: URL, URI, StringReader, Scanner, ByteArrayInputStream, ObjectInputStream, XMLDecoder, StreamSource, StringBuilder
        if nt in ("URL", "URI", "StringReader", "BufferedReader", "InputStreamReader", "Scanner",
                  "ByteArrayInputStream", "ObjectInputStream", "XMLDecoder",
                  "StreamSource", "InputSource", "StringBuilder", "StringBuffer",
                  "ArrayList", "LinkedList"):
            return join(arg_avs).step(_step(self.fp, node, "new %s(...)" % nt))
        if nt == "String" and arg_avs:
            return arg_avs[0].step(_step(self.fp, node, "new String(...)"))

        return join(arg_avs).without_const() if arg_avs else EMPTY

    def _combine_file_args(self, arg_avs):
        if not arg_avs:
            return EMPTY
        if len(arg_avs) == 1:
            return arg_avs[0]
        return concat([arg_avs[0], const_av("/"), arg_avs[1]])

    def _extract_cmd_elements(self, arg_nodes, env):
        """Extract ordered command elements for ProcessBuilder / Runtime.exec(String[])."""
        if len(arg_nodes) == 1:
            a0 = arg_nodes[0]
            if isinstance(a0, jp.ArrayInit):
                return [self.eval_expr(e, env) for e in a0.elts]
            if isinstance(a0, jp.NewExpr) and a0.array_elts is not None:
                return [self.eval_expr(e, env) for e in a0.array_elts]
            if isinstance(a0, jp.Ident) and a0.name in env.list_elts and env.list_elts[a0.name]:
                return list(env.list_elts[a0.name])
            if isinstance(a0, jp.CallExpr) and isinstance(a0.callee, jp.MemberAccess):
                if a0.callee.attr in ("asList", "of"):
                    return [self.eval_expr(e, env) for e in a0.args]
            return [self.eval_expr(a0, env)]
        return [self.eval_expr(a, env) for a in arg_nodes]

    def _check_cmd_elements(self, node, sink_name, cmd_avs, reachable=True):
        if not cmd_avs:
            return
        if len(cmd_avs) == 1:
            self._emit_sink("JAVA-CMDI", node, sink_name, cmd_avs[0], reachable=reachable)
            return
        prog = cmd_avs[0]
        rest = join(cmd_avs[1:])
        if prog.tainted:
            self._emit_sink("JAVA-CMDI", node, sink_name, prog, reachable=reachable)
            return
        if (prog.const is not None and prog.const.strip().lower() in JAVA_SHELLS) or (
            prog.frags and any(fr.strip().lower() in JAVA_SHELLS for fr in prog.frags)
        ):
            self._emit_sink("JAVA-CMDI", node, sink_name, rest, reachable=reachable)
            return
        if rest.tainted:
            self._emit_sink(
                "JAVA-CMDI", node, sink_name, rest, reachable=reachable,
                position_error="Command passed as argument array/list with constant non-shell executable %r." % (prog.const,),
            )

    def _eval_call(self, node, env, reachable=True):
        arg_avs = [self.eval_expr(a, env) for a in node.args]
        dotted = _dotted(node.callee)

        # 1) Static / qualified method calls
        if dotted:
            # Local sources: System.getenv / System.getProperty
            if dotted in LOCAL_SOURCE_CALLS:
                step = _step(self.fp, node, "local source `%s(...)`" % dotted)
                return AV((Flow("local", dotted, (step,)),))

            # Type casts: Integer.parseInt, Long.parseLong, UUID.fromString, etc.
            if dotted in JAVA_TYPE_CAST_CALLS:
                return join(arg_avs).cleanse((ALL,), "Java safe type conversion `%s()`" % dotted, "type")

            # Known sanitizers
            if dotted in JAVA_SANITIZERS:
                cats = JAVA_SANITIZERS[dotted]
                return join(arg_avs).cleanse(cats, "sanitized by `%s()`" % dotted, "sanitizer")

            # String.format(fmt, args...) / String.format(Locale, fmt, args...)
            if dotted == "String.format" and arg_avs:
                d0 = _dotted(node.args[0]) or "" if node.args else ""
                if len(node.args) >= 2 and (d0.startswith("Locale.") or ".Locale." in d0):
                    return self._eval_string_format(arg_avs[1:], node.args[1:], env)
                return self._eval_string_format(arg_avs, node.args, env)

            # String.valueOf / Objects.toString / URLDecoder.decode / Base64 / Paths.get (incl. fully-qualified java.nio.file.Paths.get)
            if (dotted in ("String.valueOf", "Objects.toString", "URI.create", "Paths.get", "Path.of",
                           "URLDecoder.decode", "java.net.URLDecoder.decode",
                           "Base64.getDecoder().decode", "Arrays.asList", "List.of", "Collections.singletonList")
                    or dotted.endswith(".URLDecoder.decode") or dotted.endswith(".decodeBase64")
                    or dotted.endswith(".Paths.get") or dotted.endswith(".Path.of")):
                is_path_join = dotted in ("Paths.get", "Path.of") or dotted.endswith(".Paths.get") or dotted.endswith(".Path.of")
                return self._combine_file_args(arg_avs) if is_path_join else join(arg_avs)

            # java.nio.file.Files.* sinks (both short Files.X and FQN java.nio.file.Files.X)
            if (dotted.startswith("Files.") or ".Files." in dotted) and arg_avs:
                fm = dotted.rsplit(".", 1)[1]
                if fm in NIO_FILES_SINKS:
                    self._emit_sink("JAVA-PATH", node, "Files.%s" % fm, arg_avs[0], reachable=reachable)
                    return arg_avs[0]

            # JDBC Attack: DriverManager.getConnection(taintedJdbcUrl) (CVE-2022-21724 / MySQL / DB2 / H2 RCE)
            if (dotted == "DriverManager.getConnection" or dotted.endswith(".DriverManager.getConnection")) and arg_avs:
                self._emit_sink("JAVA-DESER", node, "DriverManager.getConnection", arg_avs[0], reachable=reachable)
                return EMPTY

            # QLExpress security strategy hardening
            if (dotted == "QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods"
                    or dotted.endswith(".QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods")):
                if node.args and isinstance(node.args[0], jp.Literal) and node.args[0].value is True:
                    env.qlexpress_safe = True
                return EMPTY

            # Fastjson: JSON.parseObject / JSON.parse
            if dotted in ("JSON.parseObject", "JSON.parse") and arg_avs:
                self._emit_sink("JAVA-DESER", node, dotted, arg_avs[0], reachable=reachable)
                return arg_avs[0]

            # OGNL / MVEL
            if dotted in ("Ognl.getValue", "MVEL.eval") and arg_avs:
                self._emit_sink("JAVA-CODEI", node, dotted, arg_avs[0], reachable=reachable)
                return arg_avs[0]

            # Velocity.evaluate(ctx, writer, logTag, templateString)
            if dotted == "Velocity.evaluate" and len(arg_avs) >= 4:
                self._emit_sink("JAVA-SSTI", node, dotted, arg_avs[3], reachable=reachable)
                return EMPTY

            # WebClient.create(url)
            if dotted == "WebClient.create" and arg_avs:
                self._emit_sink("JAVA-SSRF", node, dotted, arg_avs[0], reachable=reachable)
                return arg_avs[0]

            # HttpRequest.newBuilder(URI.create(url))
            if dotted == "HttpRequest.newBuilder" and arg_avs:
                self._emit_sink("JAVA-SSRF", node, dotted, arg_avs[0], reachable=reachable)
                return arg_avs[0]

        # 2) Member method call: recv.method(args...)
        if isinstance(node.callee, jp.MemberAccess):
            mname = node.callee.attr
            recv_node = node.callee.obj
            recv_av = self.eval_expr(recv_node, env)
            recv_name = recv_node.name if isinstance(recv_node, jp.Ident) else None
            recv_type = env.var_types.get(recv_name) if recv_name else None

            # HttpServletRequest source methods (supports request.X and this.request.X)
            is_req_recv = (
                (recv_name in env.request_vars)
                or (
                    isinstance(recv_node, jp.MemberAccess)
                    and isinstance(recv_node.obj, jp.Ident)
                    and recv_node.obj.name == "this"
                    and recv_node.attr in env.request_vars
                )
            )
            if is_req_recv and mname in REQUEST_SOURCE_METHODS:
                src_lbl = recv_name or ("%s" % recv_node.attr)
                step = _step(self.fp, node, "HTTP source `%s.%s()`" % (src_lbl, mname))
                return AV((Flow("remote", "%s.%s()" % (src_lbl, mname), (step,)),))

            # HttpServletResponse.setContentType("text/plain" / "application/json")
            if recv_name in env.response_vars and mname == "setContentType" and arg_avs:
                ct = (arg_avs[0].const or "").lower()
                if ct and "html" not in ct:
                    env.response_plain = True
                return EMPTY

            # response.getWriter() / getOutputStream()
            if recv_name in env.response_vars and mname in ("getWriter", "getOutputStream"):
                return AV((), frozenset(["__HTTP_WRITER__"]), None, None)

            # XSS sink: response.getWriter().write/print/println/printf/format/append(x) or writer.write(x)
            if mname in ("write", "print", "println", "printf", "format", "append") and arg_avs:
                is_http_writer = (
                    (recv_name in env.writer_vars)
                    or ("__HTTP_WRITER__" in recv_av.frags)
                )
                if is_http_writer:
                    pos_err = "HTTP response Content-Type is non-HTML." if env.response_plain else None
                    if mname in ("printf", "format"):
                        d0 = _dotted(node.args[0]) or "" if node.args else ""
                        if len(node.args) >= 2 and (d0.startswith("Locale.") or ".Locale." in d0):
                            target_xss = self._eval_string_format(arg_avs[1:], node.args[1:], env)
                        else:
                            target_xss = self._eval_string_format(arg_avs, node.args, env)
                    else:
                        target_xss = join(arg_avs)
                    self._emit_sink("JAVA-XSS", node, "HttpServletResponse.%s" % mname, target_xss,
                                    reachable=reachable, position_error=pos_err)
                    return EMPTY

            # XXE factory hardening: dbf.setFeature(...), dbf.setAttribute(...), xif.setProperty(...)
            if recv_name and mname in ("setFeature", "setAttribute", "setProperty") and len(arg_avs) >= 2:
                if self._is_xxe_hardening_call(node.args[0], node.args[1], arg_avs[0]):
                    env.xxe_safe_vars.add(recv_name)
                return EMPTY

            # XXE sink: docBuilder.parse(x), saxParser.parse(x, h), xmlReader.parse(x), saxBuilder.build(x), saxReader.read(x), xmlInputFactory.createXMLStreamReader(x), transformer.transform(src, res)
            if mname in ("parse", "build", "read", "createXMLStreamReader", "createXMLEventReader", "transform", "unmarshal") and arg_avs:
                _xml_method_types = {
                    "parse": ("DocumentBuilder", "SAXParser", "XMLReader", "Digester", "DOMParser"),
                    "build": ("SAXBuilder",),
                    "read": ("SAXReader",),
                    "createXMLStreamReader": ("XMLInputFactory",),
                    "createXMLEventReader": ("XMLInputFactory",),
                    "transform": ("Transformer",),
                    "unmarshal": ("Unmarshaller",),
                }
                _xml_method_names = {
                    "parse": ("xml", "docbuilder", "documentbuilder", "sax", "digester"),
                    "build": ("saxbuilder", "xmlbuilder"),
                    "read": ("saxreader", "xmlreader"),
                    "createXMLStreamReader": ("xml", "xif", "inputfactory"),
                    "createXMLEventReader": ("xml", "xif", "inputfactory"),
                    "transform": ("xmltransformer", "xslt"),
                    "unmarshal": ("unmarshaller", "jaxb"),
                }
                if recv_type:
                    is_xml_recv = recv_type in _xml_method_types[mname]
                else:
                    rn_low = (recv_name or "").lower()
                    is_xml_recv = (
                        any(k in rn_low for k in _xml_method_names[mname])
                        or (isinstance(recv_node, jp.CallExpr) and isinstance(recv_node.callee, jp.MemberAccess)
                            and recv_node.callee.attr in ("newDocumentBuilder", "newSAXParser", "newTransformer", "createXMLReader", "createUnmarshaller"))
                    )
                if is_xml_recv:
                    is_safe = self._is_xxe_safe_receiver(recv_node, env)
                    pos_err = "XML parser hardened against DTD/external entities (XXE disabled)." if is_safe else None
                    self._emit_sink("JAVA-XXE", node, "%s.%s" % (recv_type or recv_name or "XmlParser", mname),
                                    arg_avs[0], reachable=reachable, position_error=pos_err)
                    return EMPTY

            # Jackson ObjectMapper default typing toggle + readValue
            if mname in ("enableDefaultTyping", "activateDefaultTyping") and recv_name:
                env.default_typing_vars.add(recv_name)
                return recv_av
            if mname == "readValue" and arg_avs and (recv_type == "ObjectMapper" or (recv_name and "mapper" in recv_name.lower())):
                if recv_name in env.default_typing_vars:
                    self._emit_sink("JAVA-DESER", node, "ObjectMapper.readValue (defaultTyping enabled)",
                                    arg_avs[0], reachable=reachable)
                else:
                    self._emit_sink("JAVA-DESER", node, "ObjectMapper.readValue",
                                    arg_avs[0], reachable=reachable,
                                    position_error="Jackson ObjectMapper without default typing is safe against polymorphic RCE.")
                return arg_avs[0]

            # ObjectInputStream / XMLDecoder .readObject() / .readUnshared()
            if mname in ("readObject", "readUnshared"):
                self._emit_sink("JAVA-DESER", node, "%s.%s" % (recv_type or "ObjectInputStream", mname),
                                recv_av, reachable=reachable)
                return recv_av

            # SnakeYAML: yaml.load(x) / yaml.loadAs(x, cls)
            if mname in ("load", "loadAs", "loadAll") and arg_avs and (recv_type == "Yaml" or (recv_name and "yaml" in recv_name.lower())):
                is_safe = (recv_name in env.yaml_safe_vars) or (
                    isinstance(recv_node, jp.NewExpr) and recv_node.args and self._has_safe_yaml_ctor(recv_node.args[0])
                )
                pos_err = "SnakeYAML configured with SafeConstructor." if is_safe else None
                self._emit_sink("JAVA-DESER", node, "Yaml.%s" % mname, arg_avs[0],
                                reachable=reachable, position_error=pos_err)
                return arg_avs[0]

            # XStream: xstream.fromXML(x)
            if mname in ("allowTypes", "allowTypesByWildcard", "addPermission") and recv_name:
                # AnyTypePermission.ANY explicitly allows all classes (vulnerable across all XStream versions!)
                is_any_perm = False
                if mname == "addPermission" and node.args:
                    a0 = node.args[0]
                    a0_str = (_dotted(a0) or "") + (a0.type_name if isinstance(a0, jp.NewExpr) else "")
                    if "AnyTypePermission" in a0_str:
                        is_any_perm = True
                if not is_any_perm:
                    env.xstream_safe_vars.add(recv_name)
                return EMPTY
            if mname == "fromXML" and arg_avs:
                pos_err = "XStream type allowlist configured." if (recv_name in env.xstream_safe_vars) else None
                self._emit_sink("JAVA-DESER", node, "XStream.fromXML", arg_avs[0],
                                reachable=reachable, position_error=pos_err)
                return arg_avs[0]

            # Runtime.getRuntime().exec(...)
            if mname == "exec" and arg_avs:
                is_runtime = (
                    recv_type == "Runtime"
                    or (isinstance(recv_node, jp.CallExpr) and _dotted(recv_node.callee) == "Runtime.getRuntime")
                    or (recv_name and "runtime" in recv_name.lower())
                )
                if is_runtime:
                    # 1st arg is command string or String[] cmdarray; 2nd arg (optional) is envp[]
                    cmd_avs = self._extract_cmd_elements([node.args[0]], env)
                    self._check_cmd_elements(node, "Runtime.exec", cmd_avs, reachable=reachable)
                    if len(arg_avs) >= 2 and arg_avs[1].tainted:
                        self._emit_sink("JAVA-CMDI", node, "Runtime.exec (envp)", arg_avs[1], reachable=reachable)
                    return EMPTY

            # ProcessBuilder.command(...)
            is_pb_recv = (
                recv_type == "ProcessBuilder"
                or (recv_name and recv_name in env.pb_cmds)
                or (isinstance(recv_node, jp.NewExpr) and _simple_name(recv_node.type_name) == "ProcessBuilder")
            )
            if mname == "command" and arg_avs and is_pb_recv:
                cmd_avs = self._extract_cmd_elements(node.args, env)
                if recv_name:
                    env.pb_cmds[recv_name] = cmd_avs
                self._check_cmd_elements(node, "ProcessBuilder.command", cmd_avs, reachable=reachable)
                return recv_av

            # SQL sinks: Statement / Connection / JdbcTemplate / EntityManager / Session
            if mname in ("executeQuery", "executeUpdate", "execute", "addBatch", "prepareStatement", "prepareCall",
                         "query", "queryForObject", "queryForList", "queryForMap", "queryForRowSet",
                         "update", "batchUpdate", "createNativeQuery", "createQuery", "createSQLQuery"):
                is_sql = (
                    recv_type in SQL_TYPES
                    or (recv_name and (recv_name in SQL_RECEIVER_NAMES or any(s in recv_name.lower() for s in ("stmt", "jdbc", "conn", "entitymanager", "session"))))
                    or (isinstance(recv_node, jp.MemberAccess) and any(
                        s in recv_node.attr.lower() for s in ("stmt", "statement", "jdbc", "template", "conn", "entitymanager", "session")
                    ))
                    or (isinstance(recv_node, jp.CallExpr) and isinstance(recv_node.callee, jp.MemberAccess)
                        and recv_node.callee.attr in (
                            "createStatement", "prepareStatement", "getSession", "openSession",
                            "createEntityManager", "getSqlStatement", "getSqlConnection",
                            "getConnection", "getJdbcTemplate", "getEntityManager",
                        ))
                )
                if not is_sql and isinstance(recv_node, jp.CallExpr):
                    r_mi = self.proj.resolve_callee(self.cls, recv_node.callee, env, len(recv_node.args))
                    if r_mi is not None and _simple_name(r_mi.decl.return_type) in SQL_TYPES:
                        is_sql = True
                if is_sql and arg_avs:
                    # PreparedStatement.executeQuery() with 0 args is already skipped by `and arg_avs`.
                    extra_tainted = any(a.tainted for a in arg_avs[1:])
                    sink_label = recv_type or recv_name or (recv_node.attr if isinstance(recv_node, jp.MemberAccess) else "SQL")
                    self._emit_sink("JAVA-SQLI", node, "%s.%s" % (sink_label, mname),
                                    arg_avs[0], reachable=reachable, extra_tainted_args=extra_tainted)
                    return EMPTY
                if is_sql and not arg_avs:
                    return EMPTY

            # SSRF sinks: URL.openConnection / openStream
            if mname in ("openConnection", "openStream"):
                self._emit_sink("JAVA-SSRF", node, "URL.%s" % mname, recv_av, reachable=reachable)
                return EMPTY

            # SSRF sinks: RestTemplate / WebClient / HttpRequest.Builder / OkHttp Request.Builder
            if mname in HTTP_CLIENT_METHODS and arg_avs:
                is_http = (
                    recv_type in HTTP_CLIENT_TYPES
                    or (recv_name and any(k in recv_name.lower() for k in ("rest", "http", "webclient", "okhttp")))
                )
                if is_http:
                    idx = HTTP_CLIENT_METHODS[mname]
                    if idx < len(arg_avs):
                        self._emit_sink("JAVA-SSRF", node, "%s.%s" % (recv_type or recv_name or "HttpClient", mname),
                                        arg_avs[idx], reachable=reachable)
                    return EMPTY

            if mname in ("uri", "url") and arg_avs:
                # HttpRequest.newBuilder().uri(URI.create(u)) / webClient.get().uri(u) / new Request.Builder().url(u)
                self._emit_sink("JAVA-SSRF", node, "HTTP.%s" % mname, arg_avs[0], reachable=reachable)
                return arg_avs[0]

            # Code injection: ScriptEngine.eval, GroovyShell.evaluate, SpEL parseExpression().getValue()
            if mname == "eval" and arg_avs and (recv_type == "ScriptEngine" or (recv_name and "engine" in recv_name.lower())):
                self._emit_sink("JAVA-CODEI", node, "ScriptEngine.eval", arg_avs[0], reachable=reachable)
                return EMPTY
            if mname == "evaluate" and arg_avs and (recv_type == "GroovyShell" or (recv_name and "groovy" in recv_name.lower())):
                self._emit_sink("JAVA-CODEI", node, "GroovyShell.evaluate", arg_avs[0], reachable=reachable)
                return EMPTY
            # Alibaba QLExpress: runner.execute(express, context, ...)
            if mname == "execute" and arg_avs and recv_type == "ExpressRunner":
                pos_err = "QLExpressRunStrategy forbids invoking security-risk methods." if env.qlexpress_safe else None
                self._emit_sink("JAVA-CODEI", node, "ExpressRunner.execute (QLExpress)", arg_avs[0],
                                reachable=reachable, position_error=pos_err)
                return EMPTY
            if mname == "parseExpression" and arg_avs:
                return arg_avs[0].step(_step(self.fp, node, "SpEL parseExpression(...)"))
            if mname == "getValue" and (recv_type == "Expression" or (
                isinstance(recv_node, jp.CallExpr) and isinstance(recv_node.callee, jp.MemberAccess)
                and recv_node.callee.attr == "parseExpression"
            )):
                safe_ctx = False
                if node.args:
                    a0 = node.args[0]
                    if isinstance(a0, jp.Ident) and a0.name in env.spel_safe_ctx_vars:
                        safe_ctx = True
                    elif isinstance(a0, jp.CallExpr) and "SimpleEvaluationContext" in (_dotted(a0.callee) or ""):
                        safe_ctx = True
                pos_err = "SpEL evaluated with SimpleEvaluationContext (restricted)." if safe_ctx else None
                self._emit_sink("JAVA-CODEI", node, "SpEL.getValue", recv_av,
                                reachable=reachable, position_error=pos_err)
                return EMPTY

            # Thymeleaf SSTI: templateEngine.process(tpl, ctx)
            if mname == "process" and arg_avs and (recv_type in ("TemplateEngine", "SpringTemplateEngine", "ITemplateEngine")
                                                   or (recv_name and "template" in recv_name.lower())):
                self._emit_sink("JAVA-SSTI", node, "TemplateEngine.process", arg_avs[0], reachable=reachable)
                return EMPTY

            # File.delete / exists / createNewFile / mkdir / mkdirs
            if mname in ("delete", "exists", "createNewFile", "mkdir", "mkdirs") and not arg_avs and (
                recv_type == "File" or (recv_name and "file" in recv_name.lower())
            ):
                self._emit_sink("JAVA-PATH", node, "File.%s" % mname, recv_av, reachable=reachable)
                return EMPTY

            # Method-level sanitizers: path.getFileName(), encoder.encodeForHTML(x), policy.sanitize(x)
            if mname in JAVA_SANITIZERS:
                cats = JAVA_SANITIZERS[mname]
                base_av = join(arg_avs) if arg_avs else recv_av
                return base_av.cleanse(cats, "sanitized by `.%s()`" % mname, "sanitizer")

            # Index-sensitive List/ArrayList tracking: add(v) / add(i, v) / remove(i) / get(i)
            if mname == "add" and recv_name and recv_name in env.list_elts and arg_avs:
                if len(arg_avs) == 1:
                    env.list_elts[recv_name].append(arg_avs[0])
                elif len(arg_avs) >= 2:
                    idx_val = self._eval_const(node.args[0], env)
                    if isinstance(idx_val, int) and 0 <= idx_val <= len(env.list_elts[recv_name]):
                        env.list_elts[recv_name].insert(idx_val, arg_avs[1])
                    else:
                        env.list_elts[recv_name].append(arg_avs[1])
                env.set(recv_name, join([recv_av, arg_avs[-1]]).without_const())
                return EMPTY
            if mname == "remove" and recv_name and recv_name in env.list_elts and arg_avs:
                idx_val = self._eval_const(node.args[0], env)
                if isinstance(idx_val, int) and 0 <= idx_val < len(env.list_elts[recv_name]):
                    return env.list_elts[recv_name].pop(idx_val)
            if mname == "get" and recv_name and recv_name in env.list_elts and len(arg_avs) == 1:
                idx_val = self._eval_const(node.args[0], env)
                if isinstance(idx_val, int) and 0 <= idx_val < len(env.list_elts[recv_name]):
                    return env.list_elts[recv_name][idx_val]

            # Field-sensitive Map / Properties put/get/setProperty/getProperty
            if mname in ("put", "setProperty") and len(arg_avs) >= 2 and recv_name:
                if arg_avs[0].const is not None:
                    env.map_keys.setdefault(recv_name, {})[arg_avs[0].const] = arg_avs[1]
                env.set(recv_name, join([recv_av, arg_avs[1]]).without_const())
                return EMPTY
            if mname in ("get", "getOrDefault", "getProperty") and arg_avs and recv_name and recv_name in env.map_keys:
                if arg_avs[0].const is not None:
                    if arg_avs[0].const in env.map_keys[recv_name]:
                        return env.map_keys[recv_name][arg_avs[0].const]
                    return arg_avs[1] if (mname in ("getOrDefault", "getProperty") and len(arg_avs) >= 2) else EMPTY

            # StringBuilder / StringBuffer .append(x) mutator!
            if mname == "append" and arg_avs:
                res = concat([recv_av] + arg_avs)
                if recv_name:
                    env.set(recv_name, res)
                return res

            # MyBatis Mapper XML / @Select/@Update/@Delete/@Insert call check
            eff_recv_type = recv_type or (self.cls.field_types.get(recv_name) if recv_name else None)
            if eff_recv_type and (eff_recv_type, mname) in self.proj.mybatis_stmts and arg_avs:
                mb = self.proj.mybatis_stmts[(eff_recv_type, mname)]
                combined = join(arg_avs)
                # RuoYi @DataScope AOP-injected `${params.dataScope}` is framework-controlled, not raw user input
                has_data_scope_ann = bool(
                    self.mi and any(_simple_name(a.name) == "DataScope" for a in self.mi.decl.annotations)
                )
                effective_unsafe = tuple(
                    v for v in mb.unsafe_vars
                    if not (has_data_scope_ann and v.lower().endswith("datascope"))
                )
                if effective_unsafe:
                    mb_step = Step(mb.filepath, mb.line, 1, "MyBatis `${%s}` interpolation in %s.%s" % (
                        effective_unsafe[0], eff_recv_type, mname
                    ))
                    self._emit_sink(
                        "JAVA-SQLI", node,
                        "MyBatis %s.%s (${%s})" % (eff_recv_type, mname, ",".join(effective_unsafe)),
                        combined.step(mb_step),
                        reachable=reachable,
                    )
                else:
                    reason_msg = (
                        "MyBatis `${params.dataScope}` is framework-generated by `@DataScope` AOP aspect."
                        if mb.unsafe_vars and has_data_scope_ann
                        else "MyBatis statement uses safe `#{...}` parameterized binding (no `${...}`)."
                    )
                    self._emit_sink(
                        "JAVA-SQLI", node,
                        "MyBatis %s.%s" % (eff_recv_type, mname),
                        combined,
                        reachable=reachable,
                        position_error=reason_msg,
                    )
                return EMPTY

            # Inter-procedural project method call (supports Interface -> Impl polymorphism!)
            callee_mi = self.proj.resolve_callee(self.cls, node.callee, env, len(arg_avs))
            if callee_mi is not None:
                ret_av = self._apply_project_summary(callee_mi, node, arg_avs, reachable=reachable)
                # If a 0-arg DTO getter returns a field of a tainted @RequestBody object, propagate taint!
                if (not ret_av.tainted and recv_av.tainted and not arg_avs
                        and mname.startswith("get") and len(mname) > 3 and mname[3].isupper()):
                    ret_t = _simple_name(callee_mi.decl.return_type) or self.proj.resolve_dto_getter_return_type(eff_recv_type, mname)
                    if ret_t in JAVA_SAFE_TYPES:
                        return recv_av.cleanse(
                            (ALL,), "Java DTO getter `.%s()` returns safe type `%s`" % (mname, ret_t), "type"
                        )
                    return recv_av.without_const().step(_step(self.fp, node, "DTO getter `.%s()`" % mname))
                return ret_av

            # DTO / POJO / Lombok setter mutation: dto.setName(tainted)
            if mname.startswith("set") and len(mname) > 3 and mname[3].isupper() and arg_avs and recv_name:
                merged_dto = join([recv_av] + arg_avs).without_const()
                env.set(recv_name, merged_dto.step(_step(self.fp, node, "DTO setter `%s.%s(...)`" % (recv_name, mname))))
                return EMPTY

            # DTO / POJO / Lombok getter propagation: dto.getName() / dto.getId()
            if mname.startswith("get") and len(mname) > 3 and mname[3].isupper() and not arg_avs and recv_av.tainted:
                ret_t = self.proj.resolve_dto_getter_return_type(eff_recv_type, mname)
                if ret_t in JAVA_SAFE_TYPES:
                    return recv_av.cleanse(
                        (ALL,), "Java DTO getter `.%s()` returns safe type `%s`" % (mname, ret_t), "type"
                    )
                return recv_av.without_const().step(_step(self.fp, node, "DTO getter `.%s()`" % mname))

            # Chained Base64 / URL / encoding transforms (e.g. Base64.getDecoder().decode(x), encodeBase64(x))
            if mname in ("decode", "decodeBase64", "encode", "encodeBase64", "encodeBase64String",
                         "encodeBase64URLSafeString", "encodeToString", "decodeBuffer") and arg_avs:
                return arg_avs[0].step(_step(self.fp, node, "encoding transform `.%s()`" % mname))

            # Semantic auto-discovery of private/SDK SQL wrapper sinks (e.g. dbUtil.execSqlQueryToMap(sql, params))
            if (arg_avs and PRIVATE_SQL_METHOD_RE.search(mname) and mname not in NON_SQL_HELPER_METHODS
                    and (recv_name or "") not in ("log", "logger", "System", "out", "err", "String", "Pattern")):
                sql_av = arg_avs[0]
                joined_frags = " ".join(sql_av.frags) if sql_av.frags else ""
                if joined_frags and STRONG_SQL_CLAUSE_RE.search(joined_frags):
                    extra_tainted = any(a.tainted for a in arg_avs[1:])
                    sink_label = "%s.%s (private SQL wrapper)" % (recv_type or recv_name or "CustomDAO", mname)
                    self._emit_sink("JAVA-SQLI", node, sink_label, sql_av,
                                    reachable=reachable, extra_tainted_args=extra_tainted)
                    return EMPTY

            # Standard Java propagators on receiver / args
            parts = []
            if mname in JAVA_RECEIVER_PROPAGATORS:
                parts.append(recv_av)
            if mname in JAVA_ARG_PROPAGATORS:
                spec = JAVA_ARG_PROPAGATORS[mname]
                if spec == "all":
                    parts.extend(arg_avs)
                else:
                    for i in spec:
                        if i < len(arg_avs):
                            parts.append(arg_avs[i])
            if parts:
                if mname == "concat":
                    return concat(parts)
                return join(parts).without_const()
            return EMPTY

        # 3) Direct project method call: helper(args...)
        callee_mi = self.proj.resolve_callee(self.cls, node.callee, env, len(arg_avs))
        if callee_mi is not None:
            return self._apply_project_summary(callee_mi, node, arg_avs, reachable=reachable)

        return EMPTY

    def _apply_project_summary(self, callee_mi, call_node, arg_avs, reachable=True):
        summary = self.proj.summaries.get(callee_mi.key)
        if summary is None:
            return EMPTY
        call_step = _step(self.fp, call_node, "passed to `%s.%s()`" % (callee_mi.cls.name, callee_mi.name))
        for ps in summary.param_sinks:
            if 0 <= ps.param_idx < len(arg_avs):
                arg_av = arg_avs[ps.param_idx]
                if not arg_av.tainted:
                    continue
                inst_flows = tuple(_instantiate_flow(ps.param_flow, cf, call_step) for cf in arg_av.flows)
                inst_av = AV(inst_flows, arg_av.frags, arg_av.prefix, None)
                if self.collect:
                    f_list, s_list = verify_candidate(
                        rule_id=ps.rule_id, file=ps.file, line=ps.line, col=ps.col,
                        sink_name=ps.sink_name, target_av=inst_av, reachable=reachable,
                    )
                    self.findings.extend(f_list)
                    self.suppressed.extend(s_list)
                else:
                    for f in inst_flows:
                        if f.kind == "param" and isinstance(f.origin, int):
                            self.param_sinks.append(JavaParamSink(
                                f.origin, f, ps.rule_id, ps.file, ps.line, ps.col, ps.sink_name
                            ))
        return _instantiate_av(summary.ret_av, arg_avs, call_step)

    def _eval_string_format(self, arg_avs, arg_nodes=None, env=None):
        fmt_av = arg_avs[0]
        rest = list(arg_avs[1:])
        # Unpack varargs array (e.g., Object[] obj = {param, "b"}; printf("%1$s", obj))
        if len(rest) == 1 and arg_nodes and env is not None and len(arg_nodes) == 2:
            a1 = arg_nodes[1]
            if isinstance(a1, jp.Ident) and a1.name in env.list_elts and env.list_elts[a1.name]:
                rest = list(env.list_elts[a1.name])
            elif isinstance(a1, jp.NewExpr) and a1.array_elts is not None:
                rest = [self.eval_expr(e, env) for e in a1.array_elts]
        if fmt_av.const is None:
            return join([fmt_av] + rest).without_const()
        fmt = fmt_av.const
        parts = []
        last = 0
        idx = 0
        for m in PRINTF_SPEC_RE.finditer(fmt):
            if m.start() > last:
                parts.append(const_av(fmt[last:m.start()]))
            conv = m.group("conv")
            pos_str = m.group("pos")
            if conv in ("%", "n"):
                parts.append(const_av("%" if conv == "%" else "\n"))
            else:
                if pos_str is not None:
                    p_idx = int(pos_str) - 1
                    av = rest[p_idx] if 0 <= p_idx < len(rest) else EMPTY
                else:
                    av = rest[idx] if idx < len(rest) else EMPTY
                    idx += 1
                if conv in "doxXeEfgGaA":
                    av = av.cleanse((ALL,), "numeric String.format specifier `%%%s`" % conv, "type")
                parts.append(av)
            last = m.end()
        if last < len(fmt):
            parts.append(const_av(fmt[last:]))
        return concat(parts)

    def _is_xxe_hardening_call(self, arg0_node, arg1_node, arg0_av):
        feat_str = arg0_av.const or ""
        feat_ident = _dotted(arg0_node) or ""
        feat_attr = feat_ident.rsplit(".", 1)[-1] if feat_ident else ""
        if feat_str in XXE_SAFE_FEATURES or feat_attr in XXE_SAFE_CONST_NAMES:
            # For disallow-doctype-decl -> true; for external-entities/SUPPORT_DTD -> false; for ACCESS_EXTERNAL_DTD -> ""
            if isinstance(arg1_node, jp.Literal):
                if "disallow-doctype" in feat_str or feat_attr == "FEATURE_SECURE_PROCESSING":
                    return arg1_node.value is True
                if arg1_node.value is False or arg1_node.value == "":
                    return True
            if isinstance(arg1_node, jp.MemberAccess) and arg1_node.attr == "FALSE":
                return True
        return False

    def _is_xxe_safe_receiver(self, recv_node, env):
        if isinstance(recv_node, jp.Ident):
            return recv_node.name in env.xxe_safe_vars
        if isinstance(recv_node, jp.CallExpr) and isinstance(recv_node.callee, jp.MemberAccess):
            inner = recv_node.callee.obj
            if isinstance(inner, jp.Ident):
                return inner.name in env.xxe_safe_vars
        return False

    def _emit_sink(self, rule_id, node, sink_name, target_av, reachable=True,
                   position_error=None, extra_tainted_args=False):
        if not self.collect:
            if not reachable or position_error is not None or target_av is None:
                return
            for f in target_av.flows:
                if f.kind == "param" and isinstance(f.origin, int) and not f.blocked(rule_id):
                    self.param_sinks.append(JavaParamSink(
                        f.origin, f, rule_id, self.fp, node.line, node.col, sink_name
                    ))
            return

        f_list, s_list = verify_candidate(
            rule_id=rule_id,
            file=self.fp,
            line=node.line,
            col=node.col,
            sink_name=sink_name,
            target_av=target_av,
            reachable=reachable,
            position_error=position_error,
            extra_tainted_args=extra_tainted_args,
        )
        self.findings.extend(f_list)
        self.suppressed.extend(s_list)

    # ------------------------------------------------------------------ guards & helpers
    def _parse_num_lit(self, raw):
        s = str(raw).strip().rstrip("lLfFdD").replace("_", "")
        if not s:
            return None
        try:
            if s.lower().startswith("0x"):
                return int(s, 16)
            if s.lower().startswith("0b"):
                return int(s, 2)
            if "." in s or "e" in s.lower():
                return float(s)
            return int(s)
        except ValueError:
            return None

    def _eval_const(self, node, env):
        """Evaluate compile-time Java scalar constants (int/float/bool/char/String)."""
        if node is None:
            return None
        if isinstance(node, jp.Literal):
            if node.lit_kind in ("bool", "char", "str"):
                return node.value
            if node.lit_kind == "num":
                return self._parse_num_lit(node.value)
            return None
        if isinstance(node, jp.Ident):
            if node.name in env.const_vals:
                return env.const_vals[node.name]
            av = env.get(node.name, self.cls.field_env)
            if av.const is not None and not av.tainted:
                return av.const
            return None
        if isinstance(node, jp.UnaryOp):
            v = self._eval_const(node.operand, env)
            if v is None:
                return None
            if node.op == "-" and isinstance(v, (int, float)):
                return -v
            if node.op == "+" and isinstance(v, (int, float)):
                return +v
            if node.op == "!" and isinstance(v, bool):
                return not v
            return None
        if isinstance(node, jp.TernaryExpr):
            c = self._eval_const(node.test, env)
            if c is True:
                return self._eval_const(node.then_expr, env)
            if c is False:
                return self._eval_const(node.else_expr, env)
            return None
        if isinstance(node, jp.BinOp):
            lv = self._eval_const(node.left, env)
            rv = self._eval_const(node.right, env)
            if lv is None or rv is None:
                return None
            op = node.op
            try:
                if op == "+":
                    if isinstance(lv, str) or isinstance(rv, str):
                        return str(lv) + str(rv)
                    return lv + rv
                if op == "-":
                    return lv - rv
                if op == "*":
                    return lv * rv
                if op == "/":
                    if rv == 0:
                        return None
                    return lv // rv if (isinstance(lv, int) and isinstance(rv, int)) else lv / rv
                if op == "%":
                    return lv % rv if rv != 0 else None
                if op == "<":
                    return lv < rv
                if op == "<=":
                    return lv <= rv
                if op == ">":
                    return lv > rv
                if op == ">=":
                    return lv >= rv
                if op == "==":
                    return lv == rv
                if op == "!=":
                    return lv != rv
                if op == "&&":
                    return bool(lv) and bool(rv)
                if op == "||":
                    return bool(lv) or bool(rv)
            except Exception:
                return None
            return None
        if isinstance(node, jp.CallExpr) and isinstance(node.callee, jp.MemberAccess):
            recv_c = self._eval_const(node.callee.obj, env)
            m = node.callee.attr
            if isinstance(recv_c, str):
                if m == "charAt" and len(node.args) == 1:
                    idx = self._eval_const(node.args[0], env)
                    if isinstance(idx, int) and 0 <= idx < len(recv_c):
                        return recv_c[idx]
                if m == "length" and not node.args:
                    return len(recv_c)
                if m == "substring":
                    if len(node.args) == 1:
                        s_i = self._eval_const(node.args[0], env)
                        if isinstance(s_i, int) and 0 <= s_i <= len(recv_c):
                            return recv_c[s_i:]
                    elif len(node.args) == 2:
                        s_i = self._eval_const(node.args[0], env)
                        e_i = self._eval_const(node.args[1], env)
                        if isinstance(s_i, int) and isinstance(e_i, int) and 0 <= s_i <= e_i <= len(recv_c):
                            return recv_c[s_i:e_i]
                if m == "equals" and len(node.args) == 1:
                    other = self._eval_const(node.args[0], env)
                    if other is not None:
                        return recv_c == other
                if m == "indexOf" and len(node.args) == 1:
                    sub = self._eval_const(node.args[0], env)
                    if isinstance(sub, str):
                        return recv_c.find(sub)
        return None

    def _const_bool(self, node, env=None):
        if env is not None:
            v = self._eval_const(node, env)
            if isinstance(v, bool):
                return v
        if isinstance(node, jp.Literal) and node.lit_kind == "bool":
            return bool(node.value)
        if isinstance(node, jp.UnaryOp) and node.op == "!":
            inner = self._const_bool(node.operand, env)
            return (not inner) if inner is not None else None
        return None

    def _expr_terminates(self, node):
        if isinstance(node, jp.CallExpr):
            d = _dotted(node.callee)
            if d in JAVA_TERMINATORS:
                return True
        return False

    def _extract_guards(self, test, env):
        """Extract path-sensitive barrier guards (true_ref, false_ref) for Java conditions."""
        t_ref, f_ref = {}, {}

        def add(target, var, cats, text):
            target.setdefault(var, []).append((cats, text))

        if isinstance(test, jp.UnaryOp) and test.op == "!":
            it, if_ = self._extract_guards(test.operand, env)
            return if_, it

        if isinstance(test, jp.BinOp) and test.op == "&&":
            lt, _ = self._extract_guards(test.left, env)
            rt, _ = self._extract_guards(test.right, env)
            for k, v in lt.items():
                t_ref.setdefault(k, []).extend(v)
            for k, v in rt.items():
                t_ref.setdefault(k, []).extend(v)
            return t_ref, f_ref

        if isinstance(test, jp.BinOp) and test.op == "||":
            lt, lf = self._extract_guards(test.left, env)
            rt, rf = self._extract_guards(test.right, env)
            # If both sides allowlist the same variable: x.equals("a") || x.equals("b")
            for k in (set(lt) & set(rt)):
                t_ref.setdefault(k, []).extend(lt[k])
            for k, v in lf.items():
                f_ref.setdefault(k, []).extend(v)
            for k, v in rf.items():
                f_ref.setdefault(k, []).extend(v)
            return t_ref, f_ref

        if isinstance(test, jp.CallExpr) and isinstance(test.callee, jp.MemberAccess):
            m = test.callee.attr
            recv = test.callee.obj

            # 1) Allowlist: ALLOWED.contains(x) / List.of(...).contains(x) / Set.of(...).contains(x)
            if m == "contains" and len(test.args) == 1 and isinstance(test.args[0], jp.Ident):
                add(t_ref, test.args[0].name, (ALL,), "allowlist guard `.contains(%s)`" % test.args[0].name)

            # 2) Constant equality: x.equals("abc") or "abc".equals(x)
            if m in ("equals", "equalsIgnoreCase") and len(test.args) == 1:
                if isinstance(recv, jp.Ident) and isinstance(test.args[0], jp.Literal):
                    add(t_ref, recv.name, (ALL,), "constant equality guard `%s.equals(...)`" % recv.name)
                elif isinstance(recv, jp.Literal) and isinstance(test.args[0], jp.Ident):
                    add(t_ref, test.args[0].name, (ALL,), "constant equality guard `.equals(%s)`" % test.args[0].name)

            # 3) Regex validation: x.matches("^[a-zA-Z0-9_]+$") / Pattern.matches(re, x) / pattern.matcher(x).matches()
            if m == "matches":
                if isinstance(recv, jp.Ident) and len(test.args) == 1:
                    add(t_ref, recv.name, (ALL,), "regex validation guard `%s.matches(...)`" % recv.name)
                elif isinstance(recv, jp.Ident) and recv.name == "Pattern" and len(test.args) == 2 and isinstance(test.args[1], jp.Ident):
                    add(t_ref, test.args[1].name, (ALL,), "Pattern.matches validation guard on `%s`" % test.args[1].name)
                elif isinstance(recv, jp.CallExpr) and isinstance(recv.callee, jp.MemberAccess) and recv.callee.attr == "matcher":
                    if recv.args and isinstance(recv.args[0], jp.Ident):
                        add(t_ref, recv.args[0].name, (ALL,), "Pattern.matcher validation guard on `%s`" % recv.args[0].name)

            # 4) Path containment: f.getCanonicalPath().startsWith(base) / p.normalize().startsWith(base) / p.toRealPath().startsWith(base)
            if m == "startsWith" and len(test.args) == 1:
                root_var = self._path_guard_root(recv)
                if root_var:
                    add(t_ref, root_var, ("JAVA-PATH",), "canonical/normalized path prefix containment guard on `%s`" % root_var)

        return t_ref, f_ref

    def _path_guard_root(self, node):
        cur = node
        saw_norm = False
        while isinstance(cur, jp.CallExpr) and isinstance(cur.callee, jp.MemberAccess):
            if cur.callee.attr in ("getCanonicalPath", "getCanonicalFile", "normalize", "toRealPath", "toAbsolutePath"):
                saw_norm = True
            cur = cur.callee.obj
        if saw_norm and isinstance(cur, jp.Ident):
            return cur.name
        return None
