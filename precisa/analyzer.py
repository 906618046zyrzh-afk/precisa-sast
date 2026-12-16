"""Core intra- and inter-procedural taint & abstract-value dataflow analyzer for Python ASTs.

Combines concepts from:
  * CodeQL   - source->sink path witness queries & path-sensitive dominating barrier guards
  * Pysa     - fixpoint function summaries (return taint + parameterized sink summaries)
  * Semgrep  - declarative source/sink/sanitizer specifications & constant propagation
  * Bandit   - Python AST sink semantics (subprocess shell=True, yaml Loader, SQL receivers)
"""
import ast
import os
import re
from collections import namedtuple

from precisa.attack_chains import build_needs_review_queue, mine_attack_chains
from precisa.custom_rules import CustomRulesRegistry
from precisa.evidence import enrich_finding_evidence
from precisa.fullstack import build_fullstack_topology
from precisa.languages import (
    collect_source_files,
    get_language_backend,
)
from precisa.mobile import scan_android_path, scan_ios_path
from precisa.proof import SQL_KEYWORD_RE, verify_candidate
from precisa.rules import (
    ARG_METHODS,
    CALL_SINKS,
    CAT_SANITIZERS,
    IS_CHECKS,
    METHOD_SINKS,
    MUTATORS,
    PATH_JOINERS,
    PATHLIB_SINK_METHODS,
    PROPAGATORS,
    RECEIVER_METHODS,
    REQUEST_SOURCE_ATTRS,
    REQUEST_SOURCE_METHODS,
    SAFE_TYPE_NAMES,
    SAFE_YAML_LOADERS,
    SHELLS,
    SQL_RECEIVER_SUFFIXES,
    SQL_RECEIVERS,
    TERMINATORS,
    TYPE_CAST_EXCEPT,
    TYPE_CASTS,
    WEB_FRAMEWORKS,
    WEB_REQUEST_QN,
)
from precisa.secrets import scan_ast_secrets
from precisa.taint import ALL, EMPTY, HOST_FIXED_RE, AV, Flow, Step, concat, const_av, join, merge_flows

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".tox", ".mypy_cache", ".pytest_cache", "build", "dist"}
DB_MODULES = {
    "sqlite3", "psycopg2", "pymysql", "MySQLdb", "mysql", "sqlalchemy", "asyncpg",
    "aiosqlite", "pyodbc", "cx_Oracle", "oracledb", "peewee", "tortoise", "duckdb",
}
FASTAPI_PARAM_HELPERS = {
    "Query", "Form", "Body", "Header", "Cookie", "Path", "File", "UploadFile",
    "fastapi.Query", "fastapi.Form", "fastapi.Body", "fastapi.Header", "fastapi.Cookie", "fastapi.Path",
}
SAFE_ANNOTATIONS = {"int", "float", "bool", "UUID", "uuid.UUID", "Decimal", "decimal.Decimal"}
PCT_SPEC_RE = re.compile(r"%(?:\(([^)]+)\))?[#0\- +]?(?:\d+|\*)?(?:\.(?:\d+|\*))?[hlL]?([diouxXeEfFgGcrsa%])")
BRACE_SPEC_RE = re.compile(r"\{([^{}]*)\}")

ParamSink = namedtuple("ParamSink", "param_idx param_flow rule_id file line col sink_name")


class FunctionSummary(object):
    def __init__(self, ret_av=EMPTY, param_sinks=(), ret_elts=None):
        self.ret_av = ret_av
        self.param_sinks = tuple(param_sinks)
        self.ret_elts = tuple(ret_elts) if ret_elts is not None else None

    def signature(self):
        ps_sig = frozenset((ps.param_idx, ps.rule_id, ps.line, ps.param_flow.cleansed) for ps in self.param_sinks)
        elts_sig = tuple(e.signature() for e in self.ret_elts) if self.ret_elts is not None else None
        return (self.ret_av.signature(), ps_sig, elts_sig)


class Env(object):
    """Path-sensitive abstract environment mapping variables, dict keys, and attributes to AVs."""

    def __init__(self, vars_map=None, dicts_map=None, attrs_map=None, request_vars=None, reachable=True):
        self.vars = dict(vars_map or {})
        self.dicts = {k: dict(v) for k, v in (dicts_map or {}).items()}
        self.attrs = {k: dict(v) for k, v in (attrs_map or {}).items()}
        self.request_vars = set(request_vars or ())
        self.reachable = reachable

    def clone(self):
        return Env(self.vars, self.dicts, self.attrs, self.request_vars, self.reachable)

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
        dkeys = set(e1.dicts) | set(e2.dicts)
        merged_dicts = {}
        for dk in dkeys:
            m1, m2 = e1.dicts.get(dk, {}), e2.dicts.get(dk, {})
            merged_dicts[dk] = {sk: join([m1.get(sk, EMPTY), m2.get(sk, EMPTY)]) for sk in (set(m1) | set(m2))}
        akeys = set(e1.attrs) | set(e2.attrs)
        merged_attrs = {}
        for ak in akeys:
            m1, m2 = e1.attrs.get(ak, {}), e2.attrs.get(ak, {})
            merged_attrs[ak] = {sk: join([m1.get(sk, EMPTY), m2.get(sk, EMPTY)]) for sk in (set(m1) | set(m2))}
        return Env(merged_vars, merged_dicts, merged_attrs, e1.request_vars | e2.request_vars, True)


class ModuleInfo(object):
    def __init__(self, mod_name, filepath, tree):
        self.mod_name = mod_name
        self.filepath = filepath
        self.tree = tree
        self.imports = {}          # local_name -> qualified_name
        self.has_web = False
        self.has_db = False
        self.module_env = {}       # top-level constant/variable AVs
        self.functions = {}        # local_qualname -> FuncInfo


class FuncInfo(object):
    def __init__(self, module_info, qualname, node, class_name=None):
        self.mod = module_info
        self.qualname = qualname
        self.node = node
        self.class_name = class_name

    @property
    def key(self):
        return (self.mod.mod_name, self.qualname)


_HAS_AST_CONSTANT = hasattr(ast, "Constant")
_HAS_NAMED_EXPR = hasattr(ast, "NamedExpr")


def _py_const(node):
    """Return (is_const, value) across Python 3.6 - 3.13 ASTs."""
    if _HAS_AST_CONSTANT and isinstance(node, ast.Constant):
        return True, node.value
    if hasattr(ast, "Str") and isinstance(node, ast.Str):
        return True, node.s
    if hasattr(ast, "Bytes") and isinstance(node, ast.Bytes):
        return True, node.s
    if hasattr(ast, "Num") and isinstance(node, ast.Num):
        return True, node.n
    if hasattr(ast, "NameConstant") and isinstance(node, ast.NameConstant):
        return True, node.value
    return False, None


def _dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return "%s.%s" % (base, node.attr) if base else None
    return None


def _resolve_qn(dotted, imports):
    if not dotted:
        return None
    parts = dotted.split(".")
    head = parts[0]
    if head in imports:
        mapped = imports[head]
        return ".".join([mapped] + parts[1:])
    return dotted


def _step(filepath, node, msg):
    return Step(filepath, getattr(node, "lineno", 1), getattr(node, "col_offset", 0) + 1, msg)


def instantiate_flow(param_flow, caller_flow, call_step, fixed_host_prefix=None):
    """Substitute `caller_flow` into a symbolic `param_flow` from a callee summary."""
    trace = caller_flow.trace + (call_step,) + param_flow.trace
    if len(trace) > 48:
        trace = trace[:24] + trace[-24:]
    cleansed = caller_flow.cleansed | param_flow.cleansed
    reasons = caller_flow.reasons + param_flow.reasons
    out = Flow(caller_flow.kind, caller_flow.origin, trace, cleansed, reasons)
    if fixed_host_prefix and HOST_FIXED_RE.match(fixed_host_prefix):
        out = out.cleanse(("PY-SSRF",), "URL host fixed by callee prefix %r" % fixed_host_prefix[:50], "position")
    return out


def instantiate_av(ret_av, arg_avs, call_step):
    """Instantiate a callee's return `AV` with concrete caller `arg_avs`."""
    if not ret_av.flows:
        return ret_av
    new_flows = []
    for f in ret_av.flows:
        if f.kind == "param" and isinstance(f.origin, int):
            if 0 <= f.origin < len(arg_avs):
                arg_av = arg_avs[f.origin]
                for cf in arg_av.flows:
                    new_flows.append(instantiate_flow(f, cf, call_step, fixed_host_prefix=ret_av.prefix))
        else:
            new_flows.append(f.extend(call_step))
    if not new_flows:
        return AV((), ret_av.frags, ret_av.prefix, None)
    return AV(merge_flows([new_flows]), ret_av.frags, ret_av.prefix, None)


def collect_python_files(target_path):
    if os.path.isfile(target_path):
        return [os.path.abspath(target_path)], os.path.dirname(os.path.abspath(target_path))
    root = os.path.abspath(target_path)
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                out.append(os.path.join(dirpath, fn))
    return out, root


def _module_name_for(filepath, root_dir):
    rel = os.path.relpath(filepath, root_dir)
    no_ext = os.path.splitext(rel)[0]
    parts = [p for p in no_ext.split(os.sep) if p and p != "."]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) or os.path.splitext(os.path.basename(filepath))[0]


class ProjectAnalyzer(object):
    def __init__(self, audit=False, custom_rules=None, max_fixpoint_iters=5, languages=None, progress_cb=None):
        self.audit = audit
        self.custom = custom_rules or CustomRulesRegistry()
        self.max_iters = max_fixpoint_iters
        self.languages = languages
        self.progress_cb = progress_cb
        self.modules = {}           # mod_name -> ModuleInfo
        self.short_mod_map = {}     # leaf_mod_name -> mod_name
        self.functions = {}         # (mod_name, qualname) -> FuncInfo
        self.summaries = {}         # (mod_name, qualname) -> FunctionSummary
        self.parse_errors = []

    # ------------------------------------------------------------------ indexing
    def index_files(self, files, root_dir):
        for fp in files:
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    src = f.read()
                tree = ast.parse(src, filename=fp)
            except SyntaxError as e:
                self.parse_errors.append((fp, str(e)))
                continue
            mod_name = _module_name_for(fp, root_dir)
            mi = ModuleInfo(mod_name, fp, tree)
            self._index_module(mi)
            self.modules[mod_name] = mi
            leaf = mod_name.split(".")[-1]
            self.short_mod_map.setdefault(leaf, mod_name)

    def _index_module(self, mi):
        for node in ast.walk(mi.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    asname = alias.asname or alias.name.split(".")[0]
                    mi.imports[asname] = alias.name if alias.asname else alias.name.split(".")[0]
                    top = alias.name.split(".")[0]
                    if top in WEB_FRAMEWORKS:
                        mi.has_web = True
                    if top in DB_MODULES or alias.name in DB_MODULES:
                        mi.has_db = True
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level and mi.mod_name:
                    pkg_parts = mi.mod_name.split(".")[:-node.level]
                    if base:
                        base = ".".join(pkg_parts + [base]) if pkg_parts else base
                    else:
                        base = ".".join(pkg_parts)
                top = base.split(".")[0] if base else ""
                if top in WEB_FRAMEWORKS:
                    mi.has_web = True
                if top in DB_MODULES or base in DB_MODULES:
                    mi.has_db = True
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    asname = alias.asname or alias.name
                    full = "%s.%s" % (base, alias.name) if base else alias.name
                    mi.imports[asname] = full

        # Index top-level functions and class methods
        for stmt in mi.tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fi = FuncInfo(mi, stmt.name, stmt)
                mi.functions[stmt.name] = fi
                self.functions[fi.key] = fi
            elif isinstance(stmt, ast.ClassDef):
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        qn = "%s.%s" % (stmt.name, item.name)
                        fi = FuncInfo(mi, qn, item, class_name=stmt.name)
                        mi.functions[qn] = fi
                        self.functions[fi.key] = fi

    # ------------------------------------------------------------------ call resolution
    def resolve_project_callee(self, mi, func_node, current_class=None):
        if isinstance(func_node, ast.Name):
            name = func_node.id
            if name in mi.functions:
                return mi.functions[name]
            if name in mi.imports:
                target = mi.imports[name]
                if "." in target:
                    mod_part, fn_part = target.rsplit(".", 1)
                    if (mod_part, fn_part) in self.functions:
                        return self.functions[(mod_part, fn_part)]
                    mapped = self.short_mod_map.get(mod_part)
                    if mapped and (mapped, fn_part) in self.functions:
                        return self.functions[(mapped, fn_part)]
        elif isinstance(func_node, ast.Attribute):
            if isinstance(func_node.value, ast.Name):
                recv = func_node.value.id
                if recv in ("self", "cls") and current_class:
                    qn = "%s.%s" % (current_class, func_node.attr)
                    if qn in mi.functions:
                        return mi.functions[qn]
                if recv in mi.imports:
                    mod_cand = mi.imports[recv]
                    if (mod_cand, func_node.attr) in self.functions:
                        return self.functions[(mod_cand, func_node.attr)]
                    mapped = self.short_mod_map.get(mod_cand)
                    if mapped and (mapped, func_node.attr) in self.functions:
                        return self.functions[(mapped, func_node.attr)]
        return None

    # ------------------------------------------------------------------ scan entry
    def scan_path(self, target_path):
        if self.progress_cb:
            self.progress_cb("Discovering source & mobile files in %s ..." % target_path)
        files_by_lang, root_dir = collect_source_files(target_path, languages=self.languages)
        if self.progress_cb:
            summary = ", ".join("%s=%d" % (k, len(v)) for k, v in sorted(files_by_lang.items()) if v) or "0 source files"
            self.progress_cb("Discovered: %s" % summary)
        py_files = files_by_lang.get("python", [])
        if py_files:
            self.index_files(py_files, root_dir)

        # Pre-populate simple module-level constants (e.g. BASE_DIR = "/data/", SQL = "SELECT ...")
        for mi in self.modules.values():
            interp = _FuncInterpreter(self, mi, collect_findings=False)
            env = Env()
            for stmt in mi.tree.body:
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    interp.exec_stmt(stmt, env)
            mi.module_env = dict(env.vars)

        # Fixpoint iteration for inter-procedural function summaries
        for _it in range(self.max_iters):
            changed = False
            for key, fi in self.functions.items():
                summary = self._summarize_function(fi)
                old = self.summaries.get(key)
                if old is None or old.signature() != summary.signature():
                    self.summaries[key] = summary
                    changed = True
            if not changed:
                break

        # Final verification pass: collect concrete proven findings & suppressed findings
        all_findings = {}
        all_suppressed = {}

        for mi in self.modules.values():
            # Top-level module execution
            mod_interp = _FuncInterpreter(self, mi, collect_findings=True)
            mod_env = Env(vars_map=mi.module_env)
            top_stmts = [
                s for s in mi.tree.body
                if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            ]
            mod_interp.exec_block(top_stmts, mod_env)
            for f in mod_interp.findings:
                all_findings.setdefault(f.key(), f)
            for s in mod_interp.suppressed:
                all_suppressed.setdefault(s.key(), s)

            # Functions and methods
            for fi in mi.functions.values():
                fn_interp = _FuncInterpreter(self, mi, func_info=fi, collect_findings=True)
                init_env = self._initial_func_env(fi, symbolic_params=False)
                fn_interp.exec_block(fi.node.body, init_env)
                for f in fn_interp.findings:
                    all_findings.setdefault(f.key(), f)
                for s in fn_interp.suppressed:
                    all_suppressed.setdefault(s.key(), s)

            if self.audit:
                for af in scan_ast_secrets(mi.tree, mi.filepath):
                    all_findings.setdefault(af.key(), af)

        files_scanned = len(self.modules)
        files_by_language = {"python": len(self.modules)} if self.modules else {}
        all_parse_errors = list(self.parse_errors)
        all_surface = []

        # Dispatch additional registered languages (Java, JavaScript/TypeScript, etc.)
        for lang, lang_files in files_by_lang.items():
            if lang == "python" or not lang_files:
                continue
            backend = get_language_backend(lang)
            if backend is None:
                continue
            try:
                lres = backend.analyze_files(
                    lang_files, root_dir, audit=self.audit, custom_rules=self.custom, progress_cb=self.progress_cb
                )
            except TypeError:
                lres = backend.analyze_files(
                    lang_files, root_dir, audit=self.audit, custom_rules=self.custom
                )
            lcount = lres.get("files_scanned", len(lang_files))
            files_scanned += lcount
            if lcount:
                files_by_language[lang] = lcount
            all_parse_errors.extend(lres.get("parse_errors", []))
            all_surface.extend(lres.get("attack_surface", []))
            for f in lres.get("findings", []):
                all_findings.setdefault(f.key(), f)
            for s in lres.get("suppressed", []):
                all_suppressed.setdefault(s.key(), s)

        # Dispatch mobile binary & source auditors (Android APK/AAB/Kotlin + iOS IPA/Mach-O/Swift/ObjC)
        mobile_meta = {}
        lang_filter = {l.lower() for l in (self.languages or [])}
        run_android = (not lang_filter) or bool(lang_filter & {"android", "apk", "mobile"})
        run_ios = (not lang_filter) or bool(lang_filter & {"ios", "ipa", "swift", "objc", "mobile"})
        if run_android:
            ares = scan_android_path(target_path, audit=self.audit)
            if ares["files_scanned"]:
                files_scanned += ares["files_scanned"]
                files_by_language["android"] = files_by_language.get("android", 0) + ares["files_scanned"]
            for f in ares["findings"]:
                all_findings.setdefault(f.key(), f)
            if ares.get("mobile_meta"):
                mobile_meta["android"] = ares["mobile_meta"]
        if run_ios:
            ires = scan_ios_path(target_path, audit=self.audit)
            if ires["files_scanned"]:
                files_scanned += ires["files_scanned"]
                files_by_language["ios"] = files_by_language.get("ios", 0) + ires["files_scanned"]
            for f in ires["findings"]:
                all_findings.setdefault(f.key(), f)
            if ires.get("mobile_meta"):
                mobile_meta["ios"] = ires["mobile_meta"]

        if self.progress_cb:
            self.progress_cb("Reconstructing call stacks, full-stack topology & causal attack chains...")
        findings_list = sorted(all_findings.values(), key=lambda x: (x.file, x.line, x.col, x.rule_id))
        for f in findings_list:
            enrich_finding_evidence(f, attack_surface=all_surface, base_dir=root_dir)
        # Deduplicate suppressed entries if a real finding exists at the exact same rule/file/line
        finding_locs = {(f.rule_id, f.file, f.line) for f in findings_list}
        suppressed_list = [
            s for s in sorted(all_suppressed.values(), key=lambda x: (x.file, x.line, x.col, x.rule_id))
            if (s.rule_id, s.file, s.line) not in finding_locs
        ]
        result = {
            "files_scanned": files_scanned,
            "files_by_language": files_by_language,
            "parse_errors": all_parse_errors,
            "findings": findings_list,
            "suppressed": suppressed_list,
            "attack_surface": all_surface,
        }
        result["fullstack_topology"] = build_fullstack_topology(root_dir, result)
        result["attack_chains"] = mine_attack_chains(result)
        result["needs_review"] = build_needs_review_queue(result)
        if mobile_meta:
            result["mobile_meta"] = mobile_meta
        return result

    def _initial_func_env(self, fi, symbolic_params=True):
        mi = fi.mod
        node = fi.node
        env = Env(vars_map=mi.module_env)
        args = list(getattr(node.args, "posonlyargs", [])) + list(node.args.args)
        defaults = list(node.args.defaults)
        default_offset = len(args) - len(defaults)

        is_route, route_kind = self._is_web_route(mi, node)

        for idx, arg in enumerate(args):
            name = arg.arg
            if idx == 0 and fi.class_name and name in ("self", "cls"):
                continue

            ann_name = _dotted_name(arg.annotation) if arg.annotation else None
            ann_qn = _resolve_qn(ann_name, mi.imports) if ann_name else None

            # Detect FastAPI / Starlette / Django request object parameters
            if ann_qn in ("fastapi.Request", "starlette.requests.Request", "django.http.HttpRequest",
                          "rest_framework.request.Request") or (ann_name == "Request" and mi.has_web):
                env.request_vars.add(name)
                continue
            if mi.has_web and name in ("request", "req") and (idx == 0 or (idx == 1 and fi.class_name)):
                # Check if module uses Django / DRF / Starlette / aiohttp style `def view(request, ...)`
                if any(w in str(v) for v in mi.imports.values() for w in ("django", "rest_framework", "aiohttp", "starlette", "pyramid", "tornado", "sanic")):
                    env.request_vars.add(name)
                    continue

            # Check default value for FastAPI Query/Form/Body/Path(...)
            def_node = defaults[idx - default_offset] if idx >= default_offset else None
            is_fastapi_param = False
            if isinstance(def_node, ast.Call):
                 dqn = _resolve_qn(_dotted_name(def_node.func), mi.imports) or _dotted_name(def_node.func)
                 if dqn in FASTAPI_PARAM_HELPERS:
                     is_fastapi_param = True

            # Safe runtime-validated FastAPI/route primitive annotations (e.g. item_id: int)
            if (is_route or is_fastapi_param) and (ann_name in SAFE_ANNOTATIONS or ann_qn in SAFE_TYPE_NAMES):
                if not symbolic_params:
                    step = _step(mi.filepath, arg, "typed route parameter `%s: %s`" % (name, ann_name))
                    f = Flow("remote", "route parameter `%s`" % name, (step,)).cleanse(
                        (ALL,), "framework runtime type validation (%s)" % ann_name, "type"
                    )
                    env.set(name, AV((f,)))
                    continue

            if not symbolic_params and (is_route or is_fastapi_param):
                # Exclude FastAPI Depends(...) / Response / BackgroundTasks
                if isinstance(def_node, ast.Call):
                    dqn = _dotted_name(def_node.func) or ""
                    if dqn.endswith("Depends") or dqn.endswith("Security"):
                        continue
                if ann_name in ("Response", "BackgroundTasks", "WebSocket"):
                    continue
                step = _step(mi.filepath, arg, "%s parameter `%s`" % (route_kind, name))
                env.set(name, AV((Flow("remote", "%s parameter `%s`" % (route_kind, name), (step,)),)))
                continue

            if symbolic_params:
                step = _step(mi.filepath, arg, "parameter `%s`" % name)
                env.set(name, AV((Flow("param", idx, (step,)),)))
        return env

    def _is_web_route(self, mi, fn_node):
        if not mi.has_web:
            return False, ""
        for dec in fn_node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            dn = _dotted_name(target) or ""
            tail = dn.split(".")[-1]
            if tail in ("route", "get", "post", "put", "delete", "patch", "options", "head", "api_view", "expose"):
                return True, "route"
        return False, ""

    def _summarize_function(self, fi):
        interp = _FuncInterpreter(self, fi.mod, func_info=fi, collect_findings=False)
        env = self._initial_func_env(fi, symbolic_params=True)
        interp.exec_block(fi.node.body, env)
        ret_av = join(interp.returns) if interp.returns else EMPTY
        ret_elts = None
        if interp.return_tuples:
            lengths = {len(t) for t in interp.return_tuples}
            if len(lengths) == 1:
                k = next(iter(lengths))
                ret_elts = [join([t[i] for t in interp.return_tuples]) for i in range(k)]
        return FunctionSummary(ret_av=ret_av, param_sinks=interp.param_sinks, ret_elts=ret_elts)


class _FuncInterpreter(object):
    def __init__(self, project, mi, func_info=None, collect_findings=False):
        self.proj = project
        self.mi = mi
        self.fi = func_info
        self.collect = collect_findings
        self.returns = []
        self.return_tuples = []
        self.param_sinks = []
        self.findings = []
        self.suppressed = []
        self._last_call_elts = {}  # id(call_node) -> list[AV]

    @property
    def fp(self):
        return self.mi.filepath

    def qn(self, node):
        dn = _dotted_name(node)
        return _resolve_qn(dn, self.mi.imports) if dn else None

    # ------------------------------------------------------------------ statement execution
    def exec_block(self, stmts, env):
        for stmt in stmts:
            self.exec_stmt(stmt, env)

    def exec_stmt(self, stmt, env):
        if not env.reachable:
            if self.collect:
                self._scan_dead_stmt(stmt, env)
            return

        if isinstance(stmt, ast.Assign):
            val_av = self.eval_expr(stmt.value, env)
            for tgt in stmt.targets:
                self._assign_target(tgt, val_av, stmt.value, env)
            if self._expr_terminates(stmt.value):
                env.reachable = False

        elif isinstance(stmt, ast.AnnAssign):
            val_av = self.eval_expr(stmt.value, env) if stmt.value is not None else EMPTY
            if stmt.value is not None:
                self._assign_target(stmt.target, val_av, stmt.value, env)
                if self._expr_terminates(stmt.value):
                    env.reachable = False

        elif isinstance(stmt, ast.AugAssign):
            cur = self.eval_expr(stmt.target, env)
            rhs = self.eval_expr(stmt.value, env)
            if isinstance(stmt.op, ast.Add):
                res = concat([cur, rhs])
            else:
                res = join([cur, rhs]).without_const()
            self._assign_target(stmt.target, res, stmt.value, env)

        elif isinstance(stmt, ast.Expr):
            self.eval_expr(stmt.value, env)
            if self._expr_terminates(stmt.value):
                env.reachable = False

        elif isinstance(stmt, ast.Return):
            av = self.eval_expr(stmt.value, env) if stmt.value is not None else EMPTY
            self.returns.append(av)
            if isinstance(stmt.value, (ast.Tuple, ast.List)):
                self.return_tuples.append([self.eval_expr(e, env) for e in stmt.value.elts])
            elif isinstance(stmt.value, ast.Call) and id(stmt.value) in self._last_call_elts:
                self.return_tuples.append(self._last_call_elts[id(stmt.value)])
            env.reachable = False

        elif isinstance(stmt, (ast.Raise, ast.Break, ast.Continue)):
            if isinstance(stmt, ast.Raise) and stmt.exc is not None:
                self.eval_expr(stmt.exc, env)
            env.reachable = False

        elif isinstance(stmt, ast.If):
            cbool = self._const_bool(stmt.test)
            if cbool is False:
                if self.collect:
                    dead = env.clone()
                    dead.reachable = False
                    self.exec_block(stmt.body, dead)
                self.exec_block(stmt.orelse, env)
                return
            if cbool is True:
                self.exec_block(stmt.body, env)
                if self.collect:
                    dead = env.clone()
                    dead.reachable = False
                    self.exec_block(stmt.orelse, dead)
                return

            # Evaluate test expression (in case it contains calls/sinks)
            self.eval_expr(stmt.test, env)
            t_ref, f_ref = self._extract_guards(stmt.test, env)
            t_env = env.clone().apply_refinements(t_ref)
            f_env = env.clone().apply_refinements(f_ref)
            self.exec_block(stmt.body, t_env)
            self.exec_block(stmt.orelse, f_env)
            merged = Env.join_envs(t_env, f_env)
            env.vars = merged.vars
            env.dicts = merged.dicts
            env.attrs = merged.attrs
            env.request_vars = merged.request_vars
            env.reachable = merged.reachable

        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            it_av = self.eval_expr(stmt.iter, env)
            body_env = env.clone()
            self._bind_loop_target(stmt.target, it_av.without_const(), body_env)
            self.exec_block(stmt.body, body_env)
            self.exec_block(stmt.orelse, body_env)
            body_env.reachable = True
            merged = Env.join_envs(env, body_env)
            env.vars, env.dicts, env.attrs = merged.vars, merged.dicts, merged.attrs

        elif isinstance(stmt, ast.While):
            cbool = self._const_bool(stmt.test)
            if cbool is False:
                if self.collect:
                    dead = env.clone()
                    dead.reachable = False
                    self.exec_block(stmt.body, dead)
                self.exec_block(stmt.orelse, env)
                return
            self.eval_expr(stmt.test, env)
            t_ref, f_ref = self._extract_guards(stmt.test, env)
            b_env = env.clone().apply_refinements(t_ref)
            self.exec_block(stmt.body, b_env)
            b_env.reachable = True
            merged = Env.join_envs(env, b_env)
            merged.apply_refinements(f_ref)
            env.vars, env.dicts, env.attrs = merged.vars, merged.dicts, merged.attrs

        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                cav = self.eval_expr(item.context_expr, env)
                if item.optional_vars is not None:
                    self._assign_target(item.optional_vars, cav, item.context_expr, env)
            self.exec_block(stmt.body, env)

        elif isinstance(stmt, ast.Try):
            try_env = env.clone()
            self.exec_block(stmt.body, try_env)
            self.exec_block(stmt.orelse, try_env)
            handler_envs = [try_env]
            for h in stmt.handlers:
                h_env = env.clone()
                if h.name:
                    h_env.set(h.name, EMPTY)
                self.exec_block(h.body, h_env)
                handler_envs.append(h_env)
            acc = handler_envs[0]
            for he in handler_envs[1:]:
                acc = Env.join_envs(acc, he)
            if stmt.finalbody:
                f_env = acc.clone()
                f_env.reachable = True
                self.exec_block(stmt.finalbody, f_env)
                if not f_env.reachable:
                    acc.reachable = False
                else:
                    acc = Env.join_envs(acc, f_env)
            env.vars, env.dicts, env.attrs, env.reachable = acc.vars, acc.dicts, acc.attrs, acc.reachable

    def _scan_dead_stmt(self, stmt, env):
        dead_env = env.clone()
        dead_env.reachable = False
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Call):
                self._check_call_sinks(sub, dead_env, reachable=False)

    def _assign_target(self, target, val_av, rhs_node, env):
        if isinstance(target, ast.Name):
            step = _step(self.fp, target, "assigned to `%s`" % target.id)
            env.set(target.id, val_av.step(step))
            # Track dict literals per key for field-sensitive lookup
            if isinstance(rhs_node, ast.Dict):
                dmap = {}
                for k_node, v_node in zip(rhs_node.keys, rhs_node.values):
                    is_c, kv = _py_const(k_node)
                    if is_c and isinstance(kv, (str, int)):
                        dmap[str(kv)] = self.eval_expr(v_node, env)
                env.dicts[target.id] = dmap
            else:
                env.dicts.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(rhs_node, (ast.Tuple, ast.List)) and len(rhs_node.elts) == len(target.elts):
                for t_el, r_el in zip(target.elts, rhs_node.elts):
                    self._assign_target(t_el, self.eval_expr(r_el, env), r_el, env)
            elif isinstance(rhs_node, ast.Call) and id(rhs_node) in self._last_call_elts and len(self._last_call_elts[id(rhs_node)]) == len(target.elts):
                for t_el, el_av in zip(target.elts, self._last_call_elts[id(rhs_node)]):
                    self._assign_target(t_el, el_av, None, env)
            else:
                for t_el in target.elts:
                    self._assign_target(t_el, val_av.without_const(), None, env)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            dname = target.value.id
            key_str = self._const_key(target.slice)
            step = _step(self.fp, target, "stored in `%s[%s]`" % (dname, key_str or "*"))
            av_stepped = val_av.step(step)
            if key_str is not None:
                env.dicts.setdefault(dname, {})[key_str] = av_stepped
            cur = env.get(dname, self.mi.module_env)
            env.set(dname, join([cur, av_stepped]).without_const())
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            oname = target.value.id
            step = _step(self.fp, target, "stored in `%s.%s`" % (oname, target.attr))
            av_stepped = val_av.step(step)
            env.attrs.setdefault(oname, {})[target.attr] = av_stepped
            if oname != "self":
                cur = env.get(oname, self.mi.module_env)
                env.set(oname, join([cur, av_stepped]).without_const())

    def _bind_loop_target(self, target, it_av, env):
        if isinstance(target, ast.Name):
            env.set(target.id, it_av.step(_step(self.fp, target, "loop variable `%s`" % target.id)))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for el in target.elts:
                self._bind_loop_target(el, it_av, env)

    # ------------------------------------------------------------------ expression evaluation
    def eval_expr(self, node, env):
        if node is None:
            return EMPTY

        is_c, cval = _py_const(node)
        if is_c:
            if isinstance(cval, str):
                return const_av(cval)
            if isinstance(cval, bytes):
                return const_av(cval.decode("latin1", "replace"))
            return EMPTY

        if isinstance(node, ast.Name):
            return env.get(node.id, self.mi.module_env)

        if isinstance(node, ast.Await):
            return self.eval_expr(node.value, env)

        if _HAS_NAMED_EXPR and isinstance(node, ast.NamedExpr):
            av = self.eval_expr(node.value, env)
            self._assign_target(node.target, av, node.value, env)
            return av

        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                v_isc, vv = _py_const(v)
                if v_isc and isinstance(vv, str):
                    parts.append(const_av(vv))
                elif isinstance(v, ast.FormattedValue):
                    pav = self.eval_expr(v.value, env)
                    fspec = ""
                    if isinstance(v.format_spec, ast.JoinedStr):
                        fspec = "".join(
                            _py_const(c)[1] for c in v.format_spec.values
                            if _py_const(c)[0] and isinstance(_py_const(c)[1], str)
                        )
                    if fspec and fspec[-1] in "dfeEgGxob":
                        pav = pav.cleanse((ALL,), "numeric f-string format spec `:%s`" % fspec, "type")
                    parts.append(pav)
            return concat(parts)

        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add):
                return concat([self.eval_expr(node.left, env), self.eval_expr(node.right, env)])
            if isinstance(node.op, ast.Mod):
                return self._eval_percent_format(node.left, node.right, env)
            return join([self.eval_expr(node.left, env), self.eval_expr(node.right, env)]).without_const()

        if isinstance(node, ast.IfExp):
            cbool = self._const_bool(node.test)
            if cbool is True:
                return self.eval_expr(node.body, env)
            if cbool is False:
                return self.eval_expr(node.orelse, env)
            self.eval_expr(node.test, env)
            return join([self.eval_expr(node.body, env), self.eval_expr(node.orelse, env)])

        if isinstance(node, ast.BoolOp):
            return join([self.eval_expr(v, env) for v in node.values])

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return join([self.eval_expr(e, env) for e in node.elts]).without_const()

        if isinstance(node, ast.Dict):
            vals = [self.eval_expr(v, env) for v in node.values if v is not None]
            return join(vals).without_const()

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            c_env = env.clone()
            for gen in node.generators:
                it_av = self.eval_expr(gen.iter, c_env)
                self._bind_loop_target(gen.target, it_av.without_const(), c_env)
            return self.eval_expr(node.elt, c_env).without_const()

        if isinstance(node, ast.Attribute):
            return self._eval_attribute(node, env)

        if isinstance(node, ast.Subscript):
            return self._eval_subscript(node, env)

        if isinstance(node, ast.Call):
            return self._eval_call(node, env)

        return EMPTY

    def _eval_percent_format(self, left_node, right_node, env):
        lhs = self.eval_expr(left_node, env)
        if lhs.const is not None:
            fmt = lhs.const
            elts = right_node.elts if isinstance(right_node, ast.Tuple) else [right_node]
            elt_avs = [self.eval_expr(e, env) for e in elts]
            dict_map = None
            if isinstance(right_node, ast.Name) and right_node.id in env.dicts:
                dict_map = env.dicts[right_node.id]
            elif isinstance(right_node, ast.Dict):
                dict_map = {
                    str(_py_const(k)[1]): self.eval_expr(v, env)
                    for k, v in zip(right_node.keys, right_node.values)
                    if _py_const(k)[0] and isinstance(_py_const(k)[1], (str, int))
                }
            parts = []
            last = 0
            pos_idx = 0
            for m in PCT_SPEC_RE.finditer(fmt):
                if m.start() > last:
                    parts.append(const_av(fmt[last:m.start()]))
                last = m.end()
                key_name, conv = m.group(1), m.group(2)
                if conv == "%":
                    parts.append(const_av("%"))
                    continue
                if key_name is not None:
                    av = dict_map.get(key_name, elt_avs[0]) if dict_map is not None else elt_avs[0]
                else:
                    av = elt_avs[pos_idx] if pos_idx < len(elt_avs) else (elt_avs[-1] if elt_avs else EMPTY)
                    pos_idx += 1
                if conv in "diouxXeEfFgG":
                    av = av.cleanse((ALL,), "numeric printf conversion `%%%s`" % conv, "type")
                parts.append(av)
            if last < len(fmt):
                parts.append(const_av(fmt[last:]))
            return concat(parts)
        return join([lhs, self.eval_expr(right_node, env)]).without_const()

    def _eval_brace_format(self, recv_av, call_node, env):
        arg_avs = [self.eval_expr(a, env) for a in call_node.args]
        kw_avs = {kw.arg: self.eval_expr(kw.value, env) for kw in call_node.keywords if kw.arg}
        if recv_av.const is not None:
            fmt = recv_av.const
            parts = []
            last = 0
            auto_idx = 0
            for m in BRACE_SPEC_RE.finditer(fmt):
                if m.start() > last:
                    parts.append(const_av(fmt[last:m.start()]))
                last = m.end()
                spec = m.group(1)
                field, _, fmt_spec = spec.partition(":")
                field = field.split("!")[0].split(".")[0].split("[")[0]
                if field == "":
                    av = arg_avs[auto_idx] if auto_idx < len(arg_avs) else EMPTY
                    auto_idx += 1
                elif field.isdigit() and int(field) < len(arg_avs):
                    av = arg_avs[int(field)]
                elif field in kw_avs:
                    av = kw_avs[field]
                else:
                    av = join(arg_avs + list(kw_avs.values()))
                if fmt_spec and fmt_spec[-1] in "dfeEgGxob":
                    av = av.cleanse((ALL,), "numeric format spec `:%s`" % fmt_spec, "type")
                parts.append(av)
            if last < len(fmt):
                parts.append(const_av(fmt[last:]))
            return concat(parts)
        return join([recv_av] + arg_avs + list(kw_avs.values())).without_const()

    def _eval_attribute(self, node, env):
        full_qn = self.qn(node)
        if full_qn == "sys.argv":
            step = _step(self.fp, node, "CLI argument source `sys.argv`")
            return AV((Flow("local", "sys.argv", (step,)),))

        # Web framework request attributes (e.g. flask.request.args, django request.GET, fastapi req.query_params)
        base_qn = self.qn(node.value)
        base_name = node.value.id if isinstance(node.value, ast.Name) else None
        if node.attr in REQUEST_SOURCE_ATTRS:
            if base_qn in WEB_REQUEST_QN or (base_name and base_name in env.request_vars):
                label = "%s.%s" % (base_name or base_qn, node.attr)
                step = _step(self.fp, node, "HTTP request source `%s`" % label)
                return AV((Flow("remote", label, (step,)),))

        if base_name and base_name in env.attrs and node.attr in env.attrs[base_name]:
            return env.attrs[base_name][node.attr]

        base_av = self.eval_expr(node.value, env)
        if node.attr == "name" and base_av.tainted:
            # pathlib.Path(p).name strips directory components like os.path.basename
            return base_av.without_const().cleanse(
                frozenset(["PY-PATH"]), "basename via `.name` attribute", "sanitizer"
            )
        return base_av.without_const()

    def _eval_subscript(self, node, env):
        if isinstance(node.value, ast.Name) and node.value.id in env.dicts:
            k = self._const_key(node.slice)
            if k is not None and k in env.dicts[node.value.id]:
                return env.dicts[node.value.id][k]
            if k is not None:
                return EMPTY
        base_av = self.eval_expr(node.value, env)
        _ = self.eval_expr(node.slice, env)
        if base_av.tainted:
            k = self._const_key(node.slice)
            step = _step(self.fp, node, "indexed `[%r]`" % k if k is not None else "indexed subscript")
            return base_av.without_const().step(step)
        return EMPTY

    @staticmethod
    def _const_key(slice_node):
        n = slice_node
        if hasattr(ast, "Index") and isinstance(n, ast.Index):  # Python 3.8/3.9 compat
            n = n.value
        is_c, kv = _py_const(n)
        if is_c and isinstance(kv, (str, int)):
            return str(kv)
        return None

    # ------------------------------------------------------------------ calls, sources, sanitizers, sinks
    def _eval_call(self, node, env):
        qn = self.qn(node.func)
        arg_avs = [self.eval_expr(a, env) for a in node.args]
        kw_avs = {kw.arg: self.eval_expr(kw.value, env) for kw in node.keywords if kw.arg}
        star_avs = [self.eval_expr(kw.value, env) for kw in node.keywords if kw.arg is None]

        # Check sinks first (records concrete findings in collect pass, or ParamSink in summary pass)
        self._check_call_sinks(node, env, reachable=env.reachable, pre_args=arg_avs, pre_kws=kw_avs)

        # 1) Custom / builtin call sources
        if qn in ("input", "builtins.input"):
            step = _step(self.fp, node, "stdin source `input()`")
            return AV((Flow("local", "input()", (step,)),))
        if qn in self.proj.custom.extra_call_sources:
            kind = self.proj.custom.extra_call_sources[qn]
            step = _step(self.fp, node, "custom source `%s()`" % qn)
            return AV((Flow(kind, qn + "()", (step,)),))

        # Web request source methods: request.get_json(), await req.json(), req.body(), etc.
        if isinstance(node.func, ast.Attribute) and node.func.attr in REQUEST_SOURCE_METHODS:
            bqn = self.qn(node.func.value)
            bname = node.func.value.id if isinstance(node.func.value, ast.Name) else None
            if bqn in WEB_REQUEST_QN or (bname and bname in env.request_vars):
                label = "%s.%s()" % (bname or bqn, node.func.attr)
                step = _step(self.fp, node, "HTTP request source `%s`" % label)
                return AV((Flow("remote", label, (step,)),))

        # 2) Type casts (Stage 4 proof)
        if qn in TYPE_CASTS:
            combined = join(arg_avs + list(kw_avs.values()))
            exc = TYPE_CAST_EXCEPT.get(qn)
            if exc:
                cats = frozenset(r for r in ("PY-SQLI", "PY-CMDI", "PY-CODEI", "PY-DESER", "PY-PATH", "PY-SSTI", "PY-XSS"))
            else:
                cats = frozenset([ALL])
            return combined.without_const().cleanse(cats, "safe primitive type cast `%s()`" % qn, "type")

        # 3) Category sanitizers (Stage 5 proof)
        if qn in CAT_SANITIZERS:
            combined = join(arg_avs + list(kw_avs.values()))
            return combined.without_const().cleanse(
                CAT_SANITIZERS[qn], "sanitized by `%s()`" % qn, "sanitizer"
            )

        # 4) Path joiners (`os.path.join('/data', p)`)
        if qn in PATH_JOINERS and arg_avs:
            interleaved = []
            for idx, a in enumerate(arg_avs):
                if idx > 0:
                    interleaved.append(const_av("/"))
                interleaved.append(a)
            return concat(interleaved)

        # 5) Known propagators (`str`, `os.path.realpath`, `base64.b64decode`, `Path`, etc.)
        if qn in PROPAGATORS:
            return join(arg_avs + list(kw_avs.values()) + star_avs).without_const()

        # 6) Project-defined inter-procedural function call
        cur_cls = self.fi.class_name if self.fi else None
        callee = self.proj.resolve_project_callee(self.mi, node.func, current_class=cur_cls)
        if callee is not None:
            mapped_args = self._bind_call_args(callee, arg_avs, kw_avs)
            call_step = _step(self.fp, node, "passed to `%s()`" % callee.qualname)
            summary = self.proj.summaries.get(callee.key)
            if summary is not None:
                # Check callee's parameterized sinks!
                for ps in summary.param_sinks:
                    if 0 <= ps.param_idx < len(mapped_args):
                        caller_av = mapped_args[ps.param_idx]
                        if caller_av.tainted:
                            inst_flows = [
                                instantiate_flow(ps.param_flow, cf, call_step)
                                for cf in caller_av.flows
                            ]
                            inst_av = AV(merge_flows([inst_flows]))
                            self._emit_or_record_sink(
                                ps.rule_id, ps.file, ps.line, ps.col, ps.sink_name,
                                inst_av, reachable=env.reachable
                            )
                if summary.ret_elts is not None:
                    self._last_call_elts[id(node)] = [
                        instantiate_av(el_av, mapped_args, call_step) for el_av in summary.ret_elts
                    ]
                return instantiate_av(summary.ret_av, mapped_args, call_step)

        # 7) Receiver method calls (`.format`, `.join`, `.get`, `.strip`, `.append`, etc.)
        if isinstance(node.func, ast.Attribute):
            recv_av = self.eval_expr(node.func.value, env)
            mname = node.func.attr
            if mname in ("format", "format_map"):
                return self._eval_brace_format(recv_av, node, env)
            if mname == "join" and len(arg_avs) == 1:
                return join([recv_av, arg_avs[0]]).without_const()
            if mname == "get" and isinstance(node.func.value, ast.Name) and node.func.value.id in env.dicts:
                k = self._const_key(node.args[0]) if node.args else None
                if k is not None:
                    default_av = arg_avs[1] if len(arg_avs) > 1 else EMPTY
                    return join([env.dicts[node.func.value.id].get(k, EMPTY), default_av])
            if mname == "escape" and (qn in CAT_SANITIZERS or "escape" in (qn or "")):
                return join([recv_av] + arg_avs).without_const().cleanse(
                    frozenset(["PY-XSS", "PY-SSTI"]), "escaped via `.escape()`", "sanitizer"
                )
            if mname in MUTATORS and isinstance(node.func.value, ast.Name):
                vname = node.func.value.id
                mut_av = join([recv_av] + arg_avs + list(kw_avs.values())).without_const()
                env.set(vname, mut_av.step(_step(self.fp, node, "mutated via `.%s()`" % mname)))
                return EMPTY
            if mname in ARG_METHODS:
                spec = ARG_METHODS[mname]
                picked = arg_avs if spec == "all" else [arg_avs[i] for i in spec if i < len(arg_avs)]
                return join([recv_av] + picked + list(kw_avs.values())).without_const()
            if mname in RECEIVER_METHODS:
                default_extra = arg_avs[1:] if mname == "get" and len(arg_avs) > 1 else []
                return join([recv_av] + default_extra).without_const()

        return EMPTY

    @staticmethod
    def _bind_call_args(callee, arg_avs, kw_avs):
        params = [a.arg for a in (list(getattr(callee.node.args, "posonlyargs", [])) + list(callee.node.args.args))]
        offset = 1 if (callee.class_name and params and params[0] in ("self", "cls")) else 0
        out = [EMPTY] * len(params)
        for i, av in enumerate(arg_avs):
            if i + offset < len(out):
                out[i + offset] = av
        for k, av in kw_avs.items():
            if k in params:
                out[params.index(k)] = av
        return out

    # ------------------------------------------------------------------ sink checking
    def _check_call_sinks(self, node, env, reachable=True, pre_args=None, pre_kws=None):
        qn = self.qn(node.func)
        arg_avs = pre_args if pre_args is not None else [self.eval_expr(a, env) for a in node.args]
        kw_avs = pre_kws if pre_kws is not None else {
            kw.arg: self.eval_expr(kw.value, env) for kw in node.keywords if kw.arg
        }

        spec = None
        sink_name = qn
        if qn in CALL_SINKS:
            spec = CALL_SINKS[qn]
        elif isinstance(node.func, ast.Attribute):
            mname = node.func.attr
            if mname in METHOD_SINKS:
                spec = METHOD_SINKS[mname]
                sink_name = "%s.%s" % (_dotted_name(node.func.value) or "obj", mname)
            elif mname in PATHLIB_SINK_METHODS:
                # Path(tainted).read_text() / write_text() -> receiver itself carries path taint!
                recv_av = self.eval_expr(node.func.value, env)
                line = getattr(node, "lineno", 1)
                col = getattr(node, "col_offset", 0) + 1
                self._emit_or_record_sink(
                    "PY-PATH", self.fp, line, col, "Path.%s" % mname,
                    recv_av, reachable=reachable
                )
                return

        if spec is None:
            return

        rule_id, pos, kw_names, special = spec
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1

        # Locate the target dangerous argument AV
        target_av = None
        if pos < len(arg_avs):
            target_av = arg_avs[pos]
        else:
            for kwn in kw_names:
                if kwn in kw_avs:
                    target_av = kw_avs[kwn]
                    break

        other_tainted = any(
            a.tainted for idx, a in enumerate(arg_avs) if idx != pos
        ) or any(
            v.tainted for k, v in kw_avs.items() if k not in kw_names
        )

        # Special Stage-3 Sink Configuration Proofs
        pos_err = self._check_sink_special(special, node, env, target_av, arg_avs, kw_avs)
        if pos_err == "__NOT_A_SINK__":
            return

        self._emit_or_record_sink(
            rule_id, self.fp, line, col, sink_name or rule_id,
            target_av, reachable=reachable, position_error=pos_err, extra_tainted=other_tainted
        )

    def _check_sink_special(self, special, node, env, target_av, arg_avs, kw_avs):
        if special is None:
            return None

        if special == "shell":
            # subprocess.run/Popen/call: vulnerable if shell=True OR argv=["sh", "-c", tainted]
            shell_node = None
            for kw in node.keywords:
                if kw.arg == "shell":
                    shell_node = kw.value
                    break
            shell_true = False
            if shell_node is not None:
                cbool = self._const_bool(shell_node)
                shell_true = (cbool is True) or (cbool is None and self.eval_expr(shell_node, env).tainted)
            if shell_true:
                return None
            # Check explicit shell invocation list: ["sh", "-c", tainted_cmd]
            cmd_node = node.args[0] if node.args else None
            if isinstance(cmd_node, (ast.List, ast.Tuple)) and len(cmd_node.elts) >= 3:
                e0 = self.eval_expr(cmd_node.elts[0], env)
                e1 = self.eval_expr(cmd_node.elts[1], env)
                if e0.const and os.path.basename(e0.const) in SHELLS and e1.const == "-c":
                    return None
            return "subprocess invoked without shell=True (OS execve argument vector prevents shell injection)"

        if special == "yaml":
            loader_node = None
            if len(node.args) >= 2:
                loader_node = node.args[1]
            for kw in node.keywords:
                if kw.arg == "Loader":
                    loader_node = kw.value
                    break
            if loader_node is not None:
                lname = (_dotted_name(loader_node) or "").split(".")[-1]
                if lname in SAFE_YAML_LOADERS:
                    return "yaml.load configured with safe Loader `%s`" % lname
            return None

        if special == "sql":
            # Verify receiver is an actual database cursor/connection/session or query has SQL fragments
            recv_name = (_dotted_name(node.func.value) or "").lower() if isinstance(node.func, ast.Attribute) else ""
            tail = recv_name.split(".")[-1]
            is_sql_recv = (
                tail in SQL_RECEIVERS
                or any(tail.endswith(suf) for suf in SQL_RECEIVER_SUFFIXES)
                or (self.mi.has_db and tail not in ("self", "cls", ""))
            )
            has_sql_frag = target_av is not None and any(SQL_KEYWORD_RE.search(fr) for fr in target_av.frags)
            if not is_sql_recv and not has_sql_frag:
                return "__NOT_A_SINK__"
            if target_av is not None and not target_av.tainted and len(arg_avs) >= 2 and arg_avs[1].tainted:
                return "Parameterized SQL query: SQL template is untainted and user input is bound via parameters"
            return None

        if special == "django_raw":
            recv_dn = _dotted_name(node.func.value) or ""
            if not (recv_dn.endswith(".objects") or self.mi.has_web or self.mi.has_db):
                return "__NOT_A_SINK__"
            return None

        if special == "jinja_env":
            if "jinja2" not in str(list(self.mi.imports.values())):
                return "__NOT_A_SINK__"
            return None

        if special == "httpresponse":
            for kw in node.keywords:
                if kw.arg == "content_type":
                    ct_av = self.eval_expr(kw.value, env)
                    if ct_av.const and "html" not in ct_av.const.lower():
                        return "HttpResponse sets non-HTML content_type=%r" % ct_av.const
            return None

        return None

    def _emit_or_record_sink(self, rule_id, file, line, col, sink_name, target_av,
                             reachable=True, position_error=None, extra_tainted=False):
        sink_step = Step(file, line, col, "reaches sink `%s`" % sink_name)
        stepped_av = target_av.step(sink_step) if target_av is not None else None

        if not self.collect:
            # Summary pass: record symbolic parameter flows reaching valid sinks
            if reachable and position_error is None and stepped_av is not None:
                for f in stepped_av.flows:
                    if f.kind == "param" and isinstance(f.origin, int) and not f.blocked(rule_id):
                        self.param_sinks.append(ParamSink(f.origin, f, rule_id, file, line, col, sink_name))
            return

        fnds, sups = verify_candidate(
            rule_id=rule_id,
            file=file,
            line=line,
            col=col,
            sink_name=sink_name,
            target_av=stepped_av,
            reachable=reachable,
            position_error=position_error,
            extra_tainted_args=extra_tainted,
        )
        self.findings.extend(fnds)
        self.suppressed.extend(sups)

    # ------------------------------------------------------------------ control-flow & barrier guards
    def _const_bool(self, node):
        is_c, cv = _py_const(node)
        if is_c:
            return bool(cv)
        if isinstance(node, ast.Name) and node.id == "TYPE_CHECKING":
            return False
        if isinstance(node, ast.Attribute) and _dotted_name(node) == "typing.TYPE_CHECKING":
            return False
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            sub = self._const_bool(node.operand)
            return (not sub) if sub is not None else None
        return None

    def _expr_terminates(self, node):
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                qn = self.qn(sub.func) or _dotted_name(sub.func)
                if qn in TERMINATORS:
                    return True
        return False

    def _extract_guards(self, test, env):
        """Return (true_refinements, false_refinements) mapping var_name -> [(cats, reason)]."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            t_ref, f_ref = self._extract_guards(test.operand, env)
            return f_ref, t_ref

        if isinstance(test, ast.BoolOp):
            if isinstance(test.op, ast.And):
                out_t = {}
                for v in test.values:
                    tr, _ = self._extract_guards(v, env)
                    for k, lst in tr.items():
                        out_t.setdefault(k, []).extend(lst)
                return out_t, {}
            if isinstance(test.op, ast.Or):
                out_f = {}
                for v in test.values:
                    _, fr = self._extract_guards(v, env)
                    for k, lst in fr.items():
                        out_f.setdefault(k, []).extend(lst)
                return {}, out_f

        # 1) Allowlist / equality comparisons: `x in ALLOWED`, `x not in ALLOWED`, `x == "safe"`
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
            op = test.ops[0]
            left, right = test.left, test.comparators[0]
            if isinstance(left, ast.Name):
                rhs_av = self.eval_expr(right, env)
                if not rhs_av.tainted:
                    if isinstance(op, ast.In):
                        return {left.id: [((ALL,), "allowlist guard `%s in ...`" % left.id)]}, {}
                    if isinstance(op, ast.NotIn):
                        return {}, {left.id: [((ALL,), "allowlist guard `%s in ...`" % left.id)]}
                    if isinstance(op, ast.Eq):
                        return {left.id: [((ALL,), "equality guard `%s == ...`" % left.id)]}, {}
                    if isinstance(op, ast.NotEq):
                        return {}, {left.id: [((ALL,), "equality guard `%s == ...`" % left.id)]}
            # os.path.commonpath([BASE, p]) == BASE
            for side_call, other_side in ((left, right), (right, left)):
                if isinstance(side_call, ast.Call) and self.qn(side_call.func) == "os.path.commonpath":
                    if side_call.args and isinstance(side_call.args[0], (ast.List, ast.Tuple)):
                        names = [e.id for e in side_call.args[0].elts if isinstance(e, ast.Name)]
                        if not self.eval_expr(other_side, env).tainted:
                            ref = {n: [(frozenset(["PY-PATH"]), "path containment guard `os.path.commonpath`")] for n in names}
                            if isinstance(op, ast.Eq):
                                return ref, {}
                            if isinstance(op, ast.NotEq):
                                return {}, ref

        # 2) Method & function predicate guards
        if isinstance(test, ast.Call):
            qn = self.qn(test.func)
            # `x.isdigit()`, `x.isalnum()`, `x.isalpha()`, etc.
            if isinstance(test.func, ast.Attribute) and isinstance(test.func.value, ast.Name):
                vname = test.func.value.id
                mname = test.func.attr
                if mname in IS_CHECKS:
                    return {vname: [((ALL,), "character-class guard `%s.%s()`" % (vname, mname))]}, {}
                if mname in ("startswith", "is_relative_to") and test.args:
                    p_av = self.eval_expr(test.args[0], env)
                    if not p_av.tainted:
                        cats = {"PY-PATH"}
                        if p_av.const and HOST_FIXED_RE.match(p_av.const):
                            cats.add("PY-SSRF")
                        return {vname: [(frozenset(cats), "prefix containment guard `%s.%s()`" % (vname, mname))]}, {}

            # `re.fullmatch(pat, x)` or anchored `re.match(r"^...$", x)`
            if qn in ("re.fullmatch", "re.match") and len(test.args) >= 2 and isinstance(test.args[1], ast.Name):
                vname = test.args[1].id
                pat_av = self.eval_expr(test.args[0], env)
                pat = pat_av.const
                if qn == "re.fullmatch" or (pat and pat.startswith("^") and (pat.endswith("$") or pat.endswith("\\Z"))):
                    if not pat or ".*" not in pat:
                        return {vname: [((ALL,), "strict regex guard `%s(%r, %s)`" % (qn, pat or "...", vname))]}, {}

            # `isinstance(x, (int, float, bool))`
            if qn in ("isinstance", "builtins.isinstance") and len(test.args) == 2 and isinstance(test.args[0], ast.Name):
                vname = test.args[0].id
                tnode = test.args[1]
                elts = tnode.elts if isinstance(tnode, ast.Tuple) else [tnode]
                tnames = [_dotted_name(e) for e in elts]
                if tnames and all(t in SAFE_TYPE_NAMES for t in tnames):
                    return {vname: [((ALL,), "isinstance safe primitive guard on `%s`" % vname)]}, {}

        return {}, {}
