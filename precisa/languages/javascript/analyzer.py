"""Intra- and inter-procedural taint & 5-stage Zero-FP Proof analyzer for JavaScript/TypeScript."""
from collections import namedtuple

from precisa.languages.javascript import parser as jsp
from precisa.languages.javascript.rules import (
    JS_FS_SINKS,
    JS_HTTP_CLIENTS,
    JS_HTTP_METHODS,
    JS_PROPAGATOR_METHODS,
    JS_REQUEST_ATTRS,
    JS_REQUEST_NAMES,
    JS_RESPONSE_NAMES,
    JS_ROUTE_METHODS,
    JS_SAFE_TS_TYPES,
    JS_SANITIZERS,
    JS_SHELLS,
    JS_SQL_METHODS,
    JS_SQL_RECEIVERS,
    JS_TYPE_CAST_CALLS,
)
from precisa.proof import verify_candidate
from precisa.secrets import scan_text_secrets
from precisa.taint import ALL, EMPTY, HOST_FIXED_RE, SSRF_RULES, AV, Flow, Step, concat, const_av, join, merge_flows

JSParamSink = namedtuple("JSParamSink", "param_idx param_flow rule_id file line col sink_name")


class JSFunctionSummary(object):
    def __init__(self, ret_av=EMPTY, param_sinks=()):
        self.ret_av = ret_av
        self.param_sinks = tuple(param_sinks)

    def signature(self):
        ps_sig = frozenset((ps.param_idx, ps.rule_id, ps.line, ps.param_flow.cleansed) for ps in self.param_sinks)
        return (self.ret_av.signature(), ps_sig)


class JSEnv(object):
    def __init__(self, vars_map=None, request_vars=None, response_vars=None, response_plain=False, reachable=True):
        self.vars = dict(vars_map or {})
        self.request_vars = set(request_vars or ())
        self.response_vars = set(response_vars or ())
        self.response_plain = response_plain
        self.reachable = reachable

    def clone(self):
        return JSEnv(self.vars, self.request_vars, self.response_vars, self.response_plain, self.reachable)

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
                for cats, text in items:
                    cur = cur.cleanse(cats, text, "guard")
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
        merged = {k: join([e1.vars.get(k, EMPTY), e2.vars.get(k, EMPTY)]) for k in keys}
        return JSEnv(
            merged,
            e1.request_vars | e2.request_vars,
            e1.response_vars | e2.response_vars,
            e1.response_plain and e2.response_plain,
            True,
        )


class JSFileInfo(object):
    def __init__(self, filepath, program, src):
        self.filepath = filepath
        self.program = program
        self.src = src
        self.imports = {}    # local_name -> module_or_member (e.g. 'exec' -> 'child_process.exec')
        self.module_env = {} # top-level constants
        self.functions = {}  # fn_name -> JSFuncInfo


class JSFuncInfo(object):
    def __init__(self, file_info, name, decl):
        self.file_info = file_info
        self.name = name
        self.decl = decl

    @property
    def key(self):
        return (self.file_info.filepath, self.name)


def _dotted(node):
    if isinstance(node, jsp.Ident):
        return node.name
    if isinstance(node, jsp.MemberAccess):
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


class JSProjectAnalyzer(object):
    def __init__(self, audit=False, custom_rules=None, max_fixpoint_iters=5):
        self.audit = audit
        self.custom = custom_rules
        self.max_iters = max_fixpoint_iters
        self.files = []
        self.functions = {}   # key -> JSFuncInfo
        self.funcs_by_name = {}
        self.summaries = {}   # key -> JSFunctionSummary
        self.parse_errors = []

    def index_files(self, files):
        for fp in files:
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    src = f.read()
                prog = jsp.parse_js(src, filepath=fp)
            except Exception as e:
                self.parse_errors.append((fp, str(e)))
                continue
            fi = JSFileInfo(fp, prog, src)
            self._index_file(fi)
            self.files.append(fi)

    def _index_file(self, fi):
        for st in fi.program.stmts:
            if isinstance(st, jsp.ImportDecl):
                mod = st.source.strip()
                for local, orig in st.names:
                    fi.imports[local] = mod if orig in ("default", "*") else "%s.%s" % (mod, orig)
            elif isinstance(st, jsp.VarDecl) and isinstance(st.init, jsp.CallExpr):
                if isinstance(st.init.callee, jsp.Ident) and st.init.callee.name == "require" and st.init.args:
                    a0 = st.init.args[0]
                    if isinstance(a0, jsp.Literal) and a0.lit_kind == "str":
                        mod = a0.value
                        if isinstance(st.target, jsp.Ident):
                            fi.imports[st.target.name] = mod
                        elif isinstance(st.target, jsp.ObjectPattern):
                            for k, local in st.target.props:
                                fi.imports[local] = "%s.%s" % (mod, k)
            elif isinstance(st, jsp.VarDecl) and isinstance(st.target, jsp.Ident) and isinstance(st.init, jsp.FunctionDecl):
                fn = JSFuncInfo(fi, st.target.name, st.init)
                fi.functions[st.target.name] = fn
                self.functions[fn.key] = fn
                self.funcs_by_name.setdefault(st.target.name, []).append(fn)
            elif isinstance(st, jsp.FunctionDecl) and st.name and st.name != "<anon>":
                fn = JSFuncInfo(fi, st.name, st)
                fi.functions[st.name] = fn
                self.functions[fn.key] = fn
                self.funcs_by_name.setdefault(st.name, []).append(fn)

    def resolve_callee(self, fi, name):
        if name in fi.functions:
            return fi.functions[name]
        cands = self.funcs_by_name.get(name)
        return cands[0] if cands else None

    def analyze_files(self, files, root_dir):
        self.index_files(files)

        # Pre-populate top-level constants
        for fi in self.files:
            interp = _JSInterpreter(self, fi, collect_findings=False)
            env = JSEnv()
            for st in fi.program.stmts:
                if isinstance(st, jsp.VarDecl) and not isinstance(st.init, jsp.FunctionDecl):
                    interp.exec_stmt(st, env)
            fi.module_env = dict(env.vars)

        # Fixpoint function summaries
        for _it in range(self.max_iters):
            changed = False
            for key, fn in self.functions.items():
                summary = self._summarize_func(fn)
                old = self.summaries.get(key)
                if old is None or old.signature() != summary.signature():
                    self.summaries[key] = summary
                    changed = True
            if not changed:
                break

        all_findings = {}
        all_suppressed = {}
        for fi in self.files:
            # Top-level statements (includes app.get(..., (req, res) => { ... })!)
            top_interp = _JSInterpreter(self, fi, collect_findings=True)
            top_env = JSEnv(vars_map=fi.module_env)
            for st in fi.program.stmts:
                if not isinstance(st, jsp.FunctionDecl):
                    top_interp.exec_stmt(st, top_env)
            for f in top_interp.findings:
                all_findings.setdefault(f.key(), f)
            for s in top_interp.suppressed:
                all_suppressed.setdefault(s.key(), s)

            # Named functions
            for fn in fi.functions.values():
                fn_interp = _JSInterpreter(self, fi, collect_findings=True)
                init_env = self._initial_func_env(fn, symbolic_params=False)
                fn_interp.exec_body(fn.decl.body, init_env)
                for f in fn_interp.findings:
                    all_findings.setdefault(f.key(), f)
                for s in fn_interp.suppressed:
                    all_suppressed.setdefault(s.key(), s)

            if self.audit:
                for af in scan_text_secrets(fi.src, fi.filepath, rule_id="JS-SECRET"):
                    all_findings.setdefault(af.key(), af)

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
        }

    def _initial_func_env(self, fn, symbolic_params=True):
        env = JSEnv(vars_map=fn.file_info.module_env)
        for idx, p in enumerate(fn.decl.params):
            if p.name in JS_REQUEST_NAMES:
                env.request_vars.add(p.name)
                continue
            if p.name in JS_RESPONSE_NAMES:
                env.response_vars.add(p.name)
                continue
            if symbolic_params:
                step = _step(fn.file_info.filepath, p, "parameter `%s`" % p.name)
                f = Flow("param", idx, (step,))
                if p.type_name in JS_SAFE_TS_TYPES:
                    f = f.cleanse((ALL,), "TypeScript safe primitive type `%s`" % p.type_name, "type")
                env.set(p.name, AV((f,)))
        return env

    def _summarize_func(self, fn):
        interp = _JSInterpreter(self, fn.file_info, collect_findings=False)
        env = self._initial_func_env(fn, symbolic_params=True)
        interp.exec_body(fn.decl.body, env)
        ret_av = join(interp.returns) if interp.returns else EMPTY
        return JSFunctionSummary(ret_av=ret_av, param_sinks=interp.param_sinks)


class _JSInterpreter(object):
    def __init__(self, project, fi, collect_findings=False):
        self.proj = project
        self.fi = fi
        self.fp = fi.filepath
        self.collect = collect_findings
        self.returns = []
        self.param_sinks = []
        self.findings = []
        self.suppressed = []

    def resolve_qn(self, dotted):
        if not dotted:
            return None
        parts = dotted.split(".")
        head = parts[0]
        if head in self.fi.imports:
            mapped = self.fi.imports[head]
            return ".".join([mapped] + parts[1:])
        return dotted

    def exec_body(self, body, env):
        if isinstance(body, jsp.Block):
            self.exec_block(body, env)
        elif body is not None:
            av = self.eval_expr(body, env)
            self.returns.append(av)

    def exec_block(self, block, env):
        if block is None:
            return
        for st in block.stmts:
            self.exec_stmt(st, env)

    def exec_stmt(self, st, env):
        if st is None:
            return
        if not env.reachable:
            if self.collect:
                self._walk_dead(st, env)
            return

        if isinstance(st, jsp.Block):
            self.exec_block(st, env)

        elif isinstance(st, jsp.VarDecl):
            if isinstance(st.init, jsp.FunctionDecl):
                return
            av = self.eval_expr(st.init, env) if st.init is not None else EMPTY
            if isinstance(st.target, jsp.Ident):
                env.set(st.target.name, av.step(_step(self.fp, st, "assigned to `%s`" % st.target.name)))
            elif isinstance(st.target, jsp.ObjectPattern):
                # Destructuring: const { id, name } = req.query;
                for k, local in st.target.props:
                    step = _step(self.fp, st, "destructured `%s` -> `%s`" % (k, local))
                    env.set(local, av.without_const().step(step))
            elif isinstance(st.target, jsp.ArrayPattern):
                for local in st.target.names:
                    env.set(local, av.without_const().step(_step(self.fp, st, "destructured `%s`" % local)))

        elif isinstance(st, jsp.ExprStmt):
            self.eval_expr(st.expr, env)

        elif isinstance(st, jsp.ReturnStmt):
            av = self.eval_expr(st.value, env) if st.value is not None else EMPTY
            self.returns.append(av)
            env.reachable = False

        elif isinstance(st, jsp.ThrowStmt):
            if st.value is not None:
                self.eval_expr(st.value, env)
            env.reachable = False

        elif isinstance(st, (jsp.BreakStmt, jsp.ContinueStmt)):
            env.reachable = False

        elif isinstance(st, jsp.IfStmt):
            cbool = self._const_bool(st.test)
            if cbool is False:
                if self.collect:
                    dead = env.clone()
                    dead.reachable = False
                    self.exec_block(st.then_body, dead)
                if st.else_body is not None:
                    self.exec_block(st.else_body, env)
                return
            if cbool is True:
                self.exec_block(st.then_body, env)
                if self.collect and st.else_body is not None:
                    dead = env.clone()
                    dead.reachable = False
                    self.exec_block(st.else_body, dead)
                return
            self.eval_expr(st.test, env)
            t_ref, f_ref = self._extract_guards(st.test, env)
            t_env = env.clone().apply_refinements(t_ref)
            f_env = env.clone().apply_refinements(f_ref)
            self.exec_block(st.then_body, t_env)
            if st.else_body is not None:
                self.exec_block(st.else_body, f_env)
            merged = JSEnv.join_envs(t_env, f_env)
            env.vars, env.request_vars, env.response_vars = merged.vars, merged.request_vars, merged.response_vars
            env.response_plain, env.reachable = merged.response_plain, merged.reachable

        elif isinstance(st, jsp.LoopStmt):
            b_env = env.clone()
            self.exec_block(st.body, b_env)
            b_env.reachable = True
            merged = JSEnv.join_envs(env, b_env)
            env.vars = merged.vars

        elif isinstance(st, jsp.TryStmt):
            t_env = env.clone()
            self.exec_block(st.body, t_env)
            if st.catch_body is not None:
                c_env = env.clone()
                if st.catch_var:
                    c_env.set(st.catch_var, EMPTY)
                self.exec_block(st.catch_body, c_env)
                acc = JSEnv.join_envs(t_env, c_env)
            else:
                acc = t_env
            if st.finally_body is not None:
                f_env = acc.clone()
                f_env.reachable = True
                self.exec_block(st.finally_body, f_env)
                acc = JSEnv.join_envs(acc, f_env)
            env.vars, env.reachable = acc.vars, acc.reachable

    def _walk_dead(self, node, env):
        dead = env.clone()
        dead.reachable = False
        if isinstance(node, jsp.CallExpr):
            self._eval_call(node, dead, reachable=False)
        elif isinstance(node, jsp.Block):
            for s in node.stmts:
                self._walk_dead(s, dead)
        elif isinstance(node, jsp.ExprStmt):
            self._walk_dead(node.expr, dead)
        elif isinstance(node, jsp.VarDecl):
            self._walk_dead(node.init, dead)
        elif isinstance(node, jsp.ReturnStmt):
            self._walk_dead(node.value, dead)
        elif isinstance(node, jsp.IfStmt):
            self._walk_dead(node.then_body, dead)
            self._walk_dead(node.else_body, dead)

    # ------------------------------------------------------------------ expressions
    def eval_expr(self, node, env):
        if node is None:
            return EMPTY
        if isinstance(node, jsp.Literal):
            if node.lit_kind == "str":
                return const_av(node.value)
            return EMPTY
        if isinstance(node, jsp.TemplateLiteral):
            parts = [self.eval_expr(p, env) for p in node.parts]
            return concat(parts)
        if isinstance(node, jsp.Ident):
            return env.get(node.name, self.fi.module_env)
        if isinstance(node, jsp.BinOp):
            if node.op == "+":
                return concat([self.eval_expr(node.left, env), self.eval_expr(node.right, env)])
            return join([self.eval_expr(node.left, env), self.eval_expr(node.right, env)]).without_const()
        if isinstance(node, jsp.UnaryOp):
            return self.eval_expr(node.operand, env)
        if isinstance(node, jsp.TernaryExpr):
            cbool = self._const_bool(node.test)
            if cbool is True:
                return self.eval_expr(node.then_expr, env)
            if cbool is False:
                return self.eval_expr(node.else_expr, env)
            self.eval_expr(node.test, env)
            return join([self.eval_expr(node.then_expr, env), self.eval_expr(node.else_expr, env)])
        if isinstance(node, jsp.ArrayLiteral):
            return join([self.eval_expr(e, env) for e in node.elts]).without_const()
        if isinstance(node, jsp.ObjectLiteral):
            return join([self.eval_expr(v, env) for _, v in node.props]).without_const()
        if isinstance(node, jsp.SubscriptExpr):
            return self.eval_expr(node.obj, env).without_const()
        if isinstance(node, jsp.AssignExpr):
            rhs = self.eval_expr(node.value, env)
            # DOM XSS sink: el.innerHTML = tainted / el.outerHTML = tainted
            if isinstance(node.target, jsp.MemberAccess) and node.target.attr in ("innerHTML", "outerHTML"):
                self._emit_sink("JS-XSS", node, "DOM.%s" % node.target.attr, rhs, reachable=env.reachable)
                return rhs
            if isinstance(node.target, jsp.Ident):
                if node.op == "+=":
                    res = concat([env.get(node.target.name, self.fi.module_env), rhs])
                else:
                    res = rhs
                env.set(node.target.name, res.step(_step(self.fp, node.target, "assigned to `%s`" % node.target.name)))
                return res
            return rhs
        if isinstance(node, jsp.MemberAccess):
            # Local sources: process.argv, process.env
            d = _dotted(node)
            if d and (d.startswith("process.argv") or d.startswith("process.env")):
                step = _step(self.fp, node, "local source `%s`" % d)
                return AV((Flow("local", d, (step,)),))
            # Remote HTTP sources: req.query, req.body, req.params, req.headers, req.cookies
            if isinstance(node.obj, jsp.Ident) and node.obj.name in env.request_vars and node.attr in JS_REQUEST_ATTRS:
                step = _step(self.fp, node, "HTTP source `%s.%s`" % (node.obj.name, node.attr))
                return AV((Flow("remote", "%s.%s" % (node.obj.name, node.attr), (step,)),))
            # Browser DOM sources: location.search, location.hash, window.location.href
            if d in ("location.search", "location.hash", "location.href", "window.location.search", "window.location.hash", "document.cookie"):
                step = _step(self.fp, node, "DOM source `%s`" % d)
                return AV((Flow("remote", d, (step,)),))
            return self.eval_expr(node.obj, env).without_const()
        if isinstance(node, jsp.NewExpr):
            arg_avs = [self.eval_expr(a, env) for a in node.args]
            d = _dotted(node.callee) or ""
            if d == "Function" and arg_avs:
                self._emit_sink("JS-CODEI", node, "new Function(...)", arg_avs[-1], reachable=env.reachable)
            elif d == "vm.Script" and arg_avs:
                self._emit_sink("JS-CODEI", node, "new vm.Script(...)", arg_avs[0], reachable=env.reachable)
            return join(arg_avs).without_const()
        if isinstance(node, jsp.CallExpr):
            return self._eval_call(node, env, reachable=env.reachable)
        return EMPTY

    def _eval_call(self, node, env, reachable=True):
        # Express / Koa / Fastify route registration: app.get('/path', (req, res) => { ... })
        if isinstance(node.callee, jsp.MemberAccess) and node.callee.attr in JS_ROUTE_METHODS:
            for a in node.args:
                if isinstance(a, jsp.FunctionDecl):
                    self._exec_route_handler(a, env)
            if any(isinstance(a, jsp.FunctionDecl) for a in node.args):
                return EMPTY

        arg_avs = [self.eval_expr(a, env) for a in node.args]
        dotted = _dotted(node.callee)
        qn = self.resolve_qn(dotted) if dotted else None

        # 1) Type casts: Number(x), parseInt(x), Boolean(x)
        if dotted in JS_TYPE_CAST_CALLS or qn in JS_TYPE_CAST_CALLS:
            return join(arg_avs).cleanse((ALL,), "JS safe type cast `%s()`" % dotted, "type")

        # 2) Sanitizers
        if dotted in JS_SANITIZERS or qn in JS_SANITIZERS:
            cats = JS_SANITIZERS.get(dotted) or JS_SANITIZERS.get(qn)
            return join(arg_avs).cleanse(cats, "sanitized by `%s()`" % dotted, "sanitizer")

        # 3) Code injection: eval, vm.runInNewContext, vm.runInThisContext
        if qn in ("eval", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext") and arg_avs:
            self._emit_sink("JS-CODEI", node, qn, arg_avs[0], reachable=reachable)
            return EMPTY

        # 4) Command injection: child_process.exec / execSync / spawn / spawnSync / execFile / execFileSync
        if qn in ("child_process.exec", "child_process.execSync", "exec", "execSync") and arg_avs:
            self._emit_sink("JS-CMDI", node, qn, arg_avs[0], reachable=reachable)
            return EMPTY
        if qn in ("child_process.spawn", "child_process.spawnSync", "child_process.execFile",
                  "child_process.execFileSync", "spawn", "spawnSync", "execFile", "execFileSync") and arg_avs:
            shell_true = self._has_shell_true_opt(node.args)
            prog = arg_avs[0]
            rest = join(arg_avs[1:]) if len(arg_avs) > 1 else EMPTY
            if prog.tainted:
                self._emit_sink("JS-CMDI", node, qn, prog, reachable=reachable)
            elif shell_true or (prog.const is not None and prog.const.strip().lower() in JS_SHELLS):
                self._emit_sink("JS-CMDI", node, qn, rest, reachable=reachable)
            elif rest.tainted:
                self._emit_sink("JS-CMDI", node, qn, rest, reachable=reachable,
                                position_error="Argument array passed to %s without shell: true." % qn)
            return EMPTY

        # 5) Deserialization: node-serialize.unserialize / unserialize
        if qn in ("node-serialize.unserialize", "unserialize") and arg_avs:
            self._emit_sink("JS-DESER", node, qn, arg_avs[0], reachable=reachable)
            return arg_avs[0]
        if dotted == "JSON.parse":
            return join(arg_avs).without_const()

        # 6) Path traversal: fs.*, path.join / path.resolve (propagators), res.sendFile
        if qn and qn.startswith("fs.") and qn.split(".", 1)[1] in JS_FS_SINKS and arg_avs:
            self._emit_sink("JS-PATH", node, qn, arg_avs[0], reachable=reachable)
            return arg_avs[0]
        if qn in ("path.join", "path.resolve", "join", "resolve") and arg_avs:
            parts = []
            for idx, a in enumerate(arg_avs):
                if idx > 0:
                    parts.append(const_av("/"))
                parts.append(a)
            return concat(parts)

        # 7) SSRF: fetch, axios.*, http.get, https.get, got
        if qn in ("fetch", "got", "axios") and arg_avs:
            self._emit_sink("JS-SSRF", node, qn, arg_avs[0], reachable=reachable)
            return EMPTY
        if qn and "." in qn:
            mod_p, meth_p = qn.split(".", 1)
            if mod_p in JS_HTTP_CLIENTS and meth_p in JS_HTTP_METHODS and arg_avs:
                self._emit_sink("JS-SSRF", node, qn, arg_avs[0], reachable=reachable)
                return EMPTY

        # 8) SSTI: ejs.render, pug.render, nunjucks.renderString, Handlebars.compile
        if qn in ("ejs.render", "pug.render", "nunjucks.renderString", "handlebars.compile", "Handlebars.compile") and arg_avs:
            extra_tainted = any(a.tainted for a in arg_avs[1:])
            self._emit_sink("JS-SSTI", node, qn, arg_avs[0], reachable=reachable, extra_tainted_args=extra_tainted)
            return EMPTY

        # 9) Member calls on objects (res.send, res.json, db.query, document.write, etc.)
        if isinstance(node.callee, jsp.MemberAccess):
            m = node.callee.attr
            recv = node.callee.obj
            recv_name = recv.name if isinstance(recv, jsp.Ident) else None
            recv_av = self.eval_expr(recv, env)

            # Response content type: res.type('text/plain') / res.setHeader('Content-Type', 'application/json')
            if recv_name in env.response_vars:
                if m in ("type", "contentType") and arg_avs:
                    ct = (arg_avs[0].const or "").lower()
                    if ct and "html" not in ct:
                        env.response_plain = True
                    return recv_av
                if m in ("json", "jsonp"):
                    return EMPTY
                if m == "sendFile" and arg_avs:
                    self._emit_sink("JS-PATH", node, "res.sendFile", arg_avs[0], reachable=reachable)
                    return EMPTY
                if m in ("send", "write", "end") and arg_avs:
                    pos_err = "Response Content-Type is non-HTML." if env.response_plain else None
                    self._emit_sink("JS-XSS", node, "res.%s" % m, arg_avs[0],
                                    reachable=reachable, position_error=pos_err)
                    return EMPTY

            if dotted in ("document.write", "document.writeln") and arg_avs:
                self._emit_sink("JS-XSS", node, dotted, arg_avs[0], reachable=reachable)
                return EMPTY

            # SQL sinks: db.query / pool.query / sequelize.query / knex.raw / prisma.$queryRawUnsafe
            if m in JS_SQL_METHODS and arg_avs:
                is_sql = (recv_name and (recv_name in JS_SQL_RECEIVERS or any(s in recv_name.lower() for s in ("db", "pool", "conn", "sql", "prisma", "knex", "sequelize"))))
                if is_sql:
                    extra_tainted = any(a.tainted for a in arg_avs[1:])
                    self._emit_sink("JS-SQLI", node, "%s.%s" % (recv_name or "db", m),
                                    arg_avs[0], reachable=reachable, extra_tainted_args=extra_tainted)
                    return EMPTY

            # Standard string/array propagators
            if m in JS_PROPAGATOR_METHODS:
                if m == "concat":
                    return concat([recv_av] + arg_avs)
                return join([recv_av] + arg_avs).without_const()

        # 10) Inter-procedural project function call
        if isinstance(node.callee, jsp.Ident):
            callee_fn = self.proj.resolve_callee(self.fi, node.callee.name)
            if callee_fn is not None:
                return self._apply_project_summary(callee_fn, node, arg_avs, reachable=reachable)

        return EMPTY

    def _exec_route_handler(self, fn_decl, outer_env):
        h_env = outer_env.clone()
        for idx, p in enumerate(fn_decl.params):
            if idx == 0 or p.name in JS_REQUEST_NAMES:
                h_env.request_vars.add(p.name)
            elif idx == 1 or p.name in JS_RESPONSE_NAMES:
                h_env.response_vars.add(p.name)
        self.exec_body(fn_decl.body, h_env)

    def _apply_project_summary(self, callee_fn, call_node, arg_avs, reachable=True):
        summary = self.proj.summaries.get(callee_fn.key)
        if summary is None:
            return EMPTY
        call_step = _step(self.fp, call_node, "passed to `%s()`" % callee_fn.name)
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
                            self.param_sinks.append(JSParamSink(
                                f.origin, f, ps.rule_id, ps.file, ps.line, ps.col, ps.sink_name
                            ))
        return _instantiate_av(summary.ret_av, arg_avs, call_step)

    def _has_shell_true_opt(self, arg_nodes):
        for a in arg_nodes:
            if isinstance(a, jsp.ObjectLiteral):
                for k, v in a.props:
                    if k == "shell" and isinstance(v, jsp.Literal) and v.value is True:
                        return True
        return False

    def _emit_sink(self, rule_id, node, sink_name, target_av, reachable=True,
                   position_error=None, extra_tainted_args=False):
        if not self.collect:
            if not reachable or position_error is not None or target_av is None:
                return
            for f in target_av.flows:
                if f.kind == "param" and isinstance(f.origin, int) and not f.blocked(rule_id):
                    self.param_sinks.append(JSParamSink(
                        f.origin, f, rule_id, self.fp, node.line, node.col, sink_name
                    ))
            return
        f_list, s_list = verify_candidate(
            rule_id=rule_id, file=self.fp, line=node.line, col=node.col,
            sink_name=sink_name, target_av=target_av, reachable=reachable,
            position_error=position_error, extra_tainted_args=extra_tainted_args,
        )
        self.findings.extend(f_list)
        self.suppressed.extend(s_list)

    def _const_bool(self, node):
        if isinstance(node, jsp.Literal) and node.lit_kind == "bool":
            return bool(node.value)
        if isinstance(node, jsp.UnaryOp) and node.op == "!":
            inner = self._const_bool(node.operand)
            return (not inner) if inner is not None else None
        return None

    def _extract_guards(self, test, env):
        t_ref, f_ref = {}, {}

        def add(target, var, cats, text):
            target.setdefault(var, []).append((cats, text))

        if isinstance(test, jsp.UnaryOp) and test.op == "!":
            it, if_ = self._extract_guards(test.operand, env)
            return if_, it

        if isinstance(test, jsp.BinOp) and test.op == "&&":
            lt, _ = self._extract_guards(test.left, env)
            rt, _ = self._extract_guards(test.right, env)
            for k, v in lt.items():
                t_ref.setdefault(k, []).extend(v)
            for k, v in rt.items():
                t_ref.setdefault(k, []).extend(v)
            return t_ref, f_ref

        if isinstance(test, jsp.BinOp) and test.op in ("===", "=="):
            if isinstance(test.left, jsp.Ident) and isinstance(test.right, jsp.Literal):
                add(t_ref, test.left.name, (ALL,), "constant equality guard `%s === ...`" % test.left.name)
            elif isinstance(test.right, jsp.Ident) and isinstance(test.left, jsp.Literal):
                add(t_ref, test.right.name, (ALL,), "constant equality guard `... === %s`" % test.right.name)

        if isinstance(test, jsp.CallExpr) and isinstance(test.callee, jsp.MemberAccess):
            m = test.callee.attr
            recv = test.callee.obj
            # Allowlist: ALLOWED.includes(x) / ALLOWED.has(x)
            if m in ("includes", "has") and len(test.args) == 1 and isinstance(test.args[0], jsp.Ident):
                add(t_ref, test.args[0].name, (ALL,), "allowlist guard `.%s(%s)`" % (m, test.args[0].name))
            # Regex: /^[a-z0-9]+$/.test(x) / re.test(x)
            if m == "test" and len(test.args) == 1 and isinstance(test.args[0], jsp.Ident):
                add(t_ref, test.args[0].name, (ALL,), "regex validation guard `.test(%s)`" % test.args[0].name)
            # Path containment: resolved.startsWith(BASE)
            if m == "startsWith" and len(test.args) == 1 and isinstance(recv, jsp.Ident):
                add(t_ref, recv.name, ("JS-PATH",), "path prefix containment guard `%s.startsWith(...)`" % recv.name)

        return t_ref, f_ref
