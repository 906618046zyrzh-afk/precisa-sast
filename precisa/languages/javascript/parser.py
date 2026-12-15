"""Zero-dependency JavaScript & TypeScript Lexer + Resilient Recursive-Descent Parser."""
from collections import namedtuple

Token = namedtuple("Token", "kind value line col")

class Node(object):
    def __init__(self, line=1, col=1):
        self.line = line
        self.col = col

class Program(Node):
    def __init__(self, stmts, line=1, col=1):
        super(Program, self).__init__(line, col)
        self.stmts = list(stmts)

class Block(Node):
    def __init__(self, stmts, line=1, col=1):
        super(Block, self).__init__(line, col)
        self.stmts = list(stmts)

class ImportDecl(Node):
    def __init__(self, names, source, line=1, col=1):
        super(ImportDecl, self).__init__(line, col)
        self.names = list(names)  # list of (local_name, imported_name_or_star)
        self.source = source

class VarDecl(Node):
    def __init__(self, kind, target, init=None, line=1, col=1):
        super(VarDecl, self).__init__(line, col)
        self.kind = kind          # 'const' | 'let' | 'var'
        self.target = target      # Ident or ObjectPattern or ArrayPattern
        self.init = init

class ObjectPattern(Node):
    def __init__(self, props, line=1, col=1):
        super(ObjectPattern, self).__init__(line, col)
        self.props = list(props)  # list of (key_name, local_name)

class ArrayPattern(Node):
    def __init__(self, names, line=1, col=1):
        super(ArrayPattern, self).__init__(line, col)
        self.names = list(names)

class Param(Node):
    def __init__(self, name, type_name=None, line=1, col=1):
        super(Param, self).__init__(line, col)
        self.name = name
        self.type_name = type_name

class FunctionDecl(Node):
    def __init__(self, name, params, body, is_async=False, line=1, col=1):
        super(FunctionDecl, self).__init__(line, col)
        self.name = name
        self.params = list(params)
        self.body = body          # Block or Expr
        self.is_async = is_async

class ExprStmt(Node):
    def __init__(self, expr, line=1, col=1):
        super(ExprStmt, self).__init__(line, col)
        self.expr = expr

class ReturnStmt(Node):
    def __init__(self, value=None, line=1, col=1):
        super(ReturnStmt, self).__init__(line, col)
        self.value = value

class ThrowStmt(Node):
    def __init__(self, value=None, line=1, col=1):
        super(ThrowStmt, self).__init__(line, col)
        self.value = value

class IfStmt(Node):
    def __init__(self, test, then_body, else_body=None, line=1, col=1):
        super(IfStmt, self).__init__(line, col)
        self.test = test
        self.then_body = then_body
        self.else_body = else_body

class LoopStmt(Node):
    def __init__(self, test, body, var_name=None, iterable=None, line=1, col=1):
        super(LoopStmt, self).__init__(line, col)
        self.test = test
        self.body = body
        self.var_name = var_name
        self.iterable = iterable

class TryStmt(Node):
    def __init__(self, body, catch_var, catch_body, finally_body=None, line=1, col=1):
        super(TryStmt, self).__init__(line, col)
        self.body = body
        self.catch_var = catch_var
        self.catch_body = catch_body
        self.finally_body = finally_body

class BreakStmt(Node):
    pass

class ContinueStmt(Node):
    pass

# Expressions
class Literal(Node):
    def __init__(self, value, lit_kind="str", line=1, col=1):
        super(Literal, self).__init__(line, col)
        self.value = value
        self.lit_kind = lit_kind  # 'str' | 'num' | 'bool' | 'null' | 'regex'

class TemplateLiteral(Node):
    def __init__(self, parts, line=1, col=1):
        super(TemplateLiteral, self).__init__(line, col)
        self.parts = list(parts)  # list of Literal('str') or Expr

class Ident(Node):
    def __init__(self, name, line=1, col=1):
        super(Ident, self).__init__(line, col)
        self.name = name

class MemberAccess(Node):
    def __init__(self, obj, attr, line=1, col=1):
        super(MemberAccess, self).__init__(line, col)
        self.obj = obj
        self.attr = attr

class SubscriptExpr(Node):
    def __init__(self, obj, index, line=1, col=1):
        super(SubscriptExpr, self).__init__(line, col)
        self.obj = obj
        self.index = index

class CallExpr(Node):
    def __init__(self, callee, args, line=1, col=1):
        super(CallExpr, self).__init__(line, col)
        self.callee = callee
        self.args = list(args)

class NewExpr(Node):
    def __init__(self, callee, args, line=1, col=1):
        super(NewExpr, self).__init__(line, col)
        self.callee = callee
        self.args = list(args)

class BinOp(Node):
    def __init__(self, op, left, right, line=1, col=1):
        super(BinOp, self).__init__(line, col)
        self.op = op
        self.left = left
        self.right = right

class UnaryOp(Node):
    def __init__(self, op, operand, line=1, col=1):
        super(UnaryOp, self).__init__(line, col)
        self.op = op
        self.operand = operand

class AssignExpr(Node):
    def __init__(self, op, target, value, line=1, col=1):
        super(AssignExpr, self).__init__(line, col)
        self.op = op
        self.target = target
        self.value = value

class TernaryExpr(Node):
    def __init__(self, test, then_expr, else_expr, line=1, col=1):
        super(TernaryExpr, self).__init__(line, col)
        self.test = test
        self.then_expr = then_expr
        self.else_expr = else_expr

class ArrayLiteral(Node):
    def __init__(self, elts, line=1, col=1):
        super(ArrayLiteral, self).__init__(line, col)
        self.elts = list(elts)

class ObjectLiteral(Node):
    def __init__(self, props, line=1, col=1):
        super(ObjectLiteral, self).__init__(line, col)
        self.props = list(props)  # list of (key_str, value_expr)


# ---------------------------------------------------------------------- Lexer

JS_KEYWORDS = {
    "import", "export", "from", "as", "default", "const", "let", "var",
    "function", "async", "await", "return", "throw", "if", "else", "for",
    "while", "do", "switch", "case", "break", "continue", "try", "catch",
    "finally", "new", "typeof", "instanceof", "in", "of", "void", "delete",
    "class", "extends", "implements", "interface", "type", "enum",
    "true", "false", "null", "undefined", "this", "super",
}

THREE_OPS = {"===", "!==", "...", ">>>", "**="}
TWO_OPS = {"==", "!=", "<=", ">=", "&&", "||", "??", "=>", "+=", "-=", "*=", "/=", "%=", "++", "--", "?.", "<<", ">>"}

# Tokens after which `/` starts a regex literal rather than division
_REGEX_PREV = {"(", "[", "{", ",", ";", ":", "=", "!", "?", "&&", "||", "return", "throw", "case"}


def _unescape_js(s):
    out = []
    i = 0
    n = len(s)
    esc = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'", "`": "`"}
    while i < n:
        if s[i] == "\\" and i + 1 < n and s[i + 1] in esc:
            out.append(esc[s[i + 1]])
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def tokenize_js(src):
    tokens = []
    i = 0
    n = len(src)
    line = 1
    col = 1

    def prev_val():
        return tokens[-1].value if tokens else ";"

    while i < n:
        ch = src[i]
        if ch in " \t\r\f":
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        # Line comment or shebang
        if (ch == "/" and i + 1 < n and src[i + 1] == "/") or (i == 0 and src.startswith("#!")):
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            col += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            i = min(n, i + 2)
            col += 2
            continue

        sl, sc = line, col

        # Regex literal: /pattern/flags
        if ch == "/" and prev_val() in _REGEX_PREV:
            j = i + 1
            in_cls = False
            ok = False
            while j < n and src[j] != "\n":
                c = src[j]
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == "[":
                    in_cls = True
                elif c == "]":
                    in_cls = False
                elif c == "/" and not in_cls:
                    j += 1
                    while j < n and src[j].isalpha():
                        j += 1
                    ok = True
                    break
                j += 1
            if ok:
                tokens.append(Token("REGEX", src[i:j], sl, sc))
                col += (j - i)
                i = j
                continue

        # Template literal `...` -> emit TPL_RAW token containing raw template body
        if ch == "`":
            i += 1
            col += 1
            buf = []
            depth = 0
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    buf.append(c)
                    buf.append(src[i + 1])
                    i += 2
                    col += 2
                    continue
                if c == "$" and i + 1 < n and src[i + 1] == "{":
                    depth += 1
                    buf.append("${")
                    i += 2
                    col += 2
                    continue
                if c == "}" and depth > 0:
                    depth -= 1
                    buf.append("}")
                    i += 1
                    col += 1
                    continue
                if c == "`" and depth == 0:
                    i += 1
                    col += 1
                    break
                if c == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                buf.append(c)
                i += 1
            tokens.append(Token("TPL", "".join(buf), sl, sc))
            continue

        # String literal '...' or "..."
        if ch in ('"', "'"):
            q = ch
            i += 1
            col += 1
            buf = []
            while i < n and src[i] != q:
                if src[i] == "\\" and i + 1 < n:
                    buf.append(src[i])
                    buf.append(src[i + 1])
                    i += 2
                    col += 2
                    continue
                if src[i] == "\n":
                    line += 1
                    col = 1
                    i += 1
                    break
                buf.append(src[i])
                i += 1
                col += 1
            if i < n and src[i] == q:
                i += 1
                col += 1
            tokens.append(Token("STR", _unescape_js("".join(buf)), sl, sc))
            continue

        # Number
        if ch.isdigit():
            j = i
            while j < n and (src[j].isalnum() or src[j] in "._"):
                j += 1
            tokens.append(Token("NUM", src[i:j], sl, sc))
            col += (j - i)
            i = j
            continue

        # Identifier / keyword
        if ch.isalpha() or ch in "_$":
            j = i
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            val = src[i:j]
            tokens.append(Token("KW" if val in JS_KEYWORDS else "ID", val, sl, sc))
            col += (j - i)
            i = j
            continue

        # Operators
        if i + 3 <= n and src[i:i + 3] in THREE_OPS:
            op = src[i:i + 3]
            tokens.append(Token("OP", op, sl, sc))
            i += 3
            col += 3
            continue
        if i + 2 <= n and src[i:i + 2] in TWO_OPS:
            op = src[i:i + 2]
            tokens.append(Token("OP", op, sl, sc))
            i += 2
            col += 2
            continue
        tokens.append(Token("OP", ch, sl, sc))
        i += 1
        col += 1

    tokens.append(Token("EOF", "", line, col))
    return tokens


# ---------------------------------------------------------------------- Parser

class _JSParser(object):
    def __init__(self, tokens):
        self.toks = tokens
        self.pos = 0

    def cur(self, off=0):
        idx = self.pos + off
        if idx < 0:
            return self.toks[0]
        if idx >= len(self.toks):
            return self.toks[-1]
        return self.toks[idx]

    def at(self, kind, val=None):
        t = self.cur()
        return t.kind == kind and (val is None or t.value == val)

    def at_val(self, val):
        return self.cur().value == val

    def advance(self):
        t = self.cur()
        if t.kind != "EOF":
            self.pos += 1
        return t

    def match(self, val):
        if self.cur().value == val:
            return self.advance()
        return None

    def parse_program(self):
        stmts = []
        while not self.at("EOF"):
            before = self.pos
            st = self._parse_stmt()
            if st is not None:
                if isinstance(st, list):
                    stmts.extend(st)
                else:
                    stmts.append(st)
            if self.pos == before:
                self.advance()
        return Program(stmts)

    def _parse_block(self):
        t = self.cur()
        stmts = []
        if not self.match("{"):
            return Block(stmts, t.line, t.col)
        while not self.at("EOF") and not self.at_val("}"):
            before = self.pos
            st = self._parse_stmt()
            if st is not None:
                if isinstance(st, list):
                    stmts.extend(st)
                else:
                    stmts.append(st)
            if self.pos == before:
                self.advance()
        self.match("}")
        return Block(stmts, t.line, t.col)

    def _parse_stmt_as_block(self):
        if self.at_val("{"):
            return self._parse_block()
        st = self._parse_stmt()
        if isinstance(st, list):
            return Block(st, st[0].line if st else 1, st[0].col if st else 1)
        return Block([st] if st is not None else [], st.line if st else 1, st.col if st else 1)

    def _skip_ts_type(self):
        """Skip a TypeScript type annotation after `:` or `as`."""
        depth_angle = 0
        depth_paren = 0
        depth_brace = 0
        depth_brack = 0
        consumed = 0
        while not self.at("EOF"):
            v = self.cur().value
            if v == "<":
                depth_angle += 1
            elif v == ">":
                if depth_angle > 0:
                    depth_angle -= 1
                else:
                    break
            elif v == "(":
                depth_paren += 1
            elif v == ")":
                if depth_paren > 0:
                    depth_paren -= 1
                else:
                    break
            elif v == "{":
                if consumed > 0 and depth_angle == 0 and depth_paren == 0 and depth_brace == 0 and depth_brack == 0:
                    break
                depth_brace += 1
            elif v == "}":
                if depth_brace > 0:
                    depth_brace -= 1
                else:
                    break
            elif v == "[":
                depth_brack += 1
            elif v == "]":
                if depth_brack > 0:
                    depth_brack -= 1
                else:
                    break
            elif depth_angle == 0 and depth_paren == 0 and depth_brace == 0 and depth_brack == 0:
                if v in ("=", ",", ";", "=>"):
                    break
            self.advance()
            consumed += 1

    def _parse_stmt(self):
        t = self.cur()
        v = t.value

        if v == ";":
            self.advance()
            return None
        if v == "{":
            return self._parse_block()
        if v == "export":
            self.advance()
            self.match("default")
            return self._parse_stmt()
        if v == "import":
            return self._parse_import()
        if v in ("interface", "type"):
            self._skip_ts_decl()
            return None
        if v in ("const", "let", "var"):
            return self._parse_var_decl()
        if v == "function" or (v == "async" and self.cur(1).value == "function"):
            return self._parse_func_decl()
        if v == "class":
            return self._parse_class_decl()
        if v == "if":
            return self._parse_if()
        if v == "for":
            return self._parse_for()
        if v == "while":
            return self._parse_while()
        if v == "try":
            return self._parse_try()
        if v == "return":
            self.advance()
            if self.at_val(";") or self.at_val("}") or self.cur().line > t.line:
                self.match(";")
                return ReturnStmt(None, t.line, t.col)
            val = self._parse_expr()
            self.match(";")
            return ReturnStmt(val, t.line, t.col)
        if v == "throw":
            self.advance()
            val = self._parse_expr()
            self.match(";")
            return ThrowStmt(val, t.line, t.col)
        if v == "break":
            self.advance()
            self.match(";")
            return BreakStmt(t.line, t.col)
        if v == "continue":
            self.advance()
            self.match(";")
            return ContinueStmt(t.line, t.col)

        expr = self._parse_expr()
        self.match(";")
        return ExprStmt(expr, t.line, t.col)

    def _skip_ts_decl(self):
        self.advance()
        while not self.at("EOF"):
            if self.at_val("{"):
                self._skip_balanced("{", "}")
                return
            if self.match(";"):
                return
            self.advance()

    def _skip_balanced(self, o, c):
        if not self.match(o):
            return
        d = 1
        while not self.at("EOF") and d > 0:
            v = self.advance().value
            if v == o:
                d += 1
            elif v == c:
                d -= 1

    def _parse_import(self):
        t = self.advance()  # 'import'
        names = []
        if self.at("STR"):
            src = self.advance().value
            self.match(";")
            return ImportDecl(names, src, t.line, t.col)
        if self.match("*"):
            self.match("as")
            if self.cur().kind == "ID":
                names.append((self.advance().value, "*"))
        elif self.match("{"):
            while not self.at("EOF") and not self.at_val("}"):
                orig = self.advance().value
                local = orig
                if self.match("as") and self.cur().kind == "ID":
                    local = self.advance().value
                names.append((local, orig))
                if not self.match(","):
                    break
            self.match("}")
        elif self.cur().kind == "ID":
            names.append((self.advance().value, "default"))
            if self.match(",") and self.match("{"):
                while not self.at("EOF") and not self.at_val("}"):
                    orig = self.advance().value
                    local = orig
                    if self.match("as") and self.cur().kind == "ID":
                        local = self.advance().value
                    names.append((local, orig))
                    if not self.match(","):
                        break
                self.match("}")
        self.match("from")
        src = self.advance().value if self.at("STR") else ""
        self.match(";")
        return ImportDecl(names, src, t.line, t.col)

    def _parse_var_decl(self):
        t = self.advance()  # const/let/var
        decls = []
        while not self.at("EOF"):
            if self.at_val("{"):
                target = self._parse_obj_pattern()
            elif self.at_val("["):
                target = self._parse_arr_pattern()
            elif self.cur().kind in ("ID", "KW"):
                id_tok = self.advance()
                target = Ident(id_tok.value, id_tok.line, id_tok.col)
            else:
                break
            if self.match(":"):
                self._skip_ts_type()
            init = self._parse_expr() if self.match("=") else None
            decls.append(VarDecl(t.value, target, init, t.line, t.col))
            if not self.match(","):
                break
        self.match(";")
        return decls[0] if len(decls) == 1 else decls

    def _parse_obj_pattern(self):
        t = self.advance()  # '{'
        props = []
        while not self.at("EOF") and not self.at_val("}"):
            if self.match("..."):
                if self.cur().kind == "ID":
                    self.advance()
                break
            if self.cur().kind in ("ID", "KW", "STR"):
                k = self.advance().value
                local = k
                if self.match(":") and self.cur().kind in ("ID", "KW"):
                    local = self.advance().value
                if self.match("="):
                    self._parse_expr()
                props.append((k, local))
            else:
                self.advance()
            if not self.match(","):
                break
        self.match("}")
        return ObjectPattern(props, t.line, t.col)

    def _parse_arr_pattern(self):
        t = self.advance()  # '['
        names = []
        while not self.at("EOF") and not self.at_val("]"):
            self.match("...")
            if self.cur().kind in ("ID", "KW"):
                names.append(self.advance().value)
            if not self.match(","):
                break
        self.match("]")
        return ArrayPattern(names, t.line, t.col)

    def _parse_params(self):
        params = []
        if not self.match("("):
            return params
        while not self.at("EOF") and not self.at_val(")"):
            self.match("...")
            pt = self.cur()
            if self.at_val("{"):
                self._skip_balanced("{", "}")
                pname = "_destructured"
            elif pt.kind in ("ID", "KW"):
                pname = self.advance().value
            else:
                self.advance()
                continue
            self.match("?")
            ptype = None
            if self.match(":"):
                if self.cur().kind in ("ID", "KW"):
                    ptype = self.cur().value
                self._skip_ts_type()
            if self.match("="):
                self._parse_expr()
            params.append(Param(pname, ptype, pt.line, pt.col))
            if not self.match(","):
                break
        self.match(")")
        return params

    def _parse_func_decl(self):
        t = self.cur()
        is_async = bool(self.match("async"))
        self.match("function")
        self.match("*")
        name = self.advance().value if self.cur().kind in ("ID", "KW") else "<anon>"
        if self.at_val("<"):
            self._skip_balanced("<", ">")
        params = self._parse_params()
        if self.match(":"):
            self._skip_ts_type()
        body = self._parse_block()
        return FunctionDecl(name, params, body, is_async, t.line, t.col)

    def _parse_class_decl(self):
        t = self.advance()  # 'class'
        cname = self.advance().value if self.cur().kind == "ID" else "AnonClass"
        while not self.at("EOF") and not self.at_val("{"):
            self.advance()
        methods = []
        if self.match("{"):
            while not self.at("EOF") and not self.at_val("}"):
                before = self.pos
                is_async = bool(self.match("async"))
                if self.cur().value in ("public", "private", "protected", "static", "readonly", "get", "set"):
                    self.advance()
                    continue
                if self.cur().kind in ("ID", "KW") and self.cur(1).value == "(":
                    mt = self.advance()
                    params = self._parse_params()
                    if self.match(":"):
                        self._skip_ts_type()
                    body = self._parse_block()
                    methods.append(FunctionDecl("%s.%s" % (cname, mt.value), params, body, is_async, mt.line, mt.col))
                elif self.pos == before:
                    self.advance()
            self.match("}")
        return methods

    def _parse_if(self):
        t = self.advance()
        self.match("(")
        test = self._parse_expr()
        self.match(")")
        then_b = self._parse_stmt_as_block()
        else_b = self._parse_stmt_as_block() if self.match("else") else None
        return IfStmt(test, then_b, else_b, t.line, t.col)

    def _parse_for(self):
        t = self.advance()
        self.match("(")
        # Simple scan through for(...) header
        depth = 1
        while not self.at("EOF") and depth > 0:
            v = self.advance().value
            if v == "(":
                depth += 1
            elif v == ")":
                depth -= 1
        body = self._parse_stmt_as_block()
        return LoopStmt(None, body, line=t.line, col=t.col)

    def _parse_while(self):
        t = self.advance()
        self.match("(")
        test = self._parse_expr()
        self.match(")")
        body = self._parse_stmt_as_block()
        return LoopStmt(test, body, line=t.line, col=t.col)

    def _parse_try(self):
        t = self.advance()
        body = self._parse_block()
        cvar = None
        cbody = None
        if self.match("catch"):
            if self.match("("):
                if self.cur().kind == "ID":
                    cvar = self.advance().value
                if self.match(":"):
                    self._skip_ts_type()
                self.match(")")
            cbody = self._parse_block()
        fbody = self._parse_block() if self.match("finally") else None
        return TryStmt(body, cvar, cbody, fbody, t.line, t.col)

    # ---- Expressions ----
    def _parse_expr(self):
        return self._parse_assign()

    def _parse_assign(self):
        # Arrow function checks: `async (a, b) => ...`, `(a, b) => ...`, `x => ...`, `async x => ...`
        if self.at_val("async") and (self.cur(1).value == "(" or (self.cur(1).kind == "ID" and self.cur(2).value == "=>")):
            if self._looks_like_arrow():
                return self._parse_arrow()
        if (self.at_val("(") and self._looks_like_arrow()) or (self.cur().kind == "ID" and self.cur(1).value == "=>"):
            return self._parse_arrow()

        left = self._parse_ternary()
        if self.cur().value in ("=", "+=", "-=", "*=", "/=", "%="):
            op = self.advance()
            right = self._parse_assign()
            return AssignExpr(op.value, left, right, op.line, op.col)
        return left

    def _looks_like_arrow(self):
        save = self.pos
        try:
            self.match("async")
            if self.cur().kind == "ID" and self.cur(1).value == "=>":
                return True
            if not self.match("("):
                return False
            depth = 1
            while not self.at("EOF") and depth > 0:
                v = self.advance().value
                if v == "(":
                    depth += 1
                elif v == ")":
                    depth -= 1
            if self.match(":"):
                self._skip_ts_type()
            return self.at_val("=>")
        finally:
            self.pos = save

    def _parse_arrow(self):
        t = self.cur()
        is_async = bool(self.match("async"))
        if self.cur().kind == "ID":
            p = self.advance()
            params = [Param(p.value, None, p.line, p.col)]
        else:
            params = self._parse_params()
            if self.match(":"):
                self._skip_ts_type()
        self.match("=>")
        body = self._parse_block() if self.at_val("{") else self._parse_assign()
        return FunctionDecl("<arrow>", params, body, is_async, t.line, t.col)

    def _parse_ternary(self):
        cond = self._parse_or()
        if self.match("?"):
            t_e = self._parse_expr()
            self.match(":")
            e_e = self._parse_ternary()
            return TernaryExpr(cond, t_e, e_e, cond.line, cond.col)
        return cond

    def _parse_or(self):
        left = self._parse_and()
        while self.cur().value in ("||", "??"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_and(), op.line, op.col)
        return left

    def _parse_and(self):
        left = self._parse_eq()
        while self.at_val("&&"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_eq(), op.line, op.col)
        return left

    def _parse_eq(self):
        left = self._parse_rel()
        while self.cur().value in ("==", "!=", "===", "!=="):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_rel(), op.line, op.col)
        return left

    def _parse_rel(self):
        left = self._parse_add()
        while self.cur().value in ("<", "<=", ">", ">=", "in", "instanceof"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_add(), op.line, op.col)
        return left

    def _parse_add(self):
        left = self._parse_mul()
        while self.cur().value in ("+", "-"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_mul(), op.line, op.col)
        return left

    def _parse_mul(self):
        left = self._parse_unary()
        while self.cur().value in ("*", "/", "%"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_unary(), op.line, op.col)
        return left

    def _parse_unary(self):
        t = self.cur()
        if t.value in ("!", "-", "+", "~", "typeof", "void", "await", "delete"):
            self.advance()
            return UnaryOp(t.value, self._parse_unary(), t.line, t.col)
        return self._parse_postfix()

    def _parse_postfix(self):
        expr = self._parse_primary()
        while not self.at("EOF"):
            if self.cur().value in (".", "?."):
                self.advance()
                if self.cur().kind in ("ID", "KW"):
                    a = self.advance()
                    expr = MemberAccess(expr, a.value, a.line, a.col)
                else:
                    break
            elif self.at_val("("):
                args = self._parse_args()
                expr = CallExpr(expr, args, expr.line, expr.col)
            elif self.match("["):
                idx = self._parse_expr()
                self.match("]")
                expr = SubscriptExpr(expr, idx, expr.line, expr.col)
            elif self.at_val("as"):
                # TypeScript `expr as Type`
                self.advance()
                if self.cur().kind in ("ID", "KW"):
                    tname = self.cur().value
                    self._skip_ts_type()
                    if tname in ("number", "boolean", "bigint"):
                        expr = CallExpr(Ident(tname.capitalize(), expr.line, expr.col), [expr], expr.line, expr.col)
            else:
                break
        return expr

    def _parse_args(self):
        args = []
        if not self.match("("):
            return args
        while not self.at("EOF") and not self.at_val(")"):
            self.match("...")
            args.append(self._parse_expr())
            if not self.match(","):
                break
        self.match(")")
        return args

    def _parse_template(self, tok):
        """Parse template literal raw content into Literal and embedded Expr parts."""
        raw = tok.value
        parts = []
        i = 0
        n = len(raw)
        buf = []
        while i < n:
            if raw[i] == "\\" and i + 1 < n:
                buf.append(raw[i:i + 2])
                i += 2
                continue
            if raw[i] == "$" and i + 1 < n and raw[i + 1] == "{":
                if buf:
                    parts.append(Literal(_unescape_js("".join(buf)), "str", tok.line, tok.col))
                    buf = []
                # Find matching '}'
                j = i + 2
                depth = 1
                while j < n and depth > 0:
                    if raw[j] == "{":
                        depth += 1
                    elif raw[j] == "}":
                        depth -= 1
                    j += 1
                expr_src = raw[i + 2:j - 1]
                sub_toks = tokenize_js(expr_src)
                sub_expr = _JSParser(sub_toks)._parse_expr()
                parts.append(sub_expr)
                i = j
                continue
            buf.append(raw[i])
            i += 1
        if buf:
            parts.append(Literal(_unescape_js("".join(buf)), "str", tok.line, tok.col))
        return TemplateLiteral(parts, tok.line, tok.col)

    def _parse_primary(self):
        t = self.cur()
        if t.kind == "STR":
            self.advance()
            return Literal(t.value, "str", t.line, t.col)
        if t.kind == "TPL":
            self.advance()
            return self._parse_template(t)
        if t.kind == "REGEX":
            self.advance()
            return Literal(t.value, "regex", t.line, t.col)
        if t.kind == "NUM":
            self.advance()
            return Literal(t.value, "num", t.line, t.col)
        if t.value == "true":
            self.advance()
            return Literal(True, "bool", t.line, t.col)
        if t.value == "false":
            self.advance()
            return Literal(False, "bool", t.line, t.col)
        if t.value in ("null", "undefined"):
            self.advance()
            return Literal(None, "null", t.line, t.col)
        if t.value == "new":
            self.advance()
            callee = self._parse_primary()
            while self.match(".") and self.cur().kind in ("ID", "KW"):
                a = self.advance()
                callee = MemberAccess(callee, a.value, a.line, a.col)
            args = self._parse_args() if self.at_val("(") else []
            return NewExpr(callee, args, t.line, t.col)
        if t.value == "function" or (t.value == "async" and self.cur(1).value == "function"):
            return self._parse_func_decl()
        if t.value == "(":
            self.advance()
            expr = self._parse_expr()
            self.match(")")
            return expr
        if t.value == "[":
            self.advance()
            elts = []
            while not self.at("EOF") and not self.at_val("]"):
                self.match("...")
                elts.append(self._parse_expr())
                if not self.match(","):
                    break
            self.match("]")
            return ArrayLiteral(elts, t.line, t.col)
        if t.value == "{":
            return self._parse_object_literal()
        if t.kind in ("ID", "KW"):
            self.advance()
            return Ident(t.value, t.line, t.col)
        self.advance()
        return Literal(None, "null", t.line, t.col)

    def _parse_object_literal(self):
        t = self.advance()  # '{'
        props = []
        while not self.at("EOF") and not self.at_val("}"):
            if self.match("..."):
                self._parse_expr()
                self.match(",")
                continue
            if self.cur().kind in ("ID", "KW", "STR", "NUM"):
                kt = self.advance()
                if self.match(":"):
                    val = self._parse_expr()
                    props.append((kt.value, val))
                else:
                    props.append((kt.value, Ident(kt.value, kt.line, kt.col)))
            else:
                self.advance()
            if not self.match(","):
                break
        self.match("}")
        return ObjectLiteral(props, t.line, t.col)


def parse_js(src, filepath="<js>"):
    tokens = tokenize_js(src)
    return _JSParser(tokens).parse_program()
