"""Zero-dependency Java 8-21 Lexer & Resilient Recursive-Descent AST Parser."""
from collections import namedtuple

Token = namedtuple("Token", "kind value line col")

# AST Node classes
class Node(object):
    def __init__(self, line=1, col=1):
        self.line = line
        self.col = col

class CompilationUnit(Node):
    def __init__(self, package, imports, classes, line=1, col=1):
        super(CompilationUnit, self).__init__(line, col)
        self.package = package
        self.imports = imports  # list of (imported_qn, is_static, is_wildcard)
        self.classes = classes  # list of ClassDecl

class Annotation(Node):
    def __init__(self, name, args=(), kwargs=None, line=1, col=1):
        super(Annotation, self).__init__(line, col)
        self.name = name
        self.args = list(args)
        self.kwargs = dict(kwargs or {})

class ClassDecl(Node):
    def __init__(self, name, kind="class", annotations=(), modifiers=(), fields=(), methods=(),
                 inner_classes=(), extends=None, implements=(), line=1, col=1):
        super(ClassDecl, self).__init__(line, col)
        self.name = name
        self.kind = kind
        self.annotations = list(annotations)
        self.modifiers = list(modifiers)
        self.fields = list(fields)
        self.methods = list(methods)
        self.inner_classes = list(inner_classes)
        self.extends = extends
        self.implements = list(implements)

class FieldDecl(Node):
    def __init__(self, type_name, name, init=None, modifiers=(), annotations=(), line=1, col=1):
        super(FieldDecl, self).__init__(line, col)
        self.type_name = type_name
        self.name = name
        self.init = init
        self.modifiers = list(modifiers)
        self.annotations = list(annotations)

class Param(Node):
    def __init__(self, type_name, name, annotations=(), is_varargs=False, line=1, col=1):
        super(Param, self).__init__(line, col)
        self.type_name = type_name
        self.name = name
        self.annotations = list(annotations)
        self.is_varargs = is_varargs

class MethodDecl(Node):
    def __init__(self, name, return_type, params, body, annotations=(), modifiers=(),
                 is_ctor=False, line=1, col=1):
        super(MethodDecl, self).__init__(line, col)
        self.name = name
        self.return_type = return_type
        self.params = list(params)
        self.body = body  # Block or None
        self.annotations = list(annotations)
        self.modifiers = list(modifiers)
        self.is_ctor = is_ctor

# Statements
class Block(Node):
    def __init__(self, stmts, line=1, col=1):
        super(Block, self).__init__(line, col)
        self.stmts = list(stmts)

class VarDecl(Node):
    def __init__(self, type_name, name, init=None, modifiers=(), line=1, col=1):
        super(VarDecl, self).__init__(line, col)
        self.type_name = type_name
        self.name = name
        self.init = init
        self.modifiers = list(modifiers)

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

class ForStmt(Node):
    def __init__(self, init, test, update, body, line=1, col=1):
        super(ForStmt, self).__init__(line, col)
        self.init = init
        self.test = test
        self.update = update
        self.body = body

class ForEachStmt(Node):
    def __init__(self, type_name, var_name, iterable, body, line=1, col=1):
        super(ForEachStmt, self).__init__(line, col)
        self.type_name = type_name
        self.var_name = var_name
        self.iterable = iterable
        self.body = body

class WhileStmt(Node):
    def __init__(self, test, body, line=1, col=1):
        super(WhileStmt, self).__init__(line, col)
        self.test = test
        self.body = body

class TryStmt(Node):
    def __init__(self, resources, body, catches, finally_body=None, line=1, col=1):
        super(TryStmt, self).__init__(line, col)
        self.resources = list(resources)
        self.body = body
        self.catches = list(catches)  # list of (var_name, Block)
        self.finally_body = finally_body

class SwitchCase(Node):
    def __init__(self, labels, body, is_default=False, line=1, col=1):
        super(SwitchCase, self).__init__(line, col)
        self.labels = list(labels)  # list of Expr
        self.body = body            # Block
        self.is_default = is_default


class SwitchStmt(Node):
    def __init__(self, expr, cases, line=1, col=1):
        super(SwitchStmt, self).__init__(line, col)
        self.expr = expr
        self.cases = list(cases)  # list of SwitchCase

class BreakStmt(Node):
    pass

class ContinueStmt(Node):
    pass

# Expressions
class Literal(Node):
    def __init__(self, value, lit_kind="str", line=1, col=1):
        super(Literal, self).__init__(line, col)
        self.value = value
        self.lit_kind = lit_kind  # 'str' | 'num' | 'bool' | 'null' | 'char'

class Ident(Node):
    def __init__(self, name, line=1, col=1):
        super(Ident, self).__init__(line, col)
        self.name = name

class MemberAccess(Node):
    def __init__(self, obj, attr, line=1, col=1):
        super(MemberAccess, self).__init__(line, col)
        self.obj = obj
        self.attr = attr

class CallExpr(Node):
    def __init__(self, callee, args, line=1, col=1):
        super(CallExpr, self).__init__(line, col)
        self.callee = callee
        self.args = list(args)

class NewExpr(Node):
    def __init__(self, type_name, args=(), array_elts=None, line=1, col=1):
        super(NewExpr, self).__init__(line, col)
        self.type_name = type_name
        self.args = list(args)
        self.array_elts = array_elts  # list[Expr] or None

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

class CastExpr(Node):
    def __init__(self, type_name, expr, line=1, col=1):
        super(CastExpr, self).__init__(line, col)
        self.type_name = type_name
        self.expr = expr

class SubscriptExpr(Node):
    def __init__(self, obj, index, line=1, col=1):
        super(SubscriptExpr, self).__init__(line, col)
        self.obj = obj
        self.index = index

class ArrayInit(Node):
    def __init__(self, elts, line=1, col=1):
        super(ArrayInit, self).__init__(line, col)
        self.elts = list(elts)

class LambdaExpr(Node):
    def __init__(self, params, body, line=1, col=1):
        super(LambdaExpr, self).__init__(line, col)
        self.params = list(params)
        self.body = body


# ---------------------------------------------------------------------- Lexer

KEYWORDS = {
    "package", "import", "public", "private", "protected", "static", "final",
    "abstract", "synchronized", "volatile", "transient", "native", "strictfp",
    "default", "sealed", "non-sealed", "class", "interface", "enum", "record",
    "extends", "implements", "permits", "throws", "void",
    "if", "else", "for", "while", "do", "switch", "case", "break", "continue",
    "return", "throw", "try", "catch", "finally", "new", "instanceof",
    "this", "super", "true", "false", "null", "assert",
}

MODIFIERS = {
    "public", "private", "protected", "static", "final", "abstract",
    "synchronized", "volatile", "transient", "native", "strictfp", "default", "sealed",
}

PRIMITIVE_TYPES = {"boolean", "byte", "short", "int", "long", "char", "float", "double", "void"}

THREE_CHAR_OPS = {"...", ">>>", "<<=", ">>="}
TWO_CHAR_OPS = {
    "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=", "%=",
    "&=", "|=", "^=", "++", "--", "->", "::", "<<", ">>",
}


def _unescape_java_str(raw):
    out = []
    i = 0
    n = len(raw)
    escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'", "b": "\b", "f": "\f"}
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if nxt == "u" and i + 5 < n:
                try:
                    out.append(chr(int(raw[i + 2:i + 6], 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
        out.append(ch)
        i += 1
    return "".join(out)


def tokenize_java(src):
    tokens = []
    i = 0
    n = len(src)
    line = 1
    col = 1

    while i < n:
        ch = src[i]

        # Whitespace
        if ch in " \t\r\f":
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue

        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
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

        start_line, start_col = line, col

        # Text block """..."""
        if ch == '"' and i + 2 < n and src[i:i + 3] == '"""':
            i += 3
            col += 3
            buf = []
            while i < n:
                if src[i:i + 3] == '"""':
                    i += 3
                    col += 3
                    break
                if src[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                buf.append(src[i])
                i += 1
            tokens.append(Token("STR", "".join(buf), start_line, start_col))
            continue

        # String literal
        if ch == '"':
            i += 1
            col += 1
            buf = []
            while i < n and src[i] != '"':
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
            if i < n and src[i] == '"':
                i += 1
                col += 1
            tokens.append(Token("STR", _unescape_java_str("".join(buf)), start_line, start_col))
            continue

        # Char literal
        if ch == "'":
            i += 1
            col += 1
            buf = []
            while i < n and src[i] != "'":
                if src[i] == "\\" and i + 1 < n:
                    buf.append(src[i])
                    buf.append(src[i + 1])
                    i += 2
                    col += 2
                    continue
                if src[i] == "\n":
                    break
                buf.append(src[i])
                i += 1
                col += 1
            if i < n and src[i] == "'":
                i += 1
                col += 1
            tokens.append(Token("CHAR", _unescape_java_str("".join(buf)), start_line, start_col))
            continue

        # Number literal
        if ch.isdigit() or (ch == "." and i + 1 < n and src[i + 1].isdigit()):
            j = i
            while j < n and (src[j].isalnum() or src[j] in "._"):
                if src[j] in "eE" and j + 1 < n and src[j + 1] in "+-":
                    j += 2
                else:
                    j += 1
            val = src[i:j]
            tokens.append(Token("NUM", val, start_line, start_col))
            col += (j - i)
            i = j
            continue

        # Identifier or keyword
        if ch.isalpha() or ch in "_$":
            j = i
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            val = src[i:j]
            kind = "KW" if val in KEYWORDS else "ID"
            tokens.append(Token(kind, val, start_line, start_col))
            col += (j - i)
            i = j
            continue

        # 3-char / 2-char / 1-char operators & punctuation
        if i + 3 <= n and src[i:i + 3] in THREE_CHAR_OPS:
            op = src[i:i + 3]
            tokens.append(Token("OP", op, start_line, start_col))
            i += 3
            col += 3
            continue
        if i + 2 <= n and src[i:i + 2] in TWO_CHAR_OPS:
            op = src[i:i + 2]
            tokens.append(Token("OP", op, start_line, start_col))
            i += 2
            col += 2
            continue

        tokens.append(Token("OP", ch, start_line, start_col))
        i += 1
        col += 1

    tokens.append(Token("EOF", "", line, col))
    return tokens


# ---------------------------------------------------------------------- Parser

class _JavaParser(object):
    def __init__(self, tokens):
        self.toks = tokens
        self.pos = 0

    def cur(self, offset=0):
        idx = self.pos + offset
        if idx < 0:
            return self.toks[0]
        if idx >= len(self.toks):
            return self.toks[-1]
        return self.toks[idx]

    def at(self, kind, val=None):
        t = self.cur()
        if t.kind != kind:
            return False
        return val is None or t.value == val

    def at_val(self, val):
        return self.cur().value == val

    def match(self, val):
        if self.cur().value == val:
            t = self.cur()
            self.pos += 1
            return t
        return None

    def advance(self):
        t = self.cur()
        if t.kind != "EOF":
            self.pos += 1
        return t

    def expect(self, val):
        if self.cur().value == val:
            return self.advance()
        return None

    # ---- Compilation Unit ----
    def parse_unit(self):
        pkg = None
        imports = []
        classes = []

        while not self.at("EOF"):
            if self.at_val("package"):
                self.advance()
                pkg = self._parse_dotted_ident()
                self.match(";")
            elif self.at_val("import"):
                self.advance()
                is_static = bool(self.match("static"))
                qn = self._parse_dotted_ident()
                is_wild = False
                if self.match("*"):
                    is_wild = True
                elif qn.endswith(".*"):
                    is_wild = True
                    qn = qn[:-2]
                self.match(";")
                imports.append((qn, is_static, is_wild))
            elif self.at_val(";"):
                self.advance()
            else:
                cls = self._parse_type_decl()
                if cls is not None:
                    classes.append(cls)
                else:
                    self.advance()
        return CompilationUnit(pkg, imports, classes)

    def _parse_dotted_ident(self):
        parts = []
        while self.cur().kind in ("ID", "KW"):
            parts.append(self.advance().value)
            if self.match("."):
                if self.at_val("*"):
                    parts.append("*")
                    self.advance()
                    break
            else:
                break
        return ".".join(parts)

    def _parse_annotations_and_modifiers(self):
        anns = []
        mods = []
        while not self.at("EOF"):
            if self.at_val("@"):
                anns.append(self._parse_annotation())
            elif self.cur().value in MODIFIERS:
                mods.append(self.advance().value)
            else:
                break
        return anns, mods

    def _parse_annotation(self):
        t = self.advance()  # '@'
        name = self._parse_dotted_ident()
        args = []
        kwargs = {}
        if self.match("("):
            while not self.at("EOF") and not self.at_val(")"):
                if self.cur().kind in ("ID", "KW") and self.cur(1).value == "=":
                    k = self.advance().value
                    self.advance()  # '='
                    v = self._parse_expr()
                    kwargs[k] = v
                else:
                    args.append(self._parse_expr())
                if not self.match(","):
                    break
            self.match(")")
        return Annotation(name, args, kwargs, t.line, t.col)

    def _skip_generics(self):
        if not self.at_val("<"):
            return ""
        depth = 0
        parts = []
        while not self.at("EOF"):
            t = self.advance()
            parts.append(t.value)
            if t.value == "<":
                depth += 1
            elif t.value == ">":
                depth -= 1
                if depth <= 0:
                    break
            elif t.value == ">>":
                depth -= 2
                if depth <= 0:
                    break
        return "".join(parts)

    def _parse_type_name(self):
        """Parse a Java type name like `String`, `java.util.List<String>[]`, `int`."""
        if self.cur().kind not in ("ID", "KW"):
            return ""
        parts = [self.advance().value]
        while self.match("."):
            if self.cur().kind in ("ID", "KW"):
                parts.append(self.advance().value)
        if self.at_val("<"):
            self._skip_generics()
        base = ".".join(parts)
        while self.at_val("[") and self.cur(1).value == "]":
            self.advance()
            self.advance()
            base += "[]"
        return base

    def _parse_type_decl(self):
        start = self.cur()
        anns, mods = self._parse_annotations_and_modifiers()
        if self.cur().value not in ("class", "interface", "enum", "record"):
            return None
        kind = self.advance().value
        name = self.advance().value if self.cur().kind in ("ID", "KW") else "Anonymous"
        if self.at_val("<"):
            self._skip_generics()
        # Record header components: record Foo(String a, int b)
        record_fields = []
        if kind == "record" and self.at_val("("):
            params = self._parse_params()
            for p in params:
                record_fields.append(FieldDecl(p.type_name, p.name, None, ("private", "final"), p.annotations, p.line, p.col))
        # Parse extends / implements / permits until '{'
        extends_name = None
        implements_names = []
        while not self.at("EOF") and not self.at_val("{"):
            if self.match("extends"):
                t_ext = self._parse_type_name()
                if t_ext:
                    if kind == "interface":
                        implements_names.append(t_ext)
                    else:
                        extends_name = t_ext
                while self.match(","):
                    more = self._parse_type_name()
                    if more:
                        implements_names.append(more)
            elif self.match("implements"):
                while not self.at("EOF") and not self.at_val("{") and not self.at_val("permits"):
                    t_imp = self._parse_type_name()
                    if t_imp:
                        implements_names.append(t_imp)
                    if not self.match(","):
                        break
            else:
                self.advance()
        fields = list(record_fields)
        methods = []
        inner = []
        if self.match("{"):
            # Skip enum constants before ';' if enum
            if kind == "enum":
                self._skip_enum_constants()
            while not self.at("EOF") and not self.at_val("}"):
                if self.at_val(";"):
                    self.advance()
                    continue
                before = self.pos
                self._parse_class_member(name, fields, methods, inner)
                if self.pos == before:
                    self.advance()
            self.match("}")
        return ClassDecl(name, kind, anns, mods, fields, methods, inner,
                         extends=extends_name, implements=implements_names,
                         line=start.line, col=start.col)

    def _skip_enum_constants(self):
        # Scan until ';' or '}' at brace depth 0, unless we immediately see a method/field
        save = self.pos
        depth = 0
        while not self.at("EOF"):
            v = self.cur().value
            if v == "{":
                depth += 1
            elif v == "}":
                if depth == 0:
                    return
                depth -= 1
            elif v == ";" and depth == 0:
                self.advance()
                return
            self.advance()
        self.pos = save

    def _parse_class_member(self, class_name, fields, methods, inner):
        start = self.cur()
        anns, mods = self._parse_annotations_and_modifiers()

        # Static / instance initializer block
        if self.at_val("{"):
            blk = self._parse_block()
            methods.append(MethodDecl("<init>", "void", [], blk, anns, mods, is_ctor=True, line=start.line, col=start.col))
            return

        # Inner class / interface / enum / record
        if self.cur().value in ("class", "interface", "enum", "record"):
            # Rewind? We already consumed anns/mods, parse inner directly
            kind = self.advance().value
            iname = self.advance().value if self.cur().kind in ("ID", "KW") else "Inner"
            if self.at_val("<"):
                self._skip_generics()
            while not self.at("EOF") and not self.at_val("{"):
                self.advance()
            ifields, imethods, iinner = [], [], []
            if self.match("{"):
                while not self.at("EOF") and not self.at_val("}"):
                    if self.at_val(";"):
                        self.advance()
                        continue
                    b = self.pos
                    self._parse_class_member(iname, ifields, imethods, iinner)
                    if self.pos == b:
                        self.advance()
                self.match("}")
            inner.append(ClassDecl(iname, kind, anns, mods, ifields, imethods, iinner, line=start.line, col=start.col))
            return

        # Optional method type parameters <T>
        if self.at_val("<"):
            self._skip_generics()

        # Constructor: ClassName(...)
        if self.cur().value == class_name and self.cur(1).value == "(":
            mname = self.advance().value
            params = self._parse_params()
            self._skip_throws()
            body = self._parse_block() if self.at_val("{") else (self.match(";") and None)
            methods.append(MethodDecl(mname, class_name, params, body, anns, mods, is_ctor=True, line=start.line, col=start.col))
            return

        # Otherwise: Type name ...
        type_name = self._parse_type_name()
        if not type_name or self.cur().kind not in ("ID", "KW"):
            self._recover_member()
            return
        member_name = self.advance().value

        if self.at_val("("):
            # Method declaration
            params = self._parse_params()
            self._skip_throws()
            # Default value in annotation interface
            if self.match("default"):
                self._parse_expr()
            body = self._parse_block() if self.at_val("{") else None
            if body is None:
                self.match(";")
            methods.append(MethodDecl(member_name, type_name, params, body, anns, mods, is_ctor=False, line=start.line, col=start.col))
            return

        # Field declaration (possibly comma-separated)
        while True:
            while self.at_val("[") and self.cur(1).value == "]":
                self.advance()
                self.advance()
                type_name += "[]"
            init = None
            if self.match("="):
                init = self._parse_expr()
            fields.append(FieldDecl(type_name, member_name, init, mods, anns, start.line, start.col))
            if self.match(","):
                if self.cur().kind in ("ID", "KW"):
                    member_name = self.advance().value
                    continue
            break
        self.match(";")

    def _recover_member(self):
        depth = 0
        while not self.at("EOF"):
            v = self.cur().value
            if v == "{":
                depth += 1
            elif v == "}":
                if depth == 0:
                    return
                depth -= 1
                if depth == 0:
                    self.advance()
                    return
            elif v == ";" and depth == 0:
                self.advance()
                return
            self.advance()

    def _skip_throws(self):
        if self.match("throws"):
            while not self.at("EOF") and not self.at_val("{") and not self.at_val(";"):
                self.advance()

    def _parse_params(self):
        params = []
        if not self.match("("):
            return params
        while not self.at("EOF") and not self.at_val(")"):
            t = self.cur()
            anns, _mods = self._parse_annotations_and_modifiers()
            ptype = self._parse_type_name()
            is_varargs = bool(self.match("..."))
            if is_varargs:
                ptype += "[]"
            pname = self.advance().value if self.cur().kind in ("ID", "KW") else ""
            while self.at_val("[") and self.cur(1).value == "]":
                self.advance()
                self.advance()
                ptype += "[]"
            if pname:
                params.append(Param(ptype, pname, anns, is_varargs, t.line, t.col))
            if not self.match(","):
                break
        self.match(")")
        return params

    # ---- Statements ----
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

    def _parse_stmt(self):
        t = self.cur()
        v = t.value

        if v == ";":
            self.advance()
            return None
        if v == "{":
            return self._parse_block()
        if v == "if":
            return self._parse_if()
        if v == "for":
            return self._parse_for()
        if v == "while":
            return self._parse_while()
        if v == "do":
            return self._parse_do_while()
        if v == "try":
            return self._parse_try()
        if v == "switch":
            return self._parse_switch()
        if v == "return":
            self.advance()
            val = None if self.at_val(";") else self._parse_expr()
            self.match(";")
            return ReturnStmt(val, t.line, t.col)
        if v == "throw":
            self.advance()
            val = self._parse_expr()
            self.match(";")
            return ThrowStmt(val, t.line, t.col)
        if v == "break":
            self.advance()
            if self.cur().kind == "ID":
                self.advance()
            self.match(";")
            return BreakStmt(t.line, t.col)
        if v == "continue":
            self.advance()
            if self.cur().kind == "ID":
                self.advance()
            self.match(";")
            return ContinueStmt(t.line, t.col)
        if v == "synchronized":
            self.advance()
            if self.match("("):
                self._parse_expr()
                self.match(")")
            return self._parse_block()
        if v == "assert":
            self.advance()
            expr = self._parse_expr()
            if self.match(":"):
                self._parse_expr()
            self.match(";")
            return ExprStmt(expr, t.line, t.col)

        # Check if this is a local variable declaration
        if self._looks_like_var_decl():
            return self._parse_var_decl(consume_semi=True)

        # Expression statement
        expr = self._parse_expr()
        self.match(";")
        return ExprStmt(expr, t.line, t.col)

    def _looks_like_var_decl(self):
        """Lookahead to distinguish `Type name = ...` from expression `a.b(c)` or `a < b`."""
        save = self.pos
        try:
            # Skip annotations & final
            while self.at_val("@") or self.cur().value == "final":
                if self.at_val("@"):
                    self._parse_annotation()
                else:
                    self.advance()
            if self.cur().kind not in ("ID", "KW"):
                return False
            if self.cur().value in KEYWORDS and self.cur().value not in PRIMITIVE_TYPES:
                return False
            # Type name: Ident (.Ident)* (<...>)? ([])*
            self.advance()
            while self.match("."):
                if self.cur().kind != "ID":
                    return False
                self.advance()
            if self.at_val("<"):
                # Must be balanced generics followed by `[]* ID`
                depth = 0
                while not self.at("EOF"):
                    tk = self.advance().value
                    if tk == "<":
                        depth += 1
                    elif tk == ">":
                        depth -= 1
                        if depth <= 0:
                            break
                    elif tk == ">>":
                        depth -= 2
                        if depth <= 0:
                            break
                    elif tk in (";", "{", "}", "("):
                        return False
            while self.at_val("[") and self.cur(1).value == "]":
                self.advance()
                self.advance()
            # Must be followed by identifier (variable name), then `=`, `;`, `,`, or `:` (for-each)
            if self.cur().kind != "ID":
                return False
            nxt = self.cur(1).value
            return nxt in ("=", ";", ",", ":", "[")
        finally:
            self.pos = save

    def _parse_var_decl(self, consume_semi=True):
        t = self.cur()
        _anns, mods = self._parse_annotations_and_modifiers()
        type_name = self._parse_type_name()
        decls = []
        while True:
            if self.cur().kind != "ID":
                break
            vname = self.advance().value
            vtype = type_name
            while self.at_val("[") and self.cur(1).value == "]":
                self.advance()
                self.advance()
                vtype += "[]"
            init = None
            if self.match("="):
                init = self._parse_expr()
            decls.append(VarDecl(vtype, vname, init, mods, t.line, t.col))
            if not self.match(","):
                break
        if consume_semi:
            self.match(";")
        return decls[0] if len(decls) == 1 else decls

    def _parse_if(self):
        t = self.advance()  # 'if'
        self.match("(")
        test = self._parse_expr()
        self.match(")")
        then_body = self._parse_stmt_as_block()
        else_body = None
        if self.match("else"):
            else_body = self._parse_stmt_as_block()
        return IfStmt(test, then_body, else_body, t.line, t.col)

    def _parse_stmt_as_block(self):
        if self.at_val("{"):
            return self._parse_block()
        st = self._parse_stmt()
        if isinstance(st, list):
            return Block(st, st[0].line if st else 1, st[0].col if st else 1)
        return Block([st] if st is not None else [], st.line if st else 1, st.col if st else 1)

    def _parse_for(self):
        t = self.advance()  # 'for'
        self.match("(")
        # Check for enhanced for-each: for (Type var : expr)
        save = self.pos
        if self._looks_like_var_decl():
            _anns, _mods = self._parse_annotations_and_modifiers()
            vtype = self._parse_type_name()
            vname = self.advance().value if self.cur().kind == "ID" else ""
            if self.match(":"):
                iterable = self._parse_expr()
                self.match(")")
                body = self._parse_stmt_as_block()
                return ForEachStmt(vtype, vname, iterable, body, t.line, t.col)
        self.pos = save

        init = None
        if not self.at_val(";"):
            if self._looks_like_var_decl():
                init = self._parse_var_decl(consume_semi=False)
            else:
                init = self._parse_expr()
        self.match(";")
        test = None if self.at_val(";") else self._parse_expr()
        self.match(";")
        update = None if self.at_val(")") else self._parse_expr()
        while self.match(","):
            self._parse_expr()
        self.match(")")
        body = self._parse_stmt_as_block()
        return ForStmt(init, test, update, body, t.line, t.col)

    def _parse_while(self):
        t = self.advance()  # 'while'
        self.match("(")
        test = self._parse_expr()
        self.match(")")
        body = self._parse_stmt_as_block()
        return WhileStmt(test, body, t.line, t.col)

    def _parse_do_while(self):
        t = self.advance()  # 'do'
        body = self._parse_stmt_as_block()
        self.match("while")
        self.match("(")
        test = self._parse_expr()
        self.match(")")
        self.match(";")
        return WhileStmt(test, body, t.line, t.col)

    def _parse_try(self):
        t = self.advance()  # 'try'
        resources = []
        if self.match("("):
            while not self.at("EOF") and not self.at_val(")"):
                if self._looks_like_var_decl():
                    res = self._parse_var_decl(consume_semi=False)
                    if isinstance(res, list):
                        resources.extend(res)
                    else:
                        resources.append(res)
                else:
                    resources.append(ExprStmt(self._parse_expr(), self.cur().line, self.cur().col))
                if not self.match(";"):
                    break
            self.match(")")
        body = self._parse_block()
        catches = []
        while self.match("catch"):
            self.match("(")
            _anns, _mods = self._parse_annotations_and_modifiers()
            # ExceptionType1 | ExceptionType2 varName
            self._parse_type_name()
            while self.match("|"):
                self._parse_type_name()
            cname = self.advance().value if self.cur().kind == "ID" else "e"
            self.match(")")
            cblock = self._parse_block()
            catches.append((cname, cblock))
        finally_body = None
        if self.match("finally"):
            finally_body = self._parse_block()
        return TryStmt(resources, body, catches, finally_body, t.line, t.col)

    def _parse_switch(self):
        t = self.advance()  # 'switch'
        self.match("(")
        expr = self._parse_expr()
        self.match(")")
        cases = []
        if self.match("{"):
            cur_labels = []
            cur_default = False
            cur_stmts = []
            cur_line = t.line
            while not self.at("EOF") and not self.at_val("}"):
                if self.cur().value in ("case", "default"):
                    if cur_stmts or cur_labels or cur_default:
                        cases.append(SwitchCase(cur_labels, Block(cur_stmts, cur_line, 1), cur_default, cur_line, 1))
                        cur_labels = []
                        cur_default = False
                        cur_stmts = []
                    ct = self.advance()
                    cur_line = ct.line
                    if ct.value == "default":
                        cur_default = True
                    else:
                        cur_labels.append(self._parse_expr())
                        while self.match(","):
                            cur_labels.append(self._parse_expr())
                    if self.match("->"):
                        st = self._parse_stmt_as_block()
                        cases.append(SwitchCase(cur_labels, st, cur_default, cur_line, 1))
                        cur_labels = []
                        cur_default = False
                    else:
                        self.match(":")
                else:
                    before = self.pos
                    st = self._parse_stmt()
                    if st is not None:
                        if isinstance(st, list):
                            cur_stmts.extend(st)
                        else:
                            cur_stmts.append(st)
                    if self.pos == before:
                        self.advance()
            if cur_stmts or cur_labels or cur_default:
                cases.append(SwitchCase(cur_labels, Block(cur_stmts, cur_line, 1), cur_default, cur_line, 1))
            self.match("}")
        return SwitchStmt(expr, cases, t.line, t.col)

    # ---- Expressions ----
    def _parse_expr(self):
        return self._parse_assign()

    def _parse_assign(self):
        # Quick lambda check: `x -> ...` or `() -> ...` or `(a, b) -> ...`
        if self.cur().kind == "ID" and self.cur(1).value == "->":
            p = self.advance()
            self.advance()  # '->'
            body = self._parse_block() if self.at_val("{") else self._parse_expr()
            return LambdaExpr([p.value], body, p.line, p.col)
        if self.at_val("(") and self._looks_like_lambda():
            return self._parse_lambda()

        left = self._parse_ternary()
        if self.cur().value in ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>="):
            op = self.advance()
            right = self._parse_assign()
            return AssignExpr(op.value, left, right, op.line, op.col)
        return left

    def _looks_like_lambda(self):
        save = self.pos
        try:
            if not self.match("("):
                return False
            depth = 1
            while not self.at("EOF") and depth > 0:
                v = self.advance().value
                if v == "(":
                    depth += 1
                elif v == ")":
                    depth -= 1
            return self.at_val("->")
        finally:
            self.pos = save

    def _parse_lambda(self):
        t = self.advance()  # '('
        params = []
        while not self.at("EOF") and not self.at_val(")"):
            # Could be `(a, b)` or `(String a, int b)`
            toks = []
            while not self.at("EOF") and not self.at_val(",") and not self.at_val(")"):
                toks.append(self.advance().value)
            if toks:
                params.append(toks[-1])
            self.match(",")
        self.match(")")
        self.match("->")
        body = self._parse_block() if self.at_val("{") else self._parse_expr()
        return LambdaExpr(params, body, t.line, t.col)

    def _parse_ternary(self):
        cond = self._parse_or()
        if self.match("?"):
            then_e = self._parse_expr()
            self.match(":")
            else_e = self._parse_ternary()
            return TernaryExpr(cond, then_e, else_e, cond.line, cond.col)
        return cond

    def _parse_or(self):
        left = self._parse_and()
        while self.at_val("||"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_and(), op.line, op.col)
        return left

    def _parse_and(self):
        left = self._parse_bitor()
        while self.at_val("&&"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_bitor(), op.line, op.col)
        return left

    def _parse_bitor(self):
        left = self._parse_bitxor()
        while self.at_val("|"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_bitxor(), op.line, op.col)
        return left

    def _parse_bitxor(self):
        left = self._parse_bitand()
        while self.at_val("^"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_bitand(), op.line, op.col)
        return left

    def _parse_bitand(self):
        left = self._parse_equality()
        while self.at_val("&"):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_equality(), op.line, op.col)
        return left

    def _parse_equality(self):
        left = self._parse_relational()
        while self.cur().value in ("==", "!="):
            op = self.advance()
            left = BinOp(op.value, left, self._parse_relational(), op.line, op.col)
        return left

    def _parse_relational(self):
        left = self._parse_shift()
        while self.cur().value in ("<", "<=", ">", ">=", "instanceof"):
            op = self.advance()
            if op.value == "instanceof":
                tname = self._parse_type_name()
                if self.cur().kind == "ID":
                    # Java 16 pattern matching `x instanceof String s`
                    self.advance()
                left = BinOp("instanceof", left, Ident(tname, op.line, op.col), op.line, op.col)
            else:
                left = BinOp(op.value, left, self._parse_shift(), op.line, op.col)
        return left

    def _parse_shift(self):
        left = self._parse_add()
        while self.cur().value in ("<<", ">>", ">>>"):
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
        if t.value in ("!", "-", "+", "~", "++", "--"):
            self.advance()
            return UnaryOp(t.value, self._parse_unary(), t.line, t.col)
        # Cast check: `(Type) expr`
        if t.value == "(" and self._looks_like_cast():
            self.advance()  # '('
            tname = self._parse_type_name()
            self.match(")")
            return CastExpr(tname, self._parse_unary(), t.line, t.col)
        return self._parse_postfix()

    def _looks_like_cast(self):
        save = self.pos
        try:
            if not self.match("("):
                return False
            if self.cur().kind not in ("ID", "KW"):
                return False
            first = self.cur().value
            if first in KEYWORDS and first not in PRIMITIVE_TYPES:
                return False
            self._parse_type_name()
            if not self.match(")"):
                return False
            # After `)`, must look like start of an expression (not binary op or `;` or `)` or `,`)
            nxt = self.cur()
            if nxt.kind in ("ID", "STR", "NUM", "CHAR"):
                return True
            if nxt.value in ("(", "new", "this", "super", "true", "false", "null", "!", "~"):
                return True
            return False
        finally:
            self.pos = save

    def _parse_postfix(self):
        expr = self._parse_primary()
        while not self.at("EOF"):
            if self.match("."):
                if self.at_val("<"):
                    self._skip_generics()
                if self.cur().kind in ("ID", "KW"):
                    attr = self.advance()
                    expr = MemberAccess(expr, attr.value, attr.line, attr.col)
                else:
                    break
            elif self.at_val("("):
                args = self._parse_call_args()
                expr = CallExpr(expr, args, expr.line, expr.col)
            elif self.match("["):
                idx = self._parse_expr()
                self.match("]")
                expr = SubscriptExpr(expr, idx, expr.line, expr.col)
            elif self.cur().value in ("++", "--"):
                op = self.advance()
                expr = UnaryOp(op.value + "_post", expr, op.line, op.col)
            elif self.match("::"):
                if self.cur().kind in ("ID", "KW"):
                    attr = self.advance()
                    expr = MemberAccess(expr, attr.value, attr.line, attr.col)
            else:
                break
        return expr

    def _parse_call_args(self):
        args = []
        if not self.match("("):
            return args
        while not self.at("EOF") and not self.at_val(")"):
            args.append(self._parse_expr())
            if not self.match(","):
                break
        self.match(")")
        return args

    def _parse_primary(self):
        t = self.cur()
        if t.kind == "STR":
            self.advance()
            return Literal(t.value, "str", t.line, t.col)
        if t.kind == "CHAR":
            self.advance()
            return Literal(t.value, "char", t.line, t.col)
        if t.kind == "NUM":
            self.advance()
            return Literal(t.value, "num", t.line, t.col)
        if t.value == "true":
            self.advance()
            return Literal(True, "bool", t.line, t.col)
        if t.value == "false":
            self.advance()
            return Literal(False, "bool", t.line, t.col)
        if t.value == "null":
            self.advance()
            return Literal(None, "null", t.line, t.col)
        if t.value == "new":
            return self._parse_new()
        if t.value == "(":
            self.advance()
            expr = self._parse_expr()
            self.match(")")
            return expr
        if t.value == "{":
            return self._parse_array_init()
        if t.kind in ("ID", "KW"):
            self.advance()
            return Ident(t.value, t.line, t.col)
        self.advance()
        return Literal(None, "null", t.line, t.col)

    def _parse_new(self):
        t = self.advance()  # 'new'
        tname = self._parse_type_name()
        # Array creation: new String[]{a, b} or new String[10]
        if self.at_val("{"):
            arr = self._parse_array_init()
            return NewExpr(tname, [], array_elts=arr.elts, line=t.line, col=t.col)
        if self.at_val("["):
            while self.match("["):
                if not self.at_val("]"):
                    self._parse_expr()
                self.match("]")
            if self.at_val("{"):
                arr = self._parse_array_init()
                return NewExpr(tname + "[]", [], array_elts=arr.elts, line=t.line, col=t.col)
            return NewExpr(tname + "[]", [], array_elts=[], line=t.line, col=t.col)
        args = self._parse_call_args() if self.at_val("(") else []
        # Skip anonymous class body if present
        if self.at_val("{"):
            self._skip_balanced("{", "}")
        return NewExpr(tname, args, None, t.line, t.col)

    def _parse_array_init(self):
        t = self.advance()  # '{'
        elts = []
        while not self.at("EOF") and not self.at_val("}"):
            elts.append(self._parse_expr())
            if not self.match(","):
                break
        self.match("}")
        return ArrayInit(elts, t.line, t.col)

    def _skip_balanced(self, open_ch, close_ch):
        if not self.match(open_ch):
            return
        depth = 1
        while not self.at("EOF") and depth > 0:
            v = self.advance().value
            if v == open_ch:
                depth += 1
            elif v == close_ch:
                depth -= 1


def parse_java(src, filepath="<java>"):
    tokens = tokenize_java(src)
    parser = _JavaParser(tokens)
    return parser.parse_unit()
