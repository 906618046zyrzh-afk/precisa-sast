"""MyBatis XML mapper & annotation SQL injection analyzer (`${...}` vs safe `#{...}`)."""
import os
import re
from collections import namedtuple

from precisa.languages.base import SKIP_DIRS
from precisa.languages.java import parser as jp

MyBatisStmt = namedtuple("MyBatisStmt", "mapper_name method_id filepath line unsafe_vars safe_vars sql_snippet")

_MAPPER_NS_RE = re.compile(r'<mapper\b[^>]*\bnamespace\s*=\s*["\']([^"\']+)["\']', re.I)
_STMT_TAG_RE = re.compile(
    r'<(select|insert|update|delete)\b[^>]*\bid\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</\1>',
    re.I | re.S,
)
_UNSAFE_INTERP_RE = re.compile(r"\$\{\s*([^}]+?)\s*\}")
_SAFE_BIND_RE = re.compile(r"#\{\s*([^}]+?)\s*\}")
MYBATIS_ANNOTATIONS = {"Select", "Update", "Delete", "Insert"}
# MyBatis-Plus framework-generated wrapper segments (parameterized internally by AbstractWrapper)
MYBATIS_SAFE_FRAMEWORK_VARS = {
    "ew.customSqlSegment",
    "ew.sqlSegment",
    "ew.sqlSelect",
    "ew.sqlSet",
    "ew.sqlComment",
    "ew.sqlFirst",
    "ew.targetSql",
}


def _filter_unsafe_vars(raw_vars):
    return tuple(v for v in (x.strip() for x in raw_vars) if v and v not in MYBATIS_SAFE_FRAMEWORK_VARS)


def _line_of_offset(text, offset):
    return text.count("\n", 0, offset) + 1


def _strip_xml_comments(text):
    # Replace comment contents with spaces/newlines to preserve line numbers
    def _repl(m):
        return "".join("\n" if ch == "\n" else " " for ch in m.group(0))
    return re.sub(r"<!--.*?-->", _repl, text, flags=re.S)


def parse_mybatis_xml_file(filepath):
    """Parse a single MyBatis XML file and return list[MyBatisStmt]."""
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return []
    if "<mapper" not in raw:
        return []
    cleaned = _strip_xml_comments(raw)
    ns_m = _MAPPER_NS_RE.search(cleaned)
    if not ns_m:
        return []
    namespace = ns_m.group(1).strip()
    mapper_simple = namespace.rsplit(".", 1)[-1]
    stmts = []
    for m in _STMT_TAG_RE.finditer(cleaned):
        method_id = m.group(2).strip()
        body = m.group(3)
        unsafe_vars = _filter_unsafe_vars(_UNSAFE_INTERP_RE.findall(body))
        safe_vars = tuple(v.strip() for v in _SAFE_BIND_RE.findall(body))
        # Point to the exact line of the first `${...}` if present, else the tag line
        first_u = _UNSAFE_INTERP_RE.search(body)
        if first_u:
            line_no = _line_of_offset(cleaned, m.start(3) + first_u.start())
        else:
            line_no = _line_of_offset(cleaned, m.start())
        snippet = " ".join(body.split())[:140]
        stmts.append(MyBatisStmt(mapper_simple, method_id, filepath, line_no, unsafe_vars, safe_vars, snippet))
    return stmts


def collect_mybatis_xml_stmts(root_dir):
    """Walk `root_dir` and index all MyBatis XML mapper statements.

    Returns dict[(mapper_simple_name, method_id)] -> MyBatisStmt.
    """
    index = {}
    if not root_dir or not os.path.isdir(root_dir):
        return index
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if fn.endswith(".xml"):
                fp = os.path.join(dirpath, fn)
                for st in parse_mybatis_xml_file(fp):
                    index[(st.mapper_name, st.method_id)] = st
    return index


def _extract_const_str(node):
    if isinstance(node, jp.Literal) and node.lit_kind == "str":
        return node.value
    if isinstance(node, jp.BinOp) and node.op == "+":
        l = _extract_const_str(node.left)
        r = _extract_const_str(node.right)
        if l is not None and r is not None:
            return l + r
    if isinstance(node, jp.ArrayInit):
        parts = [_extract_const_str(e) for e in node.elts]
        if all(p is not None for p in parts):
            return " ".join(parts)
    return None


def extract_mybatis_annotation_stmts(class_decl, filepath):
    """Extract @Select/@Update/@Delete/@Insert MyBatis SQL statements from a Java Mapper interface."""
    out = {}
    mapper_simple = class_decl.name
    for m in class_decl.methods:
        for ann in m.annotations:
            aname = ann.name.rsplit(".", 1)[-1]
            if aname not in MYBATIS_ANNOTATIONS:
                continue
            sql_parts = []
            for a in ann.args:
                s = _extract_const_str(a)
                if s:
                    sql_parts.append(s)
            if "value" in ann.kwargs:
                s = _extract_const_str(ann.kwargs["value"])
                if s:
                    sql_parts.append(s)
            if not sql_parts:
                continue
            sql = " ".join(sql_parts)
            unsafe_vars = _filter_unsafe_vars(_UNSAFE_INTERP_RE.findall(sql))
            safe_vars = tuple(v.strip() for v in _SAFE_BIND_RE.findall(sql))
            out[(mapper_simple, m.name)] = MyBatisStmt(
                mapper_simple, m.name, filepath, ann.line, unsafe_vars, safe_vars, sql[:140]
            )
    return out
