"""Sandboxed read-only code exploration & on-demand Java JAR decompile toolbox for `--deep-audit`.

Implements CodeScan-Artex's context-window-safe paginated tools:
  * list_files           : paginated repository tree listing
  * read_file            : bounded line-range reader (prevents context overflow)
  * search_code          : fast regex/literal grep across project source & configs
  * get_attack_surface   : paginated HTTP endpoint & auth-level inventory
  * get_static_leads     : paginated deterministic Precisa findings + suppressed candidates
  * decompile_jar_class  : lazy zip-index lookup + on-demand CFR / javap decompilation
"""
import fnmatch
import os
import re
import shutil
import subprocess
import zipfile

from precisa.languages.base import SKIP_DIRS

MAX_READ_LINES = 200
MAX_SEARCH_FILE_BYTES = 512 * 1024


class DeepToolbox(object):
    """Read-only, path-contained tool executor for multi-turn security audit agents."""

    def __init__(self, root_dir, scan_result, cfr_jar=None, m2_dir=None):
        self.root = os.path.realpath(root_dir)
        self.scan_result = scan_result or {}
        self.cfr_jar = cfr_jar or os.environ.get("PRECISA_CFR_JAR")
        self.m2_dir = m2_dir or os.path.expanduser("~/.m2/repository")
        self._jar_class_index = None

    def _safe_path(self, rel_path):
        rel = str(rel_path or "").lstrip("/")
        cand = os.path.realpath(os.path.join(self.root, rel))
        if cand != self.root and not cand.startswith(self.root + os.sep):
            raise ValueError("path escapes repository root: %r" % rel_path)
        return cand

    # ------------------------------------------------------------------ tools
    def list_files(self, subdir="", pattern="", offset=0, limit=80):
        base = self._safe_path(subdir)
        if not os.path.exists(base):
            return {"error": "directory not found", "files": []}
        if os.path.isfile(base):
            return {"total": 1, "files": [os.path.relpath(base, self.root)]}
        matched = []
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, self.root).replace(os.sep, "/")
                if pattern and not fnmatch.fnmatch(fn, pattern) and not fnmatch.fnmatch(rel, pattern):
                    continue
                matched.append(rel)
        offset = max(0, int(offset))
        limit = max(1, min(200, int(limit)))
        return {
            "total": len(matched),
            "offset": offset,
            "files": matched[offset:offset + limit],
        }

    def read_file(self, path, start_line=1, end_line=120):
        full = self._safe_path(path)
        if not os.path.isfile(full):
            return {"error": "file not found: %s" % path}
        s = max(1, int(start_line))
        e = min(s + MAX_READ_LINES - 1, max(s, int(end_line)))
        out = []
        total_lines = 0
        with open(full, "r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, 1):
                total_lines = idx
                if s <= idx <= e:
                    out.append("%4d | %s" % (idx, line.rstrip("\n")))
        return {
            "path": os.path.relpath(full, self.root).replace(os.sep, "/"),
            "start_line": s,
            "end_line": min(e, total_lines),
            "total_lines": total_lines,
            "content": "\n".join(out),
        }

    def search_code(self, query, file_glob="", max_results=30):
        if not query or not str(query).strip():
            return {"error": "empty query", "matches": []}
        try:
            pat = re.compile(str(query))
        except re.error:
            pat = re.compile(re.escape(str(query)))
        max_results = max(1, min(80, int(max_results)))
        matches = []

        scan_root = self.root
        if os.path.isfile(scan_root):
            files_iter = [scan_root]
        else:
            files_iter = []
            for dirpath, dirnames, filenames in os.walk(scan_root):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
                for fn in sorted(filenames):
                    if file_glob and not fnmatch.fnmatch(fn, file_glob):
                        continue
                    files_iter.append(os.path.join(dirpath, fn))

        for fp in files_iter:
            try:
                if os.path.getsize(fp) > MAX_SEARCH_FILE_BYTES:
                    continue
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    for ln, line in enumerate(f, 1):
                        if pat.search(line):
                            matches.append({
                                "file": os.path.relpath(fp, self.root).replace(os.sep, "/"),
                                "line": ln,
                                "text": line.strip()[:180],
                            })
                            if len(matches) >= max_results:
                                return {"truncated": True, "matches": matches}
            except OSError:
                continue
        return {"truncated": False, "matches": matches}

    def get_attack_surface(self, auth_filter="", offset=0, limit=25):
        eps = list(self.scan_result.get("attack_surface", []))
        if auth_filter:
            eps = [e for e in eps if e.get("auth_level") == auth_filter]
        offset = max(0, int(offset))
        limit = max(1, min(50, int(limit)))
        slim = []
        for e in eps[offset:offset + limit]:
            item = dict(e)
            if item.get("file"):
                try:
                    item["file"] = os.path.relpath(item["file"], self.root).replace(os.sep, "/")
                except ValueError:
                    pass
            slim.append(item)
        return {"total": len(eps), "offset": offset, "endpoints": slim}

    def get_static_leads(self, include_suppressed=False, offset=0, limit=25):
        leads = []
        for f in self.scan_result.get("findings", []):
            d = f.to_dict() if hasattr(f, "to_dict") else dict(f)
            d["lead_kind"] = "proven_finding"
            leads.append(d)
        if include_suppressed:
            for s in self.scan_result.get("suppressed", []):
                d = s.to_dict() if hasattr(s, "to_dict") else dict(s)
                d["lead_kind"] = "suppressed_candidate"
                leads.append(d)
        offset = max(0, int(offset))
        limit = max(1, min(50, int(limit)))
        return {"total": len(leads), "offset": offset, "leads": leads[offset:offset + limit]}

    # ------------------------------------------------------------------ Java JAR decompilation
    def _build_jar_index(self):
        if self._jar_class_index is not None:
            return self._jar_class_index
        idx = {}  # dotted_class_name -> jar_path
        jar_roots = [self.root]
        if self.m2_dir and os.path.isdir(self.m2_dir):
            jar_roots.append(self.m2_dir)
        jar_count = 0
        for jr in jar_roots:
            if not os.path.isdir(jr):
                continue
            for dirpath, dirnames, filenames in os.walk(jr):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fn in filenames:
                    if not fn.endswith(".jar"):
                        continue
                    jpath = os.path.join(dirpath, fn)
                    jar_count += 1
                    if jar_count > 600:
                        self._jar_class_index = idx
                        return idx
                    try:
                        with zipfile.ZipFile(jpath, "r") as zf:
                            for entry in zf.namelist():
                                if entry.endswith(".class") and "$" not in entry:
                                    cname = entry[:-6].replace("/", ".")
                                    idx.setdefault(cname, jpath)
                    except (zipfile.BadZipFile, OSError):
                        continue
        self._jar_class_index = idx
        return idx

    def decompile_jar_class(self, class_name, jar_path=""):
        """On-demand decompilation of a single Java class from a project or ~/.m2 JAR."""
        cname = str(class_name or "").strip().replace("/", ".")
        if cname.endswith(".class"):
            cname = cname[:-6]
        if not cname:
            return {"error": "class_name is required"}

        target_jar = None
        if jar_path:
            target_jar = self._safe_path(jar_path)
        else:
            idx = self._build_jar_index()
            target_jar = idx.get(cname)
            if target_jar is None:
                # Allow simple class name lookup (e.g. "AuthHelper")
                suffix = "." + cname
                for full_c, jp in idx.items():
                    if full_c == cname or full_c.endswith(suffix):
                        cname = full_c
                        target_jar = jp
                        break

        if not target_jar or not os.path.isfile(target_jar):
            return {"error": "class %r not found in project or local Maven JARs" % cname}

        # 1) Prefer CFR decompiler if configured and `java` is available
        if self.cfr_jar and os.path.isfile(self.cfr_jar) and shutil.which("java"):
            try:
                proc = subprocess.run(
                    ["java", "-jar", self.cfr_jar, target_jar, cname],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return {
                        "class": cname,
                        "jar": os.path.basename(target_jar),
                        "engine": "cfr",
                        "source": proc.stdout[:12000],
                    }
            except Exception:
                pass

        # 2) Fallback to JDK built-in `javap -c -p`
        if shutil.which("javap"):
            try:
                proc = subprocess.run(
                    ["javap", "-c", "-p", "-cp", target_jar, cname],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return {
                        "class": cname,
                        "jar": os.path.basename(target_jar),
                        "engine": "javap",
                        "source": proc.stdout[:12000],
                    }
            except Exception:
                pass

        return {
            "class": cname,
            "jar": os.path.basename(target_jar),
            "engine": "metadata_only",
            "note": "Located class in JAR, but neither CFR (PRECISA_CFR_JAR) nor JDK `javap` is available.",
        }

    # ------------------------------------------------------------------ dispatch
    def execute(self, tool_name, args):
        args = args if isinstance(args, dict) else {}
        try:
            if tool_name == "list_files":
                return self.list_files(
                    subdir=args.get("subdir", ""),
                    pattern=args.get("pattern", ""),
                    offset=args.get("offset", 0),
                    limit=args.get("limit", 80),
                )
            if tool_name == "read_file":
                return self.read_file(
                    path=args.get("path", ""),
                    start_line=args.get("start_line", 1),
                    end_line=args.get("end_line", 120),
                )
            if tool_name == "search_code":
                return self.search_code(
                    query=args.get("query", ""),
                    file_glob=args.get("file_glob", ""),
                    max_results=args.get("max_results", 30),
                )
            if tool_name == "get_attack_surface":
                return self.get_attack_surface(
                    auth_filter=args.get("auth_filter", ""),
                    offset=args.get("offset", 0),
                    limit=args.get("limit", 25),
                )
            if tool_name == "get_static_leads":
                return self.get_static_leads(
                    include_suppressed=bool(args.get("include_suppressed", False)),
                    offset=args.get("offset", 0),
                    limit=args.get("limit", 25),
                )
            if tool_name == "decompile_jar_class":
                return self.decompile_jar_class(
                    class_name=args.get("class_name", ""),
                    jar_path=args.get("jar_path", ""),
                )
            return {"error": "unknown tool: %s" % tool_name}
        except Exception as e:
            return {"error": str(e)}


TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files in the repository (paginated).",
            "parameters": {
                "type": "object",
                "properties": {
                    "subdir": {"type": "string"},
                    "pattern": {"type": "string"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a line range from a repository file (max 200 lines per call).",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_code",
            "description": "Search regex/text across repository source and config files.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "file_glob": {"type": "string"},
                    "max_results": {"type": "integer"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_attack_surface",
            "description": "Query discovered HTTP endpoints and their authorization levels.",
            "parameters": {
                "type": "object",
                "properties": {
                    "auth_filter": {"type": "string"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_static_leads",
            "description": "Query Precisa deterministic static findings and suppressed candidates.",
            "parameters": {
                "type": "object",
                "properties": {
                    "include_suppressed": {"type": "boolean"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "decompile_jar_class",
            "description": "On-demand decompile a Java class from project or ~/.m2 dependency JARs (CFR/javap).",
            "parameters": {
                "type": "object",
                "properties": {
                    "class_name": {"type": "string"},
                    "jar_path": {"type": "string"},
                },
                "required": ["class_name"],
            },
        },
    },
]
