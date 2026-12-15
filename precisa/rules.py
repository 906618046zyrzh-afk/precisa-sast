"""Security knowledge base: sources, sinks, sanitizers, propagators, rules."""

RULES = {
    "PY-SQLI": dict(name="SqlInjection", title="SQL injection", cwe="CWE-89", severity="high",
                    desc="A SQL query string is built from attacker-controlled data.",
                    help="Use parameterized queries: cursor.execute(sql, params)."),
    "PY-CMDI": dict(name="CommandInjection", title="OS command injection", cwe="CWE-78", severity="high",
                    desc="A shell command line is built from attacker-controlled data.",
                    help="Pass an argument list without shell=True, or quote with shlex.quote()."),
    "PY-CODEI": dict(name="CodeInjection", title="Code injection", cwe="CWE-95", severity="critical",
                     desc="Attacker-controlled data is evaluated as Python code.",
                     help="Never eval/exec untrusted input; use ast.literal_eval or a parser."),
    "PY-DESER": dict(name="UnsafeDeserialization", title="Unsafe deserialization", cwe="CWE-502", severity="high",
                     desc="Attacker-controlled data is deserialized with an unsafe deserializer.",
                     help="Use json, or yaml.safe_load(); never unpickle untrusted data."),
    "PY-PATH": dict(name="PathTraversal", title="Path traversal", cwe="CWE-22", severity="medium",
                    desc="A filesystem path is built from attacker-controlled data.",
                    help="Use os.path.basename/secure_filename or check realpath().startswith(base)."),
    "PY-SSRF": dict(name="ServerSideRequestForgery", title="Server-side request forgery", cwe="CWE-918",
                    severity="medium",
                    desc="The host of an outgoing request URL is attacker-controlled.",
                    help="Fix the scheme+host with a constant prefix or check against an allowlist."),
    "PY-SSTI": dict(name="TemplateInjection", title="Server-side template injection", cwe="CWE-1336",
                    severity="high",
                    desc="Attacker-controlled data is compiled as a template.",
                    help="Pass user data as template context variables, never as template source."),
    "PY-XSS": dict(name="CrossSiteScripting", title="Cross-site scripting", cwe="CWE-79", severity="medium",
                   desc="Attacker-controlled data is emitted as unescaped HTML.",
                   help="Escape with html.escape()/markupsafe.escape or use autoescaped templates."),
    "PY-SECRET": dict(name="HardcodedSecret", title="Hard-coded secret (audit)", cwe="CWE-798", severity="audit",
                      desc="A credential-like literal is hard-coded in source.",
                      help="Load secrets from the environment or a secret manager."),
}

# Rules that are relevant when the source is local (CLI argv, input(), env).
LOCAL_RULES = {"PY-CMDI", "PY-CODEI", "PY-SQLI", "PY-DESER", "PY-SSTI"}


def register_rules(rules_dict, local_rules=()):
    """Register additional language rules into the global RULES / LOCAL_RULES registry."""
    RULES.update(rules_dict)
    LOCAL_RULES.update(local_rules)

WEB_FRAMEWORKS = {"flask", "django", "fastapi", "starlette", "rest_framework", "aiohttp", "tornado",
                  "pyramid", "falcon", "sanic", "quart", "bottle", "werkzeug"}
WEB_REQUEST_QN = {"flask.request", "quart.request", "bottle.request", "flask.globals.request"}
REQUEST_SOURCE_ATTRS = {"args", "form", "values", "cookies", "headers", "files", "json", "data", "view_args",
                        "GET", "POST", "COOKIES", "FILES", "META", "REQUEST", "body", "query_params",
                        "path_params", "query_string", "stream", "match_info", "query", "content",
                        "raw_post_data", "path", "full_path", "url", "environ"}
REQUEST_SOURCE_METHODS = {"get_json", "get_data", "json", "form", "body", "text", "read", "post", "content"}

# qualified-name -> (rule, position, keyword names, special-check)
CALL_SINKS = {}


def _add(names, spec):
    for n in names:
        CALL_SINKS[n] = spec


_add(["os.system"], ("PY-CMDI", 0, ("command",), None))
_add(["os.popen", "os.popen2", "os.popen3", "os.popen4", "popen2.popen2", "popen2.popen3"],
     ("PY-CMDI", 0, ("cmd",), None))
_add(["subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput",
      "commands.getstatusoutput"], ("PY-CMDI", 0, ("cmd",), None))
_add(["subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
      "subprocess.Popen"], ("PY-CMDI", 0, ("args",), "shell"))
_add(["asyncio.create_subprocess_shell"], ("PY-CMDI", 0, ("cmd",), None))
_add(["eval", "builtins.eval"], ("PY-CODEI", 0, ("source", "expression"), None))
_add(["exec", "builtins.exec"], ("PY-CODEI", 0, ("source", "object"), None))
_add(["pickle.loads", "pickle.load", "_pickle.loads", "_pickle.load", "cPickle.loads", "cPickle.load",
      "dill.loads", "dill.load", "marshal.loads", "marshal.load", "jsonpickle.decode",
      "pandas.read_pickle", "cloudpickle.loads", "joblib.load"],
     ("PY-DESER", 0, ("data", "file", "string", "filepath_or_buffer", "filename"), None))
_add(["yaml.load", "yaml.load_all"], ("PY-DESER", 0, ("stream",), "yaml"))
_add(["yaml.unsafe_load", "yaml.unsafe_load_all"], ("PY-DESER", 0, ("stream",), None))
_add(["open", "io.open", "codecs.open", "builtins.open", "os.open"],
     ("PY-PATH", 0, ("file", "filename", "path"), None))
_add(["os.remove", "os.unlink", "os.rmdir", "os.removedirs", "shutil.rmtree"],
     ("PY-PATH", 0, ("path",), None))
_add(["flask.send_file"], ("PY-PATH", 0, ("path_or_file", "filename_or_fp"), None))
_add(["requests.%s" % m for m in ("get", "post", "put", "patch", "delete", "head", "options")] +
     ["httpx.%s" % m for m in ("get", "post", "put", "patch", "delete", "head", "options", "stream")],
     ("PY-SSRF", 0, ("url",), None))
_add(["requests.request", "httpx.request"], ("PY-SSRF", 1, ("url",), None))
_add(["urllib.request.urlopen", "urllib2.urlopen", "urllib.urlopen"], ("PY-SSRF", 0, ("url",), None))
_add(["flask.render_template_string"], ("PY-SSTI", 0, ("source",), None))
_add(["jinja2.Template"], ("PY-SSTI", 0, ("source",), None))
_add(["mako.template.Template"], ("PY-SSTI", 0, ("text",), None))
_add(["markupsafe.Markup", "flask.Markup", "jinja2.Markup"], ("PY-XSS", 0, ("base", "object"), None))
_add(["django.utils.safestring.mark_safe"], ("PY-XSS", 0, ("s",), None))
_add(["django.http.HttpResponse", "django.http.response.HttpResponse"],
     ("PY-XSS", 0, ("content",), "httpresponse"))
_add(["sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text"],
     ("PY-SQLI", 0, ("text",), None))

METHOD_SINKS = {
    "execute": ("PY-SQLI", 0, ("sql", "query", "operation", "statement"), "sql"),
    "executemany": ("PY-SQLI", 0, ("sql", "query", "operation"), "sql"),
    "executescript": ("PY-SQLI", 0, ("sql_script",), "sql"),
    "raw": ("PY-SQLI", 0, ("raw_query",), "django_raw"),
    "from_string": ("PY-SSTI", 0, ("source",), "jinja_env"),
}
PATHLIB_SINK_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes"}

SQL_RECEIVERS = {"cursor", "cur", "c", "conn", "connection", "con", "db", "database", "session", "sess",
                 "engine", "sql", "tx", "txn", "transaction", "cnx", "cn", "dbconn"}
SQL_RECEIVER_SUFFIXES = ("cursor", "_cur", "conn", "_db", "session", "connection", "engine")
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/bash",
          "cmd", "cmd.exe", "powershell", "pwsh"}

TYPE_CASTS = {"int", "float", "bool", "complex", "len", "abs", "round", "ord", "hash", "id",
              "decimal.Decimal", "uuid.UUID", "datetime.date.fromisoformat",
              "datetime.datetime.fromisoformat", "fractions.Fraction", "math.floor", "math.ceil",
              "builtins.int", "builtins.float", "ipaddress.ip_address", "ipaddress.ip_network"}
_ESC = frozenset(["PY-XSS", "PY-SSTI"])
CAT_SANITIZERS = {
    "shlex.quote": frozenset(["PY-CMDI"]), "pipes.quote": frozenset(["PY-CMDI"]),
    "html.escape": _ESC, "cgi.escape": _ESC, "markupsafe.escape": _ESC, "flask.escape": _ESC,
    "jinja2.escape": _ESC, "django.utils.html.escape": _ESC, "django.utils.html.conditional_escape": _ESC,
    "bleach.clean": _ESC, "xml.sax.saxutils.escape": _ESC, "markupsafe.Markup.escape": _ESC,
    "os.path.basename": frozenset(["PY-PATH"]), "posixpath.basename": frozenset(["PY-PATH"]),
    "werkzeug.utils.secure_filename": frozenset(["PY-PATH"]), "werkzeug.secure_filename": frozenset(["PY-PATH"]),
    "werkzeug.utils.safe_join": frozenset(["PY-PATH"]), "werkzeug.security.safe_join": frozenset(["PY-PATH"]),
    "flask.safe_join": frozenset(["PY-PATH"]),
    "urllib.parse.quote": frozenset(["PY-CMDI", "PY-XSS", "PY-SQLI", "PY-SSTI", "PY-CODEI"]),
    "urllib.parse.quote_plus": frozenset(["PY-CMDI", "PY-XSS", "PY-SQLI", "PY-SSTI", "PY-CODEI", "PY-PATH"]),
    "urllib.parse.urlencode": frozenset(["PY-CMDI", "PY-XSS", "PY-SQLI", "PY-SSTI", "PY-CODEI", "PY-PATH"]),
}
# The ipaddress casts constrain the type but the attacker still picks the address.
TYPE_CAST_EXCEPT = {"ipaddress.ip_address": "PY-SSRF", "ipaddress.ip_network": "PY-SSRF"}

PROPAGATORS = {"str", "bytes", "bytearray", "repr", "ascii", "format", "compile",
               "os.path.abspath", "os.path.normpath", "os.path.realpath", "os.path.expanduser",
               "os.path.expandvars", "os.fspath", "os.fsencode", "os.fsdecode", "os.path.dirname",
               "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.PurePosixPath",
               "urllib.parse.unquote", "urllib.parse.unquote_plus", "urllib.parse.urljoin",
               "urllib.parse.urlparse", "urllib.parse.urlsplit", "urllib.parse.urlunparse",
               "base64.b64decode", "base64.urlsafe_b64decode", "base64.b32decode", "binascii.unhexlify",
               "bytes.fromhex", "codecs.decode", "zlib.decompress", "gzip.decompress",
               "json.loads", "json.load", "yaml.safe_load", "list", "tuple", "set", "frozenset", "dict",
               "sorted", "reversed", "copy.copy", "copy.deepcopy", "textwrap.dedent", "io.BytesIO",
               "io.StringIO", "shlex.split", "flask.make_response", "flask.Response", "next", "iter",
               "builtins.str", "typing.cast", "map", "filter", "min", "max"}
PATH_JOINERS = {"os.path.join", "posixpath.join"}

RECEIVER_METHODS = {"strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "casefold",
                    "swapcase", "encode", "decode", "split", "rsplit", "splitlines", "partition",
                    "rpartition", "expandtabs", "center", "ljust", "rjust", "zfill", "removeprefix",
                    "removesuffix", "translate", "get", "getlist", "getone", "getall", "pop", "popitem",
                    "values", "items", "keys", "copy", "read", "readline", "readlines", "getvalue",
                    "get_data", "get_json", "json", "form", "body", "text", "to_dict", "dict", "lists",
                    "resolve", "absolute", "as_posix", "joinpath", "with_name", "with_suffix", "lists",
                    "setdefault", "__str__", "tobytes", "hex", "content", "iterkeys", "itervalues",
                    "parse_args", "geturl", "decode_contents"}
ARG_METHODS = {"joinpath": "all", "replace": [1], "join": [0], "format": "all", "format_map": "all",
               "with_name": [0], "setdefault": [1]}
MUTATORS = {"append": [0], "extend": [0], "insert": [1], "add": [0], "update": "all", "appendleft": [0],
            "extendleft": [0], "write": [0], "writelines": [0]}
IS_CHECKS = {"isdigit", "isnumeric", "isdecimal", "isalnum", "isalpha", "isidentifier"}
TERMINATORS = {"abort", "flask.abort", "werkzeug.exceptions.abort", "sys.exit", "exit", "quit",
               "os._exit", "os.abort", "django.shortcuts.Http404", "pytest.fail", "pytest.skip"}
SAFE_TYPE_NAMES = {"int", "float", "bool", "complex", "decimal.Decimal", "uuid.UUID", "datetime.date",
                   "datetime.datetime"}
