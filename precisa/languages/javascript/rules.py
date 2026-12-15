"""JavaScript / TypeScript security knowledge base."""
from precisa.rules import register_rules

JS_RULES = {
    "JS-SQLI": dict(
        name="JsSqlInjection",
        title="SQL injection (JS/TS)",
        cwe="CWE-89",
        severity="high",
        desc="A SQL query string is built from attacker-controlled data and executed without parameterization.",
        help="Use parameterized queries: db.query('SELECT ... WHERE id = $1', [id]) or ORM query builders.",
    ),
    "JS-CMDI": dict(
        name="JsCommandInjection",
        title="OS command injection (JS/TS)",
        cwe="CWE-78",
        severity="high",
        desc="A shell command is constructed from attacker-controlled data.",
        help="Use execFile/spawn with an argument array and shell: false (never child_process.exec with user input).",
    ),
    "JS-CODEI": dict(
        name="JsCodeInjection",
        title="Code injection (JS/TS)",
        cwe="CWE-95",
        severity="critical",
        desc="Attacker-controlled data is evaluated as JavaScript code (eval/new Function/vm).",
        help="Never pass untrusted input to eval(), new Function(), or vm.runIn*Context().",
    ),
    "JS-DESER": dict(
        name="JsUnsafeDeserialization",
        title="Unsafe deserialization (JS/TS)",
        cwe="CWE-502",
        severity="high",
        desc="Attacker-controlled data is deserialized with an unsafe deserializer (node-serialize/unserialize).",
        help="Use JSON.parse() instead of node-serialize or unsafe YAML/object deserializers.",
    ),
    "JS-PATH": dict(
        name="JsPathTraversal",
        title="Path traversal (JS/TS)",
        cwe="CWE-22",
        severity="medium",
        desc="A filesystem path is built from attacker-controlled data without basename or containment checks.",
        help="Use path.basename() or verify path.resolve(base, input).startsWith(path.resolve(base) + path.sep).",
    ),
    "JS-SSRF": dict(
        name="JsServerSideRequestForgery",
        title="Server-side request forgery (JS/TS)",
        cwe="CWE-918",
        severity="medium",
        desc="The target host of an outgoing HTTP request is controlled by attacker input.",
        help="Fix the scheme and host with a constant prefix or validate against an explicit allowlist.",
    ),
    "JS-SSTI": dict(
        name="JsTemplateInjection",
        title="Server-side template injection (JS/TS)",
        cwe="CWE-1336",
        severity="high",
        desc="Attacker-controlled data is compiled or rendered as a template source (EJS/Pug/Nunjucks/Handlebars).",
        help="Pass untrusted values as template data/locals, never as raw template source.",
    ),
    "JS-XSS": dict(
        name="JsCrossSiteScripting",
        title="Cross-site scripting (JS/TS)",
        cwe="CWE-79",
        severity="medium",
        desc="Attacker-controlled data is written to an HTML response or DOM sink without HTML encoding.",
        help="Use res.json(), DOMPurify.sanitize(), escapeHtml()/he.encode(), or auto-escaping templates.",
    ),
    "JS-SECRET": dict(
        name="JsHardcodedSecret",
        title="Hard-coded secret (JS/TS audit)",
        cwe="CWE-798",
        severity="audit",
        desc="A credential-like literal is hard-coded in JS/TS source.",
        help="Load secrets from process.env or a secret manager.",
    ),
}

JS_LOCAL_RULES = {"JS-CMDI", "JS-CODEI", "JS-SQLI", "JS-DESER", "JS-SSTI"}

register_rules(JS_RULES, JS_LOCAL_RULES)

JS_TYPE_CAST_CALLS = {
    "Number", "parseInt", "parseFloat", "Boolean", "BigInt",
    "Number.parseInt", "Number.parseFloat", "Math.floor", "Math.ceil", "Math.round", "Math.abs",
}

JS_SAFE_TS_TYPES = {"number", "boolean", "bigint"}

_ESC = frozenset(["JS-XSS", "JS-SSTI"])
_URL_ENC = frozenset(["JS-CMDI", "JS-XSS", "JS-SQLI", "JS-SSTI", "JS-CODEI", "JS-PATH"])

JS_SANITIZERS = {
    "escapeHtml": _ESC,
    "escape": _ESC,
    "he.encode": _ESC,
    "he.escape": _ESC,
    "DOMPurify.sanitize": _ESC,
    "sanitizeHtml": _ESC,
    "xss": _ESC,
    "validator.escape": _ESC,
    "path.basename": frozenset(["JS-PATH"]),
    "basename": frozenset(["JS-PATH"]),
    "encodeURIComponent": _URL_ENC,
}

JS_REQUEST_ATTRS = {"query", "params", "body", "headers", "cookies", "url", "originalUrl", "path"}
JS_REQUEST_NAMES = {"req", "request", "ctx"}
JS_RESPONSE_NAMES = {"res", "response", "reply"}
JS_ROUTE_METHODS = {"get", "post", "put", "delete", "patch", "all", "use", "head", "options"}

JS_SHELLS = {"sh", "bash", "zsh", "/bin/sh", "/bin/bash", "cmd", "cmd.exe", "powershell", "pwsh"}

JS_FS_SINKS = {
    "readFile", "readFileSync", "writeFile", "writeFileSync", "appendFile", "appendFileSync",
    "unlink", "unlinkSync", "rm", "rmSync", "rmdir", "rmdirSync",
    "createReadStream", "createWriteStream", "open", "openSync", "copyFile", "copyFileSync",
}

JS_SQL_METHODS = {"query", "execute", "raw", "$queryRawUnsafe", "$executeRawUnsafe"}
JS_SQL_RECEIVERS = {"db", "pool", "conn", "connection", "client", "sequelize", "knex", "prisma", "sql"}

JS_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "request"}
JS_HTTP_CLIENTS = {"axios", "http", "https", "got", "superagent", "needle", "ky"}

JS_PROPAGATOR_METHODS = {
    "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "slice", "substring",
    "substr", "replace", "replaceAll", "concat", "split", "join", "toString", "valueOf",
    "normalize", "resolve", "toString",
}
