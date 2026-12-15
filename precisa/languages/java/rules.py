"""Java security knowledge base: rules, sources, sinks, sanitizers, safe types."""
from precisa.rules import register_rules

JAVA_RULES = {
    "JAVA-SQLI": dict(
        name="JavaSqlInjection",
        title="SQL injection (Java)",
        cwe="CWE-89",
        severity="high",
        desc="A SQL query string is built from attacker-controlled data and executed without parameterization.",
        help="Use PreparedStatement with '?' placeholders (ps.setString/setInt) or parameterized JdbcTemplate/JPA queries.",
    ),
    "JAVA-CMDI": dict(
        name="JavaCommandInjection",
        title="OS command injection (Java)",
        cwe="CWE-78",
        severity="high",
        desc="An OS command or shell invocation is constructed from attacker-controlled data.",
        help="Use ProcessBuilder with a fixed executable and separate argument elements (never sh -c / cmd /c with user input).",
    ),
    "JAVA-CODEI": dict(
        name="JavaCodeInjection",
        title="Code / expression injection (Java)",
        cwe="CWE-94",
        severity="critical",
        desc="Attacker-controlled data is evaluated as executable code or an expression (SpEL/OGNL/ScriptEngine/MVEL/Groovy).",
        help="Avoid evaluating untrusted expressions; for SpEL use SimpleEvaluationContext or avoid dynamic expression parsing.",
    ),
    "JAVA-DESER": dict(
        name="JavaUnsafeDeserialization",
        title="Unsafe deserialization (Java)",
        cwe="CWE-502",
        severity="high",
        desc="Attacker-controlled data is deserialized using an unsafe Java deserializer (ObjectInputStream/XMLDecoder/SnakeYAML/XStream/Fastjson).",
        help="Use JSON (Jackson without default typing), SnakeYAML SafeConstructor, or strict ObjectInputFilter allowlists.",
    ),
    "JAVA-PATH": dict(
        name="JavaPathTraversal",
        title="Path traversal (Java)",
        cwe="CWE-22",
        severity="medium",
        desc="A filesystem path is constructed from attacker-controlled data without canonical containment or filename stripping.",
        help="Strip directory components with FilenameUtils.getName()/Path.getFileName() or verify getCanonicalPath().startsWith(baseDir).",
    ),
    "JAVA-SSRF": dict(
        name="JavaServerSideRequestForgery",
        title="Server-side request forgery (Java)",
        cwe="CWE-918",
        severity="medium",
        desc="The target host of an outgoing HTTP request is controlled by attacker input.",
        help="Fix the scheme and host with a constant prefix or validate the host against a strict allowlist.",
    ),
    "JAVA-SSTI": dict(
        name="JavaTemplateInjection",
        title="Server-side template injection (Java)",
        cwe="CWE-1336",
        severity="high",
        desc="Attacker-controlled data is compiled or evaluated as a server-side template (Velocity/FreeMarker/Thymeleaf).",
        help="Pass untrusted values as template model attributes, never as raw template source.",
    ),
    "JAVA-XSS": dict(
        name="JavaCrossSiteScripting",
        title="Cross-site scripting (Java)",
        cwe="CWE-79",
        severity="medium",
        desc="Attacker-controlled data is written directly to an HTML HTTP response without HTML encoding.",
        help="Encode output with HtmlUtils.htmlEscape(), Encode.forHtml(), or StringEscapeUtils.escapeHtml4(), or return application/json.",
    ),
    "JAVA-XXE": dict(
        name="JavaXmlExternalEntity",
        title="XML external entity injection (Java)",
        cwe="CWE-611",
        severity="high",
        desc="Untrusted XML is parsed by an XML parser without disabling external entities and DTDs.",
        help="Enable http://apache.org/xml/features/disallow-doctype-decl=true or set ACCESS_EXTERNAL_DTD='' / SUPPORT_DTD=false.",
    ),
    "JAVA-SECRET": dict(
        name="JavaHardcodedSecret",
        title="Hard-coded secret (Java audit)",
        cwe="CWE-798",
        severity="audit",
        desc="A credential-like literal is hard-coded in Java source.",
        help="Load secrets from environment variables, Vault, or Spring externalized configuration.",
    ),
    "JAVA-AUTH": dict(
        name="JavaBrokenAuthOrSecurityConfig",
        title="Missing/bypassed authentication or security misconfiguration (Java)",
        cwe="CWE-306",
        severity="high",
        desc="A sensitive endpoint explicitly disables authentication or Spring Security/CORS/JWT is insecurely configured.",
        help="Remove @PermitAll/@IgnoreAuth from sensitive endpoints, keep CSRF enabled with strict role checks, avoid wildcard CORS with credentials, and verify JWT signatures with Jwts.parserBuilder().",
    ),
    "JAVA-IDOR": dict(
        name="JavaBrokenObjectLevelAuthorization",
        title="Insecure Direct Object Reference / IDOR (Java)",
        cwe="CWE-639",
        severity="high",
        desc="An HTTP endpoint uses a client-supplied resource ID directly for data access or mutation without verifying caller ownership/principal.",
        help="Bind queries to the authenticated Principal/SecurityContext user ID (e.g., findByIdAndOwnerId) or verify ownership before returning/mutating the resource.",
    ),
    "JAVA-MASS-ASSIGN": dict(
        name="JavaMassAssignmentPrivilegeEscalation",
        title="Mass assignment / vertical privilege escalation (Java)",
        cwe="CWE-915",
        severity="high",
        desc="Untrusted HTTP input is bound directly to an entity or copied via BeanUtils.copyProperties without excluding privileged fields (role/isAdmin/balance).",
        help="Use dedicated request DTOs without privileged fields, @InitBinder setDisallowedFields, or pass explicit ignoreProperties to BeanUtils.copyProperties.",
    ),
    "JAVA-BIZ-LOGIC": dict(
        name="JavaFinancialBusinessLogicFlaw",
        title="Financial & business logic vulnerability (Java)",
        cwe="CWE-840",
        severity="high",
        desc="A financial transaction accepts unvalidated amount/quantity (negative/zero bypass) or updates balances via non-transactional read-modify-write.",
        help="Enforce strict positive bounds (@Positive / @DecimalMin + server-side > 0 checks) and wrap balance updates in @Transactional with pessimistic locking or atomic SQL.",
    ),
    "JAVA-SSO-BYPASS": dict(
        name="JavaSsoOrArbitraryLoginBypass",
        title="SSO auto-login / arbitrary user authentication bypass (Java)",
        cwe="CWE-287",
        severity="critical",
        desc="An SSO, auto-login, or switch-user endpoint establishes a login session or issues an auth token from a client-controlled user identifier without signature, password, or IdP ticket verification.",
        help="Cryptographically verify SSO assertions/HMAC signatures or validate tickets server-to-server against the trusted Identity Provider before creating a session or issuing JWTs.",
    ),
}

JAVA_LOCAL_RULES = {"JAVA-CMDI", "JAVA-CODEI", "JAVA-SQLI", "JAVA-DESER", "JAVA-SSTI", "JAVA-XXE"}

# Register Java rules into global Precisa rule registry on import.
register_rules(JAVA_RULES, JAVA_LOCAL_RULES)

# Non-injectable primitive / value types in Java (Stage 4 type constraint)
JAVA_SAFE_TYPES = {
    "int", "Integer", "long", "Long", "short", "Short", "byte", "Byte",
    "double", "Double", "float", "Float", "boolean", "Boolean",
    "char", "Character", "UUID", "BigDecimal", "BigInteger",
    "LocalDate", "LocalDateTime", "ZonedDateTime", "OffsetDateTime",
    "Instant", "Duration", "AtomicInteger", "AtomicLong",
    "java.util.UUID", "java.math.BigDecimal", "java.math.BigInteger",
    "java.lang.Integer", "java.lang.Long", "java.lang.Double",
    "java.lang.Float", "java.lang.Boolean", "java.lang.Short", "java.lang.Byte",
}

JAVA_TYPE_CAST_CALLS = {
    "Integer.parseInt", "Integer.valueOf", "Integer.parseUnsignedInt",
    "Long.parseLong", "Long.valueOf", "Long.parseUnsignedLong",
    "Short.parseShort", "Short.valueOf",
    "Byte.parseByte", "Byte.valueOf",
    "Double.parseDouble", "Double.valueOf",
    "Float.parseFloat", "Float.valueOf",
    "Boolean.parseBoolean", "Boolean.valueOf",
    "UUID.fromString", "java.util.UUID.fromString",
    "BigDecimal.valueOf", "BigInteger.valueOf",
    "Math.abs", "Math.round", "Math.floor", "Math.ceil", "Math.min", "Math.max",
    "NumberUtils.toInt", "NumberUtils.toLong", "NumberUtils.toDouble",
}

JAVA_SAFE_NEW_TYPES = {"BigDecimal", "BigInteger", "Integer", "Long", "Double", "Float", "Boolean"}

# Annotations marking remote HTTP input parameters (Spring MVC / WebFlux / JAX-RS)
WEB_PARAM_ANNOTATIONS = {
    "RequestParam", "PathVariable", "RequestBody", "RequestHeader",
    "CookieValue", "ModelAttribute", "MatrixVariable", "RequestPart",
    "QueryParam", "PathParam", "HeaderParam", "CookieParam", "FormParam",
}

WEB_ROUTE_ANNOTATIONS = {
    "RequestMapping", "GetMapping", "PostMapping", "PutMapping",
    "DeleteMapping", "PatchMapping", "GET", "POST", "PUT", "DELETE", "PATCH", "Path",
}

WEB_CLASS_ANNOTATIONS = {
    "RestController", "Controller", "RequestMapping", "WebServlet", "Path",
}

WEB_REQUEST_TYPES = {
    "HttpServletRequest", "ServletRequest", "ServerHttpRequest",
    "WebRequest", "NativeWebRequest", "MultipartHttpServletRequest",
    "HttpServletRequestWrapper", "RoutingContext",
}

WEB_RESPONSE_TYPES = {
    "HttpServletResponse", "ServletResponse", "ServerHttpResponse",
}

REQUEST_SOURCE_METHODS = {
    "getParameter", "getParameterValues", "getParameterMap", "getParameterNames",
    "getHeader", "getHeaders", "getHeaderNames", "getCookies", "getQueryString",
    "getPathInfo", "getRequestURI", "getRequestURL",
    "getInputStream", "getReader", "getBody", "getQueryParams",
    "getPart", "getParts", "getRemoteHost",
}

LOCAL_SOURCE_CALLS = {
    "System.getenv", "System.getProperty",
}

_ESC = frozenset(["JAVA-XSS", "JAVA-SSTI"])
_URL_ENC = frozenset(["JAVA-CMDI", "JAVA-XSS", "JAVA-SQLI", "JAVA-SSTI", "JAVA-CODEI", "JAVA-PATH"])

JAVA_SANITIZERS = {
    # HTML / XSS / SSTI sanitizers
    "HtmlUtils.htmlEscape": _ESC,
    "HtmlUtils.htmlEscapeDecimal": _ESC,
    "HtmlUtils.htmlEscapeHex": _ESC,
    "StringEscapeUtils.escapeHtml4": _ESC,
    "StringEscapeUtils.escapeHtml3": _ESC,
    "StringEscapeUtils.escapeHtml": _ESC,
    "StringEscapeUtils.escapeXml11": _ESC,
    "StringEscapeUtils.escapeEcmaScript": _ESC,
    "Encode.forHtml": _ESC,
    "Encode.forHtmlContent": _ESC,
    "Encode.forHtmlAttribute": _ESC,
    "Encode.forJavaScript": _ESC,
    "Jsoup.clean": _ESC,
    "encodeForHTML": _ESC,
    "encodeForHTMLAttribute": _ESC,
    "sanitize": _ESC,
    # Path sanitizers
    "FilenameUtils.getName": frozenset(["JAVA-PATH"]),
    "getFileName": frozenset(["JAVA-PATH"]),
    # URL encoding
    "URLEncoder.encode": _URL_ENC,
}

JAVA_SHELLS = {
    "sh", "bash", "zsh", "dash", "ksh", "/bin/sh", "/bin/bash", "/bin/zsh",
    "/usr/bin/bash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh",
}

# Methods that propagate taint from receiver to return value
JAVA_RECEIVER_PROPAGATORS = {
    "trim", "strip", "stripLeading", "stripTrailing", "toLowerCase", "toUpperCase",
    "substring", "subSequence", "replace", "replaceAll", "replaceFirst",
    "toString", "getBytes", "toCharArray", "intern", "concat", "split",
    "get", "getOrDefault", "remove", "first", "last", "next", "nextLine", "nextElement",
    "readLine", "readAllBytes", "toPath", "toFile", "toAbsolutePath", "normalize",
    "toCanonicalPath", "getCanonicalPath", "getAbsolutePath", "getPath",
    "resolve", "getValue", "getOriginalFilename", "getName", "asText", "getHeader", "nextToken", "toArray", "useDelimiter",
    "orElse", "orElseGet", "orElseThrow", "map", "flatMap", "getProperty",
    "getParameterNames", "getHeaderNames", "values", "keySet", "entrySet",
}

# Methods whose arguments propagate taint into the result (in addition to receiver)
JAVA_ARG_PROPAGATORS = {
    "concat": "all",
    "replace": [1],
    "replaceAll": [1],
    "replaceFirst": [1],
    "resolve": "all",
    "append": "all",
    "insert": [1],
    "put": [1],
    "add": [0],
    "addAll": [0],
}

# XML parser factories & safe XXE features
XXE_FACTORY_TYPES = {
    "DocumentBuilderFactory", "SAXParserFactory", "XMLInputFactory",
    "TransformerFactory", "SchemaFactory", "SAXBuilder", "SAXReader",
}

XXE_SAFE_FEATURES = {
    "http://apache.org/xml/features/disallow-doctype-decl",
    "http://xml.org/sax/features/external-general-entities",
    "http://xml.org/sax/features/external-parameter-entities",
    "http://apache.org/xml/features/nonvalidating/load-external-dtd",
    "http://javax.xml.XMLConstants/property/accessExternalDTD",
    "javax.xml.stream.isSupportingExternalEntities",
    "javax.xml.stream.supportDTD",
}

XXE_SAFE_CONST_NAMES = {
    "ACCESS_EXTERNAL_DTD", "ACCESS_EXTERNAL_SCHEMA", "ACCESS_EXTERNAL_STYLESHEET",
    "SUPPORT_DTD", "IS_SUPPORTING_EXTERNAL_ENTITIES", "FEATURE_SECURE_PROCESSING",
}

# SQL receiver names / types
SQL_TYPES = {
    "Statement", "PreparedStatement", "CallableStatement", "Connection",
    "JdbcTemplate", "NamedParameterJdbcTemplate", "EntityManager", "Session",
}

SQL_RECEIVER_NAMES = {
    "stmt", "statement", "st", "conn", "connection", "jdbc", "jdbcTemplate",
    "em", "entityManager", "session", "db", "sql",
}

# Path sink methods on java.nio.file.Files
NIO_FILES_SINKS = {
    "readString", "readAllBytes", "readAllLines", "lines", "write", "writeString",
    "newInputStream", "newOutputStream", "newBufferedReader", "newBufferedWriter",
    "delete", "deleteIfExists", "copy", "move", "createFile", "createDirectory",
    "createDirectories", "walk", "list",
}

# File constructor types that are path traversal sinks
FILE_CTOR_TYPES = {
    "File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter",
    "RandomAccessFile", "FileSystemResource", "PathResource",
}

# HTTP client methods that are SSRF sinks
HTTP_CLIENT_METHODS = {
    "getForObject": 0, "getForEntity": 0, "postForObject": 0, "postForEntity": 0,
    "put": 0, "delete": 0, "exchange": 0, "execute": 0,
    "headForHeaders": 0, "patchForObject": 0,
}

HTTP_CLIENT_TYPES = {
    "RestTemplate", "WebClient", "HttpClient", "CloseableHttpClient", "OkHttpClient",
    "HttpRequest", "Request",
}

JAVA_TERMINATORS = {"System.exit", "Runtime.getRuntime().halt"}
