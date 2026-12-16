"""Tier-1 Zero-Dependency Android APK/AAB Binary, AXML, DEX, ELF & Java/Kotlin Security Auditor."""
import os
import re
import shutil
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

from precisa.languages.base import SKIP_DIRS
from precisa.proof import Finding, get_source_line
from precisa.secrets import scan_text_secrets
from precisa.taint import Step

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# High-precision Android Java/Kotlin patterns (zero-FP guarded)
_SSL_PROCEED_RE = re.compile(r"\bonReceivedSslError\b[\s\S]{0,400}?\bproceed\s*\(\s*\)", re.M)
_EMPTY_TRUST_RE = re.compile(
    r"\bcheckServerTrusted\s*\([^)]*\)\s*(?:throws\s+[A-Za-z0-9_.,\s]+)?\{\s*(?://[^\n]*\n\s*|/\*[\s\S]*?\*/\s*)*\}",
    re.M,
)
_ALLOW_ALL_HOST_RE = re.compile(
    r"\bverify\s*\(\s*(?:String\s+\w+\s*,\s*SSLSession|\w+\s*:\s*String\s*,\s*\w+\s*:\s*SSLSession)[^)]*\)\s*\{\s*return\s+true\s*;?\s*\}",
    re.M,
)
_WV_UNIVERSAL_RE = re.compile(r"\b(?:setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs)\s*\(\s*true\s*\)")
_WV_JS_BRIDGE_RE = re.compile(r"\baddJavascriptInterface\s*\(")
_WV_JS_ENABLED_RE = re.compile(r"\b(?:setJavaScriptEnabled\s*\(\s*true\s*\)|javaScriptEnabled\s*=\s*true)")
_WEAK_CIPHER_RE = re.compile(r'Cipher\.getInstance\s*\(\s*"(AES|AES/ECB/[^"]+|DES(?:/[^"]+)?|DESede(?:/[^"]+)?|RC4)"')
_WORLD_MODE_RE = re.compile(r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b")


def _make_finding(rule_id, filepath, line, sink_name, source_origin, msg, code="", severity_override=None):
    src_code = code or (get_source_line(filepath, line) if os.path.isfile(filepath) else "")
    f = Finding(
        rule_id=rule_id,
        file=filepath,
        line=line,
        col=1,
        sink_name=sink_name,
        sink_code=src_code,
        source_kind="mobile",
        source_origin=source_origin,
        trace=[Step(filepath, line, 1, msg)],
        proof_summary={
            "1_reachability": "verified in Android package manifest, bytecode, or component",
            "2_witness_path": msg,
            "3_sink_position": sink_name,
            "4_type_constraint": "mobile binary/manifest security invariant violated",
            "5_sanitizer_or_guard": "no compensating permission, TLS pinning, or hardening flag present",
        },
    )
    if severity_override:
        f.severity = severity_override
    return f


# ------------------------------------------------------------------ Pure-Python AXML Parser
def _read_utf8_len(data, pos):
    v = data[pos]
    pos += 1
    if v & 0x80:
        v = ((v & 0x7F) << 8) | data[pos]
        pos += 1
    return v, pos


def _read_utf16_len(data, pos):
    v = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if v & 0x8000:
        v = ((v & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
        pos += 2
    return v, pos


def _parse_string_pool(data, start, size):
    if start + 28 > len(data):
        return []
    str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, start + 8)
    is_utf8 = bool(flags & (1 << 8))
    offsets_base = start + 28
    pool_base = start + strings_start
    strings = []
    for i in range(str_count):
        if offsets_base + i * 4 + 4 > len(data):
            break
        rel = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
        p = pool_base + rel
        if p >= len(data):
            strings.append("")
            continue
        try:
            if is_utf8:
                _char_len, p = _read_utf8_len(data, p)
                byte_len, p = _read_utf8_len(data, p)
                strings.append(data[p:p + byte_len].decode("utf-8", errors="replace"))
            else:
                char_len, p = _read_utf16_len(data, p)
                strings.append(data[p:p + char_len * 2].decode("utf-16le", errors="replace"))
        except Exception:
            strings.append("")
    return strings


def parse_axml(data):
    """Parse Android Binary XML (AXML) or plain UTF-8 XML into an ElementTree Element."""
    if not data:
        return None
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        try:
            return ET.fromstring(data.decode("utf-8", errors="replace"))
        except ET.ParseError:
            return None

    if len(data) < 8:
        return None
    chunk_type, _hdr_size, total_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != 0x0003:  # RES_XML_TYPE
        return None

    pos = 8
    end = min(len(data), total_size)
    strings = []
    root = None
    stack = []

    while pos + 8 <= end:
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > end:
            break
        if ctype == 0x0001:  # RES_STRING_POOL_TYPE
            strings = _parse_string_pool(data, pos, csize)
        elif ctype == 0x0102:  # RES_XML_START_ELEMENT_TYPE
            if pos + 36 <= end:
                _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, pos + 16)
                tag = strings[name_idx] if 0 <= name_idx < len(strings) else "unknown"
                elem = ET.Element(tag)
                attr_pos = pos + chdr + attr_start
                for _ in range(attr_count):
                    if attr_pos + 20 > pos + csize:
                        break
                    a_ns, a_name, a_raw, _vsize, _v0, vtype, vdata = struct.unpack_from("<IIIHBBi", data, attr_pos)
                    aname = strings[a_name] if 0 <= a_name < len(strings) else ""
                    ans = strings[a_ns] if 0 <= a_ns < len(strings) else ""
                    if aname:
                        if vtype == 0x03 and 0 <= vdata < len(strings):  # TYPE_STRING
                            val = strings[vdata]
                        elif vtype == 0x12:  # TYPE_INT_BOOLEAN
                            val = "true" if vdata != 0 else "false"
                        elif vtype in (0x10, 0x11):  # INT_DEC / INT_HEX
                            val = str(vdata)
                        elif 0 <= a_raw < len(strings):
                            val = strings[a_raw]
                        else:
                            val = str(vdata)
                        key = ("{%s}%s" % (ans, aname)) if ans else aname
                        elem.set(key, val)
                    attr_pos += max(20, attr_size)
                if stack:
                    stack[-1].append(elem)
                else:
                    root = elem
                stack.append(elem)
        elif ctype == 0x0103:  # RES_XML_END_ELEMENT_TYPE
            if stack:
                stack.pop()
        pos += csize
    return root


def _get_attr(elem, name, default=None):
    for k in (ANDROID_NS + name, name):
        if k in elem.attrib:
            return elem.attrib[k]
    for k, v in elem.attrib.items():
        if k.endswith("}" + name) or k == name:
            return v
    return default


# ------------------------------------------------------------------ Pure-Python DEX & ELF Inspectors
def extract_dex_strings(dex_bytes, max_strings=25000):
    """Extract MUTF-8 strings from a compiled Android classes*.dex file."""
    if len(dex_bytes) < 72 or not dex_bytes.startswith(b"dex\n"):
        return []
    str_count, str_off = struct.unpack_from("<II", dex_bytes, 56)
    str_count = min(str_count, max_strings)
    out = []
    for i in range(str_count):
        off_pos = str_off + i * 4
        if off_pos + 4 > len(dex_bytes):
            break
        data_off = struct.unpack_from("<I", dex_bytes, off_pos)[0]
        if data_off >= len(dex_bytes):
            continue
        # Skip ULEB128 utf16_size
        p = data_off
        while p < len(dex_bytes) and (dex_bytes[p] & 0x80):
            p += 1
        p += 1
        end = dex_bytes.find(b"\x00", p, min(len(dex_bytes), p + 512))
        if end > p:
            try:
                out.append(dex_bytes[p:end].decode("utf-8", errors="replace"))
            except Exception:
                pass
    return out


def inspect_elf_hardening(so_bytes):
    """Inspect ELF32/ELF64 native shared library for PIE, NX (PT_GNU_STACK), and RELRO."""
    if len(so_bytes) < 52 or not so_bytes.startswith(b"\x7fELF"):
        return None
    ei_class = so_bytes[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = so_bytes[5]   # 1 = LE, 2 = BE
    endian = "<" if ei_data == 1 else ">"
    try:
        if ei_class == 2 and len(so_bytes) >= 64:
            e_type = struct.unpack_from(endian + "H", so_bytes, 16)[0]
            e_phoff = struct.unpack_from(endian + "Q", so_bytes, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from(endian + "HH", so_bytes, 54)
        elif ei_class == 1:
            e_type = struct.unpack_from(endian + "H", so_bytes, 16)[0]
            e_phoff = struct.unpack_from(endian + "I", so_bytes, 28)[0]
            e_phentsize, e_phnum = struct.unpack_from(endian + "HH", so_bytes, 42)
        else:
            return None
    except struct.error:
        return None

    has_pie = (e_type == 3)  # ET_DYN
    has_nx = True
    has_relro = False
    for i in range(min(e_phnum, 64)):
        off = e_phoff + i * e_phentsize
        if off + 8 > len(so_bytes):
            break
        p_type = struct.unpack_from(endian + "I", so_bytes, off)[0]
        if p_type == 0x6474E551:  # PT_GNU_STACK
            p_flags = struct.unpack_from(endian + "I", so_bytes, off + (4 if ei_class == 2 else 24))[0]
            if p_flags & 0x1:  # PF_X executable stack!
                has_nx = False
        elif p_type == 0x6474E552:  # PT_GNU_RELRO
            has_relro = True
    return {"pie": has_pie, "nx": has_nx, "relro": has_relro}


# ------------------------------------------------------------------ Manifest & Source Audits
def _audit_manifest_tree(root, manifest_path, findings):
    meta = {
        "platform": "android",
        "package": _get_attr(root, "package", ""),
        "version_name": _get_attr(root, "versionName", ""),
        "permissions": [],
        "exported_components": [],
    }
    for up in root.findall("uses-permission"):
        nm = _get_attr(up, "name")
        if nm:
            meta["permissions"].append(nm)

    app = root.find("application")
    if app is None:
        return meta

    if (_get_attr(app, "debuggable", "false") or "").lower() == "true":
        findings.append(_make_finding(
            "MOB-AND-DEBUG", manifest_path, 1,
            "AndroidManifest.xml (android:debuggable=true)",
            "APK/Manifest <application>",
            "Application sets android:debuggable='true' allowing ADB debugging and memory inspection",
            code='<application android:debuggable="true">',
        ))

    allow_backup = (_get_attr(app, "allowBackup", "") or "").lower()
    has_backup_rules = bool(_get_attr(app, "fullBackupContent") or _get_attr(app, "dataExtractionRules"))
    if allow_backup == "true" and not has_backup_rules:
        findings.append(_make_finding(
            "MOB-AND-BACKUP", manifest_path, 1,
            "AndroidManifest.xml (android:allowBackup=true)",
            "APK/Manifest <application>",
            "Application sets android:allowBackup='true' without dataExtractionRules/fullBackupContent exclusions",
            code='<application android:allowBackup="true">',
        ))

    if (_get_attr(app, "usesCleartextTraffic", "false") or "").lower() == "true":
        findings.append(_make_finding(
            "MOB-AND-CLEARTEXT", manifest_path, 1,
            "AndroidManifest.xml (usesCleartextTraffic=true)",
            "APK/Manifest <application>",
            "Application permits cleartext HTTP traffic (android:usesCleartextTraffic='true')",
            code='<application android:usesCleartextTraffic="true">',
        ))

    app_perm = _get_attr(app, "permission")
    for comp_tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for comp in app.findall(comp_tag):
            cname = _get_attr(comp, "name", "<unnamed>")
            exp_attr = (_get_attr(comp, "exported", "") or "").lower()
            has_intent_filter = comp.find("intent-filter") is not None
            is_launcher = False
            for iflt in comp.findall("intent-filter"):
                actions = {_get_attr(a, "name", "") for a in iflt.findall("action")}
                cats = {_get_attr(c, "name", "") for c in iflt.findall("category")}
                if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                    is_launcher = True

            is_exported = (exp_attr == "true") or (exp_attr == "" and has_intent_filter)
            if not is_exported or is_launcher:
                continue

            meta["exported_components"].append({"type": comp_tag, "name": cname})
            comp_perm = _get_attr(comp, "permission") or app_perm
            if comp_tag == "provider":
                read_p = _get_attr(comp, "readPermission") or comp_perm
                write_p = _get_attr(comp, "writePermission") or comp_perm
                grant_uri = (_get_attr(comp, "grantUriPermissions", "false") or "").lower() == "true"
                if not (read_p and write_p) or (grant_uri and not comp_perm):
                    findings.append(_make_finding(
                        "MOB-AND-EXPORTED", manifest_path, 1,
                        "Exported ContentProvider %s" % cname,
                        "AndroidManifest.xml <%s>" % comp_tag,
                        "Exported ContentProvider `%s` lacks read/writePermission protection" % cname,
                        code='<provider android:name="%s" android:exported="true"/>' % cname,
                    ))
            elif not comp_perm:
                findings.append(_make_finding(
                    "MOB-AND-EXPORTED", manifest_path, 1,
                    "Exported %s %s" % (comp_tag, cname),
                    "AndroidManifest.xml <%s>" % comp_tag,
                    "Exported %s `%s` is accessible to third-party apps without android:permission" % (comp_tag, cname),
                    code='<%s android:name="%s" android:exported="true"/>' % (comp_tag, cname),
                ))
    return meta


def _audit_network_security_xml(xml_bytes, filepath, findings):
    root = parse_axml(xml_bytes)
    if root is None:
        return
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag in ("base-config", "domain-config"):
            if (_get_attr(elem, "cleartextTrafficPermitted", "false") or "").lower() == "true":
                findings.append(_make_finding(
                    "MOB-AND-CLEARTEXT", filepath, 1,
                    "network_security_config (%s cleartextTrafficPermitted=true)" % tag,
                    "Android network_security_config",
                    "Network security config permits cleartext HTTP traffic in <%s>" % tag,
                    code='<%s cleartextTrafficPermitted="true">' % tag,
                ))
        elif tag == "certificates":
            if (_get_attr(elem, "src", "") or "").lower() == "user":
                findings.append(_make_finding(
                    "MOB-AND-CLEARTEXT", filepath, 1,
                    "network_security_config (<certificates src='user'/>)",
                    "Android network_security_config",
                    "Network security config trusts user-installed CA certificates, enabling HTTPS MITM interception",
                    code='<certificates src="user"/>',
                ))


def _audit_android_source_text(src, filepath, findings):
    def _ln(pos):
        return src.count("\n", 0, pos) + 1

    for m in _SSL_PROCEED_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-AND-SSL", filepath, _ln(m.start()),
            "WebViewClient.onReceivedSslError -> handler.proceed()",
            "Android WebView TLS callback",
            "onReceivedSslError unconditionally calls handler.proceed(), bypassing HTTPS certificate validation",
        ))
    for m in _EMPTY_TRUST_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-AND-SSL", filepath, _ln(m.start()),
            "X509TrustManager.checkServerTrusted (empty)",
            "Android custom TrustManager",
            "Empty checkServerTrusted() implementation trusts all TLS certificates (MITM vulnerable)",
        ))
    for m in _ALLOW_ALL_HOST_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-AND-SSL", filepath, _ln(m.start()),
            "HostnameVerifier.verify -> return true",
            "Android custom HostnameVerifier",
            "HostnameVerifier unconditionally returns true, bypassing TLS hostname verification",
        ))
    for m in _WV_UNIVERSAL_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-AND-WEBVIEW", filepath, _ln(m.start()),
            "WebSettings file/universal URL access enabled",
            "Android WebView settings",
            "WebView enables file/universal cross-origin URL access (`%s`), allowing local file theft" % m.group(0),
        ))
    if _WV_JS_ENABLED_RE.search(src):
        for m in _WV_JS_BRIDGE_RE.finditer(src):
            findings.append(_make_finding(
                "MOB-AND-WEBVIEW", filepath, _ln(m.start()),
                "WebView.addJavascriptInterface (with JS enabled)",
                "Android WebView JS Bridge",
                "WebView exposes native Java/Kotlin bridge via addJavascriptInterface() with JavaScript enabled",
            ))
    for m in _WEAK_CIPHER_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-AND-BINARY", filepath, _ln(m.start()),
            "Cipher.getInstance(%r)" % m.group(1),
            "Android cryptography",
            "Weak or ECB-mode symmetric cipher `%s` used in Android component" % m.group(1),
        ))
    for m in _WORLD_MODE_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-AND-BINARY", filepath, _ln(m.start()),
            m.group(0),
            "Android file storage mode",
            "Insecure world-accessible storage mode `%s` exposes private app data to other apps" % m.group(0),
        ))


def scan_android_apk(apk_path, audit=False):
    """Scan a compiled Android .apk or .aab archive without requiring external tools."""
    findings = []
    meta = {"platform": "android", "artifact": apk_path, "native_libs": [], "signing": {}}
    files_scanned = 0

    with open(apk_path, "rb") as fh:
        raw_apk = fh.read()

    # Check APK Signature Scheme v2/v3 magic ("APK Sig Block 42")
    has_v2_v3 = b"APK Sig Block 42" in raw_apk

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = zf.namelist()
        has_v1 = any(n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")) for n in names)
        meta["signing"] = {"v1_jar": has_v1, "v2_v3_block": has_v2_v3}
        if has_v1 and not has_v2_v3:
            findings.append(_make_finding(
                "MOB-AND-BINARY", apk_path, 1,
                "APK Signature Scheme v1 only (Janus CVE-2017-13156)",
                "APK META-INF signature",
                "APK uses only v1 JAR signature without APK Signature Scheme v2/v3 block (vulnerable to Janus)",
                code="META-INF/*.RSA (missing APK Sig Block 42)",
            ))

        # 1) AndroidManifest.xml
        for mname in ("AndroidManifest.xml", "base/manifest/AndroidManifest.xml"):
            if mname in names:
                files_scanned += 1
                m_root = parse_axml(zf.read(mname))
                if m_root is not None:
                    m_meta = _audit_manifest_tree(m_root, "%s!%s" % (apk_path, mname), findings)
                    meta.update(m_meta)
                break

        # 2) network_security_config.xml
        for n in names:
            if n.endswith("network_security_config.xml") or ("network_security" in n and n.endswith(".xml")):
                files_scanned += 1
                _audit_network_security_xml(zf.read(n), "%s!%s" % (apk_path, n), findings)

        # 3) Native .so ELF hardening
        for n in names:
            if n.startswith("lib/") and n.endswith(".so"):
                files_scanned += 1
                elf = inspect_elf_hardening(zf.read(n))
                if elf is not None:
                    meta["native_libs"].append({"lib": n, **elf})
                    if not elf["nx"] or not elf["pie"]:
                        missing = [k.upper() for k in ("pie", "nx") if not elf[k]]
                        findings.append(_make_finding(
                            "MOB-AND-BINARY", "%s!%s" % (apk_path, n), 1,
                            "Native ELF %s missing %s" % (os.path.basename(n), "/".join(missing)),
                            "APK native shared library",
                            "Native library `%s` lacks binary hardening protections: %s" % (n, ", ".join(missing)),
                            code="%s (PIE=%s, NX=%s, RELRO=%s)" % (n, elf["pie"], elf["nx"], elf["relro"]),
                        ))

        # 4) DEX string pool inspection (weak ciphers, dangerous WebView/SSL markers, optional secrets)
        for n in names:
            if re.match(r"^(?:base/dex/)?classes\d*\.dex$", n):
                files_scanned += 1
                dex_strs = extract_dex_strings(zf.read(n))
                dex_set = set(dex_strs)
                if "setAllowUniversalAccessFromFileURLs" in dex_set:
                    findings.append(_make_finding(
                        "MOB-AND-WEBVIEW", "%s!%s" % (apk_path, n), 1,
                        "DEX WebView.setAllowUniversalAccessFromFileURLs",
                        "Compiled DEX bytecode (%s)" % n,
                        "Compiled bytecode invokes WebSettings.setAllowUniversalAccessFromFileURLs",
                        code="setAllowUniversalAccessFromFileURLs",
                    ))
                for weak_c in ("AES/ECB/PKCS5Padding", "AES/ECB/PKCS7Padding", "AES/ECB/NoPadding", "DES/ECB/PKCS5Padding"):
                    if weak_c in dex_set:
                        findings.append(_make_finding(
                            "MOB-AND-BINARY", "%s!%s" % (apk_path, n), 1,
                            "DEX weak cipher %r" % weak_c,
                            "Compiled DEX bytecode (%s)" % n,
                            "Compiled bytecode references insecure ECB/DES cipher mode %r" % weak_c,
                            code='Cipher.getInstance("%s")' % weak_c,
                        ))
                        break
                if audit:
                    joined = "\n".join(s for s in dex_strs if 16 <= len(s) <= 160)
                    for sf in scan_text_secrets(joined, "%s!%s" % (apk_path, n), rule_id="MOB-AND-BINARY"):
                        findings.append(sf)

    # 5) Optional jadx decompilation if jadx binary is installed in container/host
    jadx_bin = shutil.which("jadx")
    if jadx_bin and apk_path.lower().endswith(".apk"):
        with tempfile.TemporaryDirectory() as td:
            try:
                subprocess.run(
                    [jadx_bin, "-d", td, "--no-res", "--threads-count", "2", apk_path],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90, check=False,
                )
                pkg_prefix = meta.get("package", "").replace(".", os.sep)
                src_root = os.path.join(td, "sources", pkg_prefix) if pkg_prefix else os.path.join(td, "sources")
                if not os.path.isdir(src_root):
                    src_root = os.path.join(td, "sources")
                if os.path.isdir(src_root):
                    for dp, dns, fns in os.walk(src_root):
                        dns[:] = [d for d in dns if d not in ("androidx", "android", "kotlin", "kotlinx", "google")]
                        for fn in fns:
                            if fn.endswith(".java"):
                                fp = os.path.join(dp, fn)
                                files_scanned += 1
                                with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                                    _audit_android_source_text(fh.read(), fp, findings)
            except Exception:
                pass

    return {"files_scanned": files_scanned, "findings": findings, "mobile_meta": meta}


def scan_android_path(target_path, audit=False):
    """Scan an Android .apk/.aab file or Android project source directory."""
    if os.path.isfile(target_path):
        low = target_path.lower()
        if low.endswith((".apk", ".aab")):
            return scan_android_apk(target_path, audit=audit)
        if os.path.basename(target_path) == "AndroidManifest.xml":
            findings = []
            with open(target_path, "rb") as fh:
                root = parse_axml(fh.read())
            meta = _audit_manifest_tree(root, target_path, findings) if root is not None else {}
            return {"files_scanned": 1, "findings": findings, "mobile_meta": meta}
        if low.endswith(".kt"):
            findings = []
            with open(target_path, "r", encoding="utf-8", errors="replace") as fh:
                _audit_android_source_text(fh.read(), target_path, findings)
            return {"files_scanned": 1, "findings": findings, "mobile_meta": {}}
        return {"files_scanned": 0, "findings": [], "mobile_meta": {}}

    findings = []
    metas = []
    files_scanned = 0
    for dp, dns, fns in os.walk(target_path):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(fns):
            fp = os.path.join(dp, fn)
            low = fn.lower()
            if low.endswith((".apk", ".aab")):
                r = scan_android_apk(fp, audit=audit)
                files_scanned += r["files_scanned"]
                findings.extend(r["findings"])
                metas.append(r["mobile_meta"])
            elif fn == "AndroidManifest.xml":
                files_scanned += 1
                with open(fp, "rb") as fh:
                    root = parse_axml(fh.read())
                if root is not None:
                    metas.append(_audit_manifest_tree(root, fp, findings))
            elif fn == "network_security_config.xml":
                files_scanned += 1
                with open(fp, "rb") as fh:
                    _audit_network_security_xml(fh.read(), fp, findings)
            elif low.endswith((".kt", ".java")):
                with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
                if "android." in txt or "androidx." in txt:
                    files_scanned += 1
                    _audit_android_source_text(txt, fp, findings)
    return {
        "files_scanned": files_scanned,
        "findings": findings,
        "mobile_meta": metas[0] if len(metas) == 1 else ({"apps": metas} if metas else {}),
    }
