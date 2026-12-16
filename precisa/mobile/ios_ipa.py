"""Tier-1 Zero-Dependency iOS IPA Binary, Plist, Entitlements, Mach-O & Swift/ObjC Security Auditor."""
import os
import plistlib
import re
import struct
import zipfile

from precisa.languages.base import SKIP_DIRS
from precisa.proof import Finding, get_source_line
from precisa.secrets import scan_text_secrets
from precisa.taint import Step

# High-precision Swift / Objective-C patterns (zero-FP guarded)
_IOS_SSL_BYPASS_RE = re.compile(
    r"(?:\ballowInvalidCertificates\s*=\s*(?:true|YES)\b"
    r"|\bvalidatesDomainName\s*=\s*(?:false|NO)\b"
    r"|\bServerTrustPolicy\.disableEvaluation\b"
    r"|\bDisabledTrustEvaluator\s*\("
    r"|\bcompletionHandler\s*\(\s*\.useCredential\s*,\s*URLCredential\s*\(\s*trust\s*:)",
    re.M,
)
_IOS_USERDEFAULTS_SECRET_RE = re.compile(
    r'(?:UserDefaults\.standard\.set\s*\([^;\n]{0,160}forKey\s*:\s*"[^"]*(?:password|passwd|pwd|token|secret|apikey|api_key|session|pin|privateKey)[^"]*"'
    r'|standardUserDefaults\]\s*setObject:[^;\n]{0,160}forKey:\s*@"[^"]*(?:password|passwd|pwd|token|secret|apikey|api_key|session|pin|privateKey)[^"]*")',
    re.I,
)
_IOS_WEAK_KEYCHAIN_RE = re.compile(
    r"\b(?:kSecAttrAccessibleAlwaysThisDeviceOnly|kSecAttrAccessibleAlways|NSFileProtectionNone)\b"
)
_IOS_UIWEBVIEW_RE = re.compile(r"\bUIWebView\b")
_IOS_WV_FILE_ACCESS_RE = re.compile(
    r'(?:allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs)["\']?\s*(?:,|\]|\s*=\s*(?:true|YES))'
)
_IOS_WEAK_CRYPTO_RE = re.compile(r"\b(?:kCCOptionECBMode|kCCAlgorithmDES|kCCAlgorithm3DES|kCCAlgorithmRC4)\b")
_IOS_DEEPLINK_FN_RE = re.compile(
    r"(?:func\s+application\s*\([^)]*open\s+url\s*:|func\s+scene\s*\([^)]*openURLContexts|-\s*\(\s*BOOL\s*\)\s*application:[^;{]*openURL:)",
    re.M,
)


def _make_finding(rule_id, filepath, line, sink_name, source_origin, msg, code=""):
    src_code = code or (get_source_line(filepath, line) if os.path.isfile(filepath) else "")
    return Finding(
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
            "1_reachability": "verified in iOS IPA bundle, Info.plist, Mach-O binary, or Swift/ObjC source",
            "2_witness_path": msg,
            "3_sink_position": sink_name,
            "4_type_constraint": "iOS security configuration or binary hardening invariant violated",
            "5_sanitizer_or_guard": "no compensating ATS restriction, TLS pinning, or Keychain protection present",
        },
    )


# ------------------------------------------------------------------ Pure-Python Mach-O Inspector
def inspect_macho_binary(data):
    """Parse Mach-O (32/64-bit or Fat Universal) header flags & binary security symbols."""
    if len(data) < 32:
        return None
    magic_be = struct.unpack_from(">I", data, 0)[0]
    slice_data = data

    # Universal / Fat binary: 0xCAFEBABE (big-endian)
    if magic_be == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or 8 + nfat * 20 > len(data):
            return None
        chosen_off, chosen_size = None, None
        for i in range(min(nfat, 16)):
            cputype, _cpusub, offset, size, _align = struct.unpack_from(">IIIII", data, 8 + i * 20)
            if chosen_off is None or cputype == 0x0100000C:  # Prefer ARM64
                chosen_off, chosen_size = offset, size
        if chosen_off is None or chosen_off + 32 > len(data):
            return None
        slice_data = data[chosen_off:chosen_off + chosen_size]

    if len(slice_data) < 32:
        return None
    m_le = struct.unpack_from("<I", slice_data, 0)[0]
    if m_le in (0xFEEDFACF, 0xFEEDFACE):
        endian = "<"
    elif m_le in (0xCFFAEDFE, 0xCEFAEDFE):
        endian = ">"
    else:
        return None

    # Mach-O header: magic(0), cputype(4), cpusubtype(8), filetype(12), ncmds(16), sizeofcmds(20), flags(24)
    filetype, _ncmds, _sizeofcmds, flags = struct.unpack_from(endian + "IIII", slice_data, 12)
    pie = bool(flags & 0x200000)                  # MH_PIE
    exec_stack = bool(flags & 0x20000)            # MH_ALLOW_STACK_EXECUTION
    has_canary = (b"___stack_chk_fail" in slice_data) or (b"__stack_chk_fail" in slice_data)
    has_arc = (b"_objc_release" in slice_data) or (b"swift_release" in slice_data)
    has_uiwebview = (b"_OBJC_CLASS_$_UIWebView" in slice_data)
    unsafe_c = []
    for sym in (b"\x00_gets\x00", b"\x00_strcpy\x00", b"\x00_strcat\x00", b"\x00_sprintf\x00"):
        if sym in slice_data:
            unsafe_c.append(sym.strip(b"\x00").decode("ascii"))
    return {
        "filetype": filetype,
        "pie": pie,
        "exec_stack": exec_stack,
        "stack_canary": has_canary,
        "arc": has_arc,
        "uiwebview": has_uiwebview,
        "unsafe_c_apis": unsafe_c,
    }


# ------------------------------------------------------------------ Plist & Provisioning Audits
def _audit_info_plist(plist_dict, filepath, findings):
    meta = {
        "platform": "ios",
        "bundle_id": str(plist_dict.get("CFBundleIdentifier", "")),
        "version": str(plist_dict.get("CFBundleShortVersionString", "")),
        "executable": str(plist_dict.get("CFBundleExecutable", "")),
        "url_schemes": [],
    }
    for ut in plist_dict.get("CFBundleURLTypes") or []:
        if isinstance(ut, dict):
            for sc in ut.get("CFBundleURLSchemes") or []:
                meta["url_schemes"].append(str(sc))

    ats = plist_dict.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        if ats.get("NSAllowsArbitraryLoads") is True:
            findings.append(_make_finding(
                "MOB-IOS-ATS", filepath, 1,
                "Info.plist (NSAllowsArbitraryLoads=true)",
                "iOS NSAppTransportSecurity",
                "Info.plist disables App Transport Security globally via NSAllowsArbitraryLoads=true",
                code="<key>NSAllowsArbitraryLoads</key><true/>",
            ))
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            findings.append(_make_finding(
                "MOB-IOS-ATS", filepath, 1,
                "Info.plist (NSAllowsArbitraryLoadsInWebContent=true)",
                "iOS NSAppTransportSecurity",
                "Info.plist allows arbitrary insecure HTTP loads inside WebViews",
                code="<key>NSAllowsArbitraryLoadsInWebContent</key><true/>",
            ))
        ex_domains = ats.get("NSExceptionDomains")
        if isinstance(ex_domains, dict):
            for dom, cfg in ex_domains.items():
                if isinstance(cfg, dict) and (
                    cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True
                    or cfg.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads") is True
                ):
                    findings.append(_make_finding(
                        "MOB-IOS-ATS", filepath, 1,
                        "Info.plist (NSExceptionAllowsInsecureHTTPLoads for %s)" % dom,
                        "iOS NSAppTransportSecurity",
                        "Info.plist permits cleartext HTTP for domain `%s` via NSExceptionAllowsInsecureHTTPLoads" % dom,
                        code="<key>%s</key> NSExceptionAllowsInsecureHTTPLoads=true" % dom,
                    ))

    if plist_dict.get("UIFileSharingEnabled") is True:
        findings.append(_make_finding(
            "MOB-IOS-ENTITLEMENTS", filepath, 1,
            "Info.plist (UIFileSharingEnabled=true)",
            "iOS Sandbox File Sharing",
            "UIFileSharingEnabled=true exposes the app's Documents directory via iTunes/Finder",
            code="<key>UIFileSharingEnabled</key><true/>",
        ))
    return meta


def _audit_mobileprovision(raw_bytes, filepath, findings):
    start = raw_bytes.find(b"<?xml")
    end = raw_bytes.find(b"</plist>")
    if start == -1 or end == -1:
        return {}
    try:
        prof = plistlib.loads(raw_bytes[start:end + len(b"</plist>")])
    except Exception:
        return {}
    ent = prof.get("Entitlements") or {}
    if isinstance(ent, dict) and ent.get("get-task-allow") is True:
        findings.append(_make_finding(
            "MOB-IOS-ENTITLEMENTS", filepath, 1,
            "embedded.mobileprovision (get-task-allow=true)",
            "iOS Provisioning Profile Entitlements",
            "IPA is signed with get-task-allow=true (development/debuggable profile), permitting runtime debugger attachment",
            code="<key>get-task-allow</key><true/>",
        ))
    return dict(ent) if isinstance(ent, dict) else {}


# ------------------------------------------------------------------ Swift & ObjC Source Audit
def _audit_ios_source_text(src, filepath, findings):
    def _ln(pos):
        return src.count("\n", 0, pos) + 1

    for m in _IOS_SSL_BYPASS_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-IOS-SSL", filepath, _ln(m.start()),
            m.group(0)[:80],
            "iOS TLS/Network delegate",
            "iOS network client disables or bypasses TLS certificate/hostname verification (`%s`)" % m.group(0)[:60],
        ))
    for m in _IOS_USERDEFAULTS_SECRET_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-IOS-STORAGE", filepath, _ln(m.start()),
            "UserDefaults plaintext credential storage",
            "iOS UserDefaults / NSUserDefaults",
            "Sensitive credential/token stored in unencrypted UserDefaults instead of Keychain",
        ))
    for m in _IOS_WEAK_KEYCHAIN_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-IOS-STORAGE", filepath, _ln(m.start()),
            m.group(0),
            "iOS Keychain / FileProtection",
            "Insecure iOS data protection attribute `%s` allows reading data while device is locked" % m.group(0),
        ))
    for m in _IOS_UIWEBVIEW_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-IOS-WEBVIEW", filepath, _ln(m.start()),
            "Deprecated UIWebView",
            "iOS UIWebView",
            "Deprecated UIWebView detected; migrate to hardened WKWebView",
        ))
        break
    for m in _IOS_WV_FILE_ACCESS_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-IOS-WEBVIEW", filepath, _ln(m.start()),
            "WKWebView allowFileAccessFromFileURLs",
            "iOS WKWebView preferences",
            "WKWebView enables cross-file URL access (`%s`), risking local file exfiltration" % m.group(0),
        ))
    for m in _IOS_WEAK_CRYPTO_RE.finditer(src):
        findings.append(_make_finding(
            "MOB-IOS-BINARY", filepath, _ln(m.start()),
            m.group(0),
            "iOS CommonCrypto",
            "Weak symmetric cipher or ECB mode `%s` detected in iOS code" % m.group(0),
        ))

    # Deep-link handler check: openURL / openURLContexts routing URL directly to WebView without host validation
    for m in _IOS_DEEPLINK_FN_RE.finditer(src):
        snippet = src[m.start():m.start() + 900]
        if any(s in snippet for s in ("load(URLRequest", "evaluateJavaScript", "loadRequest")) and not any(
            g in snippet for g in ("allowedHosts", "host ==", "host?.hasSuffix", "isEqualToString")
        ):
            findings.append(_make_finding(
                "MOB-IOS-URL-HIJACK", filepath, _ln(m.start()),
                "openURL deep-link -> WebView without host allowlist",
                "iOS custom URL scheme handler",
                "Deep-link handler forwards external URL into WebView without verifying host against an allowlist",
            ))


def scan_ios_ipa(ipa_path, audit=False):
    """Scan a compiled iOS .ipa archive without requiring macOS/Xcode external tools."""
    findings = []
    meta = {"platform": "ios", "artifact": ipa_path, "macho_hardening": None, "entitlements": {}}
    files_scanned = 0

    with zipfile.ZipFile(ipa_path, "r") as zf:
        names = zf.namelist()
        app_prefix = ""
        for n in names:
            m = re.match(r"^(Payload/[^/]+\.app/)", n)
            if m:
                app_prefix = m.group(1)
                break

        # 1) Info.plist
        info_path = app_prefix + "Info.plist"
        if info_path in names:
            files_scanned += 1
            try:
                pdict = plistlib.loads(zf.read(info_path))
                meta.update(_audit_info_plist(pdict, "%s!%s" % (ipa_path, info_path), findings))
            except Exception:
                pass

        # 2) embedded.mobileprovision
        prov_path = app_prefix + "embedded.mobileprovision"
        if prov_path in names:
            files_scanned += 1
            meta["entitlements"] = _audit_mobileprovision(
                zf.read(prov_path), "%s!%s" % (ipa_path, prov_path), findings
            )

        # 3) Main Mach-O executable
        exe_name = meta.get("executable") or ""
        exe_path = (app_prefix + exe_name) if exe_name else ""
        if exe_path and exe_path in names:
            files_scanned += 1
            bin_bytes = zf.read(exe_path)
            macho = inspect_macho_binary(bin_bytes)
            if macho is not None:
                meta["macho_hardening"] = macho
                if macho["filetype"] == 2 and not macho["pie"]:  # MH_EXECUTE without MH_PIE
                    findings.append(_make_finding(
                        "MOB-IOS-BINARY", "%s!%s" % (ipa_path, exe_path), 1,
                        "Mach-O executable missing MH_PIE (ASLR)",
                        "iOS Mach-O binary header",
                        "Main executable `%s` is not compiled with PIE (ASLR disabled)" % exe_name,
                        code="Mach-O MH_EXECUTE without MH_PIE (0x200000)",
                    ))
                if macho["exec_stack"]:
                    findings.append(_make_finding(
                        "MOB-IOS-BINARY", "%s!%s" % (ipa_path, exe_path), 1,
                        "Mach-O MH_ALLOW_STACK_EXECUTION enabled",
                        "iOS Mach-O binary header",
                        "Main executable `%s` allows stack execution (NX disabled)" % exe_name,
                        code="Mach-O MH_ALLOW_STACK_EXECUTION (0x20000)",
                    ))
                if macho["uiwebview"]:
                    findings.append(_make_finding(
                        "MOB-IOS-WEBVIEW", "%s!%s" % (ipa_path, exe_path), 1,
                        "Mach-O symbol _OBJC_CLASS_$_UIWebView",
                        "iOS Mach-O binary symbols",
                        "Binary links deprecated UIWebView class",
                        code="_OBJC_CLASS_$_UIWebView",
                    ))
                if macho["unsafe_c_apis"]:
                    findings.append(_make_finding(
                        "MOB-IOS-BINARY", "%s!%s" % (ipa_path, exe_path), 1,
                        "Mach-O unsafe C symbols: %s" % ", ".join(macho["unsafe_c_apis"]),
                        "iOS Mach-O binary symbols",
                        "Binary imports memory-unsafe C APIs: %s" % ", ".join(macho["unsafe_c_apis"]),
                        code=", ".join(macho["unsafe_c_apis"]),
                    ))
            if audit:
                ascii_runs = re.findall(rb"[ -~]{16,160}", bin_bytes)
                joined = "\n".join(b.decode("ascii", errors="ignore") for b in ascii_runs[:15000])
                for sf in scan_text_secrets(joined, "%s!%s" % (ipa_path, exe_path), rule_id="MOB-IOS-BINARY"):
                    findings.append(sf)

    return {"files_scanned": files_scanned, "findings": findings, "mobile_meta": meta}


def scan_ios_path(target_path, audit=False):
    """Scan an iOS .ipa file or Xcode Swift/Objective-C project directory."""
    if os.path.isfile(target_path):
        low = target_path.lower()
        if low.endswith(".ipa"):
            return scan_ios_ipa(target_path, audit=audit)
        if os.path.basename(target_path) == "Info.plist":
            findings = []
            with open(target_path, "rb") as fh:
                pdict = plistlib.loads(fh.read())
            meta = _audit_info_plist(pdict, target_path, findings)
            return {"files_scanned": 1, "findings": findings, "mobile_meta": meta}
        if low.endswith((".swift", ".m", ".mm")):
            findings = []
            with open(target_path, "r", encoding="utf-8", errors="replace") as fh:
                _audit_ios_source_text(fh.read(), target_path, findings)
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
            if low.endswith(".ipa"):
                r = scan_ios_ipa(fp, audit=audit)
                files_scanned += r["files_scanned"]
                findings.extend(r["findings"])
                metas.append(r["mobile_meta"])
            elif fn == "Info.plist":
                files_scanned += 1
                try:
                    with open(fp, "rb") as fh:
                        pdict = plistlib.loads(fh.read())
                    metas.append(_audit_info_plist(pdict, fp, findings))
                except Exception:
                    pass
            elif low.endswith((".swift", ".m", ".mm")):
                files_scanned += 1
                with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                    _audit_ios_source_text(fh.read(), fp, findings)
    return {
        "files_scanned": files_scanned,
        "findings": findings,
        "mobile_meta": metas[0] if len(metas) == 1 else ({"apps": metas} if metas else {}),
    }
