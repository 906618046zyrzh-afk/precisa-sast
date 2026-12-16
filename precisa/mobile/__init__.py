"""Tier-1 Mobile Application Security Auditor (Android APK/AAB/Java/Kotlin & iOS IPA/Mach-O/Swift/ObjC)."""
from precisa.mobile import rules as _mobile_rules  # noqa: F401 - register mobile rules
from precisa.mobile.android_apk import scan_android_path
from precisa.mobile.ios_ipa import scan_ios_path

__all__ = ["scan_android_path", "scan_ios_path"]
