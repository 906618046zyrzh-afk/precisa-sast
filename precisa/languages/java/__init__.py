"""Java SAST language backend for Precisa."""
from precisa.languages.base import LanguageBackend
from precisa.languages.java import rules as _java_rules  # noqa: F401 (registers JAVA-* rules)
from precisa.languages.java.analyzer import JavaProjectAnalyzer


class JavaLanguageBackend(LanguageBackend):
    name = "java"
    extensions = (".java",)
    aliases = ("jdk", "jvm")

    def analyze_files(self, files, root_dir, audit=False, custom_rules=None, progress_cb=None):
        analyzer = JavaProjectAnalyzer(audit=audit, custom_rules=custom_rules, progress_cb=progress_cb)
        return analyzer.analyze_files(files, root_dir)


__all__ = ["JavaLanguageBackend", "JavaProjectAnalyzer"]
