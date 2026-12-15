"""JavaScript / TypeScript SAST language backend for Precisa."""
from precisa.languages.base import LanguageBackend
from precisa.languages.javascript import rules as _js_rules  # noqa: F401 (registers JS-* rules)
from precisa.languages.javascript.analyzer import JSProjectAnalyzer


class JavaScriptLanguageBackend(LanguageBackend):
    name = "javascript"
    extensions = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
    aliases = ("js", "ts", "typescript", "node", "nodejs")

    def analyze_files(self, files, root_dir, audit=False, custom_rules=None):
        analyzer = JSProjectAnalyzer(audit=audit, custom_rules=custom_rules)
        return analyzer.analyze_files(files, root_dir)


__all__ = ["JavaScriptLanguageBackend", "JSProjectAnalyzer"]
