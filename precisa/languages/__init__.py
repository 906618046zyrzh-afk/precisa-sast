"""Precisa multi-language backends (Python built-in + Java + JavaScript/TypeScript)."""
from precisa.languages.base import (
    SKIP_DIRS,
    LanguageBackend,
    collect_source_files,
    get_extensions_for,
    get_language_backend,
    get_supported_languages,
    normalize_language_name,
    register_language,
)

# Register built-in language backends as they are available.
try:
    from precisa.languages.java import JavaLanguageBackend
    register_language(JavaLanguageBackend())
except ImportError:
    pass

try:
    from precisa.languages.javascript import JavaScriptLanguageBackend
    register_language(JavaScriptLanguageBackend())
except ImportError:
    pass

__all__ = [
    "SKIP_DIRS",
    "LanguageBackend",
    "collect_source_files",
    "get_extensions_for",
    "get_language_backend",
    "get_supported_languages",
    "normalize_language_name",
    "register_language",
]
