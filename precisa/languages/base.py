"""Pluggable multi-language SAST backend registry and source file collector."""
import os

SKIP_DIRS = {
    ".git", "__pycache__", ".venv", "venv", "node_modules", ".tox",
    ".mypy_cache", ".pytest_cache", "build", "dist", "target", "out",
    ".gradle", ".idea", ".mvn", ".next", ".nuxt", "coverage",
}

# language_name -> {"extensions": tuple[str, ...], "backend": LanguageBackend or None (for builtin python)}
_REGISTRY = {
    "python": {
        "extensions": (".py",),
        "aliases": ("py", "python3"),
        "backend": None,
    }
}


class LanguageBackend(object):
    """Interface for a Precisa language analyzer backend."""
    name = ""
    extensions = ()
    aliases = ()

    def analyze_files(self, files, root_dir, audit=False, custom_rules=None):
        """Analyze a list of source files for this language.

        Returns dict:
          {
            "files_scanned": int,
            "parse_errors": list[(filepath, error_str)],
            "findings": list[Finding],
            "suppressed": list[SuppressedFinding],
          }
        """
        raise NotImplementedError


def register_language(backend):
    _REGISTRY[backend.name] = {
        "extensions": tuple(backend.extensions),
        "aliases": tuple(getattr(backend, "aliases", ())),
        "backend": backend,
    }


def normalize_language_name(name):
    low = str(name).strip().lower()
    if low in _REGISTRY:
        return low
    for lang, info in _REGISTRY.items():
        if low in info["aliases"]:
            return lang
    return low


def get_supported_languages():
    return list(_REGISTRY.keys())


def get_language_backend(lang_name):
    info = _REGISTRY.get(normalize_language_name(lang_name))
    return info["backend"] if info else None


def get_extensions_for(languages=None):
    if languages is None:
        selected = list(_REGISTRY.keys())
    else:
        selected = [normalize_language_name(l) for l in languages]
    ext_to_lang = {}
    for lang in selected:
        info = _REGISTRY.get(lang)
        if not info:
            continue
        for ext in info["extensions"]:
            ext_to_lang[ext.lower()] = lang
    return ext_to_lang


def collect_source_files(target_path, languages=None):
    """Collect source files grouped by language name.

    Returns (files_by_lang: dict[str, list[str]], root_dir: str).
    """
    ext_to_lang = get_extensions_for(languages)
    by_lang = {}

    if os.path.isfile(target_path):
        abs_p = os.path.abspath(target_path)
        ext = os.path.splitext(abs_p)[1].lower()
        lang = ext_to_lang.get(ext)
        if lang:
            by_lang[lang] = [abs_p]
        return by_lang, os.path.dirname(abs_p)

    root = os.path.abspath(target_path)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            ext = os.path.splitext(fn)[1].lower()
            lang = ext_to_lang.get(ext)
            if lang:
                by_lang.setdefault(lang, []).append(os.path.join(dirpath, fn))
    return by_lang, root
