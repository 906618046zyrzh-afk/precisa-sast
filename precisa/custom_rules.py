"""Data-driven custom rule loader (Semgrep-inspired declarative sources/sinks/sanitizers).

Users can pass `--rules custom_rules.json` to extend Precisa without modifying engine code:
{
  "rules": [
    {
      "id": "CUSTOM-LDAP",
      "name": "LdapInjection",
      "title": "LDAP filter injection",
      "cwe": "CWE-90",
      "severity": "high",
      "desc": "Untrusted input used in LDAP search filter.",
      "help": "Escape LDAP filter characters with ldap3.utils.conv.escape_filter_chars.",
      "sinks": [{"call": "ldap_conn.search_s", "arg": 2, "kw": ["filterstr"]}],
      "sanitizers": ["ldap3.utils.conv.escape_filter_chars"]
    }
  ],
  "sources": [
    {"call": "myframework.get_untrusted_input", "kind": "remote"}
  ]
}
"""
import json

from precisa.rules import CALL_SINKS, CAT_SANITIZERS, LOCAL_RULES, RULES


class CustomRulesRegistry(object):
    def __init__(self):
        self.extra_call_sources = {}  # qn -> kind ("remote" | "local")
        self.extra_call_sinks = {}    # qn -> (rule_id, pos, kw_tuple, special)
        self.extra_sanitizers = {}    # qn -> frozenset([rule_id, ...])


def load_custom_rules(path):
    reg = CustomRulesRegistry()
    if not path:
        return reg
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    for src in data.get("sources", []):
        qn = src.get("call")
        if qn:
            reg.extra_call_sources[qn] = src.get("kind", "remote")
    for r in data.get("rules", []):
        rid = r["id"]
        RULES[rid] = dict(
            name=r.get("name", rid),
            title=r.get("title", rid),
            cwe=r.get("cwe", "CWE-20"),
            severity=r.get("severity", "medium"),
            desc=r.get("desc", ""),
            help=r.get("help", ""),
        )
        if r.get("allow_local_sources", False):
            LOCAL_RULES.add(rid)
        for sk in r.get("sinks", []):
            qn = sk["call"]
            spec = (rid, int(sk.get("arg", 0)), tuple(sk.get("kw", ())), sk.get("special"))
            CALL_SINKS[qn] = spec
            reg.extra_call_sinks[qn] = spec
        for san in r.get("sanitizers", []):
            prev = CAT_SANITIZERS.get(san, frozenset())
            CAT_SANITIZERS[san] = prev | frozenset([rid])
            reg.extra_sanitizers[san] = CAT_SANITIZERS[san]
    return reg
