"""Zero-dependency hybrid LLM Adversarial Reviewer, Auth/IDOR Auditor & Rule Learner (`--ai-review`).

Inspired by CodeScan-Artex's `finding_reviewer` and Permission Hierarchy analysis, while keeping
Precisa's deterministic 5-stage static engine as the fast, zero-cost foundation:
  1. Adversarial Finding Review : evaluates each static finding (`confirmed` / `refuted` / `inconclusive`)
     with exploitability analysis, PoC sketch, and optional private sanitizer discovery.
  2. Auth / IDOR Surface Audit  : inspects unannotated HTTP endpoints from `attack_surface` for
     missing authentication or horizontal/vertical privilege escalation (CWE-306 / CWE-639).
  3. Rule Self-Learning         : persists newly discovered private sanitizers/sinks/sources into
     Precisa's declarative `custom_rules.json` so subsequent CI runs stay 100% zero-LLM.

Works with any OpenAI-compatible Chat Completions API (OpenAI, Gemini OpenAI endpoint,
DeepSeek, Qwen, vLLM, LiteLLM, or local Ollama) using Python stdlib `urllib.request` only.
"""
import json
import linecache
import os
import re
import urllib.error
import urllib.request

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"

REVIEW_SYSTEM_PROMPT = (
    "You are an adversarial application security reviewer verifying static SAST findings. "
    "Analyze entry reachability, attacker input control, framework guards, and real exploitability. "
    "Return ONLY valid JSON with keys: "
    "verdict ('confirmed'|'refuted'|'inconclusive'), "
    "adjusted_severity ('critical'|'high'|'medium'|'low'|'info'), "
    "reason (concise string), "
    "poc_sketch (short HTTP/CLI PoC if confirmed else ''), "
    "learned_sanitizer (optional object {name, rules} if a custom sanitizer blocks the flow, else null)."
)

AUTH_SYSTEM_PROMPT = (
    "You are a security architect auditing HTTP API endpoints for broken authentication (CWE-306) "
    "and horizontal/vertical privilege escalation / IDOR (CWE-639). "
    "Given endpoints lacking explicit method-level auth annotations and their handler code, "
    "flag ONLY realistic high-confidence authorization risks. "
    "Return ONLY valid JSON with key 'issues': a list of objects "
    "{path, http_method, handler, cwe, severity, risk_summary, recommendation}."
)


def _read_snippet(filepath, center_line, radius=15):
    lines = []
    start = max(1, int(center_line) - radius)
    end = int(center_line) + radius
    for ln in range(start, end + 1):
        txt = linecache.getline(filepath, ln)
        if not txt:
            if ln > center_line:
                break
            continue
        marker = ">>" if ln == center_line else "  "
        lines.append("%s %4d | %s" % (marker, ln, txt.rstrip("\n")))
    return "\n".join(lines)


def _extract_json_obj(raw_text):
    text = (raw_text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        return json.loads(text)
    except ValueError:
        m = re.search(r"\{.*\}", text, flags=re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except ValueError:
                pass
    return {}


class AIReviewer(object):
    def __init__(self, base_url=None, api_key=None, model=None, timeout=30, transport=None):
        self.base_url = (
            base_url
            or os.environ.get("PRECISA_AI_BASE_URL")
            or os.environ.get("OPENAI_BASE_URL")
            or DEFAULT_BASE_URL
        ).rstrip("/")
        self.api_key = (
            api_key
            or os.environ.get("PRECISA_AI_API_KEY")
            or os.environ.get("OPENAI_API_KEY")
            or os.environ.get("GEMINI_API_KEY")
            or ""
        )
        self.model = model or os.environ.get("PRECISA_AI_MODEL") or DEFAULT_MODEL
        self.timeout = timeout
        self._transport = transport

    def is_configured(self):
        if self._transport is not None:
            return True
        if self.api_key:
            return True
        # Local Ollama / vLLM often requires no API key
        low = self.base_url.lower()
        return ("localhost" in low) or ("127.0.0.1" in low)

    def _chat_json(self, system_prompt, user_prompt):
        payload = {
            "model": self.model,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self._transport is not None:
            raw = self._transport(payload)
            return _extract_json_obj(raw) if isinstance(raw, str) else dict(raw)

        url = self.base_url + "/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "precisa-ai-review/0.2",
        }
        if self.api_key:
            headers["Authorization"] = "Bearer %s" % self.api_key
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
        content = body.get("choices", [{}])[0].get("message", {}).get("content", "")
        return _extract_json_obj(content)

    def review_findings(self, findings, attack_surface=()):
        """Adversarially review static findings and return (reviews_list, learned_sanitizers)."""
        reviews = []
        learned_sanitizers = []
        if not findings:
            return reviews, learned_sanitizers

        surface_by_file = {}
        for ep in attack_surface:
            surface_by_file.setdefault(ep["file"], []).append(ep)

        for f in findings:
            snippet = _read_snippet(f.file, f.line, radius=14)
            trace_text = "\n".join(
                "  - %s:%d  %s" % (os.path.basename(s.file), s.line, s.msg) for s in f.trace
            )
            eps = surface_by_file.get(f.file, [])
            ep_text = json.dumps(eps[:5], ensure_ascii=False) if eps else "none"
            user_prompt = (
                "Finding:\n"
                "- Rule: %s (%s, %s)\n"
                "- Location: %s:%d\n"
                "- Sink: %s\n"
                "- Source: [%s] %s\n"
                "- Trace:\n%s\n"
                "- Endpoints in file: %s\n\n"
                "Code context:\n```\n%s\n```"
            ) % (
                f.rule_id, f.cwe, f.severity, os.path.basename(f.file), f.line,
                f.sink_name, f.source_kind, f.source_origin, trace_text, ep_text, snippet
            )
            try:
                data = self._chat_json(REVIEW_SYSTEM_PROMPT, user_prompt)
            except Exception as e:
                reviews.append({
                    "rule_id": f.rule_id,
                    "file": f.file,
                    "line": f.line,
                    "verdict": "inconclusive",
                    "adjusted_severity": f.severity,
                    "reason": "AI review error: %s" % e,
                    "poc_sketch": "",
                })
                continue

            verdict = str(data.get("verdict", "inconclusive")).lower()
            if verdict not in ("confirmed", "refuted", "inconclusive"):
                verdict = "inconclusive"
            reviews.append({
                "rule_id": f.rule_id,
                "file": f.file,
                "line": f.line,
                "verdict": verdict,
                "adjusted_severity": str(data.get("adjusted_severity", f.severity)).lower(),
                "reason": str(data.get("reason", "")),
                "poc_sketch": str(data.get("poc_sketch", "")),
            })
            ls = data.get("learned_sanitizer")
            if isinstance(ls, dict) and ls.get("name"):
                learned_sanitizers.append({
                    "name": str(ls["name"]),
                    "rules": list(ls.get("rules") or [f.rule_id]),
                })
        return reviews, learned_sanitizers

    def review_attack_surface(self, attack_surface, max_endpoints=20):
        """Audit unannotated HTTP endpoints for missing authentication or IDOR risks."""
        candidates = [ep for ep in attack_surface if ep.get("auth_level") == "unannotated_review"][:max_endpoints]
        if not candidates:
            return []
        blocks = []
        for ep in candidates:
            snip = _read_snippet(ep["file"], ep["line"], radius=12)
            blocks.append(
                "Endpoint: %s %s (%s.%s @ %s:%d)\nParams: %s\n```\n%s\n```"
                % (
                    ep["http_method"], ep["path"], ep["controller"], ep["handler"],
                    os.path.basename(ep["file"]), ep["line"],
                    json.dumps(ep.get("params", []), ensure_ascii=False), snip,
                )
            )
        user_prompt = "Audit the following unannotated HTTP endpoints:\n\n" + "\n\n---\n\n".join(blocks)
        try:
            data = self._chat_json(AUTH_SYSTEM_PROMPT, user_prompt)
        except Exception as e:
            return [{"error": "AI auth audit failed: %s" % e}]
        issues = data.get("issues")
        return issues if isinstance(issues, list) else []

    def run_full_review(self, scan_result, learn_rules_path=None):
        """Execute both adversarial finding review and unannotated auth/IDOR audit."""
        if not self.is_configured():
            return {
                "enabled": False,
                "error": (
                    "AI review requires PRECISA_AI_API_KEY / OPENAI_API_KEY "
                    "(or a local Ollama URL via --ai-base-url http://localhost:11434/v1)."
                ),
                "finding_reviews": [],
                "auth_issues": [],
                "learned_sanitizers": [],
            }
        finding_reviews, learned = self.review_findings(
            scan_result.get("findings", []),
            attack_surface=scan_result.get("attack_surface", ()),
        )
        auth_issues = self.review_attack_surface(scan_result.get("attack_surface", ()))
        if learn_rules_path and learned:
            save_learned_rules(learn_rules_path, learned)
        return {
            "enabled": True,
            "model": self.model,
            "finding_reviews": finding_reviews,
            "auth_issues": auth_issues,
            "learned_sanitizers": learned,
        }


def save_learned_rules(path, learned_sanitizers):
    """Merge AI-discovered custom sanitizers into a Precisa JSON rules file."""
    existing = {"sources": [], "sinks": [], "sanitizers": []}
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                existing.update(loaded)
        except Exception:
            pass
    seen = {s.get("name") for s in existing.get("sanitizers", []) if isinstance(s, dict)}
    for item in learned_sanitizers:
        if item["name"] not in seen:
            existing.setdefault("sanitizers", []).append(item)
            seen.add(item["name"])
    d = os.path.dirname(os.path.abspath(path))
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(existing, f, indent=2, ensure_ascii=False)
