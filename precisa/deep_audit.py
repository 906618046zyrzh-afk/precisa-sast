"""Multi-turn Dual-Agent Deep Security Audit Engine (`--deep-audit`).

Combines Precisa's deterministic static foundation with CodeScan-Artex-grade deep reasoning:
  Phase 1 — ReAct Explorer Agent (multi-turn tool loop):
      Uses sandboxed read-only tools (`get_attack_surface`, `get_static_leads`, `search_code`,
      `read_file`, `list_files`, `decompile_jar_class`) to trace cross-file flows, inspect
      Spring SecurityConfig/interceptors/gateway whitelists, and uncover complex vulnerabilities
      including Broken Auth (CWE-306), IDOR (CWE-639), and multi-hop business logic flaws.
  Phase 2 — Independent Black-Hat Adversarial Reviewer Agent (separate context + tools):
      Independently verifies every candidate finding by re-reading source files and auth guards,
      issuing a strict verdict (`confirmed` / `refuted` / `inconclusive`), realistic PoC sketch,
      and optional `learned_sanitizer` for zero-LLM CI rule persistence.
  Output  — Full Exploration Graph (`nodes` + `edges`) recording every tool call and decision.
"""
import json
import os
import time
import urllib.request

from precisa.ai_review import DEFAULT_BASE_URL, DEFAULT_MODEL, _extract_json_obj, save_learned_rules
from precisa.deep_tools import TOOL_SCHEMAS, DeepToolbox

EXPLORER_SYSTEM_PROMPT = (
    "You are Precisa Deep Explorer, an autonomous senior application security auditor. "
    "You have read-only tools to explore the repository incrementally. "
    "Focus on: (1) verifying & expanding static leads, (2) auditing HTTP endpoints for missing auth "
    "(CWE-306) and IDOR/privilege escalation (CWE-639) by checking SecurityConfig, interceptors, "
    "annotations, and ownership checks, and (3) multi-file or JAR-dependency vulnerability chains. "
    "Do NOT guess — always read the actual code with tools before reporting. "
    "When finished, reply with ONLY valid JSON: "
    "{\"candidates\": [{\"id\": \"C1\", \"title\": \"...\", \"cwe\": \"CWE-639\", "
    "\"severity\": \"high\", \"file\": \"rel/path\", \"line\": 42, \"endpoint\": \"GET /...\", "
    "\"summary\": \"...\", \"evidence_chain\": [\"file:line reason\"]}]}."
)

REVIEWER_SYSTEM_PROMPT = (
    "You are an independent black-hat Adversarial Vulnerability Reviewer. "
    "Your job is to CHALLENGE and try to REFUTE each candidate vulnerability by independently "
    "reading the code, interceptors, SecurityConfig, and helper classes using your read-only tools. "
    "Confirm ONLY if entry reachability, attacker control, and lack of effective guards are proven. "
    "Do NOT generate weaponized exploit payloads; use safe placeholders like <UNTRUSTED_INPUT>. "
    "When finished verifying this candidate, reply with ONLY valid JSON: "
    "{\"verdict\": \"confirmed\"|\"refuted\"|\"inconclusive\", "
    "\"adjusted_severity\": \"critical\"|\"high\"|\"medium\"|\"low\"|\"info\", "
    "\"reason\": \"concise proof or refutation\", "
    "\"poc_sketch\": \"non-weaponized HTTP/CLI verification contract with <UNTRUSTED_INPUT> placeholder if confirmed else ''\", "
    "\"learned_sanitizer\": null or {\"name\": \"Class.method\", \"rules\": [\"JAVA-SQLI\"]}}."
)


class ExplorationGraph(object):
    """Lineage graph tracking goals, tool calls, candidate discoveries, and reviewer verdicts."""

    def __init__(self):
        self.nodes = []
        self.edges = []
        self._seq = 0

    def add_node(self, kind, label, meta=None, parent_id=None):
        self._seq += 1
        nid = "N%d" % self._seq
        self.nodes.append({
            "id": nid,
            "kind": kind,
            "label": label,
            "meta": dict(meta or {}),
        })
        if parent_id:
            self.edges.append({"from": parent_id, "to": nid})
        return nid

    def to_dict(self):
        return {"nodes": self.nodes, "edges": self.edges}


class DeepAuditor(object):
    def __init__(self, base_url=None, api_key=None, model=None, max_explorer_steps=10,
                 max_reviewer_steps=5, max_llm_calls=60, max_retries=3, cfr_jar=None, m2_dir=None,
                 timeout=45, transport=None):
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
        self.max_explorer_steps = max(1, int(max_explorer_steps))
        self.max_reviewer_steps = max(1, int(max_reviewer_steps))
        self.max_llm_calls = max(1, int(max_llm_calls))
        self.max_retries = max(1, int(max_retries))
        self.llm_calls = 0
        self.cfr_jar = cfr_jar
        self.m2_dir = m2_dir
        self.timeout = timeout
        self._transport = transport

    def is_configured(self):
        if self._transport is not None:
            return True
        if self.api_key:
            return True
        low = self.base_url.lower()
        return ("localhost" in low) or ("127.0.0.1" in low)

    def _call_llm(self, messages, use_tools=True):
        if self.llm_calls >= self.max_llm_calls:
            raise RuntimeError("Deep audit LLM call budget exceeded (%d calls)" % self.max_llm_calls)
        self.llm_calls += 1
        payload = {
            "model": self.model,
            "temperature": 0.0,
            "messages": messages,
        }
        if use_tools:
            payload["tools"] = TOOL_SCHEMAS
            payload["tool_choice"] = "auto"

        if self._transport is not None:
            return self._transport(payload)

        url = self.base_url + "/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "precisa-deep-audit/0.4",
        }
        if self.api_key:
            headers["Authorization"] = "Bearer %s" % self.api_key

        last_err = None
        for attempt in range(self.max_retries):
            try:
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers=headers,
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))
                return body.get("choices", [{}])[0].get("message", {})
            except Exception as e:
                last_err = e
                if attempt + 1 < self.max_retries:
                    time.sleep(min(4.0, 0.5 * (2 ** attempt)))
        raise last_err

    def _run_react_loop(self, system_prompt, user_prompt, toolbox, graph, parent_node_id, max_steps, agent_role):
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        last_node = parent_node_id
        steps_used = 0
        final_content = ""

        for _step in range(max_steps):
            steps_used += 1
            msg = self._call_llm(messages, use_tools=True)
            if isinstance(msg, str):
                final_content = msg
                break
            tool_calls = msg.get("tool_calls") or []
            content = msg.get("content") or ""

            # Support fallback JSON tool call format `{"tool": "...", "args": {...}}` for models without native tool_calls
            if not tool_calls and content:
                parsed = _extract_json_obj(content)
                if isinstance(parsed, dict) and parsed.get("tool") and "candidates" not in parsed and "verdict" not in parsed:
                    tool_calls = [{
                        "id": "call_%d" % steps_used,
                        "type": "function",
                        "function": {
                            "name": parsed["tool"],
                            "arguments": json.dumps(parsed.get("args", {})),
                        },
                    }]

            if not tool_calls:
                final_content = content
                break

            messages.append({
                "role": "assistant",
                "content": content,
                "tool_calls": tool_calls,
            })
            for tc in tool_calls:
                fn = tc.get("function", {})
                tname = fn.get("name", "")
                raw_args = fn.get("arguments", "{}")
                try:
                    targs = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                except ValueError:
                    targs = {}
                result = toolbox.execute(tname, targs)
                last_node = graph.add_node(
                    "tool_call",
                    "%s -> %s(%s)" % (agent_role, tname, ", ".join("%s=%r" % (k, v) for k, v in list(targs.items())[:3])),
                    meta={"agent": agent_role, "tool": tname, "args": targs},
                    parent_id=last_node,
                )
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.get("id", "call_%d" % steps_used),
                    "name": tname,
                    "content": json.dumps(result, ensure_ascii=False)[:8000],
                })
        else:
            # Force final structured answer after reaching step budget
            messages.append({
                "role": "user",
                "content": "Step budget reached. Output your final JSON answer now without calling more tools.",
            })
            msg = self._call_llm(messages, use_tools=False)
            final_content = msg if isinstance(msg, str) else (msg.get("content") or "")

        return _extract_json_obj(final_content), steps_used, last_node

    def _verify_grounding(self, toolbox, cand, rev_data):
        """Deterministic anti-hallucination check: verify cited file, line range & optional quote on disk."""
        rel_path = str(cand.get("file", "")).strip()
        if not rel_path:
            return False, "missing file path in candidate"
        try:
            full = toolbox._safe_path(rel_path)
        except ValueError:
            return False, "cited file escapes repository root: %r" % rel_path
        if not os.path.isfile(full):
            return False, "cited file does not exist on disk: %r" % rel_path
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as f:
                file_lines = f.readlines()
        except OSError:
            return False, "unable to read cited file: %r" % rel_path
        try:
            ln = int(cand.get("line", 1))
        except (TypeError, ValueError):
            ln = 0
        if ln < 1 or ln > max(1, len(file_lines)):
            return False, "cited line %d out of range (1..%d) in %s" % (ln, len(file_lines), rel_path)
        quote = str(rev_data.get("evidence_quote", "") or "").strip()
        if quote:
            norm_q = " ".join(quote.split())
            s = max(0, ln - 16)
            e = min(len(file_lines), ln + 16)
            window = " ".join(" ".join(file_lines[s:e]).split())
            if norm_q not in window:
                return False, "cited evidence_quote not found near %s:%d" % (rel_path, ln)
        return True, ""

    def run_deep_audit(self, root_dir, scan_result, learn_rules_path=None):
        if not self.is_configured():
            return {
                "enabled": False,
                "error": (
                    "Deep audit requires PRECISA_AI_API_KEY / OPENAI_API_KEY "
                    "(or a local Ollama URL via --ai-base-url http://localhost:11434/v1)."
                ),
                "confirmed": [],
                "refuted": [],
                "inconclusive": [],
                "learned_sanitizers": [],
                "exploration_graph": {"nodes": [], "edges": []},
            }

        toolbox = DeepToolbox(root_dir, scan_result, cfr_jar=self.cfr_jar, m2_dir=self.m2_dir)
        graph = ExplorationGraph()
        root_node = graph.add_node(
            "goal",
            "Deep Security Audit (%d files, %d static findings, %d endpoints)" % (
                scan_result.get("files_scanned", 0),
                len(scan_result.get("findings", [])),
                len(scan_result.get("attack_surface", [])),
            ),
            meta={"files_by_language": scan_result.get("files_by_language", {})},
        )

        # ---- Phase 1: ReAct Explorer Agent ----
        explorer_prompt = (
            "Repository overview:\n"
            "- Files scanned: %d (%s)\n"
            "- Deterministic Precisa findings: %d\n"
            "- Discovered HTTP endpoints: %d\n\n"
            "Start by calling `get_attack_surface` and `get_static_leads`, then inspect "
            "SecurityConfig/interceptors/handlers with `search_code` and `read_file` to uncover "
            "high-impact vulnerabilities (auth bypass, IDOR, complex injection, or JAR chains). "
            "Return your candidate findings JSON."
        ) % (
            scan_result.get("files_scanned", 0),
            json.dumps(scan_result.get("files_by_language", {})),
            len(scan_result.get("findings", [])),
            len(scan_result.get("attack_surface", [])),
        )
        exp_data, exp_steps, exp_tail = self._run_react_loop(
            EXPLORER_SYSTEM_PROMPT, explorer_prompt, toolbox, graph, root_node,
            max_steps=self.max_explorer_steps, agent_role="explorer",
        )

        # Merge static proven findings + Explorer-discovered candidates for independent review
        candidates = []
        seen_keys = set()
        for idx, f in enumerate(scan_result.get("findings", []), 1):
            d = f.to_dict() if hasattr(f, "to_dict") else dict(f)
            rel_f = d.get("file", "")
            try:
                rel_f = os.path.relpath(rel_f, toolbox.root).replace(os.sep, "/")
            except ValueError:
                pass
            key = (d.get("cwe", ""), rel_f, d.get("line", 0))
            seen_keys.add(key)
            candidates.append({
                "id": "S%d" % idx,
                "origin": "static_proven",
                "title": d.get("title", d.get("rule_id", "")),
                "rule_id": d.get("rule_id", ""),
                "cwe": d.get("cwe", ""),
                "severity": d.get("severity", "high"),
                "file": rel_f,
                "line": d.get("line", 1),
                "summary": d.get("message", ""),
                "evidence_chain": [
                    "%s:%d %s" % (os.path.basename(t["file"]), t["line"], t["step"])
                    for t in d.get("trace", [])
                ],
            })

        for idx, c in enumerate(exp_data.get("candidates") or [], 1):
            if not isinstance(c, dict):
                continue
            key = (str(c.get("cwe", "")), str(c.get("file", "")), int(c.get("line", 0) or 0))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            cand = dict(c)
            cand.setdefault("id", "E%d" % idx)
            cand["origin"] = "deep_explorer"
            candidates.append(cand)

        # ---- Phase 2: Independent Adversarial Reviewer Agent ----
        confirmed, refuted, inconclusive = [], [], []
        learned_sanitizers = []
        total_rev_steps = 0

        for cand in candidates:
            c_node = graph.add_node(
                "candidate",
                "[%s] %s (%s @ %s:%s)" % (
                    cand.get("id", "?"), cand.get("title", "Candidate"),
                    cand.get("cwe", ""), cand.get("file", ""), cand.get("line", "")
                ),
                meta=cand,
                parent_id=exp_tail,
            )
            rev_prompt = (
                "Independently verify or refute this candidate vulnerability:\n"
                "%s\n\n"
                "Use `read_file` and `search_code` to check the handler, callers, SecurityConfig, "
                "interceptors, and any sanitizers before issuing your final JSON verdict."
            ) % json.dumps(cand, indent=2, ensure_ascii=False)

            rev_data, r_steps, r_tail = self._run_react_loop(
                REVIEWER_SYSTEM_PROMPT, rev_prompt, toolbox, graph, c_node,
                max_steps=self.max_reviewer_steps, agent_role="reviewer",
            )
            total_rev_steps += r_steps

            verdict = str(rev_data.get("verdict", "inconclusive")).lower()
            if verdict not in ("confirmed", "refuted", "inconclusive"):
                verdict = "inconclusive"

            hallucination_note = None
            if verdict == "confirmed":
                ok_ground, reason_ground = self._verify_grounding(toolbox, cand, rev_data)
                if not ok_ground:
                    verdict = "inconclusive"
                    hallucination_note = reason_ground

            entry = dict(cand)
            entry["verdict"] = verdict
            entry["adjusted_severity"] = str(rev_data.get("adjusted_severity", cand.get("severity", "medium"))).lower()
            entry["review_reason"] = str(rev_data.get("reason", ""))
            if hallucination_note:
                entry["hallucination_guard"] = hallucination_note
                entry["review_reason"] = ("%s [Anti-Hallucination Guard: %s]" % (entry["review_reason"], hallucination_note)).strip()
            entry["poc_sketch"] = str(rev_data.get("poc_sketch", ""))

            graph.add_node(
                "verdict",
                "%s -> %s (%s)" % (cand.get("id", "?"), verdict.upper(), entry["adjusted_severity"]),
                meta={"verdict": verdict, "reason": entry["review_reason"]},
                parent_id=r_tail,
            )

            if verdict == "confirmed":
                confirmed.append(entry)
            elif verdict == "refuted":
                refuted.append(entry)
            else:
                inconclusive.append(entry)

            ls = rev_data.get("learned_sanitizer")
            if isinstance(ls, dict) and ls.get("name"):
                learned_sanitizers.append({
                    "name": str(ls["name"]),
                    "rules": list(ls.get("rules") or ([cand["rule_id"]] if cand.get("rule_id") else ["JAVA-SQLI"])),
                })

        if learn_rules_path and learned_sanitizers:
            save_learned_rules(learn_rules_path, learned_sanitizers)

        return {
            "enabled": True,
            "model": self.model,
            "llm_calls": self.llm_calls,
            "explorer_steps": exp_steps,
            "reviewer_steps": total_rev_steps,
            "confirmed": confirmed,
            "refuted": refuted,
            "inconclusive": inconclusive,
            "learned_sanitizers": learned_sanitizers,
            "exploration_graph": graph.to_dict(),
        }
