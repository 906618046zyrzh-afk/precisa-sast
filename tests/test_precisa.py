import json
import os
import subprocess
import tempfile
import unittest
import zipfile

from precisa.ai_review import AIReviewer
from precisa.analyzer import ProjectAnalyzer
from precisa.baseline import diff_against_baseline, load_baseline, save_baseline
from precisa.cli import main as cli_main
from precisa.daemon import SecuritySentinel, init_ci
from precisa.deep_audit import DeepAuditor
from precisa.deep_tools import DeepToolbox
from precisa.integrations import (
    GitLabClient,
    JiraCloudClient,
    build_n8n_event,
    send_n8n_webhook,
    to_gitlab_sast,
    to_junit_xml,
)
from precisa.sarif import to_sarif
from precisa.server import _safe_resolve_under, make_handler


class TestPrecisaEngine(unittest.TestCase):
    def _scan_files(self, file_map, audit=False):
        with tempfile.TemporaryDirectory() as td:
            for rel, content in file_map.items():
                full = os.path.join(td, rel)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as f:
                    f.write(content)
            pa = ProjectAnalyzer(audit=audit)
            return pa.scan_path(td)

    def test_cross_module_interprocedural_flow_and_tuple_unpacking(self):
        res = self._scan_files({
            "helpers.py": (
                "import os\n"
                "def split_pair(raw):\n"
                "    # element 0 is tainted, element 1 is constant safe\n"
                "    return ('SELECT * FROM t WHERE name = ' + raw, 'SELECT 1')\n"
                "def run_cmd(c):\n"
                "    os.system('echo ' + c)\n"
            ),
            "app.py": (
                "import sqlite3\n"
                "from flask import request\n"
                "from helpers import split_pair, run_cmd\n"
                "def safe_endpoint(cursor):\n"
                "    bad_q, good_q = split_pair(request.args['u'])\n"
                "    cursor.execute(good_q)  # element 1 is untainted -> 0 FP!\n"
                "def vuln_endpoint(cursor):\n"
                "    bad_q, good_q = split_pair(request.args['u'])\n"
                "    cursor.execute(bad_q)   # element 0 is tainted -> PY-SQLI!\n"
                "    run_cmd(request.args['c'])  # cross-module sink wrapper -> PY-CMDI!\n"
            ),
        })
        rules_lines = [(f.rule_id, os.path.basename(f.file), f.line) for f in res["findings"]]
        self.assertEqual(len(res["findings"]), 2)
        self.assertIn(("PY-SQLI", "app.py", 9), rules_lines)
        self.assertIn(("PY-CMDI", "helpers.py", 6), rules_lines)

    def test_five_proof_stages_and_suppressions(self):
        res = self._scan_files({
            "views.py": (
                "import os, re, sqlite3, subprocess\n"
                "from flask import request, abort\n"
                "def check_all(cursor):\n"
                "    u = request.args['u']\n"
                "    # Stage 3: parameterized SQL\n"
                "    cursor.execute('SELECT * FROM users WHERE name = ?', (u,))\n"
                "    # Stage 3: subprocess shell=False\n"
                "    subprocess.run(['ls', u])\n"
                "    # Stage 4: int() type constraint\n"
                "    uid = int(request.args['id'])\n"
                "    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
                "    # Stage 5: dominating barrier guard with early abort\n"
                "    if not re.fullmatch(r'[a-z0-9_]+', u):\n"
                "        abort(400)\n"
                "    os.system('id ' + u)\n"
                "    # Stage 1: unreachable after return\n"
                "    return 'ok'\n"
                "    eval(request.args['dead'])\n"
            ),
        })
        self.assertEqual(res["findings"], [])
        stages = {s.failed_stage for s in res["suppressed"]}
        self.assertIn("1:reachability", stages)
        self.assertIn("3:sink_position", stages)
        self.assertIn("4:type_constraint", stages)
        self.assertIn("5:sanitizer_or_guard", stages)

    def test_field_sensitive_dict_and_fixed_host_ssrf(self):
        res = self._scan_files({
            "api.py": (
                "import requests\n"
                "from flask import request\n"
                "def handler():\n"
                "    ctx = {'tainted': request.args['x'], 'safe': '1 + 1'}\n"
                "    eval(ctx['safe'])\n"
                "    requests.get('https://api.example.com/v1/items/' + request.args['item'])\n"
                "    requests.get('http://' + request.args['host'] + '/admin')\n"
            ),
        })
        self.assertEqual(len(res["findings"]), 1)
        self.assertEqual(res["findings"][0].rule_id, "PY-SSRF")
        self.assertEqual(res["findings"][0].line, 7)

    def test_audit_tier_secrets_off_by_default(self):
        code = {
            "cfg.py": 'AWS_KEY = "AKIA" + ""\nREAL_AWS = "AKIAIOSFODNN7PRODKEY"\n',
        }
        res_default = self._scan_files(code, audit=False)
        self.assertEqual(res_default["findings"], [])
        res_audit = self._scan_files(code, audit=True)
        self.assertEqual(len(res_audit["findings"]), 1)
        self.assertEqual(res_audit["findings"][0].rule_id, "PY-SECRET")

    def test_custom_rules_and_sarif_cli(self):
        with tempfile.TemporaryDirectory() as td:
            src_file = os.path.join(td, "custom_app.py")
            with open(src_file, "w", encoding="utf-8") as f:
                f.write(
                    "import mybus, ldap_client\n"
                    "def run():\n"
                    "    msg = mybus.recv_untrusted()\n"
                    "    ldap_client.query(msg)\n"
                )
            rules_file = os.path.join(td, "rules.json")
            with open(rules_file, "w", encoding="utf-8") as f:
                json.dump({
                    "sources": [{"call": "mybus.recv_untrusted", "kind": "remote"}],
                    "rules": [{
                        "id": "CUSTOM-LDAP",
                        "name": "CustomLdapInjection",
                        "title": "Custom LDAP Injection",
                        "cwe": "CWE-90",
                        "severity": "high",
                        "desc": "Untrusted data in LDAP query.",
                        "help": "Escape LDAP characters.",
                        "sinks": [{"call": "ldap_client.query", "arg": 0}],
                    }],
                }, f)
            sarif_out = os.path.join(td, "out.sarif")
            rc = cli_main(["scan", src_file, "--rules", rules_file, "--format", "sarif", "--out", sarif_out])
            self.assertEqual(rc, 1)  # nonzero exit when findings exist
            with open(sarif_out, "r", encoding="utf-8") as f:
                sarif = json.load(f)
            self.assertEqual(sarif["version"], "2.1.0")
            results = sarif["runs"][0]["results"]
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["ruleId"], "CUSTOM-LDAP")
            self.assertTrue(len(results[0]["codeFlows"][0]["threadFlows"][0]["locations"]) >= 2)

    def test_watch_differential_sentinel_and_init_ci(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, ".git", "hooks"))
            app_py = os.path.join(td, "app.py")
            with open(app_py, "w", encoding="utf-8") as f:
                f.write("from flask import request\ndef ok():\n    return str(int(request.args['id']))\n")

            rep_dir = os.path.join(td, "reports")
            sentinel = SecuritySentinel(td, report_dir=rep_dir, interval=0.0)
            r1 = sentinel.scan_if_changed(force=True)
            self.assertEqual(r1["total"], 0)
            self.assertEqual(r1["new"], 0)
            self.assertTrue(os.path.exists(os.path.join(rep_dir, "latest.sarif")))

            # Unchanged -> returns None (no redundant scan)
            self.assertIsNone(sentinel.scan_if_changed(force=False))

            # Introduce a real vulnerability -> differential alert fires ONLY on the newly introduced finding
            with open(app_py, "w", encoding="utf-8") as f:
                f.write("import os\nfrom flask import request\ndef bad():\n    os.system('ping ' + request.args['h'])\n")
            r2 = sentinel.scan_if_changed(force=True)
            self.assertEqual(r2["total"], 1)
            self.assertEqual(r2["new"], 1)
            self.assertEqual(len(sentinel.alerts_sent), 1)

            # One-click CI & pre-commit hook installation
            created = init_ci(td)
            self.assertEqual(len(created), 2)
            self.assertTrue(os.path.exists(os.path.join(td, ".git", "hooks", "pre-commit")))
            self.assertTrue(os.path.exists(os.path.join(td, ".github", "workflows", "precisa-sast.yml")))

    def test_web_server_assets_and_path_containment(self):
        web_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "precisa", "web")
        self.assertTrue(os.path.exists(os.path.join(web_dir, "index.html")))
        self.assertTrue(os.path.exists(os.path.join(web_dir, "logo.svg")))
        with tempfile.TemporaryDirectory() as td:
            sub = os.path.join(td, "ok.py")
            with open(sub, "w", encoding="utf-8") as f:
                f.write("x = 1\n")
            self.assertEqual(_safe_resolve_under(td, "ok.py"), os.path.realpath(sub))
            with self.assertRaises(ValueError):
                _safe_resolve_under(td, "../../etc/passwd")
        self.assertTrue(callable(make_handler(".")))

    def test_java_cross_file_spring_di_and_zero_fp_proof(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "UserService.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import java.sql.*;\n"
                    "public class UserService {\n"
                    "    private Connection conn;\n"
                    "    public void findByName(String user) throws Exception {\n"
                    "        Statement st = conn.createStatement();\n"
                    "        st.executeQuery(\"SELECT * FROM users WHERE name = '\" + user + \"'\");\n"
                    "    }\n"
                    "}\n"
                )
            with open(os.path.join(td, "UserController.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "@RestController\n"
                    "public class UserController {\n"
                    "    private final UserService userService;\n"
                    "    @GetMapping(\"/u\")\n"
                    "    public void bad(@RequestParam String name) throws Exception {\n"
                    "        userService.findByName(name);\n"
                    "    }\n"
                    "    @GetMapping(\"/safe\")\n"
                    "    public void safe(@RequestParam int id) throws Exception {\n"
                    "        userService.findByName(String.valueOf(id));\n"
                    "    }\n"
                    "}\n"
                )
            res = ProjectAnalyzer().scan_path(td)
            self.assertEqual(res["files_scanned"], 2)
            self.assertEqual(res["files_by_language"].get("java"), 2)
            self.assertEqual(len(res["findings"]), 1)
            f0 = res["findings"][0]
            self.assertEqual(f0.rule_id, "JAVA-SQLI")
            self.assertTrue(any("UserController.java" in s.file for s in f0.trace))
            self.assertTrue(any("UserService.java" in s.file for s in f0.trace))
            sarif = to_sarif(res["findings"], base_dir=td)
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "JAVA-SQLI")

    def test_javascript_typescript_taint_and_guards(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "server.ts"), "w", encoding="utf-8") as f:
                f.write(
                    "import axios from 'axios';\n"
                    "app.get('/bad', async (req, res) => {\n"
                    "  const { target } = req.query;\n"
                    "  await axios.get(target);\n"
                    "});\n"
                    "app.get('/good', async (req, res) => {\n"
                    "  const { id } = req.query;\n"
                    "  await axios.get(`https://api.example.com/items/${id}`);\n"
                    "});\n"
                )
            res = ProjectAnalyzer().scan_path(td)
            self.assertEqual(res["files_by_language"].get("javascript"), 1)
            self.assertEqual([x.rule_id for x in res["findings"]], ["JS-SSRF"])

    def test_mixed_language_repo_and_cli_lang_filter(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "a.py"), "w", encoding="utf-8") as f:
                f.write("import os\nfrom flask import request\ndef f():\n    os.system(request.args['c'])\n")
            with open(os.path.join(td, "B.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "@RestController\n"
                    "public class B {\n"
                    "    private static final String KEY = \"AKIAZ9Q4M2K8L7X1P3R5\";\n"
                    "    @GetMapping(\"/x\")\n"
                    "    public void x(@RequestParam String c) throws Exception {\n"
                    "        Runtime.getRuntime().exec(c);\n"
                    "    }\n"
                    "}\n"
                )
            with open(os.path.join(td, "c.js"), "w", encoding="utf-8") as f:
                f.write("app.post('/e', (req, res) => { eval(req.body.x); });\n")

            all_res = ProjectAnalyzer(audit=True).scan_path(td)
            rids = {f.rule_id for f in all_res["findings"]}
            self.assertEqual(rids, {"PY-CMDI", "JAVA-CMDI", "JAVA-SECRET", "JS-CODEI"})

            out_json = os.path.join(td, "java_only.json")
            rc = cli_main(["scan", td, "--lang", "java", "--format", "json", "--out", out_json])
            self.assertEqual(rc, 1)
            with open(out_json, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["files_scanned"], 1)
            self.assertEqual([x["rule_id"] for x in data["findings"]], ["JAVA-CMDI"])

    def test_java_mybatis_xml_and_attack_surface(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "UserMapper.xml"), "w", encoding="utf-8") as f:
                f.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<mapper namespace="com.demo.mapper.UserMapper">\n'
                    '  <select id="listSorted">SELECT * FROM users ORDER BY ${sort}</select>\n'
                    '  <select id="findSafe">SELECT * FROM users WHERE name = #{name}</select>\n'
                    '</mapper>\n'
                )
            with open(os.path.join(td, "UserMapper.java"), "w", encoding="utf-8") as f:
                f.write(
                    "package com.demo.mapper;\n"
                    "public interface UserMapper {\n"
                    "    Object listSorted(String sort);\n"
                    "    Object findSafe(String name);\n"
                    "}\n"
                )
            with open(os.path.join(td, "AdminController.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "import org.springframework.security.access.prepost.PreAuthorize;\n"
                    "@RestController\n"
                    "@RequestMapping(\"/api/v1\")\n"
                    "public class AdminController {\n"
                    "    private final UserMapper userMapper;\n"
                    "    @GetMapping(\"/users\")\n"
                    "    public Object list(@RequestParam String sort) {\n"
                    "        return userMapper.listSorted(sort);\n"
                    "    }\n"
                    "    @PreAuthorize(\"hasRole('ADMIN')\")\n"
                    "    @GetMapping(\"/safe\")\n"
                    "    public Object safe(@RequestParam String name) {\n"
                    "        return userMapper.findSafe(name);\n"
                    "    }\n"
                    "}\n"
                )
            res = ProjectAnalyzer().scan_path(td)
            self.assertEqual([x.rule_id for x in res["findings"]], ["JAVA-SQLI"])
            self.assertTrue(any("UserMapper.xml" in s.file for s in res["findings"][0].trace))
            # Verify static HTTP attack surface & auth hierarchy
            surface = {ep["path"]: ep for ep in res["attack_surface"]}
            self.assertIn("/api/v1/users", surface)
            self.assertIn("/api/v1/safe", surface)
            self.assertEqual(surface["/api/v1/users"]["auth_level"], "unannotated_review")
            self.assertEqual(surface["/api/v1/safe"]["auth_level"], "annotated_protected")

    def test_ai_reviewer_adversarial_and_rule_learning(self):
        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "OrderCtrl.java")
            with open(fp, "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "import java.sql.*;\n"
                    "@RestController\n"
                    "public class OrderCtrl {\n"
                    "    private Connection conn;\n"
                    "    @DeleteMapping(\"/orders/{id}\")\n"
                    "    public void del(@PathVariable String id) throws Exception {\n"
                    "        conn.createStatement().executeUpdate(\"DELETE FROM orders WHERE id = '\" + id + \"'\");\n"
                    "    }\n"
                    "}\n"
                )
            res = ProjectAnalyzer().scan_path(fp)
            self.assertEqual(len(res["findings"]), 1)

            calls = []
            def mock_transport(payload):
                calls.append(payload)
                sys_p = payload["messages"][0]["content"]
                if "adversarial application security reviewer" in sys_p:
                    return {
                        "verdict": "confirmed",
                        "adjusted_severity": "critical",
                        "reason": "Direct SQLi in unauthenticated DELETE endpoint.",
                        "poc_sketch": "DELETE /orders/1' OR '1'='1",
                        "learned_sanitizer": {"name": "CorpSqlGuard.clean", "rules": ["JAVA-SQLI"]},
                    }
                return {
                    "issues": [{
                        "path": "/orders/{id}",
                        "http_method": "DELETE",
                        "handler": "del",
                        "cwe": "CWE-306",
                        "severity": "high",
                        "risk_summary": "DELETE endpoint lacks @PreAuthorize and ownership check.",
                        "recommendation": "Add @PreAuthorize and verify order owner.",
                    }]
                }

            learned_path = os.path.join(td, "learned_rules.json")
            reviewer = AIReviewer(model="mock-llm", transport=mock_transport)
            rep = reviewer.run_full_review(res, learn_rules_path=learned_path)
            self.assertTrue(rep["enabled"])
            self.assertEqual(rep["finding_reviews"][0]["verdict"], "confirmed")
            self.assertEqual(rep["auth_issues"][0]["cwe"], "CWE-306")
            self.assertTrue(os.path.exists(learned_path))
            with open(learned_path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(saved["sanitizers"][0]["name"], "CorpSqlGuard.clean")

    def test_deep_audit_multiturn_react_dual_agent_and_jar_toolbox(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "OrderController.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "@RestController\n"
                    "@RequestMapping(\"/api\")\n"
                    "public class OrderController {\n"
                    "    @GetMapping(\"/orders/{id}\")\n"
                    "    public String getOrder(@PathVariable String id) {\n"
                    "        return \"order:\" + id;\n"
                    "    }\n"
                    "}\n"
                )
            # Create a synthetic dependency JAR to test lazy zip indexing
            jar_path = os.path.join(td, "corp-auth.jar")
            with zipfile.ZipFile(jar_path, "w") as zf:
                zf.writestr("com/corp/AuthHelper.class", b"\xca\xfe\xba\xbe")

            res = ProjectAnalyzer().scan_path(td)
            tb = DeepToolbox(td, res, m2_dir=os.path.join(td, "no_m2"))
            # Verify path containment guardrail
            err = tb.execute("read_file", {"path": "../../etc/passwd"})
            self.assertIn("error", err)
            # Verify JAR index finds com.corp.AuthHelper
            jar_res = tb.decompile_jar_class("AuthHelper")
            self.assertEqual(jar_res.get("class"), "com.corp.AuthHelper")
            self.assertEqual(jar_res.get("jar"), "corp-auth.jar")

            # Simulate multi-turn Explorer -> Independent Adversarial Reviewer
            turn = {"exp": 0, "rev": 0}
            def mock_transport(payload):
                sys_p = payload["messages"][0]["content"]
                if "Precisa Deep Explorer" in sys_p:
                    turn["exp"] += 1
                    if turn["exp"] == 1:
                        return {
                            "content": "",
                            "tool_calls": [{
                                "id": "tc_1",
                                "type": "function",
                                "function": {"name": "get_attack_surface", "arguments": "{}"},
                            }],
                        }
                    if turn["exp"] == 2:
                        return {
                            "content": "",
                            "tool_calls": [{
                                "id": "tc_2",
                                "type": "function",
                                "function": {
                                    "name": "read_file",
                                    "arguments": json.dumps({"path": "OrderController.java", "start_line": 1, "end_line": 20}),
                                },
                            }],
                        }
                    return {
                        "content": json.dumps({
                            "candidates": [{
                                "id": "E1",
                                "title": "IDOR on GET /api/orders/{id}",
                                "cwe": "CWE-639",
                                "severity": "high",
                                "file": "OrderController.java",
                                "line": 5,
                                "endpoint": "GET /api/orders/{id}",
                                "summary": "Missing ownership check and @PreAuthorize on order lookup.",
                                "evidence_chain": ["OrderController.java:5 no auth or owner check"],
                            }]
                        })
                    }
                # Independent Reviewer turns
                turn["rev"] += 1
                if turn["rev"] == 1:
                    return {
                        "content": "",
                        "tool_calls": [{
                            "id": "tc_r1",
                            "type": "function",
                            "function": {
                                "name": "search_code",
                                "arguments": json.dumps({"query": "PreAuthorize|SecurityFilterChain"}),
                            },
                        }],
                    }
                return {
                    "content": json.dumps({
                        "verdict": "confirmed",
                        "adjusted_severity": "high",
                        "reason": "Verified no SecurityConfig or @PreAuthorize protects /api/orders/{id}.",
                        "poc_sketch": "curl http://target/api/orders/1002",
                        "learned_sanitizer": None,
                    })
                }

            auditor = DeepAuditor(model="mock-deep", transport=mock_transport)
            deep = auditor.run_deep_audit(td, res)
            self.assertTrue(deep["enabled"])
            self.assertEqual(deep["explorer_steps"], 3)
            self.assertEqual(deep["reviewer_steps"], 2)
            self.assertEqual(len(deep["confirmed"]), 1)
            self.assertEqual(deep["confirmed"][0]["cwe"], "CWE-639")
            node_kinds = {n["kind"] for n in deep["exploration_graph"]["nodes"]}
            self.assertEqual(node_kinds, {"goal", "tool_call", "candidate", "verdict"})

    def test_full_chain_evidence_baseline_and_enterprise_integrations(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, ".git", "hooks"))
            svc_path = os.path.join(td, "PayService.java")
            ctrl_path = os.path.join(td, "PayController.java")
            with open(svc_path, "w", encoding="utf-8") as f:
                f.write(
                    "import java.sql.*;\n"
                    "public class PayService {\n"
                    "    private Connection conn;\n"
                    "    public void queryOrder(String orderNo) throws Exception {\n"
                    "        Statement st = conn.createStatement();\n"
                    "        st.executeQuery(\"SELECT * FROM pay WHERE no = '\" + orderNo + \"'\");\n"
                    "    }\n"
                    "}\n"
                )
            with open(ctrl_path, "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "@RestController\n"
                    "@RequestMapping(\"/api/pay\")\n"
                    "public class PayController {\n"
                    "    private final PayService payService;\n"
                    "    @GetMapping(\"/detail\")\n"
                    "    public void detail(@RequestParam String no) throws Exception {\n"
                    "        payService.queryOrder(no);\n"
                    "    }\n"
                    "}\n"
                )

            res = ProjectAnalyzer().scan_path(td)
            self.assertEqual(len(res["findings"]), 1)
            f0 = res["findings"][0]
            # 1) Full-chain evidence: fingerprint + entrypoint + multi-frame call_stack + code context
            self.assertTrue(len(f0.fingerprint) == 20)
            self.assertIsNotNone(f0.entrypoint)
            self.assertEqual(f0.entrypoint["path"], "/api/pay/detail")
            self.assertGreaterEqual(len(f0.call_stack), 2)
            self.assertEqual(f0.call_stack[0]["role"], "source")
            self.assertEqual(f0.call_stack[-1]["role"], "sink")
            self.assertIn(">>", f0.call_stack[-1]["context"]["snippet"])

            # 2) GitLab SAST v15 + Jenkins JUnit XML + init-ci --gitlab --jenkins
            gl_report = to_gitlab_sast(res["findings"], base_dir=td)
            self.assertEqual(gl_report["version"], "15.0.7")
            self.assertEqual(len(gl_report["vulnerabilities"]), 1)
            junit_xml = to_junit_xml(res["findings"], files_scanned=2, base_dir=td)
            self.assertIn('failures="1"', junit_xml)
            self.assertIn("Full Call Stack:", junit_xml)
            created_ci = init_ci(td, install_hook=False, install_github_actions=False,
                                 install_gitlab=True, install_jenkins=True)
            self.assertEqual(len(created_ci), 2)
            self.assertTrue(os.path.exists(os.path.join(td, ".gitlab-ci.yml")))
            self.assertTrue(os.path.exists(os.path.join(td, "Jenkinsfile")))

            # 3) Incremental baseline diff: save baseline -> re-scan passes with 0 new!
            bpath = os.path.join(td, ".precisa-baseline.json")
            save_baseline(bpath, res["findings"], base_dir=td)
            diff0 = diff_against_baseline(res["findings"], load_baseline(bpath))
            self.assertEqual(len(diff0["new_findings"]), 0)
            self.assertEqual(len(diff0["existing_findings"]), 1)
            rc_inc = cli_main(["scan", td, "--baseline", bpath, "--format", "gitlab",
                               "--out", os.path.join(td, "gl.json")])
            self.assertEqual(rc_inc, 0)

            # 4) Offline GitLab MR dedup, Jira Cloud v3 ADF dedup, n8n HMAC webhook
            class _Resp(object):
                def __init__(self, payload):
                    self._raw = json.dumps(payload).encode("utf-8")
                    self.status = 200
                def read(self): return self._raw
                def __enter__(self): return self
                def __exit__(self, *a): pass

            gl_notes = []
            def gl_opener(req, timeout=15):
                if req.get_method() == "GET":
                    return _Resp(gl_notes)
                body = json.loads(req.data.decode("utf-8"))
                gl_notes.append({"id": 99, "body": body["body"]})
                return _Resp({"id": 99})

            gl = GitLabClient("http://gitlab.local", "tok", opener=gl_opener)
            r_gl1 = gl.post_mr_report("42", "7", res["findings"], base_dir=td)
            r_gl2 = gl.post_mr_report("42", "7", res["findings"], base_dir=td)
            self.assertTrue(r_gl1["posted"])
            self.assertFalse(r_gl2["posted"])

            jira_issues = {}
            def jira_opener(req, timeout=15):
                url = req.full_url
                body = json.loads(req.data.decode("utf-8"))
                if "/search/jql" in url:
                    for fp_k, ikey in jira_issues.items():
                        if fp_k in body["jql"]:
                            return _Resp({"issues": [{"key": ikey}]})
                    return _Resp({"issues": []})
                if url.endswith("/issue"):
                    ikey = "SEC-%d" % (len(jira_issues) + 1)
                    for lbl in body["fields"]["labels"]:
                        if lbl.startswith("precisa-fp-"):
                            jira_issues[lbl] = ikey
                    self.assertEqual(body["fields"]["description"]["type"], "doc")
                    return _Resp({"key": ikey})
                return _Resp({"ok": True})

            jc = JiraCloudClient("https://fin.atlassian.net", "sec@fin.com", "api-tok", "SEC", opener=jira_opener)
            j1 = jc.sync_findings(res["findings"], base_dir=td)
            j2 = jc.sync_findings(res["findings"], base_dir=td)
            self.assertEqual(len(j1["created"]), 1)
            self.assertEqual(len(j2["skipped_duplicates"]), 1)

            n8n_seen = []
            def n8n_opener(req, timeout=15):
                n8n_seen.append((req.get_header("X-precisa-signature"), json.loads(req.data.decode("utf-8"))))
                return _Resp({"ok": True})
            ev = build_n8n_event("scan.completed", res, scan_mode="full")
            send_n8n_webhook("http://localhost:5678/webhook/precisa", ev, secret="s3cr3t", opener=n8n_opener)
            self.assertTrue(n8n_seen[0][0].startswith("sha256="))
            self.assertEqual(n8n_seen[0][1]["summary"]["total_findings"], 1)

            # 5) AIReviewer local fingerprint cache hits on second run (0 extra LLM calls!)
            cache_file = os.path.join(td, "ai_cache.json")
            call_count = {"n": 0}
            def cache_transport(_payload):
                call_count["n"] += 1
                return {"verdict": "confirmed", "adjusted_severity": "high", "reason": "Confirmed SQLi", "poc_sketch": "GET /api/pay/detail?no=1'"}
            rv1 = AIReviewer(model="m1", cache_path=cache_file, transport=cache_transport)
            rv1.review_findings(res["findings"])
            rv2 = AIReviewer(model="m1", cache_path=cache_file, transport=cache_transport)
            rv2.review_findings(res["findings"])
            self.assertEqual(call_count["n"], 1)
            self.assertEqual(rv2.cache_hits, 1)

    def test_n8n_cli_git_url_and_exit_zero(self):
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "gitlab_sim_repo")
            os.makedirs(repo)
            with open(os.path.join(repo, "TransferController.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "import java.sql.*;\n"
                    "@RestController\n"
                    "public class TransferController {\n"
                    "    private Connection conn;\n"
                    "    @PostMapping(\"/transfer\")\n"
                    "    public void run(@RequestParam String acct) throws Exception {\n"
                    "        conn.createStatement().executeQuery(\"SELECT * FROM acct WHERE id = '\" + acct + \"'\");\n"
                    "    }\n"
                    "}\n"
                )
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "ci@fin.local"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

            out_json = os.path.join(td, "n8n_out.json")
            cache_dir = os.path.join(td, "git_cache")
            rc = cli_main([
                "scan",
                "--git-url", "file://" + repo,
                "--git-cache-dir", cache_dir,
                "--format", "n8n",
                "--exit-zero",
                "--out", out_json,
            ])
            self.assertEqual(rc, 0)
            with open(out_json, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["schema"], "precisa-n8n-cli/v1")
            self.assertEqual(data["summary"]["actionable_count"], 1)
            item = data["items"][0]
            self.assertEqual(item["rule_id"], "JAVA-SQLI")
            self.assertIn("[Precisa SAST][CWE-89]", item["jira_summary"])
            self.assertIn("Full-Chain Call Stack", item["jira_description"])
            self.assertTrue(any(lbl.startswith("precisa-fp-") for lbl in item["jira_labels"]))
            self.assertTrue(len(data["repo"]["commit"]) == 40)

    def test_java_compiler_precision_const_switch_list_and_loop_break(self):
        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "CompilerPrecision.java")
            with open(fp, "w", encoding="utf-8") as f:
                f.write(
                    "import javax.servlet.http.*;\n"
                    "import java.io.*;\n"
                    "import java.util.*;\n"
                    "public class CompilerPrecision extends HttpServlet {\n"
                    "    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n"
                    "        String param = \"default\";\n"
                    "        Cookie[] cookies = req.getCookies();\n"
                    "        if (cookies != null) {\n"
                    "            for (Cookie c : cookies) {\n"
                    "                if (c.getName().equals(\"token\")) {\n"
                    "                    param = c.getValue();\n"
                    "                    break;\n"
                    "                }\n"
                    "            }\n"
                    "        }\n"
                    "        // 1) Constant arithmetic condition -> safe constant branch (294 - 106 = 188 > 150)\n"
                    "        int num = 106;\n"
                    "        String safeVal = (7 * 42) - num > 150 ? \"safe.txt\" : param;\n"
                    "        new FileInputStream(new File(\"/tmp/\", safeVal));\n"
                    "        // 2) Constant switch(guess.charAt(1)) -> safe case 'B'\n"
                    "        String bar;\n"
                    "        String guess = \"ABC\";\n"
                    "        switch (guess.charAt(1)) {\n"
                    "            case 'A': bar = param; break;\n"
                    "            case 'B': bar = \"bob\"; break;\n"
                    "            default: bar = param; break;\n"
                    "        }\n"
                    "        new FileInputStream(new File(\"/tmp/\", bar));\n"
                    "        // 3) Index-sensitive ArrayList: get(0) safe vs get(1) tainted\n"
                    "        List<String> items = new ArrayList<>();\n"
                    "        items.add(\"fixed\");\n"
                    "        items.add(param);\n"
                    "        new FileInputStream(new File(\"/tmp/\", items.get(0)));\n"
                    "        new FileInputStream(new File(\"/tmp/\", items.get(1)));\n"
                    "        // 4) ProcessBuilder.command(argList) with shell\n"
                    "        List<String> cmds = new ArrayList<>();\n"
                    "        cmds.add(\"sh\");\n"
                    "        cmds.add(\"-c\");\n"
                    "        cmds.add(\"id \" + param);\n"
                    "        new ProcessBuilder().command(cmds);\n"
                    "    }\n"
                    "}\n"
                )
            res = ProjectAnalyzer(languages=["java"]).scan_path(fp)
            hits = [(x.rule_id, x.line) for x in res["findings"]]
            self.assertEqual(hits, [("JAVA-PATH", 34), ("JAVA-CMDI", 40)])

    def test_fullstack_frontend_gateway_backend_lineage_and_mermaid(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "frontend"))
            os.makedirs(os.path.join(td, "gateway"))
            os.makedirs(os.path.join(td, "backend"))
            with open(os.path.join(td, "frontend", "App.vue"), "w", encoding="utf-8") as f:
                f.write(
                    "<script>\n"
                    "export function loadOrder(no) {\n"
                    "  return axios.get('/gw/pay/detail', { params: { no } });\n"
                    "}\n"
                    "</script>\n"
                )
            with open(os.path.join(td, "gateway", "application.yml"), "w", encoding="utf-8") as f:
                f.write(
                    "spring:\n"
                    "  cloud:\n"
                    "    gateway:\n"
                    "      routes:\n"
                    "        - id: pay-service\n"
                    "          uri: lb://pay-service\n"
                    "          predicates:\n"
                    "            - Path=/gw/**\n"
                    "          filters:\n"
                    "            - StripPrefix=1\n"
                )
            with open(os.path.join(td, "backend", "PayService.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import java.sql.*;\n"
                    "public class PayService {\n"
                    "    private Connection conn;\n"
                    "    public void queryOrder(String orderNo) throws Exception {\n"
                    "        conn.createStatement().executeQuery(\"SELECT * FROM pay WHERE no = '\" + orderNo + \"'\");\n"
                    "    }\n"
                    "}\n"
                )
            with open(os.path.join(td, "backend", "PayController.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "@RestController\n"
                    "@RequestMapping(\"/pay\")\n"
                    "public class PayController {\n"
                    "    private final PayService payService;\n"
                    "    @GetMapping(\"/detail\")\n"
                    "    public void detail(@RequestParam String no) throws Exception {\n"
                    "        payService.queryOrder(no);\n"
                    "    }\n"
                    "}\n"
                )
            res = ProjectAnalyzer().scan_path(td)
            self.assertEqual(len(res["findings"]), 1)
            f0 = res["findings"][0]
            layers = [n["layer"] for n in f0.full_stack_chain["nodes"]]
            self.assertEqual(layers[0], "frontend")
            self.assertEqual(layers[1], "gateway")
            self.assertEqual(layers[2], "entrypoint")
            self.assertEqual(layers[-1], "sink")
            self.assertIn("flowchart LR", f0.mermaid_graph)
            vc = f0.verification_contract
            self.assertEqual(vc["external_url"], "/gw/pay/detail")
            self.assertEqual(vc["gateway_route"], "pay-service")
            self.assertIn("<UNTRUSTED_INPUT>", vc["safe_request_skeleton"])

    def test_java_inner_class_wrapper_base64_and_array_cmd_recall(self):
        with tempfile.TemporaryDirectory() as td:
            # Two files both defining inner class `Test` must resolve locally without collision
            with open(os.path.join(td, "AAASafeTest.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import javax.servlet.http.*;\n"
                    "import java.sql.*;\n"
                    "public class AAASafeTest extends HttpServlet {\n"
                    "    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n"
                    "        String param = req.getParameter(\"q\");\n"
                    "        String bar = new Test().doSomething(req, param);\n"
                    "        DatabaseHelper.JDBCtemplate.queryForObject(\"SELECT * FROM u WHERE n='\" + bar + \"'\", String.class);\n"
                    "    }\n"
                    "    public class Test { public String doSomething(HttpServletRequest r, String p) { return \"fixed\"; } }\n"
                    "}\n"
                )
            with open(os.path.join(td, "ReqWrap.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import javax.servlet.http.*;\n"
                    "public class ReqWrap {\n"
                    "    private HttpServletRequest request;\n"
                    "    public ReqWrap(HttpServletRequest r) { this.request = r; }\n"
                    "    public String getTheParam(String k) { return request.getParameter(k); }\n"
                    "    public String getSafeVal(String k) { return \"bar\"; }\n"
                    "}\n"
                )
            with open(os.path.join(td, "ZZZVulnTest.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import javax.servlet.http.*;\n"
                    "import java.util.*;\n"
                    "public class ZZZVulnTest extends HttpServlet {\n"
                    "    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n"
                    "        ReqWrap wrap = new ReqWrap(req);\n"
                    "        String param = wrap.getTheParam(\"x\");\n"
                    "        String safe = wrap.getSafeVal(\"x\");\n"
                    "        String bar = new Test().doSomething(req, new String(Base64.getDecoder().decode(param)));\n"
                    "        String[] cmds = {\"sh\", \"-c\", \"echo \" + bar};\n"
                    "        new ProcessBuilder(cmds);\n"
                    "        new ProcessBuilder(new String[]{\"sh\", \"-c\", safe});\n"
                    "        DatabaseHelper.JDBCtemplate.queryForObject(\"SELECT * FROM u WHERE n='\" + bar + \"'\", String.class);\n"
                    "    }\n"
                    "    public class Test { public String doSomething(HttpServletRequest r, String p) { return p; } }\n"
                    "}\n"
                )
            res = ProjectAnalyzer(languages=["java"]).scan_path(td)
            hits = sorted((os.path.basename(x.file), x.rule_id) for x in res["findings"])
            self.assertEqual(hits, [("ZZZVulnTest.java", "JAVA-CMDI"), ("ZZZVulnTest.java", "JAVA-SQLI")])

    def test_java_auth_idor_mass_assign_biz_logic_and_attack_chains(self):
        from precisa.integrations import to_n8n_cli_json

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SecurityConfig.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.context.annotation.*;\n"
                    "@Configuration\n"
                    "public class SecurityConfig {\n"
                    "    public void configure(HttpSecurity http) throws Exception {\n"
                    "        http.csrf().disable().authorizeRequests().anyRequest().permitAll();\n"
                    "        CorsConfiguration cfg = new CorsConfiguration();\n"
                    "        cfg.allowedOrigins(\"*\");\n"
                    "        cfg.allowCredentials(true);\n"
                    "    }\n"
                    "    public Object parseJwt(String tok) {\n"
                    "        return Jwts.parser().setSigningKey(\"weak123\").parse(tok);\n"
                    "    }\n"
                    "}\n"
                )
            with open(os.path.join(td, "FinEntities.java"), "w", encoding="utf-8") as f:
                f.write(
                    "@Entity\n"
                    "public class UserAccount {\n"
                    "    private String name;\n"
                    "    private String role;\n"
                    "    private double balance;\n"
                    "}\n"
                    "public class AccountPatchDto {\n"
                    "    private String name;\n"
                    "    private String role;\n"
                    "}\n"
                )
            with open(os.path.join(td, "FinController.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "import org.springframework.beans.BeanUtils;\n"
                    "@RestController\n"
                    "@RequestMapping(\"/fin\")\n"
                    "public class FinController {\n"
                    "    private AccountRepo accountRepo;\n"
                    "    private RestTemplate restTemplate;\n"
                    "    @GetMapping(\"/orders/{orderId}\")\n"
                    "    public Object orderDetail(@PathVariable String orderId) {\n"
                    "        return accountRepo.findById(orderId);\n"
                    "    }\n"
                    "    @PostMapping(\"/profile\")\n"
                    "    public Object patchProfile(@RequestBody AccountPatchDto dto) {\n"
                    "        UserAccount acct = new UserAccount();\n"
                    "        BeanUtils.copyProperties(dto, acct);\n"
                    "        return accountRepo.save(acct);\n"
                    "    }\n"
                    "    @PostMapping(\"/withdraw\")\n"
                    "    public String withdraw(@RequestParam double amount, @RequestParam String targetUrl) {\n"
                    "        accountRepo.setBalance(amount);\n"
                    "        return restTemplate.getForObject(targetUrl, String.class);\n"
                    "    }\n"
                    "}\n"
                )
            res = ProjectAnalyzer(languages=["java"]).scan_path(td)
            rules_found = {x.rule_id for x in res["findings"]}
            self.assertIn("JAVA-AUTH", rules_found)
            self.assertIn("JAVA-IDOR", rules_found)
            self.assertIn("JAVA-MASS-ASSIGN", rules_found)
            self.assertIn("JAVA-BIZ-LOGIC", rules_found)
            self.assertIn("JAVA-SSRF", rules_found)

            chains = res.get("attack_chains", [])
            cats = {c["category"] for c in chains}
            self.assertIn("CHAIN-PRIVESC", cats)
            self.assertIn("CHAIN-FIN-ABUSE", cats)
            for c in chains:
                self.assertIn("flowchart TD", c["mermaid_chain"])
                self.assertTrue(len(c["safe_verification_plan"]) >= 1)

            n8n_out = to_n8n_cli_json(res, base_dir=td)
            self.assertTrue(len(n8n_out["attack_chains"]) >= 2)

    def test_private_sql_sink_global_whitelist_sso_bypass_causal_chain_and_triage(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "WebAuthConfig.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.context.annotation.*;\n"
                    "@Configuration\n"
                    "public class WebAuthConfig implements WebMvcConfigurer {\n"
                    "    public void addInterceptors(InterceptorRegistry registry) {\n"
                    "        registry.addInterceptor(new CorpAuthInterceptor()).excludePathPatterns(\"/sso/**\", \"/public/**\");\n"
                    "    }\n"
                    "}\n"
                    "public class CorpAuthInterceptor implements HandlerInterceptor {\n"
                    "    public boolean preHandle(HttpServletRequest req, HttpServletResponse resp, Object h) {\n"
                    "        String uri = req.getRequestURI();\n"
                    "        if (uri.contains(\"/login\") || uri.endsWith(\".css\")) {\n"
                    "            return true;\n"
                    "        }\n"
                    "        return false;\n"
                    "    }\n"
                    "}\n"
                )
            with open(os.path.join(td, "AppControllers.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "import java.util.*;\n"
                    "@RestController\n"
                    "public class AppControllers {\n"
                    "    private CorpDbUtil corpDb;\n"
                    "    @GetMapping(\"/sso/autoLogin\")\n"
                    "    public String sso(@RequestParam String username) {\n"
                    "        StpUtil.login(username);\n"
                    "        return \"ok\";\n"
                    "    }\n"
                    "    @PostMapping(\"/public/export\")\n"
                    "    public String openExport() { return \"ok\"; }\n"
                    "    @GetMapping(\"/admin/query\")\n"
                    "    public Object adminQuery(@RequestParam String name) {\n"
                    "        // Safe parameterized private wrapper (must NOT fire)\n"
                    "        corpDb.execSqlQueryToMap(\"SELECT * FROM users WHERE name = ?\", Collections.singletonMap(\"n\", name));\n"
                    "        // Unsafe concatenated private wrapper (must fire JAVA-SQLI as post_auth)\n"
                    "        return corpDb.execSqlQueryToMap(\"SELECT * FROM users WHERE name = '\" + name + \"'\", null);\n"
                    "    }\n"
                    "}\n"
                )
            res = ProjectAnalyzer(languages=["java"]).scan_path(td)
            rules = {x.rule_id for x in res["findings"]}
            self.assertIn("JAVA-SSO-BYPASS", rules)
            self.assertIn("JAVA-SQLI", rules)
            self.assertIn("JAVA-AUTH", rules)
            # Only the unsafe concatenated execSqlQueryToMap fires (parameterized one is 0-FP!)
            sqli_hits = [x for x in res["findings"] if x.rule_id == "JAVA-SQLI"]
            self.assertEqual(len(sqli_hits), 1)
            self.assertEqual(sqli_hits[0].entrypoint["exposure"], "post_auth")
            sso_hits = [x for x in res["findings"] if x.rule_id == "JAVA-SSO-BYPASS"]
            self.assertEqual(sso_hits[0].entrypoint["exposure"], "pre_auth")

            # Causal chain links Pre-Auth SSO bypass (writes: session_auth) -> Post-Auth SQLi (reads: session_auth)
            sso_chains = [c for c in res["attack_chains"] if c["category"] == "CHAIN-SSO-TO-POSTAUTH"]
            self.assertTrue(len(sso_chains) >= 1)
            self.assertEqual(sso_chains[0]["causal_edge"]["resource"], "session_auth")

            # 3-tier triage queue flags whitelisted pre-auth mutating route without blocking CI
            nr_cats = {x["category"] for x in res["needs_review"]}
            self.assertIn("PRE_AUTH_WHITELIST_ENDPOINT", nr_cats)

    def test_java_fqn_files_scanner_xstream_qlexpress_jdbc_and_anti_hallucination(self):
        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "RealWorldJavaSinks.java")
            with open(fp, "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "import javax.servlet.http.*;\n"
                    "import java.sql.DriverManager;\n"
                    "import java.util.Scanner;\n"
                    "@RestController\n"
                    "public class RealWorldJavaSinks {\n"
                    "    private static String readBody(HttpServletRequest req) throws Exception {\n"
                    "        Scanner s = new Scanner(req.getInputStream()).useDelimiter(\"\\\\A\");\n"
                    "        return s.hasNext() ? s.next() : \"\";\n"
                    "    }\n"
                    "    @PostMapping(\"/nio\")\n"
                    "    public void nio(HttpServletRequest req) throws Exception {\n"
                    "        String fn = req.getParameter(\"f\");\n"
                    "        java.nio.file.Path p = java.nio.file.Paths.get(\"/tmp/\" + fn);\n"
                    "        java.nio.file.Files.newInputStream(p);\n"
                    "    }\n"
                    "    @PostMapping(\"/xstream\")\n"
                    "    public void xs(HttpServletRequest req) throws Exception {\n"
                    "        XStream x = new XStream();\n"
                    "        x.addPermission(AnyTypePermission.ANY);\n"
                    "        x.fromXML(readBody(req));\n"
                    "    }\n"
                    "    @PostMapping(\"/ql/vuln\")\n"
                    "    public void qlVuln(HttpServletRequest req) throws Exception {\n"
                    "        ExpressRunner runner = new ExpressRunner();\n"
                    "        runner.execute(readBody(req), null, null, true, false);\n"
                    "    }\n"
                    "    @PostMapping(\"/ql/sec\")\n"
                    "    public void qlSec(HttpServletRequest req) throws Exception {\n"
                    "        ExpressRunner runner = new ExpressRunner();\n"
                    "        QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true);\n"
                    "        runner.execute(readBody(req), null, null, true, false);\n"
                    "    }\n"
                    "    @PostMapping(\"/jdbc\")\n"
                    "    public void jdbc(@RequestParam String url) throws Exception {\n"
                    "        DriverManager.getConnection(url);\n"
                    "    }\n"
                    "}\n"
                )
            res = ProjectAnalyzer(languages=["java"]).scan_path(fp)
            hits = sorted((x.rule_id, x.sink_name) for x in res["findings"])
            self.assertEqual(hits, [
                ("JAVA-CODEI", "ExpressRunner.execute (QLExpress)"),
                ("JAVA-DESER", "DriverManager.getConnection"),
                ("JAVA-DESER", "XStream.fromXML"),
                ("JAVA-PATH", "Files.newInputStream"),
            ])

            # Anti-hallucination guard downgrades LLM confirmation citing nonexistent file/line
            def fake_hallucinating_llm(payload):
                sys_p = payload["messages"][0]["content"]
                if "Deep Explorer" in sys_p:
                    body = {"candidates": [{
                        "id": "E1", "title": "Hallucinated Bug", "cwe": "CWE-639",
                        "severity": "high", "file": "NonExistentCtrl.java", "line": 999,
                    }]}
                else:
                    body = {"verdict": "confirmed", "adjusted_severity": "critical", "reason": "hallucinated"}
                return {"content": json.dumps(body)}

            da = DeepAuditor(model="mock", max_explorer_steps=1, max_reviewer_steps=1, transport=fake_hallucinating_llm)
            rep = da.run_deep_audit(td, {"findings": [], "suppressed": [], "attack_surface": []})
            self.assertEqual(len(rep["confirmed"]), 0)
            self.assertEqual(len(rep["inconclusive"]), 1)
            self.assertIn("does not exist", rep["inconclusive"][0]["hallucination_guard"])

    def test_android_apk_and_source_mobile_audit(self):
        import struct

        with tempfile.TemporaryDirectory() as td:
            # 1) Synthesize a realistic vulnerable APK (Manifest + network_security + v1-only sig + DEX + ELF64)
            apk_path = os.path.join(td, "finpay-debug.apk")
            manifest_xml = (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.fin.pay">\n'
                '  <uses-permission android:name="android.permission.INTERNET"/>\n'
                '  <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">\n'
                '    <activity android:name=".MainActivity" android:exported="true">\n'
                '      <intent-filter>\n'
                '        <action android:name="android.intent.action.MAIN"/>\n'
                '        <category android:name="android.intent.category.LAUNCHER"/>\n'
                '      </intent-filter>\n'
                '    </activity>\n'
                '    <activity android:name=".TransferDeepLinkActivity" android:exported="true"/>\n'
                '    <provider android:name=".VaultProvider" android:exported="true" android:grantUriPermissions="true"/>\n'
                '  </application>\n'
                '</manifest>\n'
            ).encode("utf-8")
            nsc_xml = (
                '<network-security-config><base-config cleartextTrafficPermitted="true">'
                '<trust-anchors><certificates src="user"/></trust-anchors>'
                '</base-config></network-security-config>'
            ).encode("utf-8")
            # Minimal valid DEX header with 2 strings in string pool
            s0 = b"\x24setAllowUniversalAccessFromFileURLs\x00"
            s1 = b"\x14AES/ECB/PKCS5Padding\x00"
            str_ids_off = 112
            s0_off = str_ids_off + 8
            s1_off = s0_off + len(s0)
            dex = bytearray(b"dex\n035\x00" + b"\x00" * (str_ids_off - 8))
            struct.pack_into("<II", dex, 56, 2, str_ids_off)
            dex += struct.pack("<II", s0_off, s1_off) + s0 + s1
            # Minimal ELF64 non-PIE (e_type=2) with executable PT_GNU_STACK (PF_X=1)
            elf = bytearray(64 + 56)
            elf[0:4] = b"\x7fELF"
            elf[4] = 2  # 64-bit
            elf[5] = 1  # LE
            struct.pack_into("<H", elf, 16, 2)   # ET_EXEC (non-PIE)
            struct.pack_into("<Q", elf, 32, 64)  # e_phoff
            struct.pack_into("<HH", elf, 54, 56, 1)  # phentsize=56, phnum=1
            struct.pack_into("<II", elf, 64, 0x6474E551, 0x7)  # PT_GNU_STACK with PF_X=1

            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("AndroidManifest.xml", manifest_xml)
                zf.writestr("res/xml/network_security_config.xml", nsc_xml)
                zf.writestr("META-INF/CERT.RSA", b"dummy-v1-cert")
                zf.writestr("classes.dex", bytes(dex))
                zf.writestr("lib/arm64-v8a/libcrypto_native.so", bytes(elf))

            res = ProjectAnalyzer().scan_path(apk_path)
            rules = {f.rule_id for f in res["findings"]}
            self.assertIn("MOB-AND-DEBUG", rules)
            self.assertIn("MOB-AND-BACKUP", rules)
            self.assertIn("MOB-AND-CLEARTEXT", rules)
            self.assertIn("MOB-AND-EXPORTED", rules)
            self.assertIn("MOB-AND-WEBVIEW", rules)
            self.assertIn("MOB-AND-BINARY", rules)
            self.assertEqual(res["mobile_meta"]["android"]["package"], "com.fin.pay")

            # 2) Android Kotlin source SSL/WebView checks vs hardened Android manifest (0-FP)
            src_dir = os.path.join(td, "android_src")
            os.makedirs(src_dir)
            with open(os.path.join(src_dir, "PayWebView.kt"), "w", encoding="utf-8") as f:
                f.write(
                    "import android.webkit.*\n"
                    "class PayWebView : WebViewClient() {\n"
                    "    fun setup(wv: WebView) {\n"
                    "        wv.settings.javaScriptEnabled = true\n"
                    "        wv.addJavascriptInterface(this, \"PayBridge\")\n"
                    "    }\n"
                    "    override fun onReceivedSslError(v: WebView, handler: SslErrorHandler, e: SslError) {\n"
                    "        handler.proceed()\n"
                    "    }\n"
                    "}\n"
                )
            res_kt = ProjectAnalyzer().scan_path(src_dir)
            kt_rules = {f.rule_id for f in res_kt["findings"]}
            self.assertIn("MOB-AND-SSL", kt_rules)
            self.assertIn("MOB-AND-WEBVIEW", kt_rules)

            safe_dir = os.path.join(td, "android_safe")
            os.makedirs(safe_dir)
            with open(os.path.join(safe_dir, "AndroidManifest.xml"), "w", encoding="utf-8") as f:
                f.write(
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.fin.safe">'
                    '<application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">'
                    '<activity android:name=".InternalActivity" android:exported="false"/>'
                    '</application></manifest>'
                )
            self.assertEqual(len(ProjectAnalyzer().scan_path(safe_dir)["findings"]), 0)

    def test_ios_ipa_macho_plist_and_swift_mobile_audit(self):
        import plistlib
        import struct

        with tempfile.TemporaryDirectory() as td:
            ipa_path = os.path.join(td, "FinPay.ipa")
            info_plist = plistlib.dumps({
                "CFBundleIdentifier": "com.fin.iospay",
                "CFBundleShortVersionString": "2.1.0",
                "CFBundleExecutable": "FinPay",
                "UIFileSharingEnabled": True,
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
                "CFBundleURLTypes": [{"CFBundleURLSchemes": ["finpay"]}],
            }, fmt=plistlib.FMT_BINARY)
            prov_plist = b"CMS-HEADER" + plistlib.dumps({
                "Entitlements": {"get-task-allow": True}
            }, fmt=plistlib.FMT_XML) + b"CMS-TRAILER"
            # 64-bit Mach-O MH_EXECUTE without MH_PIE, with MH_ALLOW_STACK_EXECUTION, UIWebView & _gets
            macho = bytearray(struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0x20000, 0))
            macho += b"\x00_OBJC_CLASS_$_UIWebView\x00_gets\x00"

            with zipfile.ZipFile(ipa_path, "w") as zf:
                zf.writestr("Payload/FinPay.app/Info.plist", info_plist)
                zf.writestr("Payload/FinPay.app/embedded.mobileprovision", prov_plist)
                zf.writestr("Payload/FinPay.app/FinPay", bytes(macho))

            res = ProjectAnalyzer().scan_path(ipa_path)
            rules = {f.rule_id for f in res["findings"]}
            self.assertIn("MOB-IOS-ATS", rules)
            self.assertIn("MOB-IOS-ENTITLEMENTS", rules)
            self.assertIn("MOB-IOS-WEBVIEW", rules)
            self.assertIn("MOB-IOS-BINARY", rules)
            self.assertEqual(res["mobile_meta"]["ios"]["bundle_id"], "com.fin.iospay")

            # Swift source audit (SSL bypass + UserDefaults secret + Keychain Always + Deep-Link hijack)
            swift_dir = os.path.join(td, "ios_src")
            os.makedirs(swift_dir)
            with open(os.path.join(swift_dir, "AppDelegate.swift"), "w", encoding="utf-8") as f:
                f.write(
                    "import UIKit\n"
                    "class AppDelegate {\n"
                    "    func save(pwd: String) {\n"
                    "        UserDefaults.standard.set(pwd, forKey: \"user_password\")\n"
                    "        let attr = kSecAttrAccessibleAlways\n"
                    "    }\n"
                    "    func net() { let p = ServerTrustPolicy.disableEvaluation }\n"
                    "    func application(_ app: UIApplication, open url: URL, options: [String: Any]) -> Bool {\n"
                    "        webView.load(URLRequest(url: url))\n"
                    "        return true\n"
                    "    }\n"
                    "}\n"
                )
            res_sw = ProjectAnalyzer().scan_path(swift_dir)
            sw_rules = {f.rule_id for f in res_sw["findings"]}
            self.assertIn("MOB-IOS-SSL", sw_rules)
            self.assertIn("MOB-IOS-STORAGE", sw_rules)
            self.assertIn("MOB-IOS-URL-HIJACK", sw_rules)

            # Hardened iOS Info.plist -> 0 FP
            safe_ios = os.path.join(td, "ios_safe")
            os.makedirs(safe_ios)
            with open(os.path.join(safe_ios, "Info.plist"), "wb") as f:
                f.write(plistlib.dumps({
                    "CFBundleIdentifier": "com.fin.safe",
                    "UIFileSharingEnabled": False,
                    "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
                }, fmt=plistlib.FMT_XML))
            self.assertEqual(len(ProjectAnalyzer().scan_path(safe_ios)["findings"]), 0)

    def test_commercial_html_and_markdown_reports_with_auto_format(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "OrderCtrl.java")
            with open(src, "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "import java.sql.*;\n"
                    "@RestController\n"
                    "public class OrderCtrl {\n"
                    "    private Connection conn;\n"
                    "    @GetMapping(\"/orders\")\n"
                    "    public void list(@RequestParam String q) throws Exception {\n"
                    "        conn.createStatement().executeQuery(\"SELECT * FROM orders WHERE q = '\" + q + \"'\");\n"
                    "    }\n"
                    "}\n"
                )
            html_out = os.path.join(td, "audit-report.html")
            md_out = os.path.join(td, "audit-report.md")
            # Auto-detects HTML from .html extension & Markdown from .md extension without needing --format!
            rc1 = cli_main(["scan", src, "--out", html_out, "--exit-zero", "--quiet"])
            rc2 = cli_main(["scan", src, "--out", md_out, "--exit-zero", "--quiet"])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            with open(html_out, "r", encoding="utf-8") as fh:
                htxt = fh.read()
            self.assertIn("<!DOCTYPE html>", htxt)
            self.assertIn("Precisa 精盾 SAST", htxt)
            self.assertIn("JAVA-SQLI", htxt)
            with open(md_out, "r", encoding="utf-8") as fh:
                mtxt = fh.read()
            self.assertIn("# Precisa SAST 安全审计报告", mtxt)
            self.assertIn("JAVA-SQLI", mtxt)
            self.assertIn("```mermaid", mtxt)

    def test_enterprise_zero_fp_guards(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SafeEnterprise.java"), "w", encoding="utf-8") as f:
                f.write(
                    "import org.springframework.web.bind.annotation.*;\n"
                    "import org.springframework.beans.BeanUtils;\n"
                    "import java.math.BigDecimal;\n"
                    "@Entity\n"
                    "public class UserEntity { private String nickname; private String role; private BigDecimal balance; }\n"
                    "public class SafeProfileDto { private String nickname; }\n"
                    "public class SafeTransferReq {\n"
                    "    @Positive\n"
                    "    private BigDecimal amount;\n"
                    "    public BigDecimal getAmount() { return amount; }\n"
                    "}\n"
                    "@RestController\n"
                    "@RequestMapping(\"/api\")\n"
                    "public class SafeEnterpriseCtrl {\n"
                    "    private UserRepo userRepo;\n"
                    "    private OrderMapper orderMapper;\n"
                    "    @PostMapping(\"/profile\")\n"
                    "    public Object updateProfile(@RequestBody SafeProfileDto dto) {\n"
                    "        UserEntity u = new UserEntity();\n"
                    "        BeanUtils.copyProperties(dto, u);\n"
                    "        return userRepo.save(u);\n"
                    "    }\n"
                    "    @PostMapping(\"/transfer\")\n"
                    "    public Object transfer(@Valid @RequestBody SafeTransferReq req) {\n"
                    "        return userRepo.deduct(req.getAmount());\n"
                    "    }\n"
                    "    @PreAuthorize(\"@ss.hasPermi('system:order:edit')\")\n"
                    "    @GetMapping(\"/orders/{orderId}\")\n"
                    "    public Object adminOrder(@PathVariable Long orderId) {\n"
                    "        return userRepo.findById(orderId);\n"
                    "    }\n"
                    "    @DataScope(deptAlias = \"d\")\n"
                    "    @GetMapping(\"/depts\")\n"
                    "    public Object listDepts(@RequestParam String q) {\n"
                    "        jsonParser.parse(q);\n"
                    "        dateParser.parse(q);\n"
                    "        uriBuilder.build(q);\n"
                    "        return orderMapper.selectScoped(q);\n"
                    "    }\n"
                    "}\n"
                )
            with open(os.path.join(td, "OrderMapper.xml"), "w", encoding="utf-8") as f:
                f.write(
                    '<mapper namespace="com.corp.OrderMapper">\n'
                    '  <select id="selectScoped">SELECT * FROM sys_dept d WHERE 1=1 ${ew.customSqlSegment} ${params.dataScope}</select>\n'
                    '</mapper>\n'
                )
            res = ProjectAnalyzer(languages=["java"]).scan_path(td)
            self.assertEqual(len(res["findings"]), 0, "Expected 0 FP, got: %r" % [(x.rule_id, x.sink_name) for x in res["findings"]])


if __name__ == "__main__":
    unittest.main()
