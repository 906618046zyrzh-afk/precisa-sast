import json
import os
import tempfile
import unittest

from precisa.analyzer import ProjectAnalyzer
from precisa.cli import main as cli_main
from precisa.daemon import SecuritySentinel, init_ci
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


if __name__ == "__main__":
    unittest.main()
