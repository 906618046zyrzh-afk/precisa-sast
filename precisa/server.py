"""Zero-dependency production HTTP API & Web Dashboard server (`python3 -m precisa serve`)."""
import json
import os
import tempfile
import threading
import time
import uuid
import socketserver
from http.server import BaseHTTPRequestHandler, HTTPServer

try:
    from http.server import ThreadingHTTPServer
except ImportError:
    class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
        daemon_threads = True

from precisa import __version__
from precisa.ai_review import AIReviewer
from precisa.analyzer import ProjectAnalyzer
from precisa.baseline import diff_against_baseline, load_baseline, save_baseline
from precisa.deep_audit import DeepAuditor
from precisa.integrations import build_n8n_event, send_n8n_webhook
from precisa.languages import get_supported_languages, normalize_language_name
from precisa.rules import RULES
from precisa.sarif import to_sarif

LANG_DEFAULT_EXT = {
    "python": ".py",
    "java": ".java",
    "javascript": ".js",
    "typescript": ".ts",
}

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _safe_resolve_under(base_dir, requested_path):
    base_real = os.path.realpath(base_dir)
    cand = os.path.realpath(os.path.join(base_real, requested_path.lstrip("/")))
    if cand != base_real and not cand.startswith(base_real + os.sep):
        raise ValueError("path escapes allowed scan root")
    if not os.path.exists(cand):
        raise FileNotFoundError("target path does not exist under scan root")
    return cand


def make_handler(scan_root):
    scan_root_real = os.path.realpath(scan_root)
    jobs_lock = threading.Lock()
    jobs_store = {}  # job_id -> dict

    def _run_async_job(job_id, cfg):
        with jobs_lock:
            jobs_store[job_id]["status"] = "running"
            jobs_store[job_id]["started_ms"] = int(time.time() * 1000)
        try:
            rel = str(cfg.get("path", "."))
            target = _safe_resolve_under(scan_root_real, rel)
            base = target if os.path.isdir(target) else os.path.dirname(target)
            pa = ProjectAnalyzer(audit=bool(cfg.get("audit", False)), languages=cfg.get("languages"))
            res = pa.scan_path(target)

            diff = None
            mode = str(cfg.get("mode", "full"))
            if cfg.get("baseline"):
                mode = "incremental"
                bpath = _safe_resolve_under(scan_root_real, str(cfg["baseline"])) if os.path.exists(
                    os.path.join(scan_root_real, str(cfg["baseline"]).lstrip("/"))
                ) else None
                base_fps = load_baseline(bpath) if bpath else set()
                diff = diff_against_baseline(res["findings"], base_fps)
            if cfg.get("save_baseline"):
                sb = os.path.realpath(os.path.join(scan_root_real, str(cfg["save_baseline"]).lstrip("/")))
                if sb.startswith(scan_root_real + os.sep):
                    save_baseline(sb, res["findings"], base_dir=base)

            ai_rep = None
            deep_rep = None
            if bool(cfg.get("deep_audit", False)):
                deep_rep = DeepAuditor(
                    base_url=cfg.get("ai_base_url"),
                    model=cfg.get("ai_model"),
                    max_explorer_steps=int(cfg.get("deep_steps", 10)),
                    cfr_jar=cfg.get("cfr_jar"),
                ).run_deep_audit(base, res)
            elif bool(cfg.get("ai_review", False)):
                ai_rep = AIReviewer(
                    base_url=cfg.get("ai_base_url"),
                    model=cfg.get("ai_model"),
                ).run_full_review(res)

            event = build_n8n_event(
                "scan.completed", res, scan_mode=mode, diff=diff,
                ai_report=ai_rep, deep_report=deep_rep, meta=cfg.get("meta"),
            )
            cb_status = None
            if cfg.get("callback_url"):
                try:
                    cb_status = send_n8n_webhook(
                        cfg["callback_url"], event, secret=cfg.get("callback_secret")
                    )
                except Exception as cb_err:
                    cb_status = {"error": str(cb_err)}

            with jobs_lock:
                jobs_store[job_id]["status"] = "completed"
                jobs_store[job_id]["finished_ms"] = int(time.time() * 1000)
                jobs_store[job_id]["result"] = event
                jobs_store[job_id]["callback_status"] = cb_status
        except Exception as e:
            with jobs_lock:
                jobs_store[job_id]["status"] = "failed"
                jobs_store[job_id]["finished_ms"] = int(time.time() * 1000)
                jobs_store[job_id]["error"] = str(e)

    class PrecisaHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            # Clean structured access log
            print("[precisa-web] %s - %s" % (self.address_string(), fmt % args), flush=True)

        def _send_bytes(self, status, content_type, data):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, status, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", raw)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 5 * 1024 * 1024:
                raise ValueError("request body exceeds 5MB limit")
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                with open(os.path.join(WEB_DIR, "index.html"), "rb") as f:
                    self._send_bytes(200, "text/html; charset=utf-8", f.read())
                return
            if path == "/logo.svg":
                with open(os.path.join(WEB_DIR, "logo.svg"), "rb") as f:
                    self._send_bytes(200, "image/svg+xml", f.read())
                return
            if path == "/api/health":
                self._send_json(200, {
                    "status": "ok",
                    "name": "Precisa",
                    "version": __version__,
                    "languages": get_supported_languages(),
                    "scan_root": scan_root_real,
                    "rules_count": len(RULES),
                })
                return
            if path == "/api/rules":
                self._send_json(200, {"rules": RULES})
                return
            if path == "/api/jobs":
                with jobs_lock:
                    summary_list = [
                        {k: v for k, v in j.items() if k != "result"}
                        for j in list(jobs_store.values())[-50:]
                    ]
                self._send_json(200, {"jobs": summary_list})
                return
            if path.startswith("/api/jobs/"):
                jid = path[len("/api/jobs/"):].strip("/")
                with jobs_lock:
                    job = jobs_store.get(jid)
                if job is None:
                    self._send_json(404, {"error": "job not found"})
                else:
                    self._send_json(200, job)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            try:
                body = self._read_json()
                if path == "/api/jobs":
                    jid = uuid.uuid4().hex[:12]
                    with jobs_lock:
                        jobs_store[jid] = {
                            "job_id": jid,
                            "status": "queued",
                            "created_ms": int(time.time() * 1000),
                            "target": str(body.get("path", ".")),
                            "mode": str(body.get("mode", "full")),
                        }
                    t = threading.Thread(target=_run_async_job, args=(jid, body), daemon=True)
                    t.start()
                    self._send_json(202, {"job_id": jid, "status": "queued", "poll_url": "/api/jobs/" + jid})
                    return

                if path == "/api/scan/code":
                    code = body.get("code", "")
                    if not isinstance(code, str) or not code.strip():
                        self._send_json(400, {"error": "empty code"})
                        return
                    lang_raw = str(body.get("language", "")).strip().lower()
                    ext = LANG_DEFAULT_EXT.get(lang_raw) or LANG_DEFAULT_EXT.get(normalize_language_name(lang_raw), "")
                    fname = os.path.basename(str(body.get("filename", ""))) or ("Snippet" + (ext or ".py"))
                    if not os.path.splitext(fname)[1]:
                        fname += (ext or ".py")
                    audit = bool(body.get("audit", False))
                    t0 = time.time()
                    with tempfile.TemporaryDirectory() as td:
                        fp = os.path.join(td, fname)
                        with open(fp, "w", encoding="utf-8") as f:
                            f.write(code)
                        pa = ProjectAnalyzer(audit=audit)
                        res = pa.scan_path(fp)
                        ai_rep = None
                        if bool(body.get("ai_review", False)):
                            ai_rep = AIReviewer(
                                base_url=body.get("ai_base_url"),
                                model=body.get("ai_model"),
                            ).run_full_review(res)
                    elapsed_ms = round((time.time() - t0) * 1000.0, 2)
                    self._send_json(200, {
                        "elapsed_ms": elapsed_ms,
                        "files_scanned": res["files_scanned"],
                        "files_by_language": res.get("files_by_language", {}),
                        "parse_errors": len(res["parse_errors"]),
                        "findings": [x.to_dict() for x in res["findings"]],
                        "suppressed": [x.to_dict() for x in res["suppressed"]],
                        "attack_surface": res.get("attack_surface", []),
                        "fullstack_topology": res.get("fullstack_topology", {}),
                        "attack_chains": res.get("attack_chains", []),
                        "needs_review": res.get("needs_review", []),
                        "ai_review": ai_rep,
                        "sarif": to_sarif(res["findings"], base_dir=os.path.dirname(fp)),
                    })
                    return

                if path == "/api/scan/path":
                    rel = str(body.get("path", "."))
                    audit = bool(body.get("audit", False))
                    langs = body.get("languages")
                    target = _safe_resolve_under(scan_root_real, rel)
                    t0 = time.time()
                    pa = ProjectAnalyzer(audit=audit, languages=langs)
                    res = pa.scan_path(target)
                    ai_rep = None
                    deep_rep = None
                    base = target if os.path.isdir(target) else os.path.dirname(target)
                    if bool(body.get("deep_audit", False)):
                        deep_rep = DeepAuditor(
                            base_url=body.get("ai_base_url"),
                            model=body.get("ai_model"),
                            max_explorer_steps=int(body.get("deep_steps", 10)),
                            cfr_jar=body.get("cfr_jar"),
                        ).run_deep_audit(base, res)
                    elif bool(body.get("ai_review", False)):
                        ai_rep = AIReviewer(
                            base_url=body.get("ai_base_url"),
                            model=body.get("ai_model"),
                        ).run_full_review(res)
                    elapsed_ms = round((time.time() - t0) * 1000.0, 2)
                    self._send_json(200, {
                        "target": rel,
                        "elapsed_ms": elapsed_ms,
                        "files_scanned": res["files_scanned"],
                        "files_by_language": res.get("files_by_language", {}),
                        "parse_errors": len(res["parse_errors"]),
                        "findings": [x.to_dict() for x in res["findings"]],
                        "suppressed": [x.to_dict() for x in res["suppressed"]],
                        "attack_surface": res.get("attack_surface", []),
                        "fullstack_topology": res.get("fullstack_topology", {}),
                        "attack_chains": res.get("attack_chains", []),
                        "needs_review": res.get("needs_review", []),
                        "mobile_meta": res.get("mobile_meta", {}),
                        "ai_review": ai_rep,
                        "deep_audit": deep_rep,
                        "sarif": to_sarif(res["findings"], base_dir=base),
                    })
                    return

                if path == "/api/scan/benchmark":
                    manifests = [
                        ("python", "cases.json"),
                        ("java", "java_cases.json"),
                        ("javascript", "js_cases.json"),
                    ]
                    all_cases = []
                    for lang, mname in manifests:
                        mpath = os.path.join(PROJECT_ROOT, "benchmark", mname)
                        if os.path.exists(mpath):
                            with open(mpath, "r", encoding="utf-8") as f:
                                for c in json.load(f):
                                    all_cases.append((lang, c))
                    if not all_cases:
                        self._send_json(404, {"error": "benchmark corpus not packaged"})
                        return
                    t0 = time.time()
                    tp = fp_cnt = tn = fn = 0
                    per_rule = {}
                    for _lang, c in all_cases:
                        cpath = os.path.join(PROJECT_ROOT, "benchmark", c["file"])
                        r = c["rule"]
                        is_vuln = bool(c.get("vulnerable", c.get("expected", False)))
                        st = per_rule.setdefault(r, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
                        res = ProjectAnalyzer(audit=False).scan_path(cpath)
                        matched = {x.rule_id for x in res["findings"]}
                        if is_vuln:
                            if r in matched:
                                tp += 1
                                st["tp"] += 1
                            else:
                                fn += 1
                                st["fn"] += 1
                        else:
                            if not res["findings"]:
                                tn += 1
                                st["tn"] += 1
                            else:
                                fp_cnt += 1
                                st["fp"] += 1
                    prec = tp / float(tp + fp_cnt) if (tp + fp_cnt) else 1.0
                    rec = tp / float(tp + fn) if (tp + fn) else 0.0
                    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
                    self._send_json(200, {
                        "elapsed_ms": round((time.time() - t0) * 1000.0, 2),
                        "total_cases": len(all_cases),
                        "tp": tp, "fp": fp_cnt, "tn": tn, "fn": fn,
                        "precision": round(prec * 100, 2),
                        "recall": round(rec * 100, 2),
                        "f1": round(f1 * 100, 2),
                        "per_rule": per_rule,
                    })
                    return

                self._send_json(404, {"error": "not found"})
            except ValueError as e:
                self._send_json(400, {"error": str(e)})
            except FileNotFoundError as e:
                self._send_json(404, {"error": str(e)})
            except Exception as e:
                self._send_json(500, {"error": str(e)})

    return PrecisaHandler


def create_server(host="0.0.0.0", port=8080, scan_root="."):
    return ThreadingHTTPServer((host, int(port)), make_handler(scan_root))


def run_server(host="0.0.0.0", port=8080, scan_root="."):
    srv = create_server(host=host, port=port, scan_root=scan_root)
    print("Precisa Web Console listening on http://%s:%d (scan_root=%s)" % (
        host, port, os.path.realpath(scan_root)
    ), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
