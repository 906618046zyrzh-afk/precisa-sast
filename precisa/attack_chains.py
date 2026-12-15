"""Compound Multi-Step Vulnerability Attack-Chain Discovery Engine (Defensive / Non-Weaponized)."""


def _fd(item):
    return item.to_dict() if hasattr(item, "to_dict") else dict(item)


def _m_label(text):
    clean = str(text or "").replace('"', "'").replace("\n", " ").strip()
    if len(clean) > 64:
        clean = clean[:61] + "..."
    return '"%s"' % clean


def _build_mermaid_chain(steps):
    lines = ["flowchart TD"]
    for idx, st in enumerate(steps):
        nid = "S%d" % (idx + 1)
        lines.append("    %s[%s]" % (nid, _m_label("%s: %s" % (st["stage"].upper(), st["label"]))))
        if idx > 0:
            lines.append("    S%d --> %s" % (idx, nid))
    return "\n".join(lines)


def _finding_loc(fd):
    f = str(fd.get("file", "")).replace("\\", "/").rsplit("/", 1)[-1]
    return "%s:%s" % (f, fd.get("line", 1))


def mine_attack_chains(scan_result, max_chains=50):
    """Deterministically correlate proven findings, attack surface & gateway topology into multi-step chains."""
    raw_findings = scan_result.get("findings") or []
    if not raw_findings:
        return []

    findings = [_fd(f) for f in raw_findings]
    surface = list(scan_result.get("attack_surface") or [])
    topo = scan_result.get("fullstack_topology") or {}
    gw_routes = list(topo.get("gateway_routes") or [])

    chains = []
    seen_sigs = set()

    def _add_chain(category, title, severity, impact_summary, linked_fps, linked_rules, steps, verif_plan):
        sig = (category, tuple(sorted(set(linked_fps))))
        if sig in seen_sigs:
            return
        seen_sigs.add(sig)
        for i, st in enumerate(steps, 1):
            st["order"] = i
        chains.append({
            "chain_id": "CHAIN-%03d" % (len(chains) + 1),
            "category": category,
            "title": title,
            "severity": severity,
            "impact_summary": impact_summary,
            "linked_fingerprints": sorted(set(linked_fps)),
            "linked_rules": sorted(set(linked_rules)),
            "steps": steps,
            "mermaid_chain": _build_mermaid_chain(steps),
            "safe_verification_plan": verif_plan,
        })

    by_rule = {}
    for fd in findings:
        by_rule.setdefault(fd.get("rule_id", ""), []).append(fd)

    auth_f = by_rule.get("JAVA-AUTH", [])
    sso_f = by_rule.get("JAVA-SSO-BYPASS", [])
    mass_f = by_rule.get("JAVA-MASS-ASSIGN", [])
    idor_f = by_rule.get("JAVA-IDOR", [])
    biz_f = by_rule.get("JAVA-BIZ-LOGIC", [])
    path_f = [fd for fd in findings if fd.get("rule_id", "").endswith("-PATH")]
    ssrf_f = [fd for fd in findings if fd.get("rule_id", "").endswith("-SSRF")]
    admin_eps = [
        ep for ep in surface
        if ep.get("auth_level") == "annotated_protected" or any(
            k in ep.get("path", "").lower() for k in ("admin", "manage", "role", "transfer", "withdraw", "payout", "internal")
        )
    ]

    # 0) Causal State Graph: Pre-Auth SSO/Arbitrary Login (writes: session_auth) -> Post-Auth Critical/High Sink (reads: session_auth)
    post_auth_targets = [
        fd for fd in findings
        if fd.get("rule_id") not in ("JAVA-SSO-BYPASS", "JAVA-AUTH")
        and ((fd.get("entrypoint") or {}).get("exposure") == "post_auth"
             or fd.get("rule_id", "").endswith(("-SQLI", "-CMDI", "-CODEI", "-DESER", "-XXE", "-IDOR", "-BIZ-LOGIC")))
    ]
    for sf in sso_f[:10]:
        if post_auth_targets:
            tgt = post_auth_targets[0]
            tgt_ep = tgt.get("entrypoint") or {}
            steps = [
                {"stage": "entry", "label": "Pre-Auth Caller -> %s" % _finding_loc(sf),
                 "file": sf["file"], "line": sf["line"], "rule_id": sf["rule_id"], "detail": sf.get("source", "")},
                {"stage": "bypass", "label": "SSO Forgery Writes session_auth (%s)" % sf["rule_id"],
                 "file": sf["file"], "line": sf["line"], "rule_id": sf["rule_id"], "detail": "Write-Set: {session_auth}"},
                {"stage": "escalate", "label": "Post-Auth Sink Reads session_auth (%s)" % _finding_loc(tgt),
                 "file": tgt["file"], "line": tgt["line"], "rule_id": tgt["rule_id"],
                 "detail": "Read-Set: {session_auth} -> %s %s" % (tgt_ep.get("http_method", ""), tgt_ep.get("path", tgt.get("sink", "")))},
                {"stage": "impact", "label": "Full Pre-Auth Account Takeover + %s" % tgt["rule_id"],
                 "file": tgt["file"], "line": tgt["line"], "rule_id": tgt["rule_id"],
                 "detail": "Causal edge: session_auth minted via SSO bypass unlocks authenticated sink"},
            ]
            _add_chain(
                "CHAIN-SSO-TO-POSTAUTH",
                "Causal Chain: Pre-Auth SSO Bypass -> Post-Auth %s" % tgt["title"],
                "critical",
                "Unverified SSO/auto-login (%s) mints an arbitrary authenticated session (`writes: session_auth`), turning post-auth %s (%s) into a pre-auth critical breach." % (
                    _finding_loc(sf), tgt["rule_id"], _finding_loc(tgt)
                ),
                [sf.get("fingerprint", ""), tgt.get("fingerprint", "")],
                [sf["rule_id"], tgt["rule_id"]],
                steps,
                [
                    "Causal Check 1: Verify %s rejects unsigned/unverified <IDENTITY_PLACEHOLDER> tokens before issuing a session." % _finding_loc(sf),
                    "Causal Check 2: Remediate downstream %s (%s) even for authenticated users (defense in depth)." % (_finding_loc(tgt), tgt["cwe"]),
                ],
            )
            chains[-1]["causal_edge"] = {"resource": "session_auth", "writer": _finding_loc(sf), "reader": _finding_loc(tgt)}

    # 0b) Causal State Graph: File Write / Upload (writes: filesystem) -> File Read / Exec / Deser (reads: filesystem)
    file_writers = [f for f in path_f if any(k in (f.get("sink", "") + " " + f.get("code", "")).lower() for k in ("write", "outputstream", "upload", "copy", "create"))]
    file_readers = [f for f in findings if f not in file_writers and (
        f.get("rule_id", "").endswith(("-CODEI", "-DESER", "-SSTI", "-CMDI"))
        or (f.get("rule_id", "").endswith("-PATH") and any(k in (f.get("sink", "") + " " + f.get("code", "")).lower() for k in ("read", "inputstream", "open")))
    )]
    if file_writers and file_readers:
        fw, fr = file_writers[0], file_readers[0]
        steps = [
            {"stage": "entry", "label": "File Write Input -> %s" % _finding_loc(fw),
             "file": fw["file"], "line": fw["line"], "rule_id": fw["rule_id"], "detail": fw.get("source", "")},
            {"stage": "bypass", "label": "Arbitrary File Write (%s)" % _finding_loc(fw),
             "file": fw["file"], "line": fw["line"], "rule_id": fw["rule_id"], "detail": "Write-Set: {filesystem}"},
            {"stage": "escalate", "label": "Downstream Consumer (%s)" % _finding_loc(fr),
             "file": fr["file"], "line": fr["line"], "rule_id": fr["rule_id"], "detail": "Read-Set: {filesystem}"},
            {"stage": "impact", "label": "Filesystem Causal Chain -> %s" % fr["rule_id"],
             "file": fr["file"], "line": fr["line"], "rule_id": fr["rule_id"],
             "detail": "Causal edge: untrusted filesystem write feeds secondary read/execution sink"},
        ]
        _add_chain(
            "CHAIN-CAUSAL-STATE",
            "Causal State Chain: File Write (%s) -> %s" % (_finding_loc(fw), fr["title"]),
            "critical",
            "Untrusted filesystem write (`writes: filesystem` at %s) can poison artifacts consumed by %s (%s)." % (
                _finding_loc(fw), fr["rule_id"], _finding_loc(fr)
            ),
            [fw.get("fingerprint", ""), fr.get("fingerprint", "")],
            [fw["rule_id"], fr["rule_id"]],
            steps,
            [
                "Restrict upload/write destinations via canonical path containment and non-executable storage directory.",
                "Harden downstream consumer %s (%s) against untrusted file content." % (_finding_loc(fr), fr["cwe"]),
            ],
        )
        chains[-1]["causal_edge"] = {"resource": "filesystem", "writer": _finding_loc(fw), "reader": _finding_loc(fr)}

    # 1) Mass Assignment / Auth Bypass -> Privilege Escalation -> Privileged / Secondary Sink
    priv_enablers = mass_f + auth_f + sso_f
    secondary_targets = idor_f + biz_f + [
        fd for fd in findings if fd.get("rule_id", "").endswith(("-SQLI", "-CMDI", "-CODEI", "-DESER", "-PATH"))
    ]
    for en in priv_enablers[:10]:
        if secondary_targets:
            tgt = secondary_targets[0]
            steps = [
                {"stage": "entry", "label": "External Request to %s" % _finding_loc(en),
                 "file": en["file"], "line": en["line"], "rule_id": en["rule_id"], "detail": en.get("source", "")},
                {"stage": "bypass", "label": "%s (%s)" % (en["rule_id"], en["cwe"]),
                 "file": en["file"], "line": en["line"], "rule_id": en["rule_id"], "detail": en.get("sink", "")},
                {"stage": "escalate", "label": "Pivot to %s (%s)" % (tgt["rule_id"], _finding_loc(tgt)),
                 "file": tgt["file"], "line": tgt["line"], "rule_id": tgt["rule_id"], "detail": tgt.get("sink", "")},
                {"stage": "impact", "label": "High-Impact Privilege / Data Breach",
                 "file": tgt["file"], "line": tgt["line"], "rule_id": tgt["rule_id"],
                 "detail": "%s + %s compound exposure" % (en["rule_id"], tgt["rule_id"])},
            ]
            _add_chain(
                "CHAIN-PRIVESC",
                "Privilege Escalation & Auth Bypass -> %s" % tgt["title"],
                "critical",
                "Bypassed authentication or writable privilege attribute (%s) enables direct access to downstream %s (%s)." % (
                    en["rule_id"], tgt["rule_id"], _finding_loc(tgt)
                ),
                [en.get("fingerprint", ""), tgt.get("fingerprint", "")],
                [en["rule_id"], tgt["rule_id"]],
                steps,
                [
                    "Verify %s rejects unauthenticated/unprivileged updates to protected fields or routes." % _finding_loc(en),
                    "Confirm downstream %s enforces authorization and input bounds using <UNTRUSTED_INPUT> placeholder." % _finding_loc(tgt),
                    "Remediation Priority: 1) Lock down %s (%s); 2) Fix %s (%s)." % (en["rule_id"], en["cwe"], tgt["rule_id"], tgt["cwe"]),
                ],
            )
        elif admin_eps:
            ep = admin_eps[0]
            steps = [
                {"stage": "entry", "label": "Unprivileged Caller -> %s" % _finding_loc(en),
                 "file": en["file"], "line": en["line"], "rule_id": en["rule_id"], "detail": en.get("source", "")},
                {"stage": "bypass", "label": "Privilege/Auth Weakening (%s)" % en["rule_id"],
                 "file": en["file"], "line": en["line"], "rule_id": en["rule_id"], "detail": en.get("sink", "")},
                {"stage": "impact", "label": "Protected Route %s %s" % (ep.get("http_method"), ep.get("path")),
                 "file": ep.get("file", ""), "line": ep.get("line", 1), "rule_id": en["rule_id"],
                 "detail": "%s.%s" % (ep.get("controller", ""), ep.get("handler", ""))},
            ]
            _add_chain(
                "CHAIN-PRIVESC",
                "Auth/Mass-Assignment Bypass -> Privileged Route %s" % ep.get("path", ""),
                "critical",
                "%s weakens role or access boundaries protecting sensitive endpoint %s %s." % (
                    en["rule_id"], ep.get("http_method"), ep.get("path")
                ),
                [en.get("fingerprint", "")],
                [en["rule_id"]],
                steps,
                [
                    "Send non-privileged test request with <UNTRUSTED_ROLE_FIELD> or missing token and verify 401/403 denial.",
                    "Ensure protected route %s enforces server-side role evaluation from trusted session claims." % ep.get("path"),
                ],
            )

    # 2) IDOR + Financial Business Logic Compound Chain
    for idor in idor_f[:10]:
        for biz in biz_f[:10]:
            steps = [
                {"stage": "entry", "label": "Authenticated Peer Caller",
                 "file": idor["file"], "line": idor["line"], "rule_id": idor["rule_id"], "detail": idor.get("source", "")},
                {"stage": "bypass", "label": "IDOR: Access Other Account (%s)" % _finding_loc(idor),
                 "file": idor["file"], "line": idor["line"], "rule_id": idor["rule_id"], "detail": idor.get("sink", "")},
                {"stage": "escalate", "label": "Financial Logic Flaw (%s)" % _finding_loc(biz),
                 "file": biz["file"], "line": biz["line"], "rule_id": biz["rule_id"], "detail": biz.get("sink", "")},
                {"stage": "impact", "label": "Unauthorized Cross-Account Fund Drain",
                 "file": biz["file"], "line": biz["line"], "rule_id": biz["rule_id"],
                 "detail": "Horizontal IDOR paired with unvalidated amount/race condition"},
            ]
            _add_chain(
                "CHAIN-FIN-ABUSE",
                "Cross-Account IDOR + Financial Logic Abuse",
                "critical",
                "Combined CWE-639 (IDOR) and CWE-840/CWE-362 allow an attacker to target third-party accounts with unvalidated/concurrent financial mutations.",
                [idor.get("fingerprint", ""), biz.get("fingerprint", "")],
                ["JAVA-IDOR", "JAVA-BIZ-LOGIC"],
                steps,
                [
                    "Verify IDOR check rejects <OTHER_USER_RESOURCE_ID> belonging to User B when called as User A.",
                    "Verify negative/zero <AMOUNT_PLACEHOLDER> and concurrent duplicate requests are rejected atomically.",
                ],
            )

    # 3) SSRF -> Internal / Gateway-Behind Pivot Chain
    for sf in ssrf_f[:10]:
        internal_target = None
        if admin_eps:
            ep = admin_eps[0]
            internal_target = ("%s %s" % (ep.get("http_method"), ep.get("path")), ep.get("file", ""), ep.get("line", 1))
        elif gw_routes:
            gw = gw_routes[0]
            internal_target = ("Gateway upstream %s" % gw.get("uri", "internal"), gw.get("file", ""), gw.get("line", 1))
        if internal_target:
            t_lbl, t_file, t_line = internal_target
            steps = [
                {"stage": "entry", "label": "SSRF Input -> %s" % _finding_loc(sf),
                 "file": sf["file"], "line": sf["line"], "rule_id": sf["rule_id"], "detail": sf.get("source", "")},
                {"stage": "pivot", "label": "Server-Side Outbound Request (%s)" % sf.get("sink", ""),
                 "file": sf["file"], "line": sf["line"], "rule_id": sf["rule_id"], "detail": sf.get("sink_code", "")},
                {"stage": "impact", "label": "Reach Internal Target: %s" % t_lbl,
                 "file": t_file, "line": t_line, "rule_id": sf["rule_id"], "detail": t_lbl},
            ]
            _add_chain(
                "CHAIN-SSRF-PIVOT",
                "SSRF Pivot -> %s" % t_lbl,
                "high",
                "Unvalidated outbound URL (%s) enables pivoting to internal services or non-public routes (%s)." % (sf["rule_id"], t_lbl),
                [sf.get("fingerprint", "")],
                [sf["rule_id"]],
                steps,
                [
                    "Validate outbound URL host against strict allowlist and block loopback/link-local/RFC1918 destinations.",
                    "Require service-to-service authentication on internal target %s." % t_lbl,
                ],
            )

    # 4) Same-Controller / Same-File Multi-Vulnerability Chain
    by_ctrl = {}
    for fd in findings:
        ep = fd.get("entrypoint") or {}
        ctrl_key = (ep.get("controller") or fd.get("file", ""))
        by_ctrl.setdefault(ctrl_key, []).append(fd)
    for ctrl, grp in by_ctrl.items():
        rules_in_grp = []
        seen_r = set()
        for g in grp:
            r = g.get("rule_id", "")
            if r not in seen_r:
                seen_r.add(r)
                rules_in_grp.append(g)
        if len(rules_in_grp) >= 2:
            a, b = rules_in_grp[0], rules_in_grp[1]
            steps = [
                {"stage": "entry", "label": "Shared Module %s" % str(ctrl).split("/")[-1],
                 "file": a["file"], "line": a["line"], "rule_id": a["rule_id"], "detail": str(ctrl)},
                {"stage": "bypass", "label": "%s (%s)" % (a["rule_id"], _finding_loc(a)),
                 "file": a["file"], "line": a["line"], "rule_id": a["rule_id"], "detail": a.get("sink", "")},
                {"stage": "impact", "label": "%s (%s)" % (b["rule_id"], _finding_loc(b)),
                 "file": b["file"], "line": b["line"], "rule_id": b["rule_id"], "detail": b.get("sink", "")},
            ]
            _add_chain(
                "CHAIN-MULTI-SINK",
                "Multi-Vulnerability Cluster (%s + %s)" % (a["rule_id"], b["rule_id"]),
                "critical" if ("critical" in (a.get("severity"), b.get("severity")) or "high" in (a.get("severity"), b.get("severity"))) else "high",
                "Multiple distinct flaw classes (%s & %s) coexist in the same component `%s`, amplifying combined blast radius." % (
                    a["rule_id"], b["rule_id"], str(ctrl).split("/")[-1]
                ),
                [a.get("fingerprint", ""), b.get("fingerprint", "")],
                [a["rule_id"], b["rule_id"]],
                steps,
                [
                    "Remediate both %s (%s) and %s (%s) in component %s as a single security patch." % (
                        a["rule_id"], a["cwe"], b["rule_id"], b["cwe"], str(ctrl).split("/")[-1]
                    ),
                ],
            )
        if len(chains) >= max_chains:
            break

    # 5) Pre-Auth Public Exposure -> Critical/High Injection/RCE/SQLi/XXE Chain
    for fd in findings:
        if len(chains) >= max_chains:
            break
        rid = fd.get("rule_id", "")
        if not rid.endswith(("-SQLI", "-CMDI", "-CODEI", "-DESER", "-XXE", "-SSTI", "-PATH")):
            continue
        ep = fd.get("entrypoint")
        if not ep or ep.get("exposure") == "post_auth" or ep.get("auth_level") not in ("public_explicit", "public_whitelist", "unannotated_review"):
            continue
        steps = []
        fc_nodes = (fd.get("full_stack_chain") or {}).get("nodes") or []
        for nd in fc_nodes:
            layer = nd.get("layer", "service")
            stage = "entry" if layer in ("frontend", "gateway", "entrypoint") else ("impact" if layer == "sink" else "escalate")
            steps.append({
                "stage": stage,
                "label": "%s: %s" % (layer.capitalize(), nd.get("label", "")),
                "file": nd.get("file", fd["file"]),
                "line": nd.get("line", fd["line"]),
                "rule_id": rid,
                "detail": nd.get("detail", ""),
            })
        if not steps:
            steps = [
                {"stage": "entry", "label": "Unauthenticated/Public %s %s" % (ep.get("http_method"), ep.get("path")),
                 "file": ep.get("file", fd["file"]), "line": ep.get("line", fd["line"]), "rule_id": rid,
                 "detail": "auth_level=%s" % ep.get("auth_level")},
                {"stage": "impact", "label": "%s (%s)" % (rid, fd.get("sink", "")),
                 "file": fd["file"], "line": fd["line"], "rule_id": rid, "detail": fd.get("code", "")},
            ]
        _add_chain(
            "CHAIN-PREAUTH-INJ",
            "Pre-Auth Exposure %s %s -> %s" % (ep.get("http_method"), ep.get("path"), rid),
            "critical" if fd.get("severity") in ("critical", "high") else "high",
            "Externally reachable endpoint %s %s (auth=%s) directly feeds dangerous sink %s (%s)." % (
                ep.get("http_method"), ep.get("path"), ep.get("auth_level"), fd.get("sink", ""), fd.get("cwe", "")
            ),
            [fd.get("fingerprint", "")],
            [rid],
            steps,
            [
                "Step 1 (Non-Weaponized): Verify route %s %s authentication boundary and reject untrusted callers if internal." % (
                    ep.get("http_method"), ep.get("path")
                ),
                "Step 2 (Defensive Fix): Apply safe contract remediation (%s) on parameter %s." % (
                    fd.get("cwe", ""), fd.get("source", "")
                ),
            ],
        )

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    chains.sort(key=lambda c: (sev_rank.get(c["severity"], 9), len(c["linked_rules"]) * -1, c["category"]))
    for i, c in enumerate(chains[:max_chains], 1):
        c["chain_id"] = "CHAIN-%03d" % i
    return chains[:max_chains]


def build_needs_review_queue(scan_result, max_items=40):
    """Build Tier-2 'Needs-Review' triage queue without polluting 0-FP Confirmed CI findings.

    Collects high-value security review candidates that do NOT block CI:
      1) Pre-auth whitelisted mutating endpoints (POST/PUT/DELETE/PATCH) without explicit auth protection
      2) Unannotated sensitive mutating endpoints when no global auth config is detected
      3) Suppressed high-risk sinks whose suppression came from local-scope (worth human/LLM check in web apps)
    """
    queue = []
    seen = set()
    surface = list(scan_result.get("attack_surface") or [])
    suppressed = list(scan_result.get("suppressed") or [])

    for ep in surface:
        if len(queue) >= max_items:
            break
        path = ep.get("path", "")
        method = ep.get("http_method", "GET")
        exposure = ep.get("exposure", "unknown_review")
        auth_level = ep.get("auth_level", "unannotated_review")
        is_mut = method in ("POST", "PUT", "DELETE", "PATCH")
        is_sens = any(k in path.lower() for k in ("admin", "user", "order", "pay", "transfer", "withdraw", "account", "role", "export", "delete", "config"))

        if auth_level == "public_whitelist" and (is_mut or is_sens):
            key = ("wl", ep.get("file"), ep.get("line"))
            if key not in seen:
                seen.add(key)
                wl = ep.get("whitelist_match") or {}
                queue.append({
                    "category": "PRE_AUTH_WHITELIST_ENDPOINT",
                    "priority": "high",
                    "title": "Whitelisted Pre-Auth Endpoint: %s %s" % (method, path),
                    "file": ep.get("file", ""),
                    "line": ep.get("line", 1),
                    "endpoint": "%s %s (%s.%s)" % (method, path, ep.get("controller", ""), ep.get("handler", "")),
                    "reason": "Matched global whitelist pattern %r (%s); verify whether anonymous access is intentional." % (
                        wl.get("pattern", ""), wl.get("mechanism", "whitelist")
                    ),
                })
        elif exposure == "unknown_review" and is_mut and is_sens:
            key = ("unann", ep.get("file"), ep.get("line"))
            if key not in seen:
                seen.add(key)
                queue.append({
                    "category": "UNANNOTATED_SENSITIVE_MUTATION",
                    "priority": "medium",
                    "title": "Unannotated Sensitive Route: %s %s" % (method, path),
                    "file": ep.get("file", ""),
                    "line": ep.get("line", 1),
                    "endpoint": "%s %s (%s.%s)" % (method, path, ep.get("controller", ""), ep.get("handler", "")),
                    "reason": "State-changing sensitive route lacks method-level auth annotation and no global auth config was indexed.",
                })

    for sp in suppressed:
        if len(queue) >= max_items:
            break
        sd = _fd(sp)
        if sd.get("failed_stage") == "2:source_scope":
            key = ("scope", sd.get("file"), sd.get("line"), sd.get("rule_id"))
            if key not in seen:
                seen.add(key)
                queue.append({
                    "category": "LOCAL_SCOPE_CANDIDATE",
                    "priority": "medium",
                    "title": "%s local-input candidate @ %s" % (sd.get("rule_id"), _finding_loc(sd)),
                    "file": sd.get("file", ""),
                    "line": sd.get("line", 1),
                    "endpoint": sd.get("sink", ""),
                    "reason": sd.get("reason", "Local source outside remote CI threat model; verify if reachable in deployment."),
                })

    return queue
