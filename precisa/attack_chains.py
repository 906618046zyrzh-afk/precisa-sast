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
    mass_f = by_rule.get("JAVA-MASS-ASSIGN", [])
    idor_f = by_rule.get("JAVA-IDOR", [])
    biz_f = by_rule.get("JAVA-BIZ-LOGIC", [])
    ssrf_f = [fd for fd in findings if fd.get("rule_id", "").endswith("-SSRF")]
    admin_eps = [
        ep for ep in surface
        if ep.get("auth_level") == "annotated_protected" or any(
            k in ep.get("path", "").lower() for k in ("admin", "manage", "role", "transfer", "withdraw", "payout", "internal")
        )
    ]

    # 1) Mass Assignment / Auth Bypass -> Privilege Escalation -> Privileged / Secondary Sink
    priv_enablers = mass_f + auth_f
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
        if not ep or ep.get("auth_level") not in ("public_explicit", "unannotated_review"):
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
