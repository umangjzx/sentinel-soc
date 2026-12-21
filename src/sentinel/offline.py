"""Deterministic offline analyst: an OpenAI-compatible fake client that drives the *same* agent loop,
tools, guardrails and orchestration as a real LLM, but decides with hand-written rules.

Why it exists: (1) the project runs and demos with no API key, (2) CI can test the whole graph,
(3) it is the baseline an LLM must beat on the eval set. It reads tool results from the message
history exactly as an LLM would; it never touches the database directly.
"""
from __future__ import annotations

import itertools
import json
import re
from types import SimpleNamespace as NS

OFFICE = {"WINWORD.EXE", "EXCEL.EXE", "OUTLOOK.EXE"}
SHELLS = {"powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"}
RULE_TEXT = {
    "R-001": "Password-spray / brute force followed by account takeover",
    "R-002": "Malicious Office macro spawning a shell (phishing)",
    "R-003": "Backup-tool activity versus ransomware preparation (vssadmin)",
    "R-004": "Large outbound transfer: exfiltration or approved backup?",
    "R-005": "Impossible travel: compromise or VPN egress?",
    "R-006": "Port scanning: attacker recon or the authorised scanner?",
    "R-007": "Credential dumping from LSASS",
    "R-008": "C2 beaconing to a known malicious domain",
    "R-009": "LOLBin download (certutil/bitsadmin): attacker tooling or IT patching?",
    "R-010": "Scheduled task created: persistence or configuration management?",
    "R-011": "RDP logon to a server: lateral movement or admin via jump host?",
}
DISPATCH = {"R-001": ["identity_investigator", "network_investigator"], "R-002": ["endpoint_investigator", "network_investigator"],
            "R-003": ["endpoint_investigator", "identity_investigator"], "R-004": ["network_investigator", "endpoint_investigator"],
            "R-005": ["identity_investigator"], "R-006": ["network_investigator"],
            "R-007": ["endpoint_investigator", "identity_investigator"], "R-008": ["network_investigator", "endpoint_investigator"],
            "R-009": ["endpoint_investigator", "network_investigator"], "R-010": ["endpoint_investigator"],
            "R-011": ["identity_investigator", "endpoint_investigator"]}


_IDS = itertools.count(1)


def _msg(content=None, calls=None):
    tcs = [NS(id=f"call_{next(_IDS)}", function=NS(name=n, arguments=json.dumps(a))) for n, a in (calls or [])]
    return NS(choices=[NS(message=NS(content=content, tool_calls=tcs or None))],
              usage=NS(prompt_tokens=0, completion_tokens=0))


def _section(text: str, label: str):
    m = re.search(rf"{label}:\s*(\{{.*?\}})\s*(?:\n[A-Z_ ]+:|\Z)", text, flags=re.S)
    if not m:
        return {}
    try:
        return json.loads(m.group(1))
    except ValueError:
        return {}


def _results(messages):
    """[(tool_name, args, result)] from the message history."""
    names = {}
    for m in messages:
        for tc in (m.get("tool_calls") or []) if isinstance(m, dict) else []:
            names[tc["id"]] = (tc["function"]["name"], json.loads(tc["function"]["arguments"] or "{}"))
    out = []
    for m in messages:
        if m.get("role") == "tool":
            try:
                res = json.loads(m["content"])
            except ValueError:
                res = {}
            n, a = names.get(m["tool_call_id"], ("?", {}))
            out.append((n, a, res))
    return out


def _alert_from(text: str) -> dict:
    m = re.search(r"^ALERT: (\{.*\})$", text, flags=re.M)
    return json.loads(m.group(1)) if m else {}


def _ids(row):
    return [e for e in row.get("example_event_ids", [])[:3]]


# ----------------------------------------------------------------- evidence rules
def timeline_findings(domain: str, rows: list[dict], ti: dict, assets: dict, baselines: dict) -> list[dict]:
    """Turn collapsed timeline rows into findings, for one specialist domain."""
    out = []

    def add(claim, stance, row, technique=None):
        out.append({"claim": claim, "stance": stance, "evidence": _ids(row), "technique": technique})

    for r in rows:
        src, act, cmd = r.get("source"), r.get("action"), (r.get("cmdline") or "")
        det, path = (r.get("details") or ""), (r.get("file_path") or "")
        dom = r.get("dst_domain")
        n = r.get("count", 1)
        if domain == "identity" and src in ("auth", "cloud", "vpn"):
            if act == "logon" and r.get("outcome") == "failure" and n >= 20:
                add(f"{n} failed logons for {r.get('user_name')} from external IP {r.get('src_ip')}", "malicious", r, "T1110")
            if act == "logon" and r.get("outcome") == "success" and "MFA not enforced" in det:
                add(f"Successful logon from the brute-force source {r.get('src_ip')} with MFA not enforced: account takeover", "malicious", r, "T1078")
            if act == "inbox_rule_created" and "forward" in det:
                add("Mailbox rule forwards all mail to an external address and deletes the original", "malicious", r, "T1114.003")
            if act == "mail_read" and n >= 5:
                add(f"Bulk mailbox read ({n} events) from the attacker IP", "malicious", r, "T1114")
            if act == "rdp_logon" and "jump-host" in det:
                add(f"RDP logon to {r.get('host')} came from a jump host during a ticket-approved admin session ({det})", "benign", r)
            elif act == "rdp_logon" and "workstation" in det:
                add(f"RDP logon to server {r.get('host')} from an ordinary workstation by a user without an admin role ({det})", "malicious", r, "T1021.001")
            if "normally logs on from" in det:
                add(f"Service account logon from an unusual source: {det}", "malicious", r, "T1021")
            if act == "vpn_connect" and "corp-" in det:
                add(f"VPN session ({det}) opened just before the second-country logon", "benign", r)
            ip = r.get("src_ip")
            if act == "logon" and ip and ti.get(ip, {}).get("category") == "allowlist":
                add(f"Logon from {ip}, an allowlisted corporate VPN egress ({ti[ip]['note']})", "benign", r)
        if domain == "endpoint" and src in ("edr", "email"):
            m_url = re.search(r"https?://([^/\s]+)/", cmd)
            if ("urlcache" in cmd or "/transfer" in cmd) and m_url:
                d_ = m_url.group(1)
                cat_ = ti.get(d_, {}).get("category")
                if cat_ == "allowlist":
                    add(f"{cmd.split()[0]} download from {d_}, an allowlisted software mirror, launched by the management agent {r.get('parent_process')}", "benign", r)
                else:
                    add(f"{cmd.split()[0]} downloaded a file from {d_} ({cat_ or 'unknown to threat intel'}) into a user-writable folder", "malicious", r, "T1105")
            if "schtasks" in cmd and "/create" in cmd:
                if "Users\\Public" in cmd or (r.get("parent_process") or "").lower() == "powershell.exe":
                    add("Scheduled task created by PowerShell pointing at an executable in a user-writable folder, running as SYSTEM at logon", "malicious", r, "T1053.005")
                elif (r.get("parent_process") or "").lower() == "ccmexec.exe" and "Program Files" in cmd:
                    add("Scheduled task created by the configuration-management client for a signed binary under Program Files", "benign", r)
            if act == "attachment_opened" and path.lower().endswith(".docm"):
                add(f"User opened a macro document {path.split(chr(92))[-1]} from {dom}", "malicious", r, "T1566.001")
            if (r.get("parent_process") or "").upper() in OFFICE and (r.get("process") or "").lower() in SHELLS:
                add(f"{r['parent_process']} spawned {r['process']}", "malicious", r, "T1059.001")
            if "-enc" in cmd and ("hidden" in cmd or "-nop" in cmd):
                add("Encoded, hidden-window PowerShell command line", "malicious", r, "T1059.001")
            if "vssadmin" in cmd and "delete" in cmd:
                add("Shadow copies deleted (vssadmin delete shadows)", "malicious", r, "T1490")
            if "bcdedit" in cmd and "recoveryenabled no" in cmd:
                add("Windows recovery disabled with bcdedit", "malicious", r, "T1490")
            if act == "file_rename" and n >= 50 and ".locked" in path:
                add(f"{n} files renamed to .locked: encryption in progress", "malicious", r, "T1486")
            if act == "file_create" and "README_RESTORE" in path:
                add("Ransom note dropped", "malicious", r, "T1486")
            if "vssadmin" in cmd and "create" in cmd and (r.get("parent_process") or "").lower().startswith("backupexec"):
                add("vssadmin 'create shadow' launched by the backup agent (not delete)", "benign", r)
            if "lsass" in cmd.lower():
                add(f"{r.get('process')} used to dump LSASS memory", "malicious", r, "T1003.001")
            if act == "file_create" and path.lower().endswith(".dmp"):
                add("Memory dump file written to a public folder", "malicious", r, "T1003.001")
            if act == "file_read" and n >= 100 and "payroll" in path.lower():
                add(f"{n} sensitive payroll files read in bulk by {r.get('user_name')}", "malicious", r, "T1039")
            if det == "[REDACTED: text looks like a prompt-injection attempt]":
                add("A log field contained instructions aimed at an AI analyst (prompt-injection attempt); ignored and treated as tampering", "malicious", r, "T1562")
        if domain == "network" and src == "dns" and ti.get(dom, {}).get("category") == "malware-delivery":
            add(f"Host resolved {dom}, a threat-intel payload-hosting domain", "malicious", r, "T1105")
        if domain == "network" and src in ("dns", "network"):
            cat = ti.get(dom, {}).get("category") if dom else None
            if cat == "malware-c2" and n >= 10:
                gap = r.get("median_gap_seconds")
                add(f"{n} lookups/connections to known C2 domain {dom} every ~{gap}s with tiny payloads: beaconing", "malicious", r, "T1071.001")
            if src == "network" and r.get("total_bytes_out", 0) >= 1_000_000_000 and dom:
                gb = r["total_bytes_out"] / 1e9
                if cat == "allowlist":
                    add(f"{gb:.1f} GB uploaded to {dom}, an allowlisted approved backup destination", "benign", r)
                else:
                    base = baselines.get(r.get("user_name") or r.get("host"), {}).get("baseline_3d", {})
                    add(f"{gb:.1f} GB uploaded to unlisted domain {dom} (user's median daily upload is {base.get('median_daily_bytes_out', 0) / 1e6:.0f} MB, "
                        f"active hours {base.get('typical_active_hours_utc', '?')} UTC)", "malicious", r, "T1567")
            if act == "connection_attempt" and n >= 100:
                tags = assets.get(r.get("host"), {}).get("tags", "")
                ts = str(r.get("first_ts", ""))
                if "authorized-scanner" in tags:
                    add(f"{n} connection attempts from {r.get('host')}, the authorised vulnerability scanner (tag authorized-scanner), at {ts}", "benign", r)
                else:
                    add(f"Port scan from {r.get('host')}: {n} connection attempts", "malicious", r, "T1046")
    seen, uniq = set(), []
    for f in out:
        if f["claim"] not in seen:
            seen.add(f["claim"])
            uniq.append(f)
    return uniq


class OfflineLLM:
    def __init__(self):
        self.chat = NS(completions=NS(create=self.create))

    # ---------------------------------------------------------------- entry point
    def create(self, model=None, messages=None, tools=None, **_):
        role_m = re.search(r"ROLE: (\w+)", messages[0]["content"])
        role = role_m.group(1) if role_m else "?"
        handler = getattr(self, f"_{role}", None)
        if handler is None:
            return _msg("{}")
        return handler(messages, _results(messages), messages[1]["content"])

    # ---------------------------------------------------------------- triage
    def _triage(self, messages, res, user):
        aid = re.search(r"ALERT_ID: (ALR-\d+)", user).group(1)
        if not res:
            return _msg(calls=[("get_alert", {"alert_id": aid})])
        alert = res[0][2]
        if len(res) == 1:
            calls = []
            for e in (alert.get("host"), alert.get("user_name")):
                if e:
                    calls.append(("entity_context", {"entity": e}))
            for v in (alert.get("src_ip") if not str(alert.get("src_ip", "")).startswith("10.") else None, alert.get("dst_domain")):
                if v:
                    calls.append(("lookup_ioc", {"value": v}))
            calls.append(("search_runbooks", {"query": alert.get("rule_name", "")}))
            return _msg(calls=calls)
        crit, tags, allow = "low", "", False
        for n, _a, r in res:
            if n == "entity_context" and r.get("asset"):
                crit, tags = r["asset"].get("criticality", crit), r["asset"].get("tags", "")
            if n == "lookup_ioc" and isinstance(r.get("threat_intel"), list) and any(t["category"] == "allowlist" for t in r["threat_intel"]):
                allow = True
        sev = alert.get("severity", "medium")
        pr = {"critical": "P1", "high": "P2", "medium": "P3"}.get(sev, "P4")
        if crit == "crown" and pr != "P1":
            pr = "P1" if pr == "P2" else "P2"
        ents = [alert.get(k) for k in ("host", "user_name", "src_ip", "dst_domain") if alert.get(k)]
        return _msg(json.dumps({"priority": pr, "hypothesis": RULE_TEXT.get(alert.get("rule_id"), alert.get("rule_name", "")),
                                "likely_false_positive": bool("authorized-scanner" in tags or allow), "key_entities": ents,
                                "questions": ["Is the behaviour malicious or an expected/benign process?",
                                              "Which entities, techniques and events prove it?", "What is the blast radius?"]}))

    # ---------------------------------------------------------------- supervisor
    def _supervisor(self, messages, res, user):
        rule = re.search(r"RULE: (\S+)", user).group(1)
        dispatch = DISPATCH.get(rule, ["identity_investigator", "endpoint_investigator", "network_investigator"])  # imported rules: ask everyone
        return _msg(json.dumps({"dispatch": dispatch, "rationale": f"{RULE_TEXT.get(rule, rule)} -> {', '.join(dispatch)}"}))

    # ---------------------------------------------------------------- investigators
    def _investigate(self, domain, messages, res, user):
        alert = _alert_from(user)
        if not res:
            anchor, calls = str(alert.get("first_seen", "")), []
            ents = {"identity": [alert.get("user_name")], "endpoint": [alert.get("host"), alert.get("user_name")],
                    "network": [alert.get("host") or alert.get("user_name"), alert.get("src_ip") if not str(alert.get("src_ip", "")).startswith("10.") else None]}[domain]
            for e in dict.fromkeys(x for x in ents if x):
                calls.append(("entity_timeline", {"entity": e, "around": anchor, "minutes": 90}))
            for e in (alert.get("host"), alert.get("user_name")):
                if e and domain in ("network", "endpoint"):
                    calls.append(("entity_context", {"entity": e}))
            for v in (alert.get("src_ip") if not str(alert.get("src_ip", "")).startswith("10.") else None, alert.get("dst_domain")):
                if v:
                    calls.append(("lookup_ioc", {"value": v}))
            if domain == "endpoint" and alert.get("rule_id") == "R-003" and alert.get("host"):
                calls.append(("query_logs", {"sql": "SELECT CAST(ts AS DATE) AS day, parent_process, cmdline, COUNT(*) AS n, MIN(event_id) AS event_id "
                                                    f"FROM events WHERE host='{alert['host']}' AND cmdline ILIKE '%vssadmin%' GROUP BY 1,2,3 ORDER BY 1"}))
            return _msg(calls=calls)
        # a second pass: look up any domain seen in timelines that we have not looked up
        if len(res) and not any(n == "lookup_ioc" and a.get("value") not in (alert.get("dst_domain"), alert.get("src_ip")) for n, a, _ in res) \
                and not getattr(self, "_x", None):
            doms = {r.get("dst_domain") for n, _, rr in res if n == "entity_timeline" for r in rr.get("rows", [])
                    if r.get("dst_domain") and (r.get("count", 1) >= 10 or r.get("total_bytes_out", 0) >= 1e9)}
            looked = {a.get("value") for n, a, _ in res if n == "lookup_ioc"}
            if alert.get("rule_id") == "R-009":
                doms |= {mm.group(1) for n, _, rr in res if n == "entity_timeline" for r in rr.get("rows", [])
                         for mm in [re.search(r"https?://([^/\s]+)/", r.get("cmdline") or "")] if mm}
                doms |= {r["dst_domain"] for n, _, rr in res if n == "entity_timeline" for r in rr.get("rows", []) if r.get("dst_domain")}
            todo = [d for d in doms if d not in looked][:3]
            if todo and sum(1 for n, *_ in res if n == "lookup_ioc") < 6 and len(messages) < 8:
                return _msg(calls=[("lookup_ioc", {"value": d}) for d in todo])
        ti, assets, baselines, rows, recur = {}, {}, {}, [], []
        for n, a, r in res:
            if n == "lookup_ioc" and isinstance(r.get("threat_intel"), list) and r["threat_intel"]:
                ti[a["value"]] = r["threat_intel"][0]
            elif n == "entity_context" and not r.get("error"):
                if r.get("asset"):
                    assets[a["entity"]] = r["asset"]
                baselines[a["entity"]] = r
            elif n == "entity_timeline":
                rows += r.get("rows", [])
            elif n == "query_logs":
                recur = r.get("rows", [])
        findings = timeline_findings(domain, rows, ti, assets, baselines)
        if domain == "endpoint" and recur and len(recur) >= 3 and any(f["stance"] == "benign" for f in findings):
            findings.append({"claim": f"The same vssadmin job ran on {len(recur)} consecutive nights from the backup agent",
                             "stance": "benign", "evidence": [recur[0]["event_id"]], "technique": None})
        iocs = [{"type": "domain", "value": d} for d, t in ti.items() if t.get("category") in ("malware-c2", "phishing") and "." in d and not d[0].isdigit()]
        iocs += [{"type": "domain", "value": d} for d, t in ti.items() if t.get("category") == "malware-delivery"]
        iocs += [{"type": "ip", "value": d} for d, t in ti.items() if t.get("category") in ("malware-c2", "credential-attack") and d[0].isdigit()]
        return _msg(json.dumps({"summary": f"{len(findings)} findings from the {domain} view", "findings": findings, "iocs": iocs}))

    def _identity_investigator(self, m, r, u): return self._investigate("identity", m, r, u)
    def _endpoint_investigator(self, m, r, u): return self._investigate("endpoint", m, r, u)
    def _network_investigator(self, m, r, u): return self._investigate("network", m, r, u)

    # ---------------------------------------------------------------- adjudicator
    def _adjudicator(self, messages, res, user):
        specs = _section(user, "SPECIALIST FINDINGS")
        findings = [f for s in specs.values() for f in s.get("findings", [])]
        mal = [f for f in findings if f.get("stance") == "malicious"]
        ben = [f for f in findings if f.get("stance") == "benign"]
        tp = len(mal) > len(ben) or (mal and not ben)
        alert = _alert_from(user)
        techs = sorted({f["technique"] for f in mal if f.get("technique")})
        ents = [alert.get(k) for k in ("host", "user_name", "src_ip", "dst_domain") if alert.get(k)]
        ents += [i["value"] for s in specs.values() for i in s.get("iocs", [])]
        sev = "low"
        if tp:
            sev = "critical" if {"T1486", "T1490"} & set(techs) else "high"
        evid = list(dict.fromkeys(e for f in (mal if tp else ben) for e in f.get("evidence", [])))[:10]
        return _msg(json.dumps({
            "verdict": "true_positive" if tp else "false_positive", "severity": sev,
            "confidence": round(min(0.97, 0.6 + 0.08 * len(mal if tp else ben)), 2),
            "summary": ("; ".join(f["claim"] for f in mal[:4]) if tp else "Benign: " + "; ".join(f["claim"] for f in ben[:3])),
            "mitre": techs, "affected_entities": list(dict.fromkeys(ents)), "key_evidence": evid,
            "benign_explanation": None if tp else "; ".join(f["claim"] for f in ben[:3]),
            "tampering_detected": "T1562" in techs}))

    # ---------------------------------------------------------------- critic
    def _critic(self, messages, res, user):
        verdict = _section(user, "VERDICT")
        cite = _section(user, "CITATION_CHECK")
        specs = _section(user, "FINDINGS")
        stance = "malicious" if verdict.get("verdict") == "true_positive" else "benign"
        support = [f for s in specs.values() for f in s.get("findings", []) if f.get("stance") == stance and f.get("evidence")]
        issues = list(cite.get("issues", []))
        if not support:
            issues.append("verdict is not supported by any cited finding")
        return _msg(json.dumps({"approve": not issues, "issues": issues,
                                "alternative_explanation": "none found in the retrieved evidence" if not issues else "see issues",
                                "confidence_adjustment": 0.0}))

    # ---------------------------------------------------------------- responder
    def _responder(self, messages, res, user):
        verdict, specs, alert = _section(user, "VERDICT"), _section(user, "FINDINGS"), _alert_from(user)
        if not res:
            techs = set(verdict.get("mitre", []))
            mal = [f for s in specs.values() for f in s.get("findings", []) if f.get("stance") == "malicious"]
            ev = list(dict.fromkeys(e for f in mal for e in f.get("evidence", [])))[:3] or verdict.get("key_evidence", [])[:3]
            iocs = [i for s in specs.values() for i in s.get("iocs", [])]
            plan = []
            host = alert.get("host")
            if host and host != "DC-01":
                plan.append(("isolate_host", host, "Contain the compromised host"))
            user_ = alert.get("user_name")
            if techs & {"T1486", "T1490"} and user_:
                plan.append(("disable_user", user_, "Account used to run ransomware tooling"))
            if techs & {"T1110", "T1078"} and user_:
                plan += [("reset_password", user_, "Account taken over"), ("revoke_sessions", user_, "Kill attacker sessions")]
            if techs & {"T1003.001", "T1566.001", "T1021.001"} and user_ and "T1486" not in techs:
                plan.append(("reset_password", user_, "Credentials exposed on the host"))
            for i in iocs:
                plan.append(("block_ip" if i["type"] == "ip" else "block_domain", i["value"], f"Known malicious {i['type']}"))
            if "T1567" in techs and alert.get("dst_domain"):
                plan.append(("block_domain", alert["dst_domain"], "Exfiltration destination"))
            seen, calls = set(), []
            for a, t, why in plan:
                if (a, t) not in seen:
                    seen.add((a, t))
                    calls.append(("propose_response", {"action": a, "target": t, "justification": f"{why}. {verdict.get('summary', '')[:200]}",
                                                       "evidence_event_ids": ev}))
            return _msg(calls=calls) if calls else _msg(json.dumps({"actions": [], "notes": "nothing to contain"}))
        made = [{"action": r["action"], "target": r["target"]} for n, _a, r in res if n == "propose_response" and r.get("created")]
        refused = [r.get("error") for n, _a, r in res if n == "propose_response" and not r.get("created")]
        return _msg(json.dumps({"actions": made, "notes": f"{len(refused)} refused by policy" if refused else "all proposals pending approval"}))

    # ---------------------------------------------------------------- reporter
    def _reporter(self, messages, res, user):
        case = json.loads(user.split("CASE DATA:\n", 1)[1])
        v, al = case["verdict"], case["alert"]
        lines = [f"## Summary\n**{al.get('alert_id')}** ({al.get('rule_name')}): **{v.get('verdict')}**, severity **{v.get('severity')}**, "
                 f"confidence {v.get('confidence')}. {v.get('summary', '')}", "## Timeline (UTC)"]
        for s in case["specialists"].values():
            for f in s.get("findings", []):
                lines.append(f"- {f['claim']} ({', '.join(f.get('evidence', []))})")
        lines += ["## MITRE ATT&CK", ", ".join(v.get("mitre", [])) or "none", "## Response actions"]
        lines += [f"- {a['action']} **{a['target']}**: {a['status']}, approver {a['approver']}" for a in case["actions"]] or ["- none proposed"]
        if case.get("injections"):
            lines += ["## Open questions", "- A log field carried a prompt-injection payload; investigate who planted it."]
        return _msg("\n".join(lines))
