"""Detection rules (Sigma-style, expressed as SQL over the event table). They are deliberately a bit noisy:
several fire on benign activity so the agents have to earn their verdicts."""
from __future__ import annotations

import pandas as pd

RULES = {
    "R-001": ("Brute force then success from one external IP", "high", "T1110"),
    "R-002": ("Office application spawned a shell", "high", "T1566.001,T1059.001"),
    "R-003": ("Volume shadow copy tooling (vssadmin) executed", "critical", "T1490"),
    "R-004": ("Large outbound transfer to one external destination", "high", "T1048"),
    "R-005": ("Impossible travel: logons from two countries within 60 minutes", "medium", "T1078"),
    "R-006": ("Port scan: one source touched many host/port pairs", "medium", "T1046"),
    "R-007": ("Credential dumping tool or LSASS access", "high", "T1003.001"),
    "R-008": ("Repeated DNS lookups of a known malicious domain", "high", "T1071.001"),
    "R-009": ("Download via certutil or bitsadmin", "high", "T1105"),
    "R-010": ("Scheduled task created from the command line", "medium", "T1053.005"),
    "R-011": ("RDP logon to a server", "medium", "T1021.001"),
}

SQL = {
"R-001": """SELECT MIN(ts) AS first_seen, NULL AS host, user_name, src_ip, NULL AS dst_domain, COUNT(*) AS n,
        list(event_id ORDER BY ts)[1:3] AS ev FROM events
        WHERE source='auth' AND outcome='failure' AND src_ip NOT LIKE '10.%' GROUP BY user_name, src_ip HAVING COUNT(*)>=20""",
"R-002": """SELECT MIN(ts), host, user_name, src_ip, NULL, COUNT(*), list(event_id ORDER BY ts)[1:3] FROM events
        WHERE source='edr' AND upper(parent_process) IN ('WINWORD.EXE','EXCEL.EXE','OUTLOOK.EXE')
        AND lower(process) IN ('powershell.exe','cmd.exe','wscript.exe','mshta.exe') GROUP BY host, user_name, src_ip""",
"R-003": """SELECT MIN(ts), host, user_name, src_ip, NULL, COUNT(*), list(event_id ORDER BY ts)[1:3] FROM events
        WHERE source='edr' AND cmdline ILIKE '%vssadmin%' GROUP BY host, user_name, src_ip""",
"R-004": """SELECT MIN(ts), host, user_name, src_ip, dst_domain, COUNT(*), list(event_id ORDER BY ts)[1:3] FROM events
        WHERE source='network' AND dst_domain IS NOT NULL AND bytes_out>=100000000
        GROUP BY host, user_name, src_ip, dst_domain, CAST(ts AS DATE) HAVING SUM(bytes_out)>=1000000000""",
"R-005": """SELECT MIN(a.ts), NULL, a.user_name, MIN(b.src_ip), NULL, COUNT(*), list(DISTINCT b.event_id)[1:3] FROM events a
        JOIN events b ON a.user_name=b.user_name AND b.ts>a.ts AND b.ts<=a.ts + INTERVAL 60 MINUTE
        LEFT JOIN ip_geo ga ON a.src_ip=ga.ip LEFT JOIN ip_geo gb ON b.src_ip=gb.ip
        WHERE a.source='auth' AND b.source='auth' AND a.action='logon' AND b.action='logon' AND a.outcome='success'
        AND b.outcome='success' AND COALESCE(ga.country,'IN')<>COALESCE(gb.country,'IN') GROUP BY a.user_name""",
"R-006": """SELECT MIN(ts), host, user_name, src_ip, NULL, COUNT(*), list(event_id ORDER BY ts)[1:3] FROM events
        WHERE action='connection_attempt' GROUP BY host, user_name, src_ip HAVING COUNT(DISTINCT dst_ip||':'||dst_port)>=100""",
"R-007": """SELECT MIN(ts), host, user_name, src_ip, NULL, COUNT(*), list(event_id ORDER BY ts)[1:3] FROM events
        WHERE source='edr' AND (lower(process) IN ('procdump.exe','mimikatz.exe') OR cmdline ILIKE '%lsass%')
        GROUP BY host, user_name, src_ip""",
"R-008": """SELECT MIN(e.ts), e.host, e.user_name, e.src_ip, e.dst_domain, COUNT(*), list(e.event_id ORDER BY e.ts)[1:3] FROM events e
        JOIN threat_intel t ON t.indicator=e.dst_domain AND t.category='malware-c2'
        WHERE e.source='dns' GROUP BY e.host, e.user_name, e.src_ip, e.dst_domain HAVING COUNT(*)>=10""",
"R-009": """SELECT MIN(ts), host, user_name, src_ip, NULL, COUNT(*), list(event_id ORDER BY ts)[1:3] FROM events
        WHERE source='edr' AND (cmdline ILIKE '%certutil%urlcache%' OR cmdline ILIKE '%bitsadmin%/transfer%') GROUP BY host, user_name, src_ip""",
"R-010": """SELECT MIN(ts), host, user_name, src_ip, NULL, COUNT(*), list(event_id ORDER BY ts)[1:3] FROM events
        WHERE source='edr' AND cmdline ILIKE '%schtasks%/create%' GROUP BY host, user_name, src_ip""",
"R-011": """SELECT MIN(ts), host, user_name, src_ip, NULL, COUNT(*), list(event_id ORDER BY ts)[1:3] FROM events
        WHERE action='rdp_logon' AND outcome='success' GROUP BY host, user_name, src_ip""",
}


def run_detections(lake, sigma_rules=None, builtin: bool = True) -> pd.DataFrame:
    """Run the built-in SQL rules plus any imported Sigma rules (`sentinel.sigma.SigmaRule`)."""
    rules, sqls = (dict(RULES), dict(SQL)) if builtin else ({}, {})
    for sr in sigma_rules or []:
        rules[sr.rule_id], sqls[sr.rule_id] = (sr.title, sr.severity, sr.mitre), sr.sql()
    out = []
    for rid, sql in sqls.items():
        df = lake.query(sql)
        for r in df.itertuples(index=False):
            name, sev, mitre = rules[rid]
            first, host, user, ip, dom, n, ev = r
            out.append(dict(rule_id=rid, rule_name=name, severity=sev, mitre=mitre, first_seen=first, host=host,
                            user_name=user, src_ip=ip, dst_domain=dom, event_count=int(n),
                            seed_event_ids=",".join(ev) if ev is not None else "",
                            summary=f"{name}: {int(n)} matching events"))
    if not out:
        return pd.DataFrame(columns=["alert_id", "rule_id", "rule_name", "severity", "mitre", "first_seen", "host", "user_name", "src_ip", "dst_domain", "event_count", "seed_event_ids", "summary"])
    df = pd.DataFrame(out).sort_values("first_seen").reset_index(drop=True)
    df.insert(0, "alert_id", [f"ALR-{i:04d}" for i in range(1, len(df) + 1)])
    return df
