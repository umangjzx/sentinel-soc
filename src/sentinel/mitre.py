"""Small ATT&CK lookup used to build kill chains. Tactic order follows the matrix left to right."""
TACTICS = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
           "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]
TECHNIQUES = {
    "T1110": ("Brute Force", "Credential Access"), "T1078": ("Valid Accounts", "Initial Access"),
    "T1114": ("Email Collection", "Collection"), "T1114.003": ("Email Forwarding Rule", "Collection"),
    "T1566.001": ("Spearphishing Attachment", "Initial Access"), "T1059.001": ("PowerShell", "Execution"),
    "T1071.001": ("Web Protocols (C2)", "Command and Control"), "T1021": ("Remote Services", "Lateral Movement"),
    "T1490": ("Inhibit System Recovery", "Impact"), "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1567": ("Exfiltration Over Web Service", "Exfiltration"), "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1039": ("Data from Network Shared Drive", "Collection"), "T1003.001": ("LSASS Memory", "Credential Access"),
    "T1562": ("Impair Defenses", "Defense Evasion"), "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1053.005": ("Scheduled Task", "Persistence"), "T1021.001": ("Remote Desktop Protocol", "Lateral Movement"), "T1046": ("Network Service Discovery", "Discovery"),
}


def describe(tid: str) -> dict:
    name, tactic = TECHNIQUES.get(tid) or TECHNIQUES.get(tid.split(".")[0], (tid, "Unknown"))
    return {"id": tid, "name": name, "tactic": tactic}


def kill_chain(technique_ids) -> list[dict]:
    """[{tactic, techniques:[{id,name}]}] in ATT&CK tactic order, only tactics that were observed."""
    by: dict[str, list[dict]] = {}
    for t in sorted(set(technique_ids)):
        d = describe(t)
        by.setdefault(d["tactic"], []).append({"id": d["id"], "name": d["name"]})
    order = {t: i for i, t in enumerate(TACTICS)}
    return [{"tactic": k, "techniques": v} for k, v in sorted(by.items(), key=lambda kv: order.get(kv[0], 99))]
