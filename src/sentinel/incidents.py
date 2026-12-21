"""Correlate alerts into incidents: true-positive cases that share an entity (host, user, IP, domain) are one story."""
from __future__ import annotations

import json
import re

from .mitre import kill_chain

SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _known_entities(lake) -> set[str]:
    ents = set(lake.query("SELECT host FROM assets").host) | set(lake.query("SELECT user_name FROM users").user_name)
    ents |= set(lake.query("SELECT indicator FROM threat_intel WHERE category <> 'allowlist'").indicator)
    return ents


def case_entities(case: dict, known: set[str]) -> set[str]:
    a, v = case["alert"], case["verdict"]
    ents = {str(a.get(k)) for k in ("host", "user_name", "src_ip", "dst_domain") if a.get(k)}
    ents |= {str(e) for e in v.get("affected_entities", [])}
    text = " ".join(f.get("claim", "") for s in case["specialists"].values() for f in s.get("findings", []) if f.get("stance") == "malicious")
    ents |= {e for e in known if e in text}
    ents |= set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))
    # shared infrastructure should not glue unrelated incidents together
    return {e for e in ents if e not in ("DC-01", "admin") and not e.startswith("10.10.0.")}


def build_incidents(lake) -> list[dict]:
    cases = []
    for r in lake.query("SELECT payload FROM cases").to_dict("records"):
        c = json.loads(r["payload"])
        if c["verdict"].get("verdict") == "true_positive":
            cases.append(c)
    known = _known_entities(lake)
    ents = [case_entities(c, known) for c in cases]
    parent = list(range(len(cases)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(cases)):
        for j in range(i + 1, len(cases)):
            if ents[i] & ents[j]:
                parent[find(i)] = find(j)
    groups: dict[int, list[int]] = {}
    for i in range(len(cases)):
        groups.setdefault(find(i), []).append(i)
    out = []
    for idxs in groups.values():
        cs = sorted((cases[i] for i in idxs), key=lambda c: str(c["alert"].get("first_seen")))
        techs = {t for c in cs for t in c["verdict"].get("mitre", [])}
        shared = set.union(*[ents[i] for i in idxs]) if idxs else set()
        out.append({
            "alerts": [c["alert_id"] for c in cs], "first_seen": str(cs[0]["alert"].get("first_seen")),
            "last_seen": str(cs[-1]["alert"].get("first_seen")),
            "severity": max((c["verdict"].get("severity", "low") for c in cs), key=lambda s: SEV.get(s, 0)),
            "entities": sorted(shared), "kill_chain": kill_chain(techs),
            "narrative": [{"alert_id": c["alert_id"], "summary": c["verdict"].get("summary", "")[:260]} for c in cs],
            "pending_actions": sum(1 for c in cs for a in c["actions"]),
            "multi_stage": len(cs) > 1 and len({c["alert"].get("rule_id") for c in cs}) > 1})
    out.sort(key=lambda i: (-SEV.get(i["severity"], 0), i["first_seen"]))
    for inc in out:
        inc["incident_id"] = "INC-" + inc["alerts"][0][-4:]
    return out
