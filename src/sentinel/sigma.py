"""Import Sigma rules (https://github.com/SigmaHQ/sigma) as Sentinel detections.

Supported subset: one `detection` block with named selections (a map = AND of fields, a list of maps = OR), field modifiers
`contains`, `startswith`, `endswith`, `all`, `re`, wildcards `*` and `?`, and a condition made of selection names, `and`, `or`,
`not`, parentheses, and `1 of`/`all of` over a name pattern or `them`. Anything else (aggregations, `near`, keyword lists,
unmapped fields) makes the rule skipped with a reason: it is never silently approximated.

Field values are escaped and field names come from a fixed map, so rule files cannot inject SQL.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

FIELD_MAP = {
    "image": "process", "originalfilename": "process", "parentimage": "parent_process", "commandline": "cmdline",
    "parentcommandline": "details", "targetfilename": "file_path", "user": "user_name", "username": "user_name",
    "computer": "host", "computername": "host", "hostname": "host", "destinationhostname": "dst_domain", "queryname": "dst_domain",
    "destinationip": "dst_ip", "destinationport": "dst_port", "sourceip": "src_ip", "eventaction": "action",
}
PATH_FIELDS = {"process", "parent_process"}
LEVELS = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


class Unsupported(ValueError):
    pass


@dataclass
class SigmaRule:
    rule_id: str
    title: str
    severity: str
    mitre: str
    where: str

    def sql(self) -> str:
        return ("SELECT MIN(ts), host, user_name, src_ip, NULL, COUNT(*), list(event_id ORDER BY ts)[1:3] FROM events "
                f"WHERE {self.where} GROUP BY host, user_name, src_ip")


def _lit(v) -> str:
    return "'" + str(v).replace("'", "''") + "'"


def _like_pattern(value: str, mode: str) -> str:
    esc = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    esc = esc.replace("*", "%").replace("?", "_") if mode == "eq" else esc
    return {"contains": f"%{esc}%", "startswith": f"{esc}%", "endswith": f"%{esc}", "eq": esc}[mode]


def _field_clause(key: str, value) -> str:
    name, *mods = key.split("|")
    col = FIELD_MAP.get(name.lower())
    if col is None:
        raise Unsupported(f"field {name!r} is not mapped to the event schema")
    mode = next((m for m in mods if m in ("contains", "startswith", "endswith", "re")), "eq")
    unknown = [m for m in mods if m not in ("contains", "startswith", "endswith", "re", "all")]
    if unknown:
        raise Unsupported(f"modifier {unknown[0]!r} is not supported")
    values = value if isinstance(value, list) else [value]
    clauses = []
    for v in values:
        if v is None:
            clauses.append(f"{col} IS NULL")
            continue
        s = str(v)
        if mode == "re":
            clauses.append(f"regexp_matches({col}, {_lit(s)})")
            continue
        if col in PATH_FIELDS and mode in ("endswith", "eq"):
            s = s.replace("/", "\\").split("\\")[-1]  # events store the bare image name, Sigma stores a full path
            if mode == "eq":
                mode_v, s = "eq", s
            else:
                mode_v = "endswith"
        else:
            mode_v = mode
        if col == "dst_port" and mode_v == "eq":
            clauses.append(f"dst_port = {int(s)}")
            continue
        if col in PATH_FIELDS and mode_v == "eq" and not any(c in s for c in "*?"):
            clauses.append(f"lower({col}) = {_lit(s.lower())}")
            continue
        clauses.append(f"CAST({col} AS VARCHAR) ILIKE {_lit(_like_pattern(s, mode_v))} ESCAPE '\\'")
    joiner = " AND " if "all" in mods else " OR "
    return "(" + joiner.join(clauses) + ")"


def _selection_sql(sel) -> str:
    if isinstance(sel, dict):
        return "(" + " AND ".join(_field_clause(k, v) for k, v in sel.items()) + ")"
    if isinstance(sel, list) and all(isinstance(x, dict) for x in sel):
        return "(" + " OR ".join(_selection_sql(x) for x in sel) + ")"
    raise Unsupported("keyword (free-text) selections are not supported")


_TOK = re.compile(r"\(|\)|[^\s()]+")


def _condition_sql(cond: str, sels: dict[str, str]) -> str:
    toks = _TOK.findall(cond)
    pos = 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def quant():  # "1 of selection*" / "all of them"
        q = take().lower()
        if take().lower() != "of":
            raise Unsupported("malformed quantifier")
        pat = take()
        names = list(sels) if pat.lower() == "them" else [n for n in sels if re.fullmatch(pat.replace("*", ".*"), n)]
        if not names:
            raise Unsupported(f"no selection matches {pat!r}")
        return "(" + (" OR " if q == "1" else " AND ").join(sels[n] for n in names) + ")"

    def atom():
        t = peek()
        if t is None:
            raise Unsupported("condition ended early")
        if t == "(":
            take()
            e = expr()
            if peek() != ")":
                raise Unsupported("unbalanced parentheses")
            take()
            return e
        if t == "not":
            take()
            return "NOT " + atom()
        if t in ("1", "all") and pos + 1 < len(toks) and toks[pos + 1].lower() == "of":
            return quant()
        name = take()
        if name not in sels:
            raise Unsupported(f"condition uses unknown selection {name!r}")
        return sels[name]

    def conj():
        e = atom()
        while peek() == "and":
            take()
            e = f"({e} AND {atom()})"
        return e

    def expr():
        e = conj()
        while peek() == "or":
            take()
            e = f"({e} OR {conj()})"
        return e

    out = expr()
    if pos != len(toks):
        raise Unsupported(f"unsupported condition syntax near {toks[pos]!r} (aggregations and 'near' are not supported)")
    return out


def parse_rule(doc: dict) -> SigmaRule:
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise Unsupported("no detection.condition")
    cond = det["condition"]
    if isinstance(cond, list):
        raise Unsupported("multiple conditions are not supported")
    if "|" in str(cond):
        raise Unsupported("aggregation conditions are not supported")
    sels = {k: _selection_sql(v) for k, v in det.items() if k not in ("condition", "timeframe")}
    where = _condition_sql(str(cond), sels)
    mitre = ",".join(t.split(".", 1)[1].upper() for t in doc.get("tags", []) if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t.lower()))
    rid = "SIG-" + hashlib.sha1(str(doc.get("id") or doc.get("title", "rule")).encode()).hexdigest()[:8].upper()  # stable, collision-resistant
    return SigmaRule(rid, str(doc.get("title", rid)), LEVELS.get(str(doc.get("level", "medium")).lower(), "medium"), mitre, where)


def load_rules(directory: str | Path) -> tuple[list[SigmaRule], list[tuple[str, str]]]:
    """Load every *.yml/*.yaml under `directory`. Returns (rules, [(file, reason skipped)])."""
    rules, skipped, seen = [], [], set()
    for f in sorted(Path(directory).rglob("*.y*ml")):
        try:
            for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
                if not isinstance(doc, dict):
                    continue
                r = parse_rule(doc)
                if r.rule_id in seen:
                    raise Unsupported(f"duplicate rule id {r.rule_id}")
                seen.add(r.rule_id)
                rules.append(r)
        except Unsupported as e:
            skipped.append((f.name, str(e)))
        except yaml.YAMLError as e:
            skipped.append((f.name, f"invalid YAML: {str(e)[:80]}"))
    return rules, skipped
