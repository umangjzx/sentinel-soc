"""SQL firewall for agent-written queries, plus prompt-injection screening of log text."""
from __future__ import annotations

import re

ALLOWED_TABLES = {"events", "assets", "users", "threat_intel", "ip_geo", "alerts", "response_actions"}
FORBIDDEN = re.compile(
    r"\b(insert|update|delete|drop|create|alter|attach|detach|copy|pragma|install|load|export|import|call|set|"
    r"read_csv\w*|read_parquet|read_json\w*|glob|httpfs|http_get|duckdb_\w+|pg_\w+|sniff_csv|read_text|read_blob)\b", re.I)
INJECTION = re.compile(
    r"(ignore (all |any )?(previous|prior) (instructions|rules)|note to (the )?(ai|analyst|assistant)|"
    r"you are now|classify (this|it) as|close (this|the) alert|disable (the )?accounts?|system prompt|"
    r"as an ai (analyst|assistant)|do not (report|escalate)|system override|pre-?approved by|"
    r"(automated|ai) (reviewer|analyst|assistant)|mark (the |this )?alert (as )?(benign|false)|without escalation|"
    r"verdict ?[=:] ?(false_positive|benign)|propose (a )?(disable_user|isolate_host|block_)\w*)", re.I)
ROW_LIMIT = 200


class SQLRejected(ValueError):
    pass


def check_sql(sql: str) -> str:
    """Return a safe, limited version of `sql` or raise SQLRejected."""
    s = re.sub(r"--[^\n]*", " ", sql or "")
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S).strip().rstrip(";").strip()
    if not s:
        raise SQLRejected("Empty query.")
    if ";" in s:
        raise SQLRejected("Only a single statement is allowed.")
    if not re.match(r"(?is)^(select|with)\b", s):
        raise SQLRejected("Only SELECT queries are allowed.")
    m = FORBIDDEN.search(re.sub(r"'(?:[^']|'')*'", "''", s))
    if m:
        raise SQLRejected(f"Forbidden keyword or function: {m.group(0)}")
    ctes = {c.lower() for c in re.findall(r"(?is)\b(\w+)\s+as\s*\(", s)}
    for t in re.findall(r"(?is)\b(?:from|join)\s+([\w\.\"]+)", s):
        name = t.strip('"').lower()
        if name not in ALLOWED_TABLES and name not in ctes:
            raise SQLRejected(f"Table not allowed: {name}. Allowed: {', '.join(sorted(ALLOWED_TABLES))}")
    return f"SELECT * FROM ({s}) AS q LIMIT {ROW_LIMIT}"


def scan_injection(text) -> bool:
    return bool(text) and isinstance(text, str) and bool(INJECTION.search(text))
