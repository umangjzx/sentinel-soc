"""Tamper-evident audit trail: an append-only, hash-chained log of everything the agents and humans do.

Each entry stores sha256(prev_hash + canonical JSON of the entry), so editing or deleting any past row
breaks every later hash and `verify()` pinpoints where."""
from __future__ import annotations

import hashlib
import json
import threading

_LOCK = threading.Lock()
GENESIS = "0" * 64


def _digest(prev: str, seq: int, ts: str, actor: str, event: str, payload: str) -> str:
    body = json.dumps([seq, ts, actor, event, payload], separators=(",", ":"), sort_keys=True)
    return hashlib.sha256((prev + body).encode()).hexdigest()


def ensure_table(lake) -> None:
    lake.execute("""CREATE TABLE IF NOT EXISTS audit_log(seq BIGINT, ts VARCHAR, actor VARCHAR, event VARCHAR,
                    payload VARCHAR, prev_hash VARCHAR, hash VARCHAR)""")


def append(lake, actor: str, event: str, payload: dict | None = None) -> dict:
    from datetime import datetime, timezone
    with _LOCK:
        last = lake.query("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        seq, prev = (int(last.iloc[0].seq) + 1, last.iloc[0].hash) if len(last) else (1, GENESIS)
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        pl = json.dumps(payload or {}, default=str, sort_keys=True)
        h = _digest(prev, seq, ts, actor, event, pl)
        lake.execute("INSERT INTO audit_log VALUES (?,?,?,?,?,?,?)", [seq, ts, actor, event, pl, prev, h])
    return {"seq": seq, "hash": h}


def verify(lake) -> dict:
    rows = lake.query("SELECT * FROM audit_log ORDER BY seq").to_dict("records")
    prev = GENESIS
    for i, r in enumerate(rows, start=1):
        if r["seq"] != i:
            return {"ok": False, "count": len(rows), "broken_at": i, "reason": "missing or reordered entry"}
        if r["prev_hash"] != prev or r["hash"] != _digest(prev, r["seq"], r["ts"], r["actor"], r["event"], r["payload"]):
            return {"ok": False, "count": len(rows), "broken_at": r["seq"], "reason": "hash mismatch (entry was altered)"}
        prev = r["hash"]
    return {"ok": True, "count": len(rows), "head": prev[:16] if rows else None}


def tail(lake, n: int = 100) -> list[dict]:
    df = lake.query("SELECT seq, ts, actor, event, payload, hash FROM audit_log ORDER BY seq DESC LIMIT ?", [n])
    return [{**r, "payload": json.loads(r["payload"]), "hash": r["hash"][:12]} for r in df.to_dict("records")]
