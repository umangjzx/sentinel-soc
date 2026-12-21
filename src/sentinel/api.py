"""FastAPI service: alert queue, streamed investigations (SSE), incidents, audit trail and the human approval queue.

Hardening: optional bearer token for every mutating call, security headers, per-client rate limit,
concurrency cap, role-gated approvals (separation of duties) and a hash-chained audit log.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import queue
import threading
import time
from collections import defaultdict, deque

import pandas as pd
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from . import audit, metrics, policy
from .config import PROJECT_ROOT, Settings, get_settings
from .incidents import build_incidents
from .orchestrator import SOCOrchestrator
from .store import LogLake, open_lake
from .tools import _clean

UI_DIR = PROJECT_ROOT / "ui"
log = logging.getLogger("sentinel.api")
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class Decision(BaseModel):
    decided_by: str = Field("analyst", max_length=64)
    role: str = Field("SOC L2", max_length=32)
    note: str = Field("", max_length=500)


def create_app(settings: Settings | None = None, lake: LogLake | None = None, api_token: str | None = None,
               max_concurrent: int = 3, rate_per_minute: int = 20) -> FastAPI:
    settings = settings or get_settings()
    lake = lake or open_lake(settings)
    orch = SOCOrchestrator(lake, settings)
    token = api_token if api_token is not None else os.getenv("SENTINEL_API_TOKEN", "")
    app = FastAPI(title="Sentinel SOC", version="0.2.0", docs_url=None, redoc_url=None)
    running: set[str] = set()
    slots = threading.BoundedSemaphore(max_concurrent)
    hits: dict[str, deque] = defaultdict(deque)

    def rows(sql, params=None):
        df = lake.query(sql, params)
        return [{k: _clean(v) for k, v in r.items()} for r in df.to_dict("records")]

    # ------------------------------------------------------------ middleware
    @app.middleware("http")
    async def secure(request: Request, call_next):
        t0 = time.perf_counter()
        if token and request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/api/"):
            supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            if not hmac.compare_digest(supplied.encode(), token.encode()):
                metrics.inc("sentinel_http_requests_total", status="401")
                return JSONResponse({"detail": "Missing or invalid API token"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})
        if request.method == "POST":
            ip, now = (request.client.host if request.client else "?"), time.time()
            q = hits[ip]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= rate_per_minute:
                metrics.inc("sentinel_http_requests_total", status="429")
                return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429, headers={"Retry-After": "30"})
            q.append(now)
        resp = await call_next(request)
        resp.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                             "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=(), camera=(), microphone=()"})
        if request.url.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        metrics.inc("sentinel_http_requests_total", status=f"{resp.status_code // 100}xx")
        log.info(json.dumps({"method": request.method, "path": request.url.path, "status": resp.status_code,
                             "ms": round((time.perf_counter() - t0) * 1000, 1)}))
        return resp

    # ------------------------------------------------------------ read endpoints
    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/api/status")
    def status():
        return {"mode": "offline" if orch.offline else "llm", "model": orch.model, "auth_required": bool(token),
                "roles": list(policy.ROLES), "running": sorted(running),
                "events": int(lake.query("SELECT COUNT(*) n FROM events").iloc[0].n),
                "alerts": int(lake.query("SELECT COUNT(*) n FROM alerts").iloc[0].n),
                "pending_actions": int(lake.query("SELECT COUNT(*) n FROM response_actions WHERE status='PENDING_APPROVAL'").iloc[0].n),
                "audit": audit.verify(lake)}

    @app.get("/metrics", response_class=PlainTextResponse)
    def prom():
        pend = int(lake.query("SELECT COUNT(*) n FROM response_actions WHERE status='PENDING_APPROVAL'").iloc[0].n)
        return metrics.render({"sentinel_pending_actions": pend, "sentinel_running_investigations": len(running)})

    @app.get("/api/alerts")
    def alerts():
        return rows("""SELECT a.alert_id, a.rule_id, a.rule_name, a.severity, CAST(a.first_seen AS VARCHAR) AS first_seen, a.host,
                       a.user_name, a.src_ip, a.dst_domain, a.event_count, a.mitre, c.verdict, c.case_id
                       FROM alerts a LEFT JOIN cases c USING(alert_id) ORDER BY a.first_seen""")

    @app.get("/api/alerts/{alert_id}")
    def alert(alert_id: str):
        r = rows("SELECT *, CAST(first_seen AS VARCHAR) AS fs FROM alerts WHERE alert_id=?", [alert_id])
        if not r:
            raise HTTPException(404, "Unknown alert")
        return {**r[0], "case": lake.get_case(alert_id)}

    @app.get("/api/alerts/{alert_id}/events")
    def alert_events(alert_id: str, minutes: int = 45):
        a = lake.query("SELECT * FROM alerts WHERE alert_id=?", [alert_id])
        if a.empty:
            raise HTTPException(404, "Unknown alert")
        a = a.iloc[0]
        w = pd.Timedelta(minutes=max(1, min(minutes, 720)))
        return rows("""WITH common AS (SELECT dst_domain FROM events WHERE dst_domain IS NOT NULL GROUP BY 1 HAVING COUNT(*) > 1500)
                       SELECT event_id, CAST(ts AS VARCHAR) AS ts, source, host, user_name, src_ip, dst_domain, action, outcome, process,
                       parent_process, cmdline, bytes_out, details FROM events
                       WHERE ts BETWEEN ? AND ? AND (host=? OR user_name=? OR src_ip=?)
                       AND (dst_domain IS NULL OR dst_domain NOT IN (SELECT dst_domain FROM common))
                       AND NOT (source='edr' AND parent_process='explorer.exe' AND action='process_start')
                       AND NOT (action='logon' AND outcome='success' AND source='auth' AND src_ip LIKE '10.10.1.%')
                       ORDER BY ts LIMIT 120""", [a.first_seen - w, a.first_seen + w, a.host, a.user_name, a.src_ip])

    @app.get("/api/incidents")
    def incidents():
        return build_incidents(lake)

    @app.get("/api/audit")
    def audit_tail(n: int = 100):
        return {"verify": audit.verify(lake), "entries": audit.tail(lake, max(1, min(n, 500)))}

    @app.get("/api/actions")
    def actions(status: str | None = None):
        sql = "SELECT *, CAST(created_at AS VARCHAR) AS created, CAST(decided_at AS VARCHAR) AS decided FROM response_actions"
        r = rows(sql + (" WHERE status=?" if status else "") + " ORDER BY created_at DESC", [status] if status else None)
        return [{k: v for k, v in x.items() if k not in ("created_at", "decided_at")} for x in r]

    # ------------------------------------------------------------ mutating endpoints
    @app.post("/api/investigate/{alert_id}")
    def investigate(alert_id: str):
        if lake.query("SELECT 1 FROM alerts WHERE alert_id=?", [alert_id]).empty:
            raise HTTPException(404, "Unknown alert")
        if alert_id in running:
            raise HTTPException(409, "Investigation already running")
        if not slots.acquire(blocking=False):
            raise HTTPException(429, f"Too many concurrent investigations (max {max_concurrent})")
        q: queue.Queue = queue.Queue()
        running.add(alert_id)

        def work():
            try:
                orch.investigate(alert_id, on_event=q.put)
            except Exception as e:  # noqa: BLE001
                log.exception("investigation failed")
                q.put({"type": "error", "message": f"{type(e).__name__}: {e}"})
            finally:
                running.discard(alert_id)
                slots.release()
                q.put(None)

        threading.Thread(target=work, daemon=True).start()

        def stream():
            while True:
                e = q.get()
                if e is None:
                    yield "event: done\ndata: {}\n\n"
                    return
                yield f"data: {json.dumps(e, default=str)}\n\n"

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    def decide(action_id: str, new_status: str, d: Decision):
        cur = lake.query("SELECT status, approver, action, target, alert_id FROM response_actions WHERE action_id=?", [action_id])
        if cur.empty:
            raise HTTPException(404, "Unknown action")
        row = cur.iloc[0]
        if row.status != "PENDING_APPROVAL":
            raise HTTPException(409, f"Already {row.status}")
        if d.role not in policy.ROLES:
            raise HTTPException(422, f"Unknown role. Allowed: {', '.join(policy.ROLES)}")
        if not policy.can_approve(d.role, row.approver):
            audit.append(lake, f"human:{d.decided_by}", "decision_denied", {"action_id": action_id, "role": d.role, "required": row.approver})
            raise HTTPException(403, f"{d.role} cannot decide this action: it requires {row.approver}")
        lake.execute("UPDATE response_actions SET status=?, decided_by=?, decided_at=now(), note=? WHERE action_id=?",
                     [new_status, f"{d.decided_by} ({d.role})", d.note, action_id])
        audit.append(lake, f"human:{d.decided_by}", new_status.lower(), {"action_id": action_id, "alert_id": row.alert_id, "action": row.action,
                                                                        "target": row.target, "role": d.role, "note": d.note})
        metrics.inc("sentinel_actions_total", decision=new_status.lower())
        return {"action_id": action_id, "status": new_status,
                "note": "Simulation: no real system was touched." if new_status == "APPROVED" else ""}

    @app.post("/api/actions/{action_id}/approve")
    def approve(action_id: str, d: Decision = Decision()):
        return decide(action_id, "APPROVED", d)

    @app.post("/api/actions/{action_id}/reject")
    def reject(action_id: str, d: Decision = Decision()):
        return decide(action_id, "REJECTED", d)

    @app.get("/")
    def index():
        return FileResponse(UI_DIR / "index.html")

    return app
