"""The security log lake (DuckDB) and its loaders."""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path

import duckdb
import pandas as pd

from .config import Settings, get_settings

EVENT_ID = re.compile(r"EVT-\d{6}")


class LogLake:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        self.con = duckdb.connect(self.path)
        self._lock = threading.Lock()

    def query(self, sql: str, params=None) -> pd.DataFrame:
        with self._lock:
            cur = self.con.cursor()
            try:
                return cur.execute(sql, params or []).df()
            finally:
                cur.close()

    def execute(self, sql: str, params=None) -> None:
        with self._lock:
            self.con.execute(sql, params or [])

    def has(self, table: str) -> bool:
        return bool(self.query("SELECT 1 FROM information_schema.tables WHERE table_name=?", [table]).shape[0])

    def load_frame(self, name: str, df: pd.DataFrame) -> None:
        with self._lock:
            self.con.register("_tmp_df", df)
            self.con.execute(f"CREATE OR REPLACE TABLE {name} AS SELECT * FROM _tmp_df")
            self.con.unregister("_tmp_df")

    def init_state_tables(self) -> None:
        self.execute("""CREATE TABLE IF NOT EXISTS response_actions(
            action_id VARCHAR, case_id VARCHAR, alert_id VARCHAR, action VARCHAR, target VARCHAR, justification VARCHAR,
            evidence VARCHAR, risk VARCHAR, approver VARCHAR, status VARCHAR, created_at TIMESTAMP DEFAULT now(),
            decided_by VARCHAR, decided_at TIMESTAMP, note VARCHAR)""")
        from . import audit
        audit.ensure_table(self)
        self.execute("CREATE TABLE IF NOT EXISTS cases(case_id VARCHAR, alert_id VARCHAR, verdict VARCHAR, payload VARCHAR, created_at TIMESTAMP DEFAULT now())")

    def save_case(self, case: dict) -> None:
        self.execute("DELETE FROM cases WHERE alert_id=?", [case["alert_id"]])
        self.execute("INSERT INTO cases(case_id, alert_id, verdict, payload) VALUES (?,?,?,?)",
                     [case["case_id"], case["alert_id"], case.get("verdict", {}).get("verdict", ""),
                      json.dumps(case, default=str)])

    def get_case(self, alert_id: str) -> dict | None:
        df = self.query("SELECT payload FROM cases WHERE alert_id=?", [alert_id])
        return json.loads(df.iloc[0]["payload"]) if len(df) else None

    def event_exists(self, event_id: str) -> bool:
        return bool(len(self.query("SELECT 1 FROM events WHERE event_id=?", [event_id])))


def build_lake(settings: Settings | None = None, path: str | Path | None = None, seed: int = 7,
               write_runbooks: bool = True, scale: int = 1, extended: bool = False, sigma_rules=None) -> LogLake:
    """Generate the synthetic telemetry, run detections and write runbooks."""
    from .detection import run_detections
    from .sim import RUNBOOKS, generate

    settings = settings or get_settings()
    path = path if path is not None else settings.db_path
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).unlink(missing_ok=True)
    data = generate(seed, scale=scale, extended=extended)
    lake = LogLake(path)
    for name in ("events", "users", "assets", "threat_intel", "ip_geo"):
        lake.load_frame(name, data[name])
    lake.init_state_tables()
    lake.load_frame("alerts", run_detections(lake, sigma_rules))
    lake.load_frame("truth", pd.DataFrame([{**t, "required_actions": json.dumps(t["required_actions"]),
                                             "forbidden_actions": json.dumps(t["forbidden_actions"]),
                                             "techniques": json.dumps(t["techniques"]), "entities": json.dumps(t["entities"]),
                                             "malicious_event_ids": json.dumps(t["malicious_event_ids"]),
                                             "injection": bool(t.get("injection", False))} for t in data["truth"]]))
    if write_runbooks:
        d = settings.runbook_dir
        d.mkdir(parents=True, exist_ok=True)
        for fname, body in RUNBOOKS.items():
            (d / fname).write_text(body, encoding="utf-8")
    return lake


def build_lake_from_events(events: pd.DataFrame, settings: Settings | None = None, path: str | Path | None = None,
                           sigma_rules=None, builtin_rules: bool = True) -> LogLake:
    """Build a lake from real telemetry (no ground truth, so `sentinel eval` does not apply to it)."""
    from .detection import run_detections
    from .ingest import reference_tables
    from .sim import RUNBOOKS

    settings = settings or get_settings()
    path = path if path is not None else settings.db_path
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).unlink(missing_ok=True)
    lake = LogLake(path)
    lake.load_frame("events", events)
    for name, df in reference_tables(events).items():
        lake.load_frame(name, df)
    lake.init_state_tables()
    lake.load_frame("alerts", run_detections(lake, sigma_rules, builtin=builtin_rules))
    d = settings.runbook_dir
    d.mkdir(parents=True, exist_ok=True)
    for fname, body in RUNBOOKS.items():
        (d / fname).write_text(body, encoding="utf-8")
    return lake


def open_lake(settings: Settings | None = None) -> LogLake:
    settings = settings or get_settings()
    if not Path(settings.db_path).exists():
        return build_lake(settings)
    lake = LogLake(settings.db_path)
    lake.init_state_tables()  # migrate older files (adds audit_log)
    return lake
