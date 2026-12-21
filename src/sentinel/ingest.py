"""Load real telemetry into the lake: Sysmon-style JSON Lines (e.g. OTRF/Security-Datasets exports) or CSV in Sentinel's schema.

Nothing is downloaded here: you point it at a file you already have. Sysmon event IDs mapped: 1 process create, 3 network
connection, 11 file create, 22 DNS query; other IDs are kept as generic `sysmon_<id>` edr events so they stay queryable.
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

COLUMNS = ["event_id", "ts", "source", "host", "user_name", "src_ip", "dst_ip", "dst_domain", "dst_port", "action", "outcome", "process",
           "parent_process", "cmdline", "bytes_out", "file_path", "details"]


def _first(d: dict, *keys):
    for k in keys:
        if d.get(k) not in (None, "", "-"):
            return d[k]
    return None


def _base(path) -> str | None:
    return str(path).replace("/", "\\").split("\\")[-1].lower() if path else None


def _user(u) -> str | None:
    return str(u).split("\\")[-1].lower() if u else None


def _sysmon_row(d: dict) -> dict | None:
    eid = _first(d, "EventID", "event_id", "EventId")
    ts = pd.to_datetime(_first(d, "UtcTime", "@timestamp", "EventTime", "TimeCreated", "timestamp"), errors="coerce", utc=True)
    if eid is None or pd.isna(ts):
        return None
    eid = int(eid)
    row = dict.fromkeys(COLUMNS)
    row.update(ts=ts.tz_convert(None), host=_first(d, "Hostname", "Computer", "host", "ComputerName"), user_name=_user(_first(d, "User", "user")),
               process=_base(_first(d, "Image")), parent_process=_base(_first(d, "ParentImage")), cmdline=_first(d, "CommandLine"),
               file_path=_first(d, "TargetFilename"), src_ip=_first(d, "SourceIp"), dst_ip=_first(d, "DestinationIp"),
               dst_domain=_first(d, "DestinationHostname", "QueryName"), bytes_out=0, outcome="success")
    port = _first(d, "DestinationPort")
    row["dst_port"] = int(port) if str(port).isdigit() else None
    if eid == 1:
        row.update(source="edr", action="process_start")
    elif eid == 3:
        row.update(source="network", action="connection")
    elif eid == 11:
        row.update(source="edr", action="file_create")
    elif eid == 22:
        row.update(source="dns", action="dns_query", process=row["process"])
    else:
        row.update(source="edr", action=f"sysmon_{eid}")
    return row


def load_events(path: str | Path, fmt: str = "sysmon") -> pd.DataFrame:
    path = Path(path)
    if fmt == "csv":
        df = pd.read_csv(path)
        missing = {"ts", "source"} - set(df.columns)
        if missing:
            raise ValueError(f"CSV is missing required columns: {sorted(missing)}")
        for c in COLUMNS:
            if c not in df.columns:
                df[c] = None
        df["ts"] = pd.to_datetime(df["ts"], utc=True, errors="coerce").dt.tz_convert(None)
        df["bytes_out"] = pd.to_numeric(df["bytes_out"], errors="coerce").fillna(0).astype(int)
        rows = df.dropna(subset=["ts"])[COLUMNS[1:]].to_dict("records")
    elif fmt == "sysmon":
        rows = []
        with path.open(encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = _sysmon_row(json.loads(line))
                except ValueError:
                    continue
                if r:
                    rows.append(r)
    else:
        raise ValueError(f"unknown format {fmt!r}: use sysmon or csv")
    if not rows:
        raise ValueError("no usable events found in the file")
    events = pd.DataFrame(rows).sort_values("ts", kind="stable").reset_index(drop=True)
    events["event_id"] = [f"EVT-{i:06d}" for i in range(1, len(events) + 1)]
    events["bytes_out"] = pd.to_numeric(events["bytes_out"], errors="coerce").fillna(0).astype(int)
    return events[COLUMNS]


def reference_tables(events: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """Minimal users/assets/threat_intel/ip_geo for a lake built from real events (nothing is invented: unknown stays 'unknown')."""
    hosts = sorted(h for h in events["host"].dropna().unique())
    users = sorted(u for u in events["user_name"].dropna().unique())
    return {
        "assets": pd.DataFrame({"host": hosts, "type": "unknown", "owner": "", "criticality": "medium", "ip": "", "tags": ""}),
        "users": pd.DataFrame({"user_name": users, "department": "", "role": "unknown", "is_privileged": False, "workstation": "", "notes": ""}),
        "threat_intel": pd.DataFrame({"indicator": pd.Series(dtype=str), "type": pd.Series(dtype=str), "category": pd.Series(dtype=str),
                                      "confidence": pd.Series(dtype=int), "note": pd.Series(dtype=str)}),
        "ip_geo": pd.DataFrame({"ip": pd.Series(dtype=str), "country": pd.Series(dtype=str), "org": pd.Series(dtype=str)}),
    }
