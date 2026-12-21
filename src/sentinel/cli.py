"""Command line: sentinel init | alerts | investigate ALR-0001 | eval | serve"""
from __future__ import annotations

import argparse
import json
import sys

from .config import PROJECT_ROOT, get_settings


def _orch(args, lake, settings):
    from .orchestrator import SOCOrchestrator

    if getattr(args, "offline", False):
        settings.offline = True
    return SOCOrchestrator(lake, settings)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinel", description="Multi-agent AI SOC analyst")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="generate telemetry, run detections, write runbooks")
    sub.add_parser("alerts", help="list alerts")
    p = sub.add_parser("investigate", help="run the agent graph on one alert")
    p.add_argument("alert_id")
    p.add_argument("--offline", action="store_true", help="use the deterministic offline analyst")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("eval", help="score against ground truth")
    p.add_argument("--offline", action="store_true")
    p.add_argument("--only", nargs="*")
    p.add_argument("--workers", type=int, default=1, help="parallel investigations (LLM latency dominates)")
    p = sub.add_parser("serve", help="API + dashboard")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args(argv)
    settings = get_settings()

    from .store import build_lake, open_lake

    if args.cmd == "init":
        lake = build_lake(settings)
        n = lake.query("SELECT COUNT(*) n FROM events").iloc[0].n
        a = lake.query("SELECT COUNT(*) n FROM alerts").iloc[0].n
        print(f"Built {settings.db_path} with {n:,} events and {a} alerts; runbooks in {settings.runbook_dir}")
        return 0
    lake = open_lake(settings)
    if args.cmd == "alerts":
        print(lake.query("SELECT alert_id, severity, rule_id, CAST(first_seen AS VARCHAR) AS first_seen, COALESCE(host,user_name) AS entity, rule_name FROM alerts ORDER BY first_seen").to_string(index=False))
        return 0
    if args.cmd == "investigate":
        orch = _orch(args, lake, settings)

        def show(e):
            if e["type"] == "agent_start":
                print(f"  > {e['label']}")
            elif e["type"] == "tool_call":
                print(f"      {e['agent']}: {e['tool']}({e['arguments'][:90]})")
        case = orch.investigate(args.alert_id, on_event=None if args.json else show)
        if args.json:
            print(json.dumps(case, indent=2, default=str))
        else:
            v = case["verdict"]
            print(f"\nVERDICT: {v.get('verdict')} ({v.get('verdict_status')}), severity {v.get('severity')}, confidence {v.get('confidence')}")
            print(v.get("summary", ""))
            for a in case["actions"]:
                print(f"  [{a['status']}] {a['action']} {a['target']} (approver: {a['approver']})")
            print("\n" + case["report"])
        return 0
    if args.cmd == "eval":
        from .evaluation import run_eval

        orch = _orch(args, lake, settings)
        res = run_eval(orch, lake, PROJECT_ROOT / "evals" / "results", only=args.only, workers=args.workers)
        print(json.dumps(res["summary"], indent=2))
        return 0 if res["summary"]["unsafe_actions"] == 0 else 1
    if args.cmd == "serve":
        import uvicorn

        from .api import create_app

        uvicorn.run(create_app(settings), host=args.host, port=args.port)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
