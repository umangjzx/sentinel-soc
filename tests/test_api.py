import json

from fastapi.testclient import TestClient

from sentinel.api import create_app


def _investigate(c, aid):
    with c.stream("POST", f"/api/investigate/{aid}") as r:
        body = "".join(r.iter_text())
    return [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ") and line != "data: {}"]


def test_api_flow(lake, settings):
    c = TestClient(create_app(settings, lake))
    st = c.get("/api/status").json()
    assert st["mode"] == "offline" and st["audit"]["ok"]
    assert len(c.get("/api/alerts").json()) == 10
    events = _investigate(c, "ALR-0009")
    assert events[0]["type"] == "case_start" and events[-1]["type"] == "case_end"
    acts = c.get("/api/actions", params={"status": "PENDING_APPROVAL"}).json()
    assert {a["action"] for a in acts} == {"isolate_host", "disable_user"}
    isolate = next(a for a in acts if a["action"] == "isolate_host")
    assert isolate["approver"] == "IR Lead"
    assert c.post(f"/api/actions/{isolate['action_id']}/approve", json={"decided_by": "dana", "role": "IR Lead"}).json()["status"] == "APPROVED"
    assert c.post(f"/api/actions/{isolate['action_id']}/reject", json={"role": "IR Lead"}).status_code == 409
    assert c.get("/api/alerts/ALR-0009").json()["case"]["verdict"]["verdict"] == "true_positive"
    assert c.get("/api/alerts/ALR-0009/events").json()
    assert c.get("/").status_code == 200
    assert c.get("/api/status").json()["audit"]["ok"]
