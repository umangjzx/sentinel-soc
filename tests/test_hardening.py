
import pytest
from fastapi.testclient import TestClient

from sentinel import audit, metrics, policy
from sentinel.agents import _create_with_retry
from sentinel.api import create_app
from sentinel.incidents import build_incidents


# ---------------------------------------------------------------- audit chain
def test_audit_chain_detects_tampering(lake):
    for i in range(5):
        audit.append(lake, "t", "evt", {"i": i})
    assert audit.verify(lake)["ok"]
    lake.execute("UPDATE audit_log SET payload='{\"i\": 99}' WHERE seq=3")
    v = audit.verify(lake)
    assert not v["ok"] and v["broken_at"] == 3


def test_audit_detects_deleted_entry(lake):
    for i in range(4):
        audit.append(lake, "t", "evt", {"i": i})
    lake.execute("DELETE FROM audit_log WHERE seq=2")
    assert not audit.verify(lake)["ok"]


def test_investigation_is_audited(orch, lake):
    orch.investigate("ALR-0009")
    events = [e["event"] for e in audit.tail(lake, 50)]
    assert {"case_start", "action_proposed", "verdict", "case_end"} <= set(events)
    assert audit.verify(lake)["ok"]


# ---------------------------------------------------------------- roles / separation of duties
def test_role_hierarchy():
    assert policy.can_approve("IR Lead", "IR Lead") and policy.can_approve("IR Lead", "SOC L2")
    assert not policy.can_approve("SOC L2", "IR Lead") and not policy.can_approve("SOC Manager", "IR Lead")
    assert policy.can_approve("CISO", "SOC Manager")


def test_low_role_cannot_approve_high_risk_action(lake, settings):
    c = TestClient(create_app(settings, lake))
    c.post("/api/investigate/ALR-0009").read()
    acts = c.get("/api/actions", params={"status": "PENDING_APPROVAL"}).json()
    iso = next(a for a in acts if a["action"] == "isolate_host")
    r = c.post(f"/api/actions/{iso['action_id']}/approve", json={"decided_by": "eve", "role": "SOC L2"})
    assert r.status_code == 403
    assert "decision_denied" in [e["event"] for e in audit.tail(lake, 20)]
    assert c.post(f"/api/actions/{iso['action_id']}/approve", json={"role": "Intern"}).status_code == 422


# ---------------------------------------------------------------- API security
def test_token_required_for_mutations_only(lake, settings):
    c = TestClient(create_app(settings, lake, api_token="s3cret"))
    assert c.get("/api/alerts").status_code == 200
    assert c.post("/api/investigate/ALR-0006").status_code == 401
    assert c.post("/api/investigate/ALR-0006", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert c.post("/api/investigate/ALR-0006", headers={"Authorization": "Bearer s3cret"}).status_code == 200


def test_security_headers(lake, settings):
    r = TestClient(create_app(settings, lake)).get("/")
    assert r.headers["x-frame-options"] == "DENY" and "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_rate_limit(lake, settings):
    c = TestClient(create_app(settings, lake, rate_per_minute=3))
    codes = [c.post("/api/investigate/NOPE").status_code for _ in range(5)]
    assert codes[:3] == [404, 404, 404] and codes[3] == 429


def test_metrics_endpoint(lake, settings):
    c = TestClient(create_app(settings, lake))
    c.post("/api/investigate/ALR-0006").read()
    text = c.get("/metrics").text
    assert "sentinel_investigations_total" in text and "sentinel_pending_actions" in text


def test_unknown_alert_404_and_health(lake, settings):
    c = TestClient(create_app(settings, lake))
    assert c.get("/api/alerts/ALR-9999").status_code == 404 and c.get("/healthz").json() == {"ok": True}


# ---------------------------------------------------------------- incidents
def test_phish_and_ransomware_are_one_incident(orch, lake):
    for aid in ("ALR-0004", "ALR-0005", "ALR-0009", "ALR-0001", "ALR-0007"):
        orch.investigate(aid)
    incs = build_incidents(lake)
    multi = [i for i in incs if i["multi_stage"]]
    assert len(multi) == 1
    assert set(multi[0]["alerts"]) == {"ALR-0004", "ALR-0005", "ALR-0009"}
    tactics = [k["tactic"] for k in multi[0]["kill_chain"]]
    assert tactics.index("Initial Access") < tactics.index("Lateral Movement") < tactics.index("Impact")
    assert len(incs) == 3  # phish->ransomware, account takeover, exfiltration stay separate


# ---------------------------------------------------------------- retries
class _Flaky:
    def __init__(self, fails, exc):
        self.n, self.fails, self.exc = 0, fails, exc
        self.chat = type("C", (), {"completions": type("P", (), {"create": staticmethod(self.create)})})

    def create(self, **kw):
        self.n += 1
        if self.n <= self.fails:
            raise self.exc
        return "ok"


class _Http(Exception):
    def __init__(self, code):
        self.status_code = code


def test_retries_transient_errors(monkeypatch):
    monkeypatch.setattr("sentinel.agents.time.sleep", lambda s: None)
    c = _Flaky(2, _Http(429))
    assert _create_with_retry(c, {}) == "ok" and c.n == 3


def test_does_not_retry_client_errors(monkeypatch):
    monkeypatch.setattr("sentinel.agents.time.sleep", lambda s: None)
    c = _Flaky(5, _Http(400))
    with pytest.raises(_Http):
        _create_with_retry(c, {})
    assert c.n == 1


def test_metrics_render_format():
    metrics.inc("sentinel_tool_calls_total", 2)
    assert "# TYPE sentinel_tool_calls_total counter" in metrics.render()
