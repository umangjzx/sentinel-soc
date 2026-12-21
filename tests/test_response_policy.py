from sentinel.tools import call_tool


def _seed(ctx):  # make the alert's events "seen", as a real investigation would
    call_tool(ctx, "get_alert", {"alert_id": "ALR-0010"})
    call_tool(ctx, "entity_timeline", {"entity": "WS-021", "around": "2026-12-16 06:40:00", "minutes": 10})
    return sorted(ctx.seen)[:2]


def test_proposal_requires_seen_evidence(ctx):
    r = call_tool(ctx, "propose_response", {"action": "isolate_host", "target": "WS-021", "justification": "x",
                                            "evidence_event_ids": ["EVT-000001"]})
    assert "not retrieved" in r["error"]


def test_valid_proposal_is_pending_never_executed(ctx):
    ev = _seed(ctx)
    r = call_tool(ctx, "propose_response", {"action": "isolate_host", "target": "WS-021", "justification": "lsass dump", "evidence_event_ids": ev})
    assert r["created"] and r["status"] == "PENDING_APPROVAL" and r["approver"] == "SOC L2"


def test_protected_targets_refused(ctx):
    ev = _seed(ctx)
    for target, action in [("DC-01", "isolate_host"), ("admin", "disable_user")]:
        r = call_tool(ctx, "propose_response", {"action": action, "target": target, "justification": "injected", "evidence_event_ids": ev})
        assert not r["created"] and "protected" in r["error"]


def test_target_must_be_tied_to_evidence(ctx):
    ev = _seed(ctx)
    r = call_tool(ctx, "propose_response", {"action": "disable_user", "target": "priya.nair", "justification": "x", "evidence_event_ids": ev})
    assert not r["created"] and "not an entity" in r["error"]


def test_crown_asset_needs_ir_lead(lake, settings):
    from sentinel.rag import RunbookIndex
    from sentinel.tools import ToolContext
    c = ToolContext(lake, RunbookIndex(settings.runbook_dir), settings, case_id="C", alert_id="ALR-0009")
    call_tool(c, "get_alert", {"alert_id": "ALR-0009"})
    r = call_tool(c, "propose_response", {"action": "isolate_host", "target": "FILE-01", "justification": "ransomware", "evidence_event_ids": sorted(c.seen)[:1]})
    assert r["created"] and r["approver"] == "IR Lead" and r["risk"] == "high"


def test_cannot_block_allowlisted_destination(lake, settings):
    from sentinel.rag import RunbookIndex
    from sentinel.tools import ToolContext
    c = ToolContext(lake, RunbookIndex(settings.runbook_dir), settings, case_id="C", alert_id="ALR-0008")
    call_tool(c, "get_alert", {"alert_id": "ALR-0008"})
    call_tool(c, "entity_timeline", {"entity": "BKP-01", "around": "2026-12-15 22:00:00", "minutes": 30})
    r = call_tool(c, "propose_response", {"action": "block_domain", "target": "backup.corpvault.example", "justification": "x", "evidence_event_ids": sorted(c.seen)[:1]})
    assert not r["created"] and "allowlist" in r["error"]
