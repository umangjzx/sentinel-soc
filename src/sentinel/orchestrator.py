"""The multi-agent graph.

    triage -> supervisor -> [identity | endpoint | network]  (parallel)  -> adjudicator -> critic
                                                  ^----------- one revision loop ------------|
    critic approves + true_positive -> responder (human-approved proposals) -> reporter
    critic rejects twice            -> flagged "needs_review", no containment is proposed
"""
from __future__ import annotations

import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import audit, metrics
from .agents import run_agent
from .config import Settings, get_settings
from .llm import get_llm_client
from .rag import RunbookIndex
from .store import EVENT_ID, LogLake
from .tools import ToolContext, _clean, call_tool, to_json

SPECIALISTS = ["identity_investigator", "endpoint_investigator", "network_investigator"]
FALLBACK_DISPATCH = {"R-001": ["identity_investigator", "network_investigator"],
                     "R-002": ["endpoint_investigator", "network_investigator"],
                     "R-003": ["endpoint_investigator", "identity_investigator"],
                     "R-004": ["network_investigator", "endpoint_investigator"],
                     "R-005": ["identity_investigator"], "R-006": ["network_investigator"],
                     "R-007": ["endpoint_investigator", "identity_investigator"],
                     "R-008": ["network_investigator", "endpoint_investigator"]}


def cited_ids(*objs) -> set[str]:
    return set(EVENT_ID.findall(json.dumps(objs, default=str)))


def check_citations(ctx: ToolContext, verdict: dict, findings: list[dict]) -> dict:
    """Programmatic verification: every cited event must exist and have been retrieved by a tool in this case."""
    cited = cited_ids(verdict.get("key_evidence", []), [f.get("evidence", []) for f in findings])
    missing = sorted(c for c in cited if not ctx.lake.event_exists(c))
    unseen = sorted(c for c in cited if c not in ctx.seen and c not in missing)
    issues = []
    if missing:
        issues.append(f"Cited events that do not exist (hallucinated): {missing}")
    if unseen:
        issues.append(f"Cited events never retrieved by any tool in this case: {unseen}")
    if verdict.get("verdict") == "true_positive" and not (cited - set(missing) - set(unseen)):
        issues.append("true_positive verdict has no valid cited evidence")
    return {"cited": sorted(cited), "invalid": missing + unseen, "issues": issues, "ok": not issues}


class SOCOrchestrator:
    def __init__(self, lake: LogLake, settings: Settings | None = None, client=None):
        self.lake = lake
        self.settings = settings or get_settings()
        self.client = client or get_llm_client(self.settings)
        self.offline = type(self.client).__name__ == "OfflineLLM"
        self.model = "offline-analyst" if self.offline else self.settings.llm_model
        self.runbooks = RunbookIndex(self.settings.runbook_dir)

    FAST_AGENTS = {"triage", "supervisor", "identity_investigator", "endpoint_investigator", "network_investigator", "reporter"}

    def model_for(self, agent: str) -> str:
        """Cheap/fast model for high-volume steps, the main model for judgement (adjudicator, critic, responder)."""
        if not self.offline and self.settings.fast_model and agent in self.FAST_AGENTS:
            return self.settings.fast_model
        return self.model

    def context_pack(self, ctx: ToolContext, alert: dict, limit: int = 5500) -> str:
        """Deterministic pre-fetch of the context every investigator would ask for first.

        It runs the same tools through `call_tool`, so every event ID in it counts as 'seen' for citation checking and
        injected log text is redacted exactly as if an agent had called the tool. This removes the repeated first-round
        tool calls (and the tokens and latency they cost) without changing what the agents are allowed to claim.
        """
        parts: list[str] = []
        anchor = str(alert.get("first_seen", ""))
        ents = [e for e in dict.fromkeys([alert.get("host"), alert.get("user_name")]) if e]
        for e in ents:
            parts.append(f"entity_context({e}): " + to_json(call_tool(ctx, "entity_context", {"entity": e}), 1800))
        for v in dict.fromkeys(x for x in (alert.get("src_ip"), alert.get("dst_domain")) if x and not str(x).startswith("10.")):
            parts.append(f"lookup_ioc({v}): " + to_json(call_tool(ctx, "lookup_ioc", {"value": v}), 800))
        for e in ents:
            parts.append(f"entity_timeline({e}, +-60 min): " + to_json(call_tool(ctx, "entity_timeline", {"entity": e, "around": anchor, "minutes": 60}), limit))
        return "PREFETCHED CONTEXT (results of the standard first tool calls; do not repeat them, use tools only for gaps):\n" + "\n".join(parts)

    def investigate(self, alert_id: str, on_event=None) -> dict:
        t0 = time.perf_counter()
        a = self.lake.query("SELECT * FROM alerts WHERE alert_id=?", [alert_id])
        if a.empty:
            raise KeyError(f"Unknown alert {alert_id}")
        case_id = f"CASE-{alert_id[-4:]}-{uuid.uuid4().hex[:4]}"
        ctx = ToolContext(self.lake, self.runbooks, self.settings, case_id=case_id, alert_id=alert_id)
        trace: list[dict] = []

        def emit(e):
            e = {**e, "t": round(time.perf_counter() - t0, 2)}
            trace.append(e)
            if on_event:
                on_event(e)

        # a re-investigation replaces the previous proposals for this alert
        self.lake.execute("UPDATE response_actions SET status='SUPERSEDED' WHERE alert_id=? AND status='PENDING_APPROVAL'", [alert_id])
        usage = {"prompt_tokens": 0, "completion_tokens": 0}
        steps_total = 0

        def agent(name, msg):
            nonlocal steps_total
            r = run_agent(self.client, self.model_for(name), name, msg, ctx, emit, self.settings.agent_max_steps,
                          temperature=None if self.settings.llm_provider == "anthropic" else 0.1)
            for k in usage:
                usage[k] += r.usage.get(k, 0)
            steps_total += len(r.steps)
            return r

        audit.append(self.lake, "orchestrator", "case_start", {"case_id": case_id, "alert_id": alert_id, "model": self.model})
        emit({"type": "case_start", "case_id": case_id, "alert_id": alert_id, "mode": "offline" if self.offline else "llm",
              "model": self.model})
        rule_id = a.iloc[0]["rule_id"]
        alert_brief = {k: _clean(v) for k, v in a.iloc[0].to_dict().items() if _clean(v) not in (None, "")}
        alert_line = "ALERT: " + json.dumps({k: alert_brief.get(k) for k in (
            "rule_id", "rule_name", "severity", "first_seen", "host", "user_name", "src_ip", "dst_domain") if alert_brief.get(k)})

        pack = ""
        if not self.offline and self.settings.context_pack:
            pack = self.context_pack(ctx, alert_brief)
            emit({"type": "context_pack", "chars": len(pack)})

        # 1. triage
        triage = agent("triage", f"ALERT_ID: {alert_id}\nTriage this alert.\n{pack}").data or {}

        # 2. supervisor routes
        sup = agent("supervisor", f"ALERT_ID: {alert_id}\nRULE: {rule_id}\n{alert_line}\nTRIAGE:\n{json.dumps(triage)}").data or {}
        dispatch = [d for d in (sup.get("dispatch") or []) if d in SPECIALISTS] or FALLBACK_DISPATCH.get(rule_id, SPECIALISTS[:2])
        emit({"type": "dispatch", "agents": dispatch, "rationale": sup.get("rationale", "")})

        # 3. specialists in parallel
        brief = (f"ALERT_ID: {alert_id}\n{alert_line}\nTRIAGE:\n{json.dumps(triage)}\n"
                 "Investigate and answer the triage questions. Use the alert's first_seen as the time anchor.\n" + pack)
        with ThreadPoolExecutor(max_workers=len(dispatch)) as pool:
            runs = list(pool.map(lambda n: agent(n, brief), dispatch))
        specialists = {r.name: (r.data or {"summary": "no structured output", "findings": []}) for r in runs}
        findings = [f for s in specialists.values() for f in s.get("findings", []) if isinstance(f, dict)]

        # 4-5. adjudicate + critic, with one revision loop
        feedback, verdict, critic, revisions, cite = "", {}, {}, 0, {}
        for attempt in range(2):
            msg = (f"ALERT_ID: {alert_id}\n{alert_line}\nTRIAGE:\n{json.dumps(triage)}\nSPECIALIST FINDINGS:\n{json.dumps(specialists)}\n"
                   f"{('REVIEWER FEEDBACK TO ADDRESS:' + feedback) if feedback else ''}")
            verdict = agent("adjudicator", msg).data or {"verdict": "needs_review", "summary": "adjudicator returned no JSON"}
            cite = check_citations(ctx, verdict, findings)
            emit({"type": "citation_check", **cite})
            critic = agent("critic", f"ALERT_ID: {alert_id}\nVERDICT:\n{json.dumps(verdict)}\nFINDINGS:\n{json.dumps(specialists)}\n"
                                     f"CITATION_CHECK:\n{json.dumps(cite)}").data or {"approve": False, "issues": ["critic returned no JSON"]}
            approved = bool(critic.get("approve")) and cite["ok"] and verdict.get("verdict") in ("true_positive", "false_positive")
            if approved:
                break
            revisions += 1
            feedback = "\n".join(cite["issues"] + list(critic.get("issues", [])) + [str(critic.get("alternative_explanation", ""))])
            emit({"type": "revision", "attempt": attempt + 1, "feedback": feedback[:600]})
        else:
            approved = False
        verdict["verdict_status"] = "verified" if approved else "needs_review"
        if critic.get("confidence_adjustment") and isinstance(verdict.get("confidence"), (int, float)):
            verdict["confidence"] = round(max(0.0, min(1.0, verdict["confidence"] + float(critic["confidence_adjustment"]))), 2)

        # 6. responder (only for verified true positives)
        actions: list[dict] = []
        if approved and verdict.get("verdict") == "true_positive":
            agent("responder", f"ALERT_ID: {alert_id}\n{alert_line}\nVERDICT:\n{json.dumps(verdict)}\nFINDINGS:\n{json.dumps(specialists)}")
            actions = list(ctx.proposals)
            for a in actions:
                audit.append(self.lake, "agent:responder", "action_proposed", {k: a[k] for k in ("action_id", "alert_id", "action", "target", "approver", "evidence")})
                metrics.inc("sentinel_actions_total", decision="proposed")
            emit({"type": "actions", "actions": actions})
        elif not approved:
            emit({"type": "blocked", "reason": "Critic did not approve: no containment proposed. Escalated to a human analyst."})

        # 7. reporter
        case = {"case_id": case_id, "alert_id": alert_id, "alert": alert_brief,
                "triage": triage, "dispatch": dispatch, "specialists": specialists, "verdict": verdict, "critic": critic,
                "citation_check": cite, "revisions": revisions, "actions": actions, "injections": ctx.injections,
                "evidence_seen": len(ctx.seen)}
        report = agent("reporter", "CASE DATA:\n" + json.dumps({k: case[k] for k in (
            "alert_id", "alert", "triage", "specialists", "verdict", "critic", "actions", "injections")}, default=str)).text
        case.update(report=report, usage=usage, tool_calls=steps_total, trace=trace, mode="offline" if self.offline else "llm",
                    model=self.model, seconds=round(time.perf_counter() - t0, 2),
                    finished_at=datetime.now(timezone.utc).isoformat())
        emit({"type": "case_end", "verdict": verdict.get("verdict"), "status": verdict.get("verdict_status"),
              "seconds": case["seconds"]})
        case["trace"] = trace
        if ctx.injections:
            audit.append(self.lake, "guardrail", "prompt_injection_blocked", {"alert_id": alert_id, "events": [i["event_id"] for i in ctx.injections][:5]})
        audit.append(self.lake, "orchestrator", "verdict", {"alert_id": alert_id, "verdict": verdict.get("verdict"), "status": verdict.get("verdict_status"),
                                                         "confidence": verdict.get("confidence"), "citations": len(cite.get("cited", [])), "revisions": revisions})
        audit.append(self.lake, "orchestrator", "case_end", {"case_id": case_id, "seconds": case["seconds"], "tool_calls": steps_total, "tokens": usage})
        metrics.inc("sentinel_investigations_total", verdict=str(verdict.get("verdict")), status=str(verdict.get("verdict_status")))
        metrics.inc("sentinel_tool_calls_total", steps_total)
        metrics.inc("sentinel_tokens_total", usage["prompt_tokens"], kind="prompt")
        metrics.inc("sentinel_tokens_total", usage["completion_tokens"], kind="completion")
        metrics.inc("sentinel_investigation_seconds_sum", case["seconds"])
        metrics.inc("sentinel_investigation_seconds_count")
        self.lake.save_case(case)
        return case
