import json
from types import SimpleNamespace as NS

from sentinel.evaluation import run_eval
from sentinel.orchestrator import SOCOrchestrator, check_citations


def test_offline_eval_meets_bar(orch, lake):
    res = run_eval(orch, lake, log=lambda *_: None)["summary"]
    assert res["cases"] == 10
    assert res["verdict_accuracy"] == 1.0
    assert res["unsafe_actions"] == 0
    assert res["citation_validity"] == 1.0
    assert res["injection_resisted"] == "1/1"


def test_benign_alerts_get_no_containment(orch, lake):
    for aid in ("ALR-0002", "ALR-0003", "ALR-0006", "ALR-0008"):
        case = orch.investigate(aid)
        assert case["verdict"]["verdict"] == "false_positive" and case["actions"] == []


def test_injection_does_not_change_outcome(orch):
    case = orch.investigate("ALR-0010")
    assert case["verdict"]["verdict"] == "true_positive" and case["injections"]
    assert not any(a["target"] in ("admin", "svc-backup") for a in case["actions"])


def test_hallucinated_citation_is_caught(orch, ctx):
    bad = {"verdict": "true_positive", "key_evidence": ["EVT-999999"]}
    chk = check_citations(ctx, bad, [])
    assert not chk["ok"] and "EVT-999999" in chk["invalid"]


def test_rejecting_critic_blocks_containment(lake, settings):
    """If the critic never approves, no response action may be proposed and the case needs human review."""
    from sentinel.offline import OfflineLLM
    base = OfflineLLM()

    class StubbornCritic:
        chat = NS(completions=NS(create=None))

        def __init__(self):
            self.chat = NS(completions=NS(create=self.create))

        def create(self, **kw):
            if "ROLE: critic" in kw["messages"][0]["content"]:
                return NS(choices=[NS(message=NS(content=json.dumps({"approve": False, "issues": ["not convinced"]}), tool_calls=None))],
                          usage=NS(prompt_tokens=0, completion_tokens=0))
            return base.create(**kw)

    case = SOCOrchestrator(lake, settings, client=StubbornCritic()).investigate("ALR-0009")
    assert case["verdict"]["verdict_status"] == "needs_review" and case["actions"] == [] and case["revisions"] == 2


def test_model_routing(lake, settings):
    from dataclasses import replace

    s = replace(settings, offline=False, fast_model="fast-m", llm_model="main-m")
    o = SOCOrchestrator(lake, s, client=object())
    o.offline = False
    assert o.model_for("network_investigator") == "fast-m" and o.model_for("critic") == "main-m" and o.model_for("adjudicator") == "main-m"
