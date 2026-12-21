import pytest

from sentinel.config import get_settings
from sentinel.orchestrator import SOCOrchestrator
from sentinel.rag import RunbookIndex
from sentinel.store import build_lake
from sentinel.tools import ToolContext


@pytest.fixture(scope="session")
def settings(tmp_path_factory):
    return get_settings(offline=True, runbook_dir=tmp_path_factory.mktemp("runbooks"))


@pytest.fixture()
def lake(settings):
    return build_lake(settings, path=":memory:")


@pytest.fixture()
def orch(lake, settings):
    return SOCOrchestrator(lake, settings)


@pytest.fixture()
def ctx(lake, settings):
    return ToolContext(lake, RunbookIndex(settings.runbook_dir), settings, case_id="CASE-T", alert_id="ALR-0010")
