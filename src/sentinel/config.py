"""Runtime settings from environment variables (and a local .env file)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

try:
    from dotenv import load_dotenv

    load_dotenv(PROJECT_ROOT / ".env")
    if os.getenv("SENTINEL_ENV_FILE"):
        load_dotenv(os.environ["SENTINEL_ENV_FILE"], override=False)
except ImportError:  # pragma: no cover
    pass

try:  # trust the OS certificate store (antivirus HTTPS inspection); verification stays on
    import truststore

    truststore.inject_into_ssl()
except ImportError:  # pragma: no cover
    pass


def _env(name: str, default: str = "") -> str:
    v = os.getenv(name)
    return v.strip() if v and v.strip() else default


@dataclass
class Settings:
    llm_provider: str = field(default_factory=lambda: _env("LLM_PROVIDER", "openai"))
    llm_api_key: str = field(default_factory=lambda: _env("LLM_API_KEY") or (_env("ANTHROPIC_API_KEY") if _env("LLM_PROVIDER") == "anthropic" else ""))
    # no OPENAI_API_KEY fallback: LLM use is opt-in; ANTHROPIC_API_KEY is only read when LLM_PROVIDER=anthropic
    llm_base_url: str = field(default_factory=lambda: _env("LLM_BASE_URL"))
    llm_model: str = field(default_factory=lambda: _env("LLM_MODEL", "gpt-4.1-mini"))
    fast_model: str = field(default_factory=lambda: _env("SENTINEL_FAST_MODEL"))
    offline: bool = field(default_factory=lambda: _env("SENTINEL_OFFLINE", "0") == "1")
    context_pack: bool = field(default_factory=lambda: _env("SENTINEL_CONTEXT_PACK", "1") == "1")
    agent_max_steps: int = field(default_factory=lambda: int(_env("AGENT_MAX_STEPS", "8")))
    db_path: Path = field(default_factory=lambda: Path(_env("SENTINEL_DB", str(PROJECT_ROOT / "data" / "lake.duckdb"))))
    runbook_dir: Path = field(default_factory=lambda: Path(_env("SENTINEL_RUNBOOKS", str(PROJECT_ROOT / "data" / "runbooks"))))
    as_of: str = "2026-12-17T00:00:00Z"


def get_settings(**overrides) -> Settings:
    s = Settings()
    for k, v in overrides.items():
        if not hasattr(s, k):
            raise AttributeError(k)
        setattr(s, k, v)
    return s
