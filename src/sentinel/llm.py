"""LLM client factory (OpenAI-compatible) with automatic offline fallback."""
from __future__ import annotations

import os

from .config import Settings


class LLMNotConfigured(RuntimeError):
    pass


def llm_configured(settings: Settings) -> bool:
    if settings.offline:
        return False
    if settings.llm_provider == "databricks":
        return bool(os.getenv("DATABRICKS_HOST"))
    return bool(settings.llm_api_key)


def get_llm_client(settings: Settings):
    """Real client when configured, otherwise the deterministic offline analyst."""
    if not llm_configured(settings):
        from .offline import OfflineLLM

        return OfflineLLM()
    from openai import OpenAI

    p = settings.llm_provider.lower()
    if p == "databricks":
        try:
            from databricks.sdk import WorkspaceClient

            return WorkspaceClient().serving_endpoints.get_open_ai_client()
        except ImportError:
            host, token = os.getenv("DATABRICKS_HOST", "").rstrip("/"), os.getenv("DATABRICKS_TOKEN", "")
            if not host or not token:
                raise LLMNotConfigured("Set DATABRICKS_HOST and DATABRICKS_TOKEN or install databricks-sdk") from None
            return OpenAI(api_key=token, base_url=f"{host}/serving-endpoints")
    if p == "anthropic":  # Claude via Anthropic's OpenAI-compatible endpoint (needs an Anthropic API key)
        return OpenAI(api_key=settings.llm_api_key, base_url=settings.llm_base_url or "https://api.anthropic.com/v1/")
    if p == "azure":
        base = settings.llm_base_url.rstrip("/")
        if not base.endswith("/openai/v1"):
            base += "/openai/v1"
        return OpenAI(api_key=settings.llm_api_key, base_url=base + "/")
    return OpenAI(api_key=settings.llm_api_key, base_url=settings.llm_base_url or None)
