"""Shared OpenAI-compatible LLM configuration supporting free providers (Groq, Gemini) and OpenAI.

Resolves API keys from environment variables or a local gitignored .env file, and
automatically selects the matching base_url and default model so free tiers work
with zero extra configuration.
"""

import os

ENV_KEY_PRIORITY = ("GROQ_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "LLM_API_KEY")

GROQ_BASE_URL = "https://api.groq.com/openai/v1"
GROQ_DEFAULT_MODEL = "llama-3.3-70b-versatile"

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"
GEMINI_DEFAULT_MODEL = "gemini-flash-lite-latest"

OPENAI_DEFAULT_MODEL = "gpt-4o-mini"


def _read_dotenv() -> dict[str, str]:
    """Parse key=value pairs from repo root .env without overriding real env vars."""
    values: dict[str, str] = {}
    env_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env")
    if not os.path.exists(env_path):
        return values
    try:
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cleaned_val = v.strip().strip('"').strip("'")
                    if cleaned_val:
                        values[k.strip()] = cleaned_val
    except OSError:
        pass
    return values


def _get_setting(name: str, dotenv_vals: dict[str, str] | None = None) -> str:
    val = os.environ.get(name, "").strip()
    if val:
        return val
    if dotenv_vals is None:
        dotenv_vals = _read_dotenv()
    return dotenv_vals.get(name, "").strip()


def load_llm_api_key() -> str:
    """Resolve an API key from Groq, Gemini, OpenAI, or generic LLM_API_KEY."""
    dotenv_vals = _read_dotenv()
    for name in ENV_KEY_PRIORITY:
        val = _get_setting(name, dotenv_vals)
        if val:
            return val
    return ""


def infer_provider_settings(
    api_key: str,
    model: str | None = None,
    base_url: str | None = None,
) -> tuple[str, str | None]:
    """Return (model_name, base_url) tuned for Groq/Gemini free tiers or OpenAI."""
    dotenv_vals = _read_dotenv()
    explicit_base = (
        base_url
        or _get_setting("LLM_BASE_URL", dotenv_vals)
        or _get_setting("OPENAI_BASE_URL", dotenv_vals)
    )
    explicit_model = (
        model
        or _get_setting("LLM_MODEL", dotenv_vals)
        or _get_setting("OPENAI_MODEL", dotenv_vals)
    )

    if api_key.startswith("gsk_") or (
        api_key and api_key == _get_setting("GROQ_API_KEY", dotenv_vals)
    ):
        return explicit_model or GROQ_DEFAULT_MODEL, explicit_base or GROQ_BASE_URL

    if api_key.startswith(("AIza", "AQ.")) or (
        api_key and api_key == _get_setting("GEMINI_API_KEY", dotenv_vals)
    ):
        return explicit_model or GEMINI_DEFAULT_MODEL, explicit_base or GEMINI_BASE_URL

    return explicit_model or OPENAI_DEFAULT_MODEL, explicit_base or None
