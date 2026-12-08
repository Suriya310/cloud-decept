"""
Configuration for Stream Processor
Loads settings from environment variables with sensible defaults.
"""

from pydantic_settings import BaseSettings
from typing import List, Optional


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Redis
    redis_url: str = "redis://redis:6379"
    consumer_group: str = "ai_processor"
    consumer_name: Optional[str] = None  # Auto-generated if not set
    batch_size: int = 10
    timeout_seconds: int = 10

    # Processing control
    enabled: bool = True
    from_id: str = "$"  # Start from new events only ($ = new events, 0 = from beginning)

    # AI Service URLs
    intent_engine_url: str = "http://intent-engine:8001"
    adaptive_engine_url: str = "http://adaptive-engine:8002"
    threat_intel_url: str = "http://threat-intel:8005"
    event_collector_url: str = "http://event-collector:8000"

    # HTTP Client
    http_timeout_seconds: int = 3
    max_retries: int = 0
    retry_backoff_seconds: float = 1.0

    # Session aggregation
    session_debounce_seconds: int = 30
    max_batch_commands: int = 50

    # Retry settings
    max_retries: int = 0
    retry_backoff_seconds: float = 1.0

    # Stream names
    honeypot_sessions_stream: str = "honeypot:sessions"
    honeypot_commands_stream: str = "honeypot:commands"
    honeypot_auth_stream: str = "honeypot:auth"
    honeypot_files_stream: str = "honeypot:files"

    intent_predictions_stream: str = "intent:predictions"
    adaptive_actions_stream: str = "adaptive:actions"
    threat_intelligence_stream: str = "threat:intelligence"
    llm_requests_stream: str = "llm:requests"
    llm_responses_stream: str = "llm:responses"

    # Aliases for processor compatibility
    INTENT_PREDICTIONS_STREAM: str = "intent:predictions"
    ADAPTIVE_ACTIONS_STREAM: str = "adaptive:actions"
    THREAT_INTELLIGENCE_STREAM: str = "threat:intelligence"
    HONEYPOT_SESSIONS_STREAM: str = "honeypot:sessions"
    HONEYPOT_COMMANDS_STREAM: str = "honeypot:commands"
    HONEYPOT_AUTH_STREAM: str = "honeypot:auth"
    HONEYPOT_FILES_STREAM: str = "honeypot:files"

    consumer_group: str = "ai_processor"

    # Finding A: approximate MAXLEN cap for streams this service publishes to
    # (intent:predictions, threat:intelligence, adaptive:actions). Keeps Redis
    # memory bounded under maxmemory-policy noeviction.
    output_stream_maxlen: int = 10000

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


import logging
import os

# Compose passes AI_PROCESSOR_* variables, but the fields above are read from
# their unprefixed names (CONSUMER_NAME, FROM_ID, ...). Without this mapping the
# AI_PROCESSOR_* values were silently ignored: notably AI_PROCESSOR_CONSUMER_NAME,
# so every start used a random consumer name and orphaned its PEL. An explicitly
# set unprefixed variable still wins.
LEGACY_ENV_ALIASES = {
    "consumer_name": "AI_PROCESSOR_CONSUMER_NAME",
    "consumer_group": "AI_PROCESSOR_CONSUMER_GROUP",
    "from_id": "AI_PROCESSOR_FROM",
    "batch_size": "AI_PROCESSOR_BATCH_SIZE",
    "enabled": "AI_PROCESSOR_ENABLED",
}


def apply_env_aliases(target, environ=None) -> dict:
    """Copy AI_PROCESSOR_* values onto settings fields; returns what was applied."""
    environ = os.environ if environ is None else environ
    upper_keys = {k.upper() for k in environ}
    applied = {}
    for field, alias in LEGACY_ENV_ALIASES.items():
        raw = environ.get(alias)
        if raw is None or raw == "" or field.upper() in upper_keys:
            continue
        current = getattr(target, field, None)
        try:
            if isinstance(current, bool):
                value = raw.strip().lower() in ("1", "true", "yes", "on")
            elif isinstance(current, int):
                value = int(raw)
            else:
                value = raw
        except ValueError:
            logging.getLogger(__name__).warning(f"Ignoring invalid {alias}={raw!r}")
            continue
        setattr(target, field, value)
        applied[field] = value
    return applied


settings = Settings()
apply_env_aliases(settings)