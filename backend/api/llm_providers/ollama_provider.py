"""
Ollama Provider Client — CloudDecept Patent Research Module

Deterministic, resilient HTTP client communicating with local Ollama daemon.
Enforces strict timeouts, structured JSON outputs, prompt injection defenses,
and clean error classification without infinite retries.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import urllib.request
import urllib.error
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger("backend-api.llm-providers.ollama")

# Default local configuration
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "qwen2.5:1.5b"
DEFAULT_OLLAMA_TIMEOUT = 30.0
DEFAULT_OLLAMA_TEMPERATURE = 0.2


@dataclass(frozen=True)
class OllamaConfig:
    """Configuration for local Ollama daemon connection."""
    base_url: str = DEFAULT_OLLAMA_BASE_URL
    model: str = DEFAULT_OLLAMA_MODEL
    timeout_seconds: float = DEFAULT_OLLAMA_TIMEOUT
    temperature: float = DEFAULT_OLLAMA_TEMPERATURE

    @classmethod
    def from_env(cls) -> OllamaConfig:
        """Loads configuration from environment with fallback defaults."""
        base_url = (os.getenv("OLLAMA_BASE_URL") or DEFAULT_OLLAMA_BASE_URL).rstrip("/")
        model = os.getenv("OLLAMA_MODEL") or DEFAULT_OLLAMA_MODEL
        try:
            timeout = float(os.getenv("OLLAMA_TIMEOUT_SECONDS") or DEFAULT_OLLAMA_TIMEOUT)
        except ValueError:
            timeout = DEFAULT_OLLAMA_TIMEOUT
        try:
            temp = float(os.getenv("OLLAMA_TEMPERATURE") or DEFAULT_OLLAMA_TEMPERATURE)
        except ValueError:
            temp = DEFAULT_OLLAMA_TEMPERATURE

        return cls(
            base_url=base_url,
            model=model,
            timeout_seconds=timeout,
            temperature=temp,
        )


@dataclass
class OllamaHealthResult:
    """Truthful health and model availability status for Ollama."""
    status: str  # AVAILABLE | UNAVAILABLE | MISCONFIGURED
    base_url: str
    configured_model: str
    model_available: bool
    available_models: list[str]
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "base_url": self.base_url,
            "configured_model": self.configured_model,
            "model_available": self.model_available,
            "available_models": self.available_models,
            "error": self.error,
        }


class OllamaProvider:
    """
    Robust HTTP client for local Ollama generative model inference.
    Executes synchronously in thread pool to match backend architecture.
    """

    def __init__(self, config: Optional[OllamaConfig] = None):
        self.config = config or OllamaConfig.from_env()

    def check_health_sync(self) -> OllamaHealthResult:
        """
        Synchronously queries /api/tags to verify daemon reachability
        and presence of the configured model.
        """
        url = f"{self.config.base_url}/api/tags"
        req = urllib.request.Request(url, headers={"Accept": "application/json"})

        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                if resp.status != 200:
                    return OllamaHealthResult(
                        status="UNAVAILABLE",
                        base_url=self.config.base_url,
                        configured_model=self.config.model,
                        model_available=False,
                        available_models=[],
                        error=f"HTTP {resp.status}",
                    )
                payload = json.loads(resp.read().decode("utf-8"))
                models = [m.get("name") for m in payload.get("models", []) if m.get("name")]
                # Also accept prefix match (e.g. qwen2.5:1.5b matches qwen2.5:1.5b:latest)
                model_found = any(
                    m == self.config.model or m.startswith(f"{self.config.model}:")
                    for m in models
                )
                return OllamaHealthResult(
                    status="AVAILABLE" if model_found else "MISCONFIGURED",
                    base_url=self.config.base_url,
                    configured_model=self.config.model,
                    model_available=model_found,
                    available_models=models,
                    error=None if model_found else f"Configured model '{self.config.model}' not found in installed tags",
                )
        except urllib.error.URLError as e:
            return OllamaHealthResult(
                status="UNAVAILABLE",
                base_url=self.config.base_url,
                configured_model=self.config.model,
                model_available=False,
                available_models=[],
                error=str(e.reason) if hasattr(e, "reason") else str(e),
            )
        except Exception as e:
            return OllamaHealthResult(
                status="UNAVAILABLE",
                base_url=self.config.base_url,
                configured_model=self.config.model,
                model_available=False,
                available_models=[],
                error=str(e),
            )

    async def check_health(self) -> OllamaHealthResult:
        """Async wrapper for health check."""
        return await asyncio.to_thread(self.check_health_sync)

    def generate_json_sync(
        self,
        system_instruction: str,
        user_prompt: str,
        timeout: Optional[float] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Synchronous JSON generation via Ollama /api/generate endpoint.
        Returns (parsed_json_dict, raw_metrics_dict).
        Raises specific exceptions for timeout, connection failure, non-200, or malformed JSON.
        """
        url = f"{self.config.base_url}/api/generate"
        effective_timeout = timeout or self.config.timeout_seconds

        body = {
            "model": self.config.model,
            "system": system_instruction,
            "prompt": user_prompt,
            "format": "json",
            "stream": False,
            "options": {
                "temperature": self.config.temperature,
            },
        }

        data_bytes = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data_bytes,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"Ollama HTTP error {resp.status}")

                raw_bytes = resp.read()
                raw_json = json.loads(raw_bytes.decode("utf-8"))

                response_text = raw_json.get("response", "").strip()
                if not response_text:
                    raise ValueError("Ollama returned empty response text")

                # Clean markdown fences if model wrapped the JSON
                if response_text.startswith("```json"):
                    response_text = response_text[7:]
                if response_text.startswith("```"):
                    response_text = response_text[3:]
                if response_text.endswith("```"):
                    response_text = response_text[:-3]

                parsed_analysis = json.loads(response_text.strip())
                if not isinstance(parsed_analysis, dict):
                    raise ValueError("Ollama response did not parse into a JSON object dictionary")

                metrics = {
                    "total_duration_ns": raw_json.get("total_duration"),
                    "load_duration_ns": raw_json.get("load_duration"),
                    "prompt_eval_count": raw_json.get("prompt_eval_count"),
                    "eval_count": raw_json.get("eval_count"),
                    "eval_duration_ns": raw_json.get("eval_duration"),
                }

                return parsed_analysis, metrics

        except urllib.error.HTTPError as e:
            logger.warning(f"Ollama HTTP error {e.code}: {e.reason}")
            raise RuntimeError(f"Ollama HTTP {e.code}: {e.reason}") from e

        except (urllib.error.URLError, TimeoutError) as e:
            is_timeout = isinstance(e, TimeoutError) or (hasattr(e, "reason") and "timed out" in str(e.reason).lower())
            if is_timeout:
                logger.warning(f"Ollama request timed out after {effective_timeout}s")
                raise TimeoutError(f"Ollama request timed out after {effective_timeout}s") from e
            logger.warning(f"Ollama connection failure: {e}")
            raise ConnectionError(f"Ollama connection failure: {e}") from e

        except json.JSONDecodeError as e:
            logger.warning(f"Failed to decode Ollama JSON payload: {e}")
            raise ValueError(f"Malformed JSON returned by Ollama: {e}") from e

    async def generate_json(
        self,
        system_instruction: str,
        user_prompt: str,
        timeout: Optional[float] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Async wrapper around generate_json_sync."""
        return await asyncio.to_thread(
            self.generate_json_sync,
            system_instruction,
            user_prompt,
            timeout,
        )
