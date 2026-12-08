"""
Gemini Cloud Provider Client — CloudDecept Patent Research Module
Phase 6 — Cloud Generative Analysis Execution Layer

Deterministic, resilient HTTP client communicating with Google Gemini API.
Operates over AnalysisEvidenceView (aev-v1.1) with strict secret shielding,
bounded exponential retries for transient errors (429, 500, 503, timeouts),
primary-to-fallback model failover, and zero credential exposure.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("backend-api.llm-providers.gemini")

DEFAULT_GEMINI_PRIMARY_MODEL = "gemini-flash-latest"
DEFAULT_GEMINI_FALLBACK_MODEL = "gemini-flash-lite-latest"
DEFAULT_GEMINI_TIMEOUT = 25.0
DEFAULT_GEMINI_TEMPERATURE = 0.2
DEFAULT_GEMINI_MAX_RETRIES = 2
DEFAULT_GEMINI_BACKOFF_FACTOR = 1.5


def _http_error_detail(err: urllib.error.HTTPError, api_key: Optional[str], limit: int = 300) -> str:
    """Short, key-free description of a Gemini HTTP error body.

    Google returns {"error": {"code", "status", "message"}}; status/message
    distinguish e.g. model overload (UNAVAILABLE) from quota (RESOURCE_EXHAUSTED).
    """
    try:
        raw = err.read()
    except Exception:
        return ""
    if not raw:
        return ""
    text = raw.decode("utf-8", errors="replace")
    try:
        body = json.loads(text)
        e = body.get("error", {}) if isinstance(body, dict) else {}
        text = f"status={e.get('status')} message={e.get('message')}"
    except Exception:
        text = " ".join(text.split())
    if api_key:
        text = text.replace(api_key, "<redacted>")
    return text[:limit]


@dataclass(frozen=True)
class GeminiConfig:
    """
    Configuration for Gemini Cloud Provider.
    API key is strictly kept in server memory and never printed or serialized.
    """
    api_key: Optional[str] = field(default=None, repr=False)
    primary_model: str = DEFAULT_GEMINI_PRIMARY_MODEL
    fallback_model: str = DEFAULT_GEMINI_FALLBACK_MODEL
    timeout_seconds: float = DEFAULT_GEMINI_TIMEOUT
    temperature: float = DEFAULT_GEMINI_TEMPERATURE
    max_retries: int = DEFAULT_GEMINI_MAX_RETRIES
    backoff_factor: float = DEFAULT_GEMINI_BACKOFF_FACTOR

    @classmethod
    def from_env(cls) -> GeminiConfig:
        """Loads configuration from environment variables with safe defaults."""
        api_key = os.getenv("GEMINI_API_KEY")
        primary = os.getenv("GEMINI_PRIMARY_MODEL") or os.getenv("GEMINI_MODEL") or DEFAULT_GEMINI_PRIMARY_MODEL
        fallback = os.getenv("GEMINI_FALLBACK_MODEL") or DEFAULT_GEMINI_FALLBACK_MODEL

        try:
            timeout = float(os.getenv("GEMINI_TIMEOUT_SECONDS") or DEFAULT_GEMINI_TIMEOUT)
        except ValueError:
            timeout = DEFAULT_GEMINI_TIMEOUT

        try:
            temp = float(os.getenv("GEMINI_TEMPERATURE") or DEFAULT_GEMINI_TEMPERATURE)
        except ValueError:
            temp = DEFAULT_GEMINI_TEMPERATURE

        try:
            retries = int(os.getenv("GEMINI_MAX_RETRIES") or DEFAULT_GEMINI_MAX_RETRIES)
        except ValueError:
            retries = DEFAULT_GEMINI_MAX_RETRIES

        return cls(
            api_key=api_key,
            primary_model=primary,
            fallback_model=fallback,
            timeout_seconds=timeout,
            temperature=temp,
            max_retries=retries,
        )

    def to_safe_dict(self) -> Dict[str, Any]:
        """Returns safe configuration metadata with API key excluded."""
        return {
            "primary_model": self.primary_model,
            "fallback_model": self.fallback_model,
            "timeout_seconds": self.timeout_seconds,
            "temperature": self.temperature,
            "max_retries": self.max_retries,
            "api_key_configured": bool(self.api_key),
        }


@dataclass
class GeminiHealthResult:
    """Truthful health and configuration status for Gemini Cloud Provider."""
    status: str  # CONFIGURED | AVAILABLE | UNAVAILABLE | MISCONFIGURED | RATE_LIMITED
    primary_model: str
    fallback_model: str
    api_key_configured: bool
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "primary_model": self.primary_model,
            "fallback_model": self.fallback_model,
            "api_key_configured": self.api_key_configured,
            "error": self.error,
        }


class GeminiProvider:
    """
    Robust, injection-resilient client for Gemini Cloud generative model inference.
    Executes synchronously in thread pool to match backend architecture.
    """

    def __init__(self, config: Optional[GeminiConfig] = None):
        self.config = config or GeminiConfig.from_env()

    def check_health_sync(self) -> GeminiHealthResult:
        """
        Verifies configuration and API key availability.
        Uses lightweight state check without burning LLM inference quota.
        Returns CONFIGURED rather than claiming AVAILABLE without active network probe.
        """
        if not self.config.api_key:
            return GeminiHealthResult(
                status="MISCONFIGURED",
                primary_model=self.config.primary_model,
                fallback_model=self.config.fallback_model,
                api_key_configured=False,
                error="GEMINI_API_KEY is not configured in server environment",
            )

        return GeminiHealthResult(
            status="CONFIGURED",
            primary_model=self.config.primary_model,
            fallback_model=self.config.fallback_model,
            api_key_configured=True,
            error=None,
        )

    async def check_health(self) -> GeminiHealthResult:
        """Async wrapper for health check."""
        return await asyncio.to_thread(self.check_health_sync)

    def _execute_single_request(
        self,
        model: str,
        system_instruction: str,
        user_prompt: str,
        timeout: float,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Sends one POST request to Google Gemini REST API.
        Returns (parsed_json_dict, usage_metrics).
        """
        if not self.config.api_key:
            raise RuntimeError("GEMINI_API_KEY is not configured on the server")

        clean_model = model.replace("models/", "")
        # API key is sent in the x-goog-api-key header, not the URL query string,
        # so it cannot leak through URLs captured in exceptions, proxies or logs.
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{clean_model}:generateContent"

        body = {
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": user_prompt}],
                }
            ],
            "systemInstruction": {
                "parts": [{"text": system_instruction}],
            },
            "generationConfig": {
                "responseMimeType": "application/json",
                "temperature": self.config.temperature,
            },
        }

        data_bytes = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data_bytes,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "x-goog-api-key": self.config.api_key,
            },
            method="POST",
        )

        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_bytes = resp.read()
            payload = json.loads(raw_bytes.decode("utf-8"))

            candidates = payload.get("candidates", [])
            if not candidates:
                raise ValueError("Gemini returned empty candidates list")

            parts = candidates[0].get("content", {}).get("parts", [])
            if not parts or not parts[0].get("text"):
                raise ValueError("Gemini returned empty response text")

            text_content = parts[0]["text"].strip()
            # Clean possible markdown code fences
            if text_content.startswith("```json"):
                text_content = text_content[7:]
            if text_content.startswith("```"):
                text_content = text_content[3:]
            if text_content.endswith("```"):
                text_content = text_content[:-3]

            parsed_json = json.loads(text_content.strip())
            if not isinstance(parsed_json, dict):
                raise ValueError("Gemini response did not parse into a JSON object dictionary")

            usage = payload.get("usageMetadata", {})
            metrics = {
                "prompt_tokens": usage.get("promptTokenCount", 0),
                "completion_tokens": usage.get("candidatesTokenCount", 0),
                "total_tokens": usage.get("totalTokenCount", 0),
                "model_used": clean_model,
            }

            return parsed_json, metrics

    def generate_json_sync(
        self,
        system_instruction: str,
        user_prompt: str,
        timeout: Optional[float] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Synchronous JSON generation via Gemini with primary-to-fallback model
        failover and bounded exponential retry for transient errors (429, 500, 503, timeouts).
        Returns (parsed_json, metrics).
        """
        effective_timeout = timeout or self.config.timeout_seconds
        models_to_try = [self.config.primary_model]
        if self.config.fallback_model and self.config.fallback_model != self.config.primary_model:
            models_to_try.append(self.config.fallback_model)

        total_retries = 0
        start_ts = time.perf_counter()

        last_exception: Optional[Exception] = None

        for model_idx, target_model in enumerate(models_to_try):
            is_fallback_model = (model_idx > 0)
            model_retries = 0

            while model_retries <= self.config.max_retries:
                try:
                    parsed_json, metrics = self._execute_single_request(
                        model=target_model,
                        system_instruction=system_instruction,
                        user_prompt=user_prompt,
                        timeout=effective_timeout,
                    )
                    latency_ms = round((time.perf_counter() - start_ts) * 1000, 2)
                    metrics["latency_ms"] = latency_ms
                    metrics["retry_count"] = total_retries
                    metrics["provider_fallback_used"] = is_fallback_model
                    return parsed_json, metrics

                except urllib.error.HTTPError as e:
                    code = e.code
                    last_exception = e
                    detail = _http_error_detail(e, self.config.api_key)
                    if detail:
                        logger.warning(f"Gemini HTTP {code} detail on {target_model}: {detail}")

                    # Fast fail on non-retryable client errors (e.g. 400 Bad Request, 401/403 Invalid API Key)
                    if code in (400, 401, 403):
                        logger.error(f"Gemini permanent client error (HTTP {code}); fail-fast without retry")
                        raise RuntimeError(f"Gemini API authentication/client error (HTTP {code})") from e

                    # Retryable transient conditions: 429 (Rate Limit), 500/502/503/504
                    if code in (429, 500, 502, 503, 504):
                        total_retries += 1
                        model_retries += 1
                        if model_retries <= self.config.max_retries:
                            sleep_time = (self.config.backoff_factor ** model_retries) * 0.5
                            logger.warning(
                                f"Gemini HTTP {code} on {target_model}; retrying in {sleep_time:.2f}s "
                                f"(attempt {model_retries}/{self.config.max_retries})..."
                            )
                            time.sleep(sleep_time)
                            continue
                        else:
                            logger.warning(f"Exhausted retries for {target_model} on HTTP {code}")
                            break

                    # Any other HTTP error
                    raise RuntimeError(f"Gemini API error (HTTP {code})") from e

                except (urllib.error.URLError, TimeoutError) as e:
                    last_exception = e
                    is_timeout = isinstance(e, TimeoutError) or (hasattr(e, "reason") and "timed out" in str(e.reason).lower())
                    total_retries += 1
                    model_retries += 1

                    if model_retries <= self.config.max_retries:
                        sleep_time = (self.config.backoff_factor ** model_retries) * 0.5
                        reason_str = "timeout" if is_timeout else "connection failure"
                        logger.warning(
                            f"Gemini network {reason_str} on {target_model}; retrying in {sleep_time:.2f}s "
                            f"(attempt {model_retries}/{self.config.max_retries})..."
                        )
                        time.sleep(sleep_time)
                        continue
                    else:
                        logger.warning(
                            f"Exhausted retries for {target_model} on network "
                            f"{'timeout' if is_timeout else 'connection failure'} "
                            f"(timeout={effective_timeout}s)"
                        )
                        break

                except json.JSONDecodeError as e:
                    logger.error(f"Malformed JSON returned by Gemini on {target_model}: {e}")
                    raise ValueError(f"Malformed JSON returned by Gemini: {e}") from e

                except Exception as e:
                    logger.error(f"Unexpected error calling Gemini on {target_model}: {e}")
                    raise

        # If all models and retries exhausted
        if last_exception:
            if isinstance(last_exception, urllib.error.HTTPError):
                if last_exception.code == 429:
                    raise RuntimeError("Gemini API rate limit exhausted (HTTP 429)") from last_exception
                raise RuntimeError(f"Gemini API error (HTTP {last_exception.code})") from last_exception
            elif isinstance(last_exception, (TimeoutError, urllib.error.URLError)):
                is_timeout = isinstance(last_exception, TimeoutError) or "timed out" in str(getattr(last_exception, "reason", "")).lower()
                if is_timeout:
                    raise TimeoutError(f"Gemini API request timed out after {effective_timeout}s") from last_exception
                raise ConnectionError(f"Gemini API connection failure: {last_exception}") from last_exception
            raise last_exception

        raise RuntimeError("Gemini API call failed with no model available")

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
