"""
Durable record of analysis executions (orchestrate / execute / ai-analysis).

One append-only row per run in ClickHouse `analysis_runs`: tiers, status,
every attempt (including rejected or failed generative attempts and the model
that answered), validator version, evidence/context hashes, the final
analysis and raw model outputs. Writes are best-effort: a storage failure is
logged and never changes the API response.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger("backend-api.analysis-run-store")

ANALYSIS_RUNS_TABLE = "analysis_runs"

ANALYSIS_RUNS_DDL = """
        CREATE TABLE IF NOT EXISTS analysis_runs (
            run_id String,
            session_id String,
            executed_at DateTime64(6),
            endpoint LowCardinality(String),
            initial_tier LowCardinality(String),
            final_tier LowCardinality(String),
            final_status LowCardinality(String),
            orchestration_reason String,
            final_provider String,
            final_model String,
            fallback_reason String,
            forensic_evidence_hash String,
            analysis_context_hash String,
            validation_version String,
            attempt_count UInt8,
            attempts String,
            final_analysis String,
            raw_model_outputs String,
            latency_ms Float64
        ) ENGINE = MergeTree() ORDER BY (session_id, executed_at)
        PARTITION BY toYYYYMM(executed_at)
        """

COLUMNS = [
    "run_id", "session_id", "executed_at", "endpoint", "initial_tier", "final_tier", "final_status",
    "orchestration_reason", "final_provider", "final_model", "fallback_reason", "forensic_evidence_hash",
    "analysis_context_hash", "validation_version", "attempt_count", "attempts", "final_analysis",
    "raw_model_outputs", "latency_ms",
]

_ATTEMPT_FIELDS = (
    "attempt_number", "tier", "provider", "model", "attempted_provider", "answered_model",
    "execution_status", "validation_status", "reason", "latency_ms", "provider_fallback_used",
    "retry_count", "error",
)


def _dumps(obj: Any) -> str:
    return json.dumps(obj, default=str, sort_keys=True)


def _rejected_claims(validation_result: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    vr = validation_result or {}
    return [
        {k: c.get(k) for k in ("claim_id", "status", "reason", "statement")}
        for c in (vr.get("rejected_claims") or [])
        if isinstance(c, dict)
    ]


def build_analysis_run_row(
    endpoint: str,
    session_id: str,
    result: Dict[str, Any],
    validation_version: str,
    now: Optional[datetime] = None,
    forced_tier: Optional[str] = None,
) -> Dict[str, Any]:
    """Flatten an OrchestrationResult or AnalysisExecutionResult dict into a row.

    initial_tier always holds the routed (BCS-selected) tier. For a single forced
    execution, pass forced_tier: the executor's requested_tier is the routed tier,
    not the forced one, so the attempted tier cannot be read from the result.
    """
    executed_at = (now or datetime.now(timezone.utc)).replace(tzinfo=None)
    attempts_in = result.get("attempts")
    attempts: List[Dict[str, Any]] = []
    raw_outputs: List[Dict[str, Any]] = []

    if isinstance(attempts_in, list):  # orchestrated result
        for a in attempts_in:
            rec = {k: a.get(k) for k in _ATTEMPT_FIELDS}
            vr = a.get("validation_result") or {}
            rec["fov_validation_status"] = vr.get("validation_status")
            rec["fov_reason"] = vr.get("reason")
            rec["rejected_claims"] = _rejected_claims(vr)
            attempts.append(rec)
            if a.get("raw_model_analysis") is not None:
                raw_outputs.append({
                    "attempt_number": a.get("attempt_number"),
                    "tier": a.get("tier"),
                    "model": a.get("answered_model") or a.get("model"),
                    "raw_model_analysis": a.get("raw_model_analysis"),
                })
        initial_tier = result.get("initial_tier") or ""
        final_tier = result.get("final_tier") or result.get("executed_tier") or ""
        final_status = result.get("final_status") or result.get("status") or ""
        provider = result.get("final_provider") or result.get("provider") or ""
        latency = (result.get("metrics") or {}).get("total_orchestration_latency_ms") or 0.0
    else:  # single forced-tier execution
        vr = result.get("validation_result") or {}
        vmetrics = vr.get("metrics") or {}
        rmetrics = result.get("metrics") or {}
        tried_tier = str(forced_tier or result.get("executed_tier") or result.get("requested_tier") or "").upper()
        attempts.append({
            "attempt_number": 1,
            "tier": tried_tier,
            "provider": result.get("provider"),
            "model": result.get("model"),
            "attempted_provider": {"LOCAL_LLM": "ollama", "CLOUD_LLM": "gemini"}.get(tried_tier, "rule_engine"),
            "answered_model": vmetrics.get("model") if vmetrics.get("provider") not in (None, "rule_engine") else None,
            "execution_status": result.get("status"),
            "validation_status": vr.get("validation_status"),
            "reason": result.get("fallback_reason") or "",
            "latency_ms": rmetrics.get("latency_ms"),
            "provider_fallback_used": bool(rmetrics.get("provider_fallback_used", False)),
            "retry_count": int(rmetrics.get("retry_count") or 0),
            "fov_validation_status": vr.get("validation_status"),
            "fov_reason": vr.get("reason"),
            "rejected_claims": _rejected_claims(vr),
        })
        if vr.get("validation_version"):
            validation_version = str(vr["validation_version"])
        if result.get("raw_model_analysis") is not None:
            raw_outputs.append({
                "attempt_number": 1,
                "tier": tried_tier,
                "model": attempts[0]["answered_model"],
                "raw_model_analysis": result.get("raw_model_analysis"),
            })
        initial_tier = result.get("requested_tier") or ""
        final_tier = result.get("executed_tier") or ""
        final_status = result.get("status") or ""
        provider = result.get("provider") or ""
        latency = (result.get("metrics") or {}).get("latency_ms") or 0.0

    final_analysis = result.get("validated_analysis") or result.get("analysis")
    return {
        "run_id": str(uuid.uuid4()),
        "session_id": session_id,
        "executed_at": executed_at,
        "endpoint": endpoint,
        "initial_tier": str(initial_tier),
        "final_tier": str(final_tier),
        "final_status": str(final_status),
        "orchestration_reason": str(result.get("orchestration_reason") or ""),
        "final_provider": str(provider),
        "final_model": str(result.get("model") or ""),
        "fallback_reason": str(result.get("fallback_reason") or ""),
        "forensic_evidence_hash": str(result.get("forensic_evidence_hash") or result.get("evidence_hash") or ""),
        "analysis_context_hash": str(result.get("analysis_context_hash") or ""),
        "validation_version": validation_version,
        "attempt_count": min(len(attempts), 255),
        "attempts": _dumps(attempts),
        "final_analysis": _dumps(final_analysis) if final_analysis is not None else "",
        "raw_model_outputs": _dumps(raw_outputs),
        "latency_ms": float(latency or 0.0),
    }


def persist_analysis_run(client: Any, row: Dict[str, Any]) -> bool:
    """Insert one row; never raises. Returns True on success."""
    if client is None:
        logger.warning(f"analysis_runs not recorded for {row.get('session_id')}: no ClickHouse client")
        return False
    try:
        client.insert(ANALYSIS_RUNS_TABLE, [[row[c] for c in COLUMNS]], column_names=COLUMNS)
        return True
    except Exception as e:
        logger.error(f"Failed to record analysis run for {row.get('session_id')} ({row.get('endpoint')}): {e}")
        return False
