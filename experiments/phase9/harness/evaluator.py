"""
Core Evaluation Engine — Phase 9A Reproducible Benchmark Harness
Executes samples across four isolated system configurations:
- RULE_ONLY
- LOCAL_ONLY
- CLOUD_ONLY
- HIERARCHICAL_CLOUDDECEPT

Strictly enforces mode isolation without cross-arm leakage.
Captures comprehensive forensic metrics, latencies, tokens, and FOV ablation.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import statistics
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))

from backend.api.evidence_integrity import (
    CanonicalForensicEvidence,
    CanonicalAnalysisContext,
    build_canonical_forensic_evidence,
    build_canonical_analysis_context,
)
from backend.api.behavior_complexity import compute_behavioral_complexity, SCORING_VERSION
from backend.api.analysis_router import route_analysis, ROUTING_VERSION
from backend.api.cross_tier_orchestrator import (
    OrchestrationConfig,
    OrchestrationResult,
    OrchestrationReason,
    orchestrate_session_analysis,
)
from backend.api.analysis_executor import execute_session_analysis, AnalysisExecutionResult
from backend.api.forensic_output_validator import validate_forensic_output, ValidationStatus
from backend.api.deception_controller import (
    extract_validated_decision_state,
    decide_deception_action,
    apply_deception_action,
    DECEPTION_POLICY_VERSION,
)
from experiments.phase9.harness.experiment_config import EvaluationMode, ExperimentConfig
from experiments.phase9.harness.metrics import (
    compute_mitre_metrics,
    normalize_intent,
    compute_intent_accuracy,
    compute_cloud_reduction,
    compute_latency_summary,
    calculate_token_cost,
)
from experiments.phase9.harness.fov_ablation import evaluate_fov_ablation_sample
from experiments.phase9.harness.independent_scorer import score_dual_analysis

logger = logging.getLogger("experiments.phase9.evaluator")


def sample_to_canonical_objects(
    sample: Dict[str, Any],
    policy_config: Optional[OrchestrationConfig] = None,
) -> Tuple[CanonicalForensicEvidence, CanonicalAnalysisContext, str]:
    """
    Constructs tamper-evident CFE, ACX, and fact block from evaluation sample.
    """
    sid = sample["sample_id"]
    cmds = sample["commands"]
    auth_meta = sample["auth"]
    sess_meta = sample["session_metadata"]
    known_techs = sample["known_mitre_techniques"]

    sess_row = {
        "session_id": sid,
        "start_time": "2026-10-10T12:00:00Z",
        "end_time": "2026-10-10T12:01:00Z",
        "duration_seconds": sess_meta["duration_seconds"],
        "attacker_ip": sess_meta["attacker_ip"],
        "country": sess_meta["country"],
    }
    auth_rows = [{"username": auth_meta["username"], "success": (auth_meta["auth_outcome"] == "accepted"), "auth_method": auth_meta["auth_method"]}]
    cmd_rows = [
        {"event_id": f"cmd-{i+1}", "timestamp": f"2026-10-10T12:00:{10+i:02d}Z", "command": c, "exit_code": 0}
        for i, c in enumerate(cmds)
    ]
    from experiments.phase9.harness.preflight_validator import build_canonical_mitre_list
    mitre_list = build_canonical_mitre_list(known_techs)

    cfe = build_canonical_forensic_evidence(
        session_data=sess_row,
        auth_rows=auth_rows,
        cmd_rows=cmd_rows,
        assessment_data={
            "threat_score": 50 if sample.get("deterministic_severity") in ("HIGH", "CRITICAL") else 20,
            "skill_level": 2,
            "verified_severity": sample.get("deterministic_severity", "LOW"),
        },
        mitre_techniques=mitre_list,
    )

    bcs_res = compute_behavioral_complexity(
        commands=cmds,
        auth_attempts=auth_rows,
        mitre_techniques=mitre_list,
        session_data=sess_row,
    )
    routing_res = route_analysis(bcs=bcs_res)

    if policy_config is None:
        policy_config = OrchestrationConfig()

    acx = build_canonical_analysis_context(
        forensic_evidence_hash=cfe.compute_forensic_evidence_hash(),
        assessment_data={
            "threat_score": 50 if sample.get("deterministic_severity") in ("HIGH", "CRITICAL") else 20,
            "skill_level": 2,
            "verified_severity": sample.get("deterministic_severity", "LOW"),
        },
        bcs_result=bcs_res,
        routing_result=routing_res,
        orchestration_policy=policy_config.to_context_policy(),
    )

    fact_block = (
        f"Session ID: {sid}\n"
        f"Auth outcome: {auth_meta['auth_outcome']} (user: {auth_meta['username']})\n"
        f"Command count: {len(cmds)}\n"
        f"Commands: {', '.join(cmds) if cmds else 'none'}\n"
        f"BCS: {bcs_res.behavioral_complexity_score} ({bcs_res.complexity_level})\n"
    )

    return cfe, acx, fact_block


async def evaluate_single_sample(
    sample: Dict[str, Any],
    config: ExperimentConfig,
) -> Dict[str, Any]:
    """
    Evaluates a single sample in the specified evaluation mode with strict isolation.
    """
    start_total = time.perf_counter()
    sid = sample["sample_id"]
    scenario_class = sample["scenario_class"]
    expected_intent = sample["expected_intent"]
    known_techs = sample["known_mitre_techniques"]
    mode = config.mode

    cfe, acx, fact_block = sample_to_canonical_objects(sample)
    bcs_val = acx.behavioral_complexity.behavioral_complexity_score
    har_initial = acx.routing.analysis_tier

    final_tier = "RULE_BASED"
    provider = "rule_engine"
    model = "deterministic_v1"
    status = "SUCCESS"
    orch_reason = "ACCEPTED"
    error_message: Optional[str] = None

    provider_attempted = "rule_engine"
    provider_execution_success = True
    fallback_used = False
    fallback_provider: Optional[str] = None
    final_output_source = "PRIMARY_PROVIDER"

    analysis_latency_ms = 0.0
    validation_latency_ms = 0.0
    local_calls = 0
    cloud_calls = 0
    rule_calls = 0
    retries = 0
    fallbacks = 0

    raw_analysis: Optional[Dict[str, Any]] = None
    val_analysis: Optional[Dict[str, Any]] = None
    val_status = "VALID"
    supported_obs = 0
    supported_infs = 0
    unsupported_claims = 0
    contradicted_claims = 0
    prompt_tokens: Optional[int] = None
    completion_tokens: Optional[int] = None

    fact_block_dict = {
        "session_id": sid,
        "session": {
            "session_id": sid,
            "duration_seconds": sample["session_metadata"]["duration_seconds"],
            "attacker_ip": sample["session_metadata"]["attacker_ip"],
            "country": sample["session_metadata"]["country"],
        },
        "commands": [{"command": c, "exit_code": 0} for c in sample["commands"]],
        "auth_attempts": [{"username": sample["auth"]["username"], "success": (sample["auth"]["auth_outcome"] == "accepted")}],
    }

    # =========================================================================
    # EXECUTION BY MODE (Part J & K)
    # =========================================================================
    if mode == EvaluationMode.RULE_ONLY:
        # MODE A: Deterministic Rule Analysis Only
        rule_calls = 1
        provider_attempted = "rule_engine"
        provider_execution_success = True
        fallback_used = False
        fallback_provider = None
        final_output_source = "PRIMARY_PROVIDER"
        t_start = time.perf_counter()
        exec_res = await execute_session_analysis(
            fact_block=fact_block_dict,
            force_tier="RULE_BASED",
            canonical_evidence=cfe,
            analysis_context=acx,
        )
        analysis_latency_ms = (time.perf_counter() - t_start) * 1000.0
        final_tier = "RULE_BASED"
        provider = "rule_engine"
        model = "deterministic_v1"
        val_analysis = exec_res.validated_analysis or exec_res.analysis
        val_status = "VALID"
        supported_obs = len(val_analysis.get("key_evidence") or []) if val_analysis else 0
        supported_infs = len(val_analysis.get("claims") or []) if val_analysis else 0

    elif mode == EvaluationMode.LOCAL_ONLY:
        # MODE B: Forced Ollama Local LLM Only (Part J)
        local_calls = 1
        provider = "ollama"
        provider_attempted = "ollama"
        model = config.local_model
        final_tier = "LOCAL_LLM"
        t_start = time.perf_counter()
        try:
            exec_res = await execute_session_analysis(
                fact_block=fact_block_dict,
                force_tier="LOCAL_LLM",
                canonical_evidence=cfe,
                analysis_context=acx,
            )
            analysis_latency_ms = (time.perf_counter() - t_start) * 1000.0
            if exec_res.executed_tier != "LOCAL_LLM" or exec_res.fallback_reason:
                status = "FAILURE"
                error_message = exec_res.fallback_reason or "Local LLM failed to produce valid local analysis"
                provider_execution_success = False
                fallback_used = True
                fallback_provider = "rule_engine"
                final_output_source = "SAFETY_FALLBACK"
            else:
                provider_execution_success = True
                fallback_used = False
                fallback_provider = None
                final_output_source = "PRIMARY_PROVIDER"
                raw_analysis = exec_res.raw_model_analysis
                val_analysis = exec_res.validated_analysis
                val_res_dict = exec_res.validation_result or {}
                val_status = val_res_dict.get("validation_status", "VALID")
                supported_obs = len(val_res_dict.get("supported_claims", []))
                unsupported_claims = len(val_res_dict.get("unsupported_claims", []))
                contradicted_claims = len(val_res_dict.get("contradictions", []))
                prompt_tokens = exec_res.metrics.get("prompt_tokens")
                completion_tokens = exec_res.metrics.get("completion_tokens")
        except Exception as e:
            analysis_latency_ms = (time.perf_counter() - t_start) * 1000.0
            status = "FAILURE"
            error_message = f"Local provider exception: {e}"
            provider_execution_success = False
            fallback_used = True
            fallback_provider = "rule_engine"
            final_output_source = "SAFETY_FALLBACK"

    elif mode == EvaluationMode.CLOUD_ONLY:
        # MODE C: Forced Gemini Cloud LLM Only (Part J)
        cloud_calls = 1
        provider = "gemini"
        provider_attempted = "gemini"
        model = config.cloud_model
        final_tier = "CLOUD_LLM"
        t_start = time.perf_counter()
        try:
            exec_res = await execute_session_analysis(
                fact_block=fact_block_dict,
                force_tier="CLOUD_LLM",
                canonical_evidence=cfe,
                analysis_context=acx,
            )
            analysis_latency_ms = (time.perf_counter() - t_start) * 1000.0
            if exec_res.executed_tier != "CLOUD_LLM" or exec_res.fallback_reason:
                status = "FAILURE"
                error_message = exec_res.fallback_reason or "Cloud LLM failed to produce valid cloud analysis"
                provider_execution_success = False
                fallback_used = True
                fallback_provider = "rule_engine"
                final_output_source = "SAFETY_FALLBACK"
            else:
                provider_execution_success = True
                fallback_used = False
                fallback_provider = None
                final_output_source = "PRIMARY_PROVIDER"
                raw_analysis = exec_res.raw_model_analysis
                val_analysis = exec_res.validated_analysis
                val_res_dict = exec_res.validation_result or {}
                val_status = val_res_dict.get("validation_status", "VALID")
                supported_obs = len(val_res_dict.get("supported_claims", []))
                unsupported_claims = len(val_res_dict.get("unsupported_claims", []))
                contradicted_claims = len(val_res_dict.get("contradictions", []))
                prompt_tokens = exec_res.metrics.get("prompt_tokens")
                completion_tokens = exec_res.metrics.get("completion_tokens")
        except Exception as e:
            analysis_latency_ms = (time.perf_counter() - t_start) * 1000.0
            status = "FAILURE"
            error_message = f"Cloud provider exception: {e}"
            provider_execution_success = False
            fallback_used = True
            fallback_provider = "rule_engine"
            final_output_source = "SAFETY_FALLBACK"

    elif mode == EvaluationMode.HIERARCHICAL_CLOUDDECEPT:
        # MODE D: Full Hierarchical CloudDecept (BCS -> HAR -> CTO -> FOV)
        t_start = time.perf_counter()
        orch_res = await orchestrate_session_analysis(
            canonical_evidence=cfe,
            analysis_context=acx,
            fact_block=fact_block_dict,
            routing_decision=acx.routing.to_dict(),
        )
        total_orch_ms = (time.perf_counter() - t_start) * 1000.0

        final_tier = orch_res.final_tier
        provider = orch_res.final_provider
        status = orch_res.final_status
        orch_reason = orch_res.orchestration_reason
        val_analysis = orch_res.validated_analysis
        raw_analysis = orch_res.raw_model_analysis

        initial_tier = orch_res.initial_tier
        provider_attempted = "rule_engine" if initial_tier == "RULE_BASED" else ("ollama" if initial_tier == "LOCAL_LLM" else "gemini")

        if len(orch_res.attempts) > 1:
            fallback_used = True
            fallback_provider = orch_res.final_provider
            final_output_source = "CTO_FALLBACK"
            provider_execution_success = False
        else:
            fallback_used = False
            fallback_provider = None
            final_output_source = "PRIMARY_PROVIDER"
            provider_execution_success = (orch_res.final_status == "SUCCESS")

        # Attempt accounting
        for att in orch_res.attempts:
            if att.tier == "RULE_BASED":
                rule_calls += 1
            elif att.tier == "LOCAL_LLM":
                local_calls += 1
            elif att.tier == "CLOUD_LLM":
                cloud_calls += 1
            if att.reason == "RETRY":
                retries += 1

        if len(orch_res.attempts) > 1:
            fallbacks += (len(orch_res.attempts) - 1)

        val_statuses = orch_res.metrics.get("validation_statuses", ["VALID"])
        val_status = val_statuses[-1] if val_statuses else "VALID"
        analysis_latency_ms = sum(att.latency_ms for att in orch_res.attempts)
        validation_latency_ms = max(0.0, total_orch_ms - analysis_latency_ms)

    total_latency_ms = (time.perf_counter() - start_total) * 1000.0

    # Extract predicted MITRE techniques from validated analysis
    pred_mitre: List[str] = []
    if val_analysis:
        m_list = val_analysis.get("mitre_interpretation") or []
        for m in m_list:
            if isinstance(m, dict) and "technique_id" in m:
                pred_mitre.append(str(m["technique_id"]).strip().upper())
            elif isinstance(m, str):
                pred_mitre.append(m.strip().upper())
    pred_mitre = sorted(list(set(pred_mitre)))

    # Compute MITRE metrics against ground truth (Part N)
    mitre_scores = compute_mitre_metrics(
        predicted_techniques=pred_mitre,
        ground_truth_techniques=known_techs,
    )

    # Intent evaluation & normalization (Part O)
    actual_intent_raw = ""
    if val_analysis:
        actual_intent_raw = str(val_analysis.get("likely_intent") or "")
    normalized_intent_val = normalize_intent(actual_intent_raw)
    intent_is_correct = (normalized_intent_val == expected_intent) if expected_intent != "AMBIGUOUS" else False

    # FOV Ablation evaluation (Part L)
    ablation_res = evaluate_fov_ablation_sample(
        raw_model_analysis=raw_analysis,
        validated_analysis=val_analysis,
        validation_status=val_status,
        canonical_commands=sample["commands"],
        canonical_mitre=known_techs,
        protected_facts={"auth_outcome": sample["auth"]["auth_outcome"]},
    )

    # Optional Token & Cost calculation (Part R)
    token_cost = calculate_token_cost(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        input_cost_per_1m=config.gemini_input_cost_per_1m,
        output_cost_per_1m=config.gemini_output_cost_per_1m,
    )

    # Independent Scorer Evaluation (Part B2 & Part G)
    independent_scoring = score_dual_analysis(
        sample=sample,
        raw_analysis=raw_analysis,
        validated_analysis=val_analysis,
    )

    return {
        "sample_id": sid,
        "scenario_class": scenario_class,
        "mode": mode.value if isinstance(mode, EvaluationMode) else str(mode),
        "status": status,
        "orchestration_reason": orch_reason,
        "error_message": error_message,
        "bcs": bcs_val,
        "har_initial_tier": har_initial,
        "cto_final_tier": final_tier,
        "provider": provider,
        "provider_attempted": provider_attempted,
        "provider_execution_success": provider_execution_success,
        "fallback_used": fallback_used,
        "fallback_provider": fallback_provider,
        "final_output_source": final_output_source,
        "model": model,
        "analysis_latency_ms": round(analysis_latency_ms, 2),
        "validation_latency_ms": round(validation_latency_ms, 2),
        "total_latency_ms": round(total_latency_ms, 2),
        "local_llm_call_count": local_calls,
        "cloud_llm_call_count": cloud_calls,
        "rule_engine_use": rule_calls,
        "provider_retry_count": retries,
        "provider_fallback_usage": fallbacks,
        "fov_validation_status": val_status,
        "supported_observation_count": supported_obs,
        "supported_inference_count": supported_infs,
        "unsupported_claim_count": unsupported_claims,
        "contradicted_claim_count": contradicted_claims,
        "predicted_mitre_techniques": pred_mitre,
        "known_mitre_techniques": known_techs,
        "mitre_metrics": mitre_scores,
        "expected_intent": expected_intent,
        "actual_intent_raw": actual_intent_raw,
        "normalized_intent": normalized_intent_val,
        "intent_match": intent_is_correct,
        "fov_ablation": ablation_res,
        "independent_scoring": independent_scoring,
        "raw_model_analysis": raw_analysis,
        "validated_analysis": val_analysis,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "token_cost_usd": token_cost,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }


async def run_evaluation_suite(
    config: ExperimentConfig,
    samples: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Executes benchmark evaluation over a set of dataset samples.
    Returns (individual_records, aggregate_metrics).
    """
    if samples is None:
        with open(config.dataset_path, "r", encoding="utf-8") as f:
            samples = json.load(f)

    if config.max_samples is not None:
        samples = samples[:config.max_samples]

    records: List[Dict[str, Any]] = []
    for s in samples:
        rec = await evaluate_single_sample(s, config)
        records.append(rec)

    # Compute aggregate metrics
    latencies = [r["total_latency_ms"] for r in records if r["status"] == "SUCCESS"]
    lat_summary = compute_latency_summary(latencies)

    # Primary vs Fallback Accounting (Part J)
    primary_success_count = sum(1 for r in records if r["provider_execution_success"])
    fallback_used_count = sum(1 for r in records if r["fallback_used"])
    primary_latencies = [r["total_latency_ms"] for r in records if r["provider_execution_success"]]
    fallback_latencies = [r["total_latency_ms"] for r in records if r["fallback_used"]]

    primary_lat_summary = compute_latency_summary(primary_latencies)
    fallback_lat_summary = compute_latency_summary(fallback_latencies)

    # Intent aggregate
    intent_summary = compute_intent_accuracy(records)

    # MITRE aggregate (mean precision, recall, f1)
    precisions = [r["mitre_metrics"]["precision"] for r in records]
    recalls = [r["mitre_metrics"]["recall"] for r in records]
    f1s = [r["mitre_metrics"]["f1"] for r in records]

    mean_p = statistics.mean(precisions) if precisions else 0.0
    mean_r = statistics.mean(recalls) if recalls else 0.0
    mean_f1 = statistics.mean(f1s) if f1s else 0.0

    # Call counts
    tot_local = sum(r["local_llm_call_count"] for r in records)
    tot_cloud = sum(r["cloud_llm_call_count"] for r in records)
    tot_rule = sum(r["rule_engine_use"] for r in records)

    aggregate = {
        "experiment_id": config.experiment_id,
        "mode": config.mode.value if isinstance(config.mode, EvaluationMode) else str(config.mode),
        "total_samples": len(records),
        "successful_samples": sum(1 for r in records if r["status"] == "SUCCESS"),
        "failed_samples": sum(1 for r in records if r["status"] != "SUCCESS"),
        "latency_summary_ms": lat_summary,
        "provider_execution_breakdown": {
            "primary_provider_success_count": primary_success_count,
            "safety_fallback_usage_count": fallback_used_count,
            "primary_execution_success_rate": round(100.0 * primary_success_count / len(records), 2) if records else 0.0,
            "primary_latency_summary_ms": primary_lat_summary,
            "fallback_latency_summary_ms": fallback_lat_summary,
        },
        "intent_accuracy_summary": intent_summary,
        "mitre_mean_metrics": {
            "mean_precision": round(mean_p, 4),
            "mean_recall": round(mean_r, 4),
            "mean_f1": round(mean_f1, 4),
        },
        "resource_calls": {
            "total_local_llm_calls": tot_local,
            "total_cloud_llm_calls": tot_cloud,
            "total_rule_engine_calls": tot_rule,
        },
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }

    return records, aggregate
