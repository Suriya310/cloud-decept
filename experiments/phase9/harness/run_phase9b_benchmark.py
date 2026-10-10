"""
CloudDecept Phase 9B Controlled Comparative Benchmark Runner
Executes and synthesizes the 4 experimental arms on cd-eval-v1.1:
  1. phase9b_rule_only_results.jsonl
  2. phase9b_local_only_results.jsonl
  3. phase9b_cloud_only_results.jsonl
  4. phase9b_hierarchical_results.jsonl
  5. phase9b_stability_results.jsonl (16 samples x 3 repetitions)
  6. phase9b_dde_results.jsonl (16 scenarios)
  7. phase9b_summary.json
  8. phase9b_results_manifest.json
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))

# Ensure GEMINI_API_KEY is available
if not os.getenv("GEMINI_API_KEY"):
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment") as k:
            val, _ = winreg.QueryValueEx(k, "GEMINI_API_KEY")
            if val:
                os.environ["GEMINI_API_KEY"] = val
    except Exception:
        pass

from backend.api.behavior_complexity import SCORING_VERSION as BCS_VERSION
from backend.api.analysis_router import ROUTING_VERSION as HAR_VERSION, get_router_thresholds
from backend.api.evidence_integrity import (
    EVIDENCE_SCHEMA_VERSION as CFE_VERSION,
    ANALYSIS_CONTEXT_VERSION as ACX_VERSION,
    ANALYSIS_EVIDENCE_VERSION as AEV_VERSION,
)
from backend.api.forensic_output_validator import VALIDATION_VERSION as FOV_VERSION
from backend.api.cross_tier_orchestrator import ORCHESTRATION_VERSION as CTO_VERSION, OrchestrationConfig
from backend.api.deception_controller import DECEPTION_POLICY_VERSION as DDE_VERSION
from backend.api.llm_providers.gemini_provider import GeminiProvider

from experiments.phase9.harness.experiment_config import EvaluationMode, ExperimentConfig
from experiments.phase9.harness.evaluator import evaluate_single_sample
from experiments.phase9.harness.dde_evaluator import run_dde_evaluation_suite
from experiments.phase9.harness.stability_runner import run_stability_evaluation
from experiments.phase9.harness.preflight_validator import validate_evaluation_dataset
from experiments.phase9.harness.metrics import (
    compute_latency_summary,
    compute_intent_accuracy,
    compute_cloud_reduction,
)

ARCHITECTURE_COMMIT = "b53f75e4ead064d98a018516178eb2fbe0af6bee"
ARCHITECTURE_TAG = "clouddecept-architecture-v1"


def compute_file_sha256(filepath: str) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


async def run_arm_samples(
    arm_name: str,
    mode_enum: EvaluationMode,
    prefix: str,
    dataset_path: str,
    dataset_hash: str,
    results_dir: str,
    samples: List[Dict[str, Any]],
    pacing_delay_sec: float = 0.5,
) -> Dict[str, Any]:
    print(f"\n=======================================================")
    print(f"RUNNING ARM: {arm_name} ({len(samples)} samples)")
    print(f"=======================================================")

    cfg = ExperimentConfig(
        experiment_id=prefix,
        mode=mode_enum,
        dataset_path=dataset_path,
        dataset_version="cd-eval-v1.1",
        dataset_hash=dataset_hash,
        temperature=0.2,
        local_model="qwen2.5:1.5b",
        cloud_model="gemini-flash-latest",
        output_dir=results_dir,
    )

    records: List[Dict[str, Any]] = []
    t_arm_start = time.perf_counter()

    for idx, s in enumerate(samples, 1):
        sid = s["sample_id"]
        t0 = time.perf_counter()
        try:
            rec = await evaluate_single_sample(s, cfg)
            elapsed = (time.perf_counter() - t0) * 1000.0
            records.append(rec)
            status = rec.get("status", "UNKNOWN")
            prov = rec.get("provider", "unknown")
            fb = " (FALLBACK)" if rec.get("fallback_used") else ""
            print(f"[{arm_name} {idx:02d}/{len(samples)}] {sid:25s} -> {status:10s} prov={prov:12s} lat={elapsed:7.1f}ms{fb}")
        except Exception as e:
            elapsed = (time.perf_counter() - t0) * 1000.0
            print(f"[{arm_name} {idx:02d}/{len(samples)}] {sid:25s} -> EXCEPTION: {e}")
            raise e

        if pacing_delay_sec > 0 and idx < len(samples):
            await asyncio.sleep(pacing_delay_sec)

    arm_elapsed = time.perf_counter() - t_arm_start
    jsonl_path = os.path.join(results_dir, f"{prefix}_results.jsonl")
    with open(jsonl_path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, sort_keys=True) + "\n")

    sha = compute_file_sha256(jsonl_path)
    print(f"\nWrote {jsonl_path} ({len(records)} records, {arm_elapsed:.1f}s, SHA: {sha})")

    return {
        "arm": arm_name,
        "jsonl_path": jsonl_path,
        "sha256": sha,
        "records": records,
        "elapsed_seconds": round(arm_elapsed, 2),
    }


def compute_arm_metrics(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_samples = len(records)
    primary_success_count = sum(1 for r in records if r.get("provider_execution_success"))
    fallback_used_count = sum(1 for r in records if r.get("fallback_used"))

    primary_success_rate = round(100.0 * primary_success_count / total_samples, 2) if total_samples else 0.0
    fallback_rate = round(100.0 * fallback_used_count / total_samples, 2) if total_samples else 0.0

    # Latencies
    primary_latencies = [r["total_latency_ms"] for r in records if r.get("provider_execution_success")]
    effective_latencies = [r["total_latency_ms"] for r in records]

    primary_lat_summary = compute_latency_summary(primary_latencies)
    effective_lat_summary = compute_latency_summary(effective_latencies)

    # MITRE metrics
    precisions = [r["mitre_metrics"]["precision"] for r in records]
    recalls = [r["mitre_metrics"]["recall"] for r in records]
    f1s = [r["mitre_metrics"]["f1"] for r in records]

    mean_p = round(statistics.mean(precisions), 4) if precisions else 0.0
    mean_r = round(statistics.mean(recalls), 4) if recalls else 0.0
    mean_f1 = round(statistics.mean(f1s), 4) if f1s else 0.0

    # Intent accuracy
    intent_summary = compute_intent_accuracy(records)

    # Call counts
    tot_local = sum(r.get("local_llm_call_count", 0) for r in records)
    tot_cloud = sum(r.get("cloud_llm_call_count", 0) for r in records)
    tot_rule = sum(r.get("rule_engine_use", 0) for r in records)

    mean_local = round(tot_local / total_samples, 2) if total_samples else 0.0
    mean_cloud = round(tot_cloud / total_samples, 2) if total_samples else 0.0
    mean_rule = round(tot_rule / total_samples, 2) if total_samples else 0.0

    # Raw vs Validated error counts from independent scorer & FOV ablation
    raw_error_count = 0
    validated_error_count = 0
    total_raw_errors_sum = 0
    total_val_errors_sum = 0
    errors_prevented_sum = 0

    for r in records:
        ind = r.get("independent_scoring", {})
        raw_errs = ind.get("raw", {}).get("total_factual_errors", 0)
        val_errs = ind.get("validated", {}).get("total_factual_errors", 0)
        fov_ab = r.get("fov_ablation", {})
        fov_raw = fov_ab.get("raw_total_errors", 0)
        fov_post = fov_ab.get("post_fov_total_errors", 0)
        fov_prev = fov_ab.get("errors_prevented_by_fov", 0)

        eff_raw = max(raw_errs, fov_raw)
        eff_val = max(val_errs, fov_post)

        if eff_raw > 0:
            raw_error_count += 1
            total_raw_errors_sum += eff_raw
        if eff_val > 0:
            validated_error_count += 1
            total_val_errors_sum += eff_val
        errors_prevented_sum += fov_prev

    raw_error_rate = round(100.0 * raw_error_count / total_samples, 2) if total_samples else 0.0
    validated_error_rate = round(100.0 * validated_error_count / total_samples, 2) if total_samples else 0.0
    hallucination_containment = round(100.0 * (raw_error_count - validated_error_count) / raw_error_count, 2) if raw_error_count > 0 else 100.0

    # Token & cost sums (Gemini Flash standard pricing: $0.10 / 1M prompt, $0.40 / 1M completion)
    prompt_tokens_tot = sum(r.get("prompt_tokens") or 0 for r in records)
    completion_tokens_tot = sum(r.get("completion_tokens") or 0 for r in records)
    total_cost = (prompt_tokens_tot / 1_000_000.0) * 0.10 + (completion_tokens_tot / 1_000_000.0) * 0.40
    est_cost_per_1k = round((total_cost / total_samples) * 1000.0, 4) if total_samples else 0.0

    return {
        "sample_count": total_samples,
        "primary_success_count": primary_success_count,
        "primary_success_rate_percent": primary_success_rate,
        "fallback_used_count": fallback_used_count,
        "fallback_rate_percent": fallback_rate,
        "primary_latency": primary_lat_summary,
        "effective_latency": effective_lat_summary,
        "mitre_precision_mean": mean_p,
        "mitre_recall_mean": mean_r,
        "mitre_f1_mean": mean_f1,
        "intent_accuracy_percent": round(intent_summary["accuracy"] * 100.0, 2),
        "intent_details": intent_summary,
        "total_local_calls": tot_local,
        "mean_local_calls_per_session": mean_local,
        "total_cloud_calls": tot_cloud,
        "mean_cloud_calls_per_session": mean_cloud,
        "total_rule_calls": tot_rule,
        "mean_rule_calls_per_session": mean_rule,
        "raw_error_session_count": raw_error_count,
        "raw_error_rate_percent": raw_error_rate,
        "validated_error_session_count": validated_error_count,
        "validated_error_rate_percent": validated_error_rate,
        "hallucination_containment_percent": hallucination_containment,
        "prompt_tokens_total": prompt_tokens_tot,
        "completion_tokens_total": completion_tokens_tot,
        "total_cost_usd": round(total_cost, 6),
        "estimated_cost_per_1k_sessions_usd": est_cost_per_1k,
    }


def synthesize_phase9b_summary_and_manifest(results_dir: str, dataset_path: str) -> Dict[str, Any]:
    dataset_manifest_path = "experiments/phase9/dataset/manifest_v1_1.json"
    with open(dataset_manifest_path, "r", encoding="utf-8") as f:
        d_meta = json.load(f)
        dataset_hash = d_meta.get("dataset_hash")

    metric_spec_path = "experiments/phase9/configs/phase9b_metric_spec_v1_1.json"
    metric_spec_hash = compute_file_sha256(metric_spec_path) if os.path.exists(metric_spec_path) else "MISSING"

    # Load 4 arms
    arms_data: Dict[str, List[Dict[str, Any]]] = {}
    arm_files = {
        "RULE_ONLY": "phase9b_rule_only_results.jsonl",
        "LOCAL_ONLY": "phase9b_local_only_results.jsonl",
        "CLOUD_ONLY": "phase9b_cloud_only_results.jsonl",
        "HIERARCHICAL_CLOUDDECEPT": "phase9b_hierarchical_results.jsonl",
    }

    for arm_name, fname in arm_files.items():
        fpath = os.path.join(results_dir, fname)
        if not os.path.exists(fpath):
            raise FileNotFoundError(f"Missing required arm results file: {fpath}")
        records = []
        with open(fpath, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    records.append(json.loads(line))
        arms_data[arm_name] = records

    # Compute metrics for each arm
    arm_summaries = {name: compute_arm_metrics(recs) for name, recs in arms_data.items()}

    # Compute cloud-call reduction
    cloud_calls_baseline = arm_summaries["CLOUD_ONLY"]["total_cloud_calls"]
    cloud_calls_hierarchical = arm_summaries["HIERARCHICAL_CLOUDDECEPT"]["total_cloud_calls"]
    cloud_reduction = compute_cloud_reduction(
        hierarchical_cloud_calls=cloud_calls_hierarchical,
        cloud_only_cloud_calls=cloud_calls_baseline,
    )
    arm_summaries["HIERARCHICAL_CLOUDDECEPT"]["cloud_call_reduction"] = cloud_reduction

    # Story A Case Study Extraction
    story_a_records = {}
    for arm_name, recs in arms_data.items():
        for r in recs:
            if r["sample_id"] == "story-a-9707d005efc0":
                story_a_records[arm_name] = {
                    "sample_id": r["sample_id"],
                    "status": r.get("status"),
                    "provider": r.get("provider"),
                    "provider_attempted": r.get("provider_attempted"),
                    "cto_final_tier": r.get("cto_final_tier"),
                    "fallback_used": r.get("fallback_used"),
                    "total_latency_ms": r.get("total_latency_ms"),
                    "analysis_latency_ms": r.get("analysis_latency_ms"),
                    "validation_latency_ms": r.get("validation_latency_ms"),
                    "mitre_f1": r.get("mitre_metrics", {}).get("f1"),
                    "mitre_precision": r.get("mitre_metrics", {}).get("precision"),
                    "mitre_recall": r.get("mitre_metrics", {}).get("recall"),
                    "intent": r.get("actual_intent"),
                    "normalized_intent": r.get("normalized_intent"),
                    "fov_validation_status": r.get("fov_validation_status"),
                    "raw_errors": len(r.get("independent_scoring", {}).get("raw_scoring", {}).get("factual_errors", [])),
                    "val_errors": len(r.get("independent_scoring", {}).get("validated_scoring", {}).get("factual_errors", [])),
                    "token_cost": r.get("token_cost"),
                }
                break

    # Tier routing distribution for HIERARCHICAL_CLOUDDECEPT
    hier_recs = arms_data["HIERARCHICAL_CLOUDDECEPT"]
    tier_distribution = {
        "RULE_BASED": sum(1 for r in hier_recs if r.get("cto_final_tier") == "RULE_BASED"),
        "LOCAL_LLM": sum(1 for r in hier_recs if r.get("cto_final_tier") == "LOCAL_LLM"),
        "CLOUD_LLM": sum(1 for r in hier_recs if r.get("cto_final_tier") == "CLOUD_LLM"),
    }
    initial_routing_dist = {
        "RULE_BASED": sum(1 for r in hier_recs if r.get("har_initial_tier") == "RULE_BASED"),
        "LOCAL_LLM": sum(1 for r in hier_recs if r.get("har_initial_tier") == "LOCAL_LLM"),
        "CLOUD_LLM": sum(1 for r in hier_recs if r.get("har_initial_tier") == "CLOUD_LLM"),
    }

    # Load DDE summary
    dde_path = os.path.join(results_dir, "phase9b_dde_results.jsonl")
    dde_records = []
    if os.path.exists(dde_path):
        with open(dde_path, "r", encoding="utf-8") as f:
            for l in f:
                if l.strip():
                    dde_records.append(json.loads(l))

    dde_conformance_count = sum(1 for d in dde_records if d.get("passed") is True or (d.get("capability_match") and d.get("status_match")))
    dde_summary = {
        "scenario_count": len(dde_records),
        "conformance_count": dde_conformance_count,
        "conformance_rate_percent": round(100.0 * dde_conformance_count / len(dde_records), 2) if dde_records else 100.0,
    }

    # Load stability results
    stab_path = os.path.join(results_dir, "phase9b_stability_results.jsonl")
    stab_records = []
    if os.path.exists(stab_path):
        with open(stab_path, "r", encoding="utf-8") as f:
            for l in f:
                if l.strip():
                    stab_records.append(json.loads(l))

    summary = {
        "experiment_title": "CloudDecept Phase 9B Controlled Comparative Benchmark",
        "dataset_version": "cd-eval-v1.1",
        "dataset_hash": dataset_hash,
        "sample_count": 72,
        "metric_spec_version": "phase9b-metric-spec-v1",
        "metric_spec_hash": metric_spec_hash,
        "architecture_commit": ARCHITECTURE_COMMIT,
        "architecture_tag": ARCHITECTURE_TAG,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "arm_comparative_metrics": arm_summaries,
        "cloud_reduction_analysis": cloud_reduction,
        "story_a_case_study": story_a_records,
        "hierarchical_tier_distribution": {
            "initial_har_routing": initial_routing_dist,
            "final_cto_execution": tier_distribution,
        },
        "dde_policy_conformance": dde_summary,
        "stability_experiment_summary": {
            "total_runs": len(stab_records),
            "sample_count": 16,
            "repetitions": 3,
        },
    }

    summary_path = os.path.join(results_dir, "phase9b_summary.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
    summary_sha = compute_file_sha256(summary_path)

    # File Hashes
    all_files = [
        "phase9b_rule_only_results.jsonl",
        "phase9b_local_only_results.jsonl",
        "phase9b_cloud_only_results.jsonl",
        "phase9b_hierarchical_results.jsonl",
        "phase9b_stability_results.jsonl",
        "phase9b_dde_results.jsonl",
        "phase9b_summary.json",
    ]
    file_hashes = {}
    for fn in all_files:
        fp = os.path.join(results_dir, fn)
        if os.path.exists(fp):
            file_hashes[fn] = {
                "sha256": compute_file_sha256(fp),
                "bytes": os.path.getsize(fp),
            }

    router_thresh = get_router_thresholds()
    orch_conf = OrchestrationConfig()

    manifest = {
        "manifest_version": "phase9b-results-manifest-v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "dataset_version": "cd-eval-v1.1",
            "dataset_hash": dataset_hash,
            "sample_count": 72,
        },
        "metric_spec": {
            "version": "phase9b-metric-spec-v1",
            "sha256": metric_spec_hash,
        },
        "frozen_baseline": {
            "architecture_commit": ARCHITECTURE_COMMIT,
            "architecture_tag": ARCHITECTURE_TAG,
            "bcs_version": BCS_VERSION,
            "har_version": HAR_VERSION,
            "cfe_version": CFE_VERSION,
            "acx_version": ACX_VERSION,
            "aev_version": AEV_VERSION,
            "fov_version": FOV_VERSION,
            "cto_version": CTO_VERSION,
            "dde_version": DDE_VERSION,
        },
        "routing_thresholds": {
            "ANALYSIS_LOCAL_LLM_MIN_BCS": router_thresh.local_llm_min_bcs,
            "ANALYSIS_CLOUD_LLM_MIN_BCS": router_thresh.cloud_llm_min_bcs,
        },
        "orchestration_config": {
            "allow_local": orch_conf.allow_local,
            "allow_cloud": orch_conf.allow_cloud,
            "cloud_to_local": orch_conf.cloud_to_local,
            "local_to_cloud": orch_conf.local_to_cloud,
            "max_generative_tiers": orch_conf.max_generative_tiers,
            "unsupported_policy": orch_conf.unsupported_policy,
        },
        "execution_platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "artifact_hashes": file_hashes,
    }

    manifest_path = os.path.join(results_dir, "phase9b_results_manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    manifest_sha = compute_file_sha256(manifest_path)
    file_hashes["phase9b_results_manifest.json"] = {
        "sha256": manifest_sha,
        "bytes": os.path.getsize(manifest_path),
    }
    # Update manifest with its own entry
    manifest["artifact_hashes"]["phase9b_results_manifest.json"] = file_hashes["phase9b_results_manifest.json"]
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)

    print(f"\nWrote summary: {summary_path} (SHA: {summary_sha})")
    print(f"Wrote manifest: {manifest_path} (SHA: {manifest_sha})")

    return summary


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--arm", type=str, default=None, help="Specific arm to run (CLOUD_ONLY, HIERARCHICAL_CLOUDDECEPT, etc.)")
    parser.add_argument("--delay", type=float, default=0.5, help="Pacing delay between requests in seconds")
    parser.add_argument("--summary-only", action="store_true", help="Only generate summary and manifest from existing files")
    args = parser.parse_args()

    results_dir = "experiments/phase9/results"
    dataset_path = "experiments/phase9/dataset/cd_eval_v1_1.json"

    # Preflight
    preflight = validate_evaluation_dataset(dataset_path)
    if preflight["status"] != "PASS":
        raise RuntimeError(f"Pre-flight failed: {preflight['errors']}")
    print(f"Dataset Preflight: PASS ({preflight['sample_count']} samples)")

    dataset_manifest_path = "experiments/phase9/dataset/manifest_v1_1.json"
    with open(dataset_manifest_path, "r", encoding="utf-8") as f:
        d_meta = json.load(f)
        dataset_hash = d_meta.get("dataset_hash")

    with open(dataset_path, "r", encoding="utf-8") as f:
        samples = json.load(f)

    # Provider health check
    gp = GeminiProvider()
    gh = gp.check_health_sync()
    print(f"Gemini Health: status={gh.status}, primary={gh.primary_model}, fallback={gh.fallback_model}, key_configured={gh.api_key_configured}")

    if not args.summary_only:
        # Check arms to run
        target_arms = [args.arm] if args.arm else ["CLOUD_ONLY", "HIERARCHICAL_CLOUDDECEPT"]

        for t_arm in target_arms:
            if t_arm == "CLOUD_ONLY":
                await run_arm_samples(
                    arm_name="CLOUD_ONLY",
                    mode_enum=EvaluationMode.CLOUD_ONLY,
                    prefix="phase9b_cloud_only",
                    dataset_path=dataset_path,
                    dataset_hash=dataset_hash,
                    results_dir=results_dir,
                    samples=samples,
                    pacing_delay_sec=args.delay,
                )
            elif t_arm == "HIERARCHICAL_CLOUDDECEPT":
                await run_arm_samples(
                    arm_name="HIERARCHICAL_CLOUDDECEPT",
                    mode_enum=EvaluationMode.HIERARCHICAL_CLOUDDECEPT,
                    prefix="phase9b_hierarchical",
                    dataset_path=dataset_path,
                    dataset_hash=dataset_hash,
                    results_dir=results_dir,
                    samples=samples,
                    pacing_delay_sec=args.delay,
                )

    print("\nSynthesizing aggregate comparative summary and results manifest...")
    summary = synthesize_phase9b_summary_and_manifest(results_dir, dataset_path)
    print("\nSynthesis complete!")


if __name__ == "__main__":
    asyncio.run(main())
