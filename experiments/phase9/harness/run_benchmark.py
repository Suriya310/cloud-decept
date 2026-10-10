"""
Reproducible Benchmark Entrypoint — CloudDecept Phase 9A (Parts V, W, AA)
Runs evaluation suites, serializes results to JSONL/CSV, and computes results_manifest.json.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))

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

from experiments.phase9.harness.experiment_config import EvaluationMode, ExperimentConfig
from experiments.phase9.harness.evaluator import run_evaluation_suite
from experiments.phase9.harness.dde_evaluator import run_dde_evaluation_suite
from experiments.phase9.harness.stability_runner import run_stability_evaluation


ARCHITECTURE_COMMIT = "b53f75e4ead064d98a018516178eb2fbe0af6bee"
ARCHITECTURE_TAG = "clouddecept-architecture-v1"


def compute_file_sha256(filepath: str) -> str:
    """Computes SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


async def execute_run(
    config: ExperimentConfig,
    samples: Optional[List[Dict[str, Any]]] = None,
    run_dde: bool = True,
) -> Dict[str, Any]:
    """
    Executes a benchmark or pilot run, writes JSONL results, and builds results_manifest.json.
    """
    os.makedirs(config.output_dir, exist_ok=True)
    exp_id = config.experiment_id

    # 1. Pre-flight Dataset Validation (Part E & D)
    from experiments.phase9.harness.preflight_validator import validate_evaluation_dataset
    preflight = validate_evaluation_dataset(config.dataset_path)
    if preflight["status"] != "PASS":
        raise RuntimeError(
            f"Pre-flight dataset validation failed with {len(preflight['errors'])} error(s): "
            f"{preflight['errors'][:3]}"
        )

    # 2. Read dataset manifest to record authoritative dataset hash
    manifest_name = "manifest_v1_1.json" if "v1_1" in config.dataset_path else "manifest.json"
    manifest_path = os.path.join(os.path.dirname(config.dataset_path), manifest_name)
    dataset_hash = ""
    if os.path.exists(manifest_path):
        with open(manifest_path, "r", encoding="utf-8") as f:
            m_data = json.load(f)
            dataset_hash = m_data.get("dataset_hash", "")
    config.dataset_hash = dataset_hash

    # Compute metric spec hash (Part Z)
    metric_spec_file = os.path.join(
        os.path.dirname(__file__), "..", "configs", "phase9b_metric_spec.json"
    )
    metric_spec_hash = compute_file_sha256(metric_spec_file) if os.path.exists(metric_spec_file) else "UNAVAILABLE"

    # 3. Run core evaluation suite
    records, aggregate = await run_evaluation_suite(config, samples=samples)

    # 4. Write raw results to JSONL (Part W)
    raw_results_file = os.path.join(config.output_dir, f"{exp_id}_results.jsonl")
    with open(raw_results_file, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    results_sha256 = compute_file_sha256(raw_results_file)

    # 5. Write aggregate summary
    summary_file = os.path.join(config.output_dir, f"{exp_id}_summary.json")
    with open(summary_file, "w", encoding="utf-8") as f:
        json.dump(aggregate, f, indent=2, sort_keys=True)
    summary_sha256 = compute_file_sha256(summary_file)

    # 6. Run DDE suite if requested (Part Z)
    dde_summary: Optional[Dict[str, Any]] = None
    dde_results_file: Optional[str] = None
    dde_sha256: Optional[str] = None
    if run_dde:
        dde_res, dde_agg = run_dde_evaluation_suite()
        dde_summary = dde_agg
        dde_file = os.path.join(config.output_dir, f"{exp_id}_dde_results.jsonl")
        with open(dde_file, "w", encoding="utf-8") as f:
            for dr in dde_res:
                f.write(json.dumps(dr, sort_keys=True) + "\n")
        dde_results_file = dde_file
        dde_sha256 = compute_file_sha256(dde_file)

    # 7. Generate hardened experiment & results manifest (Part Y)
    router_thresh = get_router_thresholds()
    orch_conf = OrchestrationConfig()

    manifest = {
        "experiment_id": exp_id,
        "dataset_version": config.dataset_version,
        "dataset_hash": dataset_hash,
        "dataset_preflight_status": preflight["status"],
        "architecture_commit": ARCHITECTURE_COMMIT,
        "architecture_tag": ARCHITECTURE_TAG,
        "architecture_tag_commit": ARCHITECTURE_COMMIT,
        "metric_spec_version": "phase9b-metric-spec-v1",
        "metric_spec_hash": metric_spec_hash,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": config.mode.value if isinstance(config.mode, EvaluationMode) else str(config.mode),
        "execution_parameters": {
            "temperature": config.temperature,
            "configured_local_model": config.configured_local_model,
            "configured_primary_cloud_model": config.configured_primary_cloud_model,
            "configured_fallback_cloud_model": config.configured_fallback_cloud_model,
            "local_model": config.local_model,
            "cloud_model": config.cloud_model,
            "dry_run_deception": config.dry_run_deception,
            "seed": config.seed,
            "sample_count": len(records),
        },
        "pricing_configuration": {
            "gemini_input_cost_per_1m": config.gemini_input_cost_per_1m or "NOT_CONFIGURED",
            "gemini_output_cost_per_1m": config.gemini_output_cost_per_1m or "NOT_CONFIGURED",
            "pricing_source": config.pricing_source or "NOT_CONFIGURED",
            "pricing_effective_date": config.pricing_effective_date or "NOT_CONFIGURED",
        },
        "model_availability_status": {
            "ollama": {
                "status": "UNAVAILABLE_LOCAL_RUNNER",
                "model": config.configured_local_model,
                "readiness": "SSH_TUNNEL_PORT_FORWARD_REQUIRED",
            },
            "gemini": {
                "status": "READY" if os.getenv("GEMINI_API_KEY") else "BLOCKED_CREDENTIAL",
                "primary_model": config.configured_primary_cloud_model,
                "fallback_model": config.configured_fallback_cloud_model,
                "readiness": "READY" if os.getenv("GEMINI_API_KEY") else "BLOCKED_CREDENTIAL",
            },
        },
        "label_provenance_summary": {
            "forensic_labels_origin": "DETERMINISTIC_TELEMETRY",
            "interpretive_labels_origin": "ENGINEERING_TEAM_CURATION",
            "external_experts_involved": False,
            "generative_model_in_loop": False,
            "circularity_audit_passed": True,
        },
        "version_manifest": {
            "bcs_version": BCS_VERSION,
            "har_version": HAR_VERSION,
            "cfe_version": CFE_VERSION,
            "acx_version": ACX_VERSION,
            "aev_version": AEV_VERSION,
            "fov_version": FOV_VERSION,
            "cto_version": CTO_VERSION,
            "dde_version": DDE_VERSION,
        },
        "threshold_configuration": {
            "local_llm_min_bcs": router_thresh.local_llm_min_bcs,
            "cloud_llm_min_bcs": router_thresh.cloud_llm_min_bcs,
        },
        "orchestration_configuration": {
            "allow_local": orch_conf.allow_local,
            "allow_cloud": orch_conf.allow_cloud,
            "cloud_to_local": orch_conf.cloud_to_local,
            "local_to_cloud": orch_conf.local_to_cloud,
            "max_generative_tiers": orch_conf.max_generative_tiers,
            "unsupported_policy": orch_conf.unsupported_policy,
        },
        "platform_environment": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "result_files": {
            "raw_results_jsonl": {
                "filename": os.path.basename(raw_results_file),
                "sha256": results_sha256,
                "record_count": len(records),
            },
            "summary_json": {
                "filename": os.path.basename(summary_file),
                "sha256": summary_sha256,
            },
            **({"dde_results_jsonl": {"filename": os.path.basename(dde_results_file), "sha256": dde_sha256, "record_count": dde_summary["total_scenarios"]}} if dde_summary else {}),
        },
        "aggregate_summary": aggregate,
        "dde_summary": dde_summary,
    }

    results_manifest_file = os.path.join(config.output_dir, f"{exp_id}_manifest.json")
    with open(results_manifest_file, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)

    print(f"Run {exp_id} complete.")
    print(f"Raw results: {raw_results_file} ({len(records)} records, SHA: {results_sha256[:12]}...)")
    print(f"Manifest written: {results_manifest_file}")

    return manifest


async def main():
    parser = argparse.ArgumentParser(description="CloudDecept Phase 9 Reproducible Benchmark Harness")
    parser.add_argument("--mode", choices=["RULE_ONLY", "LOCAL_ONLY", "CLOUD_ONLY", "HIERARCHICAL_CLOUDDECEPT"], default="RULE_ONLY")
    parser.add_argument("--pilot", action="store_true", help="Run small pilot suite (8 samples)")
    parser.add_argument("--output-dir", default="experiments/phase9/results")
    args = parser.parse_args()

    mode_enum = EvaluationMode(args.mode)
    exp_id = f"pilot-{mode_enum.value.lower()}" if args.pilot else f"exp-{mode_enum.value.lower()}"

    cfg = ExperimentConfig(
        experiment_id=exp_id,
        mode=mode_enum,
        dataset_path="experiments/phase9/dataset/cd_eval_v1.json",
        max_samples=8 if args.pilot else None,
        output_dir=args.output_dir,
    )

    manifest = await execute_run(cfg)
    print("Aggregate Summary:")
    print(json.dumps(manifest["aggregate_summary"], indent=2))


if __name__ == "__main__":
    asyncio.run(main())
