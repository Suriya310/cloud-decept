"""
Repeated-Run Stability Evaluator — Phase 9A Benchmark Harness (Part T & U)
Evaluates run-to-run consistency across 3 repeated runs on a fixed representative
16-session stability subset (2 per scenario class) at configured temperature (0.2).
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import statistics
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))

from experiments.phase9.harness.experiment_config import EvaluationMode, ExperimentConfig
from experiments.phase9.harness.evaluator import evaluate_single_sample

logger = logging.getLogger("experiments.phase9.stability")

# Canonical 16-session stability subset IDs (2 per scenario class, including Story A)
STABILITY_SUBSET_IDS = [
    "auth-01", "auth-04",
    "recon-01", "recon-03",
    "sys-01", "sys-03",
    "acc-01", "acc-03",
    "net-01", "net-03",
    "cred-01", "cred-04",
    "cloud-01", "cloud-02",
    "story-a-9707d005efc0", "multi-02",
]


async def run_stability_evaluation(
    config: ExperimentConfig,
    repetitions: int = 3,
    subset_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Executes repeated runs on the stability subset and measures variance.
    """
    if subset_ids is None:
        subset_ids = STABILITY_SUBSET_IDS

    with open(config.dataset_path, "r", encoding="utf-8") as f:
        all_samples = json.load(f)

    subset_samples = [s for s in all_samples if s["sample_id"] in subset_ids]

    sample_runs: Dict[str, List[Dict[str, Any]]] = {s["sample_id"]: [] for s in subset_samples}

    for rep in range(repetitions):
        rep_config = copy.deepcopy(config)
        rep_config.experiment_id = f"{config.experiment_id}-rep-{rep+1}"
        for s in subset_samples:
            res = await evaluate_single_sample(s, rep_config)
            sample_runs[s["sample_id"]].append(res)

    # Calculate per-sample stability metrics
    stability_metrics: List[Dict[str, Any]] = []
    val_status_consistent_count = 0
    intent_consistent_count = 0
    mitre_consistent_count = 0

    for sid, runs in sample_runs.items():
        val_statuses = [r["fov_validation_status"] for r in runs]
        intents = [r["normalized_intent"] for r in runs]
        mitres = [tuple(sorted(r["predicted_mitre_techniques"])) for r in runs]
        latencies = [r["total_latency_ms"] for r in runs]

        val_consistent = (len(set(val_statuses)) == 1)
        intent_consistent = (len(set(intents)) == 1)
        mitre_consistent = (len(set(mitres)) == 1)

        if val_consistent:
            val_status_consistent_count += 1
        if intent_consistent:
            intent_consistent_count += 1
        if mitre_consistent:
            mitre_consistent_count += 1

        lat_std = statistics.stdev(latencies) if len(latencies) > 1 else 0.0

        stability_metrics.append({
            "sample_id": sid,
            "repetitions": len(runs),
            "validation_status_consistent": val_consistent,
            "observed_statuses": val_statuses,
            "intent_consistent": intent_consistent,
            "observed_intents": intents,
            "mitre_consistent": mitre_consistent,
            "latency_mean_ms": round(statistics.mean(latencies), 2),
            "latency_std_dev_ms": round(lat_std, 2),
        })

    n_samples = len(subset_samples)
    aggregate = {
        "stability_subset_size": n_samples,
        "repetitions_per_sample": repetitions,
        "mode": config.mode.value if isinstance(config.mode, EvaluationMode) else str(config.mode),
        "temperature": config.temperature,
        "validation_status_consistency_rate": round(val_status_consistent_count / n_samples, 4) if n_samples else 1.0,
        "intent_consistency_rate": round(intent_consistent_count / n_samples, 4) if n_samples else 1.0,
        "mitre_consistency_rate": round(mitre_consistent_count / n_samples, 4) if n_samples else 1.0,
        "sample_breakdown": stability_metrics,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }

    return aggregate
