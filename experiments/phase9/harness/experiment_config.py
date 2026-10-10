"""
Experiment Configuration Data Structures — Phase 9A
Defines evaluation modes, execution parameters, model configurations, and pricing options.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class EvaluationMode(str, Enum):
    """Authoritative evaluation modes for Phase 9 benchmarking (Part J & K)."""
    RULE_ONLY = "RULE_ONLY"
    LOCAL_ONLY = "LOCAL_ONLY"
    CLOUD_ONLY = "CLOUD_ONLY"
    HIERARCHICAL_CLOUDDECEPT = "HIERARCHICAL_CLOUDDECEPT"


@dataclass
class ExperimentConfig:
    """Configuration contract for controlled reproducible evaluation runs."""
    experiment_id: str
    mode: EvaluationMode
    dataset_path: str = "experiments/phase9/dataset/cd_eval_v1_1.json"
    dataset_version: str = "cd-eval-v1.1"
    dataset_hash: str = ""
    temperature: float = 0.2
    configured_local_model: str = "qwen2.5:1.5b"
    configured_primary_cloud_model: str = "gemini-flash-latest"
    configured_fallback_cloud_model: str = "gemini-flash-lite-latest"
    local_model: str = "qwen2.5:1.5b"
    cloud_model: str = "gemini-flash-latest"
    gemini_input_cost_per_1m: Optional[float] = None
    gemini_output_cost_per_1m: Optional[float] = None
    pricing_source: Optional[str] = None
    pricing_effective_date: Optional[str] = None
    max_samples: Optional[int] = None
    dry_run_deception: bool = True
    seed: Optional[int] = None
    output_dir: str = "experiments/phase9/results"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ExperimentConfig:
        mode_val = data.get("mode", EvaluationMode.RULE_ONLY.value)
        if isinstance(mode_val, str):
            mode_enum = EvaluationMode(mode_val)
        else:
            mode_enum = mode_val

        return cls(
            experiment_id=data.get("experiment_id", "cd-exp-default"),
            mode=mode_enum,
            dataset_path=data.get("dataset_path", "experiments/phase9/dataset/cd_eval_v1_1.json"),
            dataset_version=data.get("dataset_version", "cd-eval-v1.1"),
            dataset_hash=data.get("dataset_hash", ""),
            temperature=float(data.get("temperature", 0.2)),
            configured_local_model=data.get("configured_local_model", "qwen2.5:1.5b"),
            configured_primary_cloud_model=data.get("configured_primary_cloud_model", "gemini-flash-latest"),
            configured_fallback_cloud_model=data.get("configured_fallback_cloud_model", "gemini-flash-lite-latest"),
            local_model=data.get("local_model", "qwen2.5:1.5b"),
            cloud_model=data.get("cloud_model", "gemini-flash-latest"),
            gemini_input_cost_per_1m=data.get("gemini_input_cost_per_1m"),
            gemini_output_cost_per_1m=data.get("gemini_output_cost_per_1m"),
            pricing_source=data.get("pricing_source"),
            pricing_effective_date=data.get("pricing_effective_date"),
            max_samples=data.get("max_samples"),
            dry_run_deception=data.get("dry_run_deception", True),
            seed=data.get("seed"),
            output_dir=data.get("output_dir", "experiments/phase9/results"),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "experiment_id": self.experiment_id,
            "mode": self.mode.value if isinstance(self.mode, EvaluationMode) else str(self.mode),
            "dataset_path": self.dataset_path,
            "dataset_version": self.dataset_version,
            "dataset_hash": self.dataset_hash,
            "temperature": self.temperature,
            "configured_local_model": self.configured_local_model,
            "configured_primary_cloud_model": self.configured_primary_cloud_model,
            "configured_fallback_cloud_model": self.configured_fallback_cloud_model,
            "local_model": self.local_model,
            "cloud_model": self.cloud_model,
            "gemini_input_cost_per_1m": self.gemini_input_cost_per_1m,
            "gemini_output_cost_per_1m": self.gemini_output_cost_per_1m,
            "pricing_source": self.pricing_source,
            "pricing_effective_date": self.pricing_effective_date,
            "max_samples": self.max_samples,
            "dry_run_deception": self.dry_run_deception,
            "seed": self.seed,
            "output_dir": self.output_dir,
        }
