"""
Canonical Forensic Evidence & Integrity Layer — CloudDecept Patent Research Module

Constructs a deterministic, versioned forensic evidence object (CanonicalForensicEvidence, cfe-v1)
and computes a SHA-256 integrity fingerprint (evidence digest).

Terminology & Invariants:
- Canonical Forensic Evidence Object (cfe-v1): Minimal authoritative evidence boundary.
- SHA-256 Evidence Fingerprint: Tamper-evident evidence digest establishing deterministic linkage
  to an exact evidence state. (Detects changes; does not physically prevent modification).
- Analysis Evidence View (aev-v1): Sanitized, secret-free evidence representation strictly used
  as the sole input for generative-model analysis.
- Duplication Invariance: Raw replay/retry ingestion must not alter canonical evidence or digest.
- Ordering Invariance: Dictionary key sorting is canonical; command sequence order is strictly preserved.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple, Union

try:
    from backend.api.behavior_complexity import (
        BehavioralComplexityResult,
        SCORING_VERSION as BCS_SCORING_VERSION,
    )
    from backend.api.analysis_router import (
        RoutingDecision,
        ROUTING_VERSION,
        DEFAULT_LOCAL_LLM_MIN_BCS,
        DEFAULT_CLOUD_LLM_MIN_BCS,
    )
    from backend.api.ai_service import normalize_mitre_technique
except ImportError:
    from behavior_complexity import (
        BehavioralComplexityResult,
        SCORING_VERSION as BCS_SCORING_VERSION,
    )
    from analysis_router import (
        RoutingDecision,
        ROUTING_VERSION,
        DEFAULT_LOCAL_LLM_MIN_BCS,
        DEFAULT_CLOUD_LLM_MIN_BCS,
    )
    from ai_service import normalize_mitre_technique

logger = logging.getLogger("backend-api.evidence-integrity")

EVIDENCE_SCHEMA_VERSION = "cfe-v1"
ANALYSIS_EVIDENCE_VERSION = "aev-v1"
RECONSTRUCTION_VERSION = "session-recon-v1"
NORMALIZATION_VERSION = "norm-v1"
MITRE_NORMALIZATION_VERSION = "mitre-v1"
HASH_ALGORITHM = "SHA-256"


# =============================================================================
# DATA STRUCTURES FOR CANONICAL FORENSIC EVIDENCE (cfe-v1)
# =============================================================================

@dataclass(frozen=True)
class CanonicalSession:
    """Authoritative stable session boundary metadata."""
    session_id: str
    sensor_id: str
    session_start: str
    session_end: str
    duration_seconds: int
    source_classification: str
    shell_granted: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "sensor_id": self.sensor_id,
            "session_start": self.session_start,
            "session_end": self.session_end,
            "duration_seconds": self.duration_seconds,
            "source_classification": self.source_classification,
            "shell_granted": self.shell_granted,
        }


@dataclass(frozen=True)
class CanonicalAuthentication:
    """Authoritative deduplicated authentication evidence without plaintext secrets."""
    auth_outcome: str  # accepted | rejected | none
    authenticated_session: bool
    unique_usernames: List[str]  # sorted
    attempt_count: int  # deduplicated unique count
    event_ids: List[str]  # sorted unique event references

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auth_outcome": self.auth_outcome,
            "authenticated_session": self.authenticated_session,
            "unique_usernames": self.unique_usernames,
            "attempt_count": self.attempt_count,
            "event_ids": self.event_ids,
        }


@dataclass(frozen=True)
class CanonicalCommand:
    """Forensic chronological command entry with stable tie-breaker."""
    event_id: str
    timestamp: str
    command: str
    arguments: str
    exit_code: int
    category: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "command": self.command,
            "arguments": self.arguments,
            "exit_code": self.exit_code,
            "category": self.category,
        }


@dataclass(frozen=True)
class CanonicalMitreObservation:
    """Normalized, verified MITRE observation."""
    technique_id: str
    name: str
    tactic: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic,
        }


@dataclass(frozen=True)
class CanonicalAssessment:
    """System-derived deterministic assessments (not generative interpretations)."""
    intent: str
    threat_score: int
    verified_severity: str
    skill_level: int
    assessment_type: str = "deterministic_system_assessment"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "intent": self.intent,
            "threat_score": self.threat_score,
            "verified_severity": self.verified_severity,
            "skill_level": self.skill_level,
            "assessment_type": self.assessment_type,
        }


@dataclass(frozen=True)
class CanonicalBehavioralComplexity:
    """Authoritative BCS score and factor breakdown (v1.1)."""
    behavioral_complexity_score: float
    complexity_level: str
    scoring_version: str
    factors: Dict[str, float]  # sorted factor scores

    def to_dict(self) -> Dict[str, Any]:
        return {
            "behavioral_complexity_score": round(self.behavioral_complexity_score, 2),
            "complexity_level": self.complexity_level,
            "scoring_version": self.scoring_version,
            "factors": self.factors,
        }


@dataclass(frozen=True)
class CanonicalRouting:
    """Authoritative HAR routing decision (v1). Volatile routed_at timestamp omitted."""
    analysis_tier: str
    provider: str
    routing_version: str
    thresholds: Dict[str, float]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "analysis_tier": self.analysis_tier,
            "provider": self.provider,
            "routing_version": self.routing_version,
            "thresholds": self.thresholds,
        }


@dataclass(frozen=True)
class CanonicalProvenance:
    """Provenance metadata establishing data lineage without runtime credentials."""
    sensor_id: str
    subsystem: str = "clouddecept-telemetry"
    reconstruction_version: str = RECONSTRUCTION_VERSION
    normalization_version: str = NORMALIZATION_VERSION
    mitre_normalization_version: str = MITRE_NORMALIZATION_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sensor_id": self.sensor_id,
            "subsystem": self.subsystem,
            "reconstruction_version": self.reconstruction_version,
            "normalization_version": self.normalization_version,
            "mitre_normalization_version": self.mitre_normalization_version,
        }


@dataclass
class CanonicalForensicEvidence:
    """
    Authoritative, immutable forensic evidence object for a CloudDecept session (cfe-v1).
    Serves as the root boundary for SHA-256 integrity fingerprinting.
    """
    schema_version: str
    session: CanonicalSession
    authentication: CanonicalAuthentication
    commands: List[CanonicalCommand]
    mitre_observations: List[CanonicalMitreObservation]
    deterministic_assessment: CanonicalAssessment
    behavioral_complexity: CanonicalBehavioralComplexity
    routing: CanonicalRouting
    provenance: CanonicalProvenance

    def to_dict(self) -> Dict[str, Any]:
        """Returns structured dictionary with explicitly selected forensic fields."""
        return {
            "schema_version": self.schema_version,
            "session": self.session.to_dict(),
            "authentication": self.authentication.to_dict(),
            "commands": [c.to_dict() for c in self.commands],
            "mitre_observations": [m.to_dict() for m in self.mitre_observations],
            "deterministic_assessment": self.deterministic_assessment.to_dict(),
            "behavioral_complexity": self.behavioral_complexity.to_dict(),
            "routing": self.routing.to_dict(),
            "provenance": self.provenance.to_dict(),
        }

    def to_canonical_json(self) -> str:
        """
        Deterministic canonical serialization:
        UTF-8 JSON, sorted keys, stable separators (",", ":"), ensure_ascii=False.
        """
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

    def compute_evidence_hash(self) -> str:
        """
        Calculates SHA-256 evidence fingerprint across the canonical serialization.
        Returns 64 lowercase hexadecimal characters.
        """
        raw_bytes = self.to_canonical_json().encode("utf-8")
        return hashlib.sha256(raw_bytes).hexdigest()

    def get_fingerprint(self) -> Dict[str, str]:
        """Returns safe fingerprint metadata dictionary."""
        return {
            "evidence_schema_version": self.schema_version,
            "hash_algorithm": HASH_ALGORITHM,
            "evidence_hash": self.compute_evidence_hash(),
        }


# =============================================================================
# ANALYSIS EVIDENCE VIEW (aev-v1)
# =============================================================================

@dataclass
class AnalysisEvidenceView:
    """
    Sanitized, secret-free evidence representation strictly used as the sole input
    for generative-model analysis (aev-v1). Bound directly to the evidence_hash.
    """
    analysis_evidence_version: str
    evidence_schema_version: str
    evidence_hash: str
    session_id: str
    auth_outcome: str
    shell_granted: bool
    command_sequence: List[Dict[str, Any]]
    command_count: int
    normalized_mitre_observations: List[Dict[str, Any]]
    deterministic_intent: str
    threat_score: int
    verified_severity: str
    skill_level: int
    behavioral_complexity_score: float
    complexity_factors: Dict[str, float]
    analysis_tier: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "analysis_evidence_version": self.analysis_evidence_version,
            "evidence_schema_version": self.evidence_schema_version,
            "evidence_hash": self.evidence_hash,
            "session_id": self.session_id,
            "auth_outcome": self.auth_outcome,
            "shell_granted": self.shell_granted,
            "command_sequence": self.command_sequence,
            "command_count": self.command_count,
            "normalized_mitre_observations": self.normalized_mitre_observations,
            "deterministic_intent": self.deterministic_intent,
            "threat_score": self.threat_score,
            "verified_severity": self.verified_severity,
            "skill_level": self.skill_level,
            "behavioral_complexity_score": round(self.behavioral_complexity_score, 2),
            "complexity_factors": self.complexity_factors,
            "analysis_tier": self.analysis_tier,
        }

    def assert_no_secrets(self) -> None:
        """
        Explicit security assertion: Verifies that no sensitive passwords,
        API keys, or database credentials are leaked in this view.
        """
        payload_str = json.dumps(self.to_dict()).lower()

        # Check for environment secrets
        gemini_key = os.getenv("GEMINI_API_KEY")
        if gemini_key and len(gemini_key) > 5 and gemini_key.lower() in payload_str:
            raise SecurityError("GEMINI_API_KEY detected inside AnalysisEvidenceView!")

        ch_pass = os.getenv("CLICKHOUSE_PASSWORD")
        if ch_pass and len(ch_pass) > 4 and ch_pass.lower() in payload_str:
            raise SecurityError("CLICKHOUSE_PASSWORD detected inside AnalysisEvidenceView!")

        pg_pass = os.getenv("POSTGRES_PASSWORD")
        if pg_pass and len(pg_pass) > 4 and pg_pass.lower() in payload_str:
            raise SecurityError("POSTGRES_PASSWORD detected inside AnalysisEvidenceView!")

        # Check for common secret keywords in field names
        banned_terms = ["password", "private_key", "secret_key", "bearer", "authorization"]
        for term in banned_terms:
            if f'"{term}"' in payload_str:
                raise SecurityError(f"Prohibited secret field '{term}' detected in AnalysisEvidenceView!")


class SecurityError(Exception):
    """Raised when sensitive credentials or secrets are detected in an evidence view."""
    pass


def create_analysis_evidence_view(
    canonical_evidence: CanonicalForensicEvidence,
) -> AnalysisEvidenceView:
    """
    Constructs the AnalysisEvidenceView (aev-v1) from a CanonicalForensicEvidence object.
    Guarantees secret exclusion, marks commands as untrusted adversary data,
    and binds to the SHA-256 evidence digest.
    """
    evidence_hash = canonical_evidence.compute_evidence_hash()

    # Build sanitized command sequence
    cmd_sequence: List[Dict[str, Any]] = []
    for idx, c in enumerate(canonical_evidence.commands):
        cmd_sequence.append({
            "index": idx + 1,
            "event_id": c.event_id,
            "timestamp": c.timestamp,
            "command": c.command,
            "arguments": c.arguments,
            "exit_code": c.exit_code,
            "category": c.category,
        })

    # Normalized MITRE observations
    mitre_list = [m.to_dict() for m in canonical_evidence.mitre_observations]

    view = AnalysisEvidenceView(
        analysis_evidence_version=ANALYSIS_EVIDENCE_VERSION,
        evidence_schema_version=canonical_evidence.schema_version,
        evidence_hash=evidence_hash,
        session_id=canonical_evidence.session.session_id,
        auth_outcome=canonical_evidence.authentication.auth_outcome,
        shell_granted=canonical_evidence.session.shell_granted,
        command_sequence=cmd_sequence,
        command_count=len(cmd_sequence),
        normalized_mitre_observations=mitre_list,
        deterministic_intent=canonical_evidence.deterministic_assessment.intent,
        threat_score=canonical_evidence.deterministic_assessment.threat_score,
        verified_severity=canonical_evidence.deterministic_assessment.verified_severity,
        skill_level=canonical_evidence.deterministic_assessment.skill_level,
        behavioral_complexity_score=canonical_evidence.behavioral_complexity.behavioral_complexity_score,
        complexity_factors=canonical_evidence.behavioral_complexity.factors,
        analysis_tier=canonical_evidence.routing.analysis_tier,
    )

    # Perform strict secret exclusion assertion
    view.assert_no_secrets()
    return view


# =============================================================================
# FACTORY: BUILD CANONICAL FORENSIC EVIDENCE
# =============================================================================

def build_canonical_forensic_evidence(
    session_data: Dict[str, Any],
    auth_rows: List[Dict[str, Any]],
    cmd_rows: List[Dict[str, Any]],
    assessment_data: Dict[str, Any],
    mitre_techniques: List[Dict[str, Any]],
    bcs_result: Union[BehavioralComplexityResult, Dict[str, Any], float],
    routing_result: Union[RoutingDecision, Dict[str, Any]],
    sensor_id: Optional[str] = None,
) -> CanonicalForensicEvidence:
    """
    Constructs the authoritative CanonicalForensicEvidence object (cfe-v1).
    Applies strict deduplication, chronological sorting, MITRE normalization,
    and field containment. Excludes volatile timestamps and database passwords.
    """
    sid = str(session_data.get("session_id") or "UNKNOWN")
    resolved_sensor = str(
        sensor_id
        or session_data.get("sensor_id")
        or session_data.get("sensor")
        or "cowrie-sensor-1"
    )

    # 1. Canonical Session
    shell_status = str(session_data.get("shell_status") or "").lower()
    shell_granted = bool(
        session_data.get("shell_granted") is True
        or shell_status in ("interactive", "granted", "open")
        or len(cmd_rows) > 0
    )
    canonical_session = CanonicalSession(
        session_id=sid,
        sensor_id=resolved_sensor,
        session_start=str(session_data.get("start_time") or ""),
        session_end=str(session_data.get("end_time") or ""),
        duration_seconds=int(session_data.get("duration_seconds") or 0),
        source_classification=str(session_data.get("protocol") or "ssh"),
        shell_granted=shell_granted,
    )

    # 2. Canonical Authentication (Deduplication Invariance)
    # Deduplicate auth rows by event_id or by (timestamp, username, ip)
    seen_auth_events: Set[str] = set()
    unique_usernames_set: Set[str] = set()
    dedup_auth_count = 0
    raw_outcome = str(session_data.get("auth_outcome") or "").lower()

    for idx, a in enumerate(auth_rows):
        e_id = str(a.get("event_id") or a.get("id") or "").strip()
        ts = str(a.get("timestamp") or "")
        u = str(a.get("username") or "").strip()
        if u:
            unique_usernames_set.add(u)

        dedup_key = e_id if e_id else f"{ts}:{u}:{a.get('ip', '')}:{idx}"
        if dedup_key in seen_auth_events:
            continue
        seen_auth_events.add(dedup_key)
        dedup_auth_count += 1

    # If auth_rows is empty, use session_data values
    if not auth_rows:
        uname = str(session_data.get("username") or "").strip()
        if uname:
            unique_usernames_set.add(uname)
        dedup_auth_count = int(session_data.get("credentials_tried") or (1 if uname else 0))

    auth_success = bool(
        session_data.get("auth_success") is True
        or raw_outcome in ("accepted", "success", "successful")
        or any(a.get("success") is True for a in auth_rows)
    )
    auth_outcome = "accepted" if auth_success else ("rejected" if (dedup_auth_count > 0 or raw_outcome == "rejected") else "none")

    canonical_auth = CanonicalAuthentication(
        auth_outcome=auth_outcome,
        authenticated_session=auth_success,
        unique_usernames=sorted(list(unique_usernames_set)),
        attempt_count=dedup_auth_count,
        event_ids=sorted([k for k in seen_auth_events if not k.startswith("none:")]),
    )

    # 3. Canonical Commands (Chronological Ordering & Deduplication Invariance)
    # Commands must be ordered strictly by timestamp ASC, with event_id ASC tie-breaker
    seen_cmd_ids: Set[str] = set()
    parsed_commands: List[Tuple[str, str, CanonicalCommand]] = []

    for idx, c in enumerate(cmd_rows):
        e_id = str(c.get("event_id") or c.get("id") or f"cmd-{idx+1}").strip()
        # Deduplication by canonical event_id
        if e_id and e_id in seen_cmd_ids:
            continue
        seen_cmd_ids.add(e_id)

        ts = str(c.get("timestamp") or "")
        cmd_text = str(c.get("command") or "")
        args_text = str(c.get("arguments") or "")
        exit_code = int(c.get("exit_code") if c.get("exit_code") is not None else 0)
        category = str(c.get("category") or c.get("classification") or "system_command")

        canonical_cmd = CanonicalCommand(
            event_id=e_id,
            timestamp=ts,
            command=cmd_text,
            arguments=args_text,
            exit_code=exit_code,
            category=category,
        )
        parsed_commands.append((ts, e_id, canonical_cmd))

    # Sort strictly: timestamp ASC, event_id ASC as tie-breaker
    parsed_commands.sort(key=lambda x: (x[0], x[1]))
    canonical_commands = [item[2] for item in parsed_commands]

    # 4. Canonical MITRE Observations (Deterministic Ordering & Normalization)
    seen_mitre_ids: Set[str] = set()
    canonical_mitre: List[CanonicalMitreObservation] = []
    for m in mitre_techniques:
        raw_id = str(m.get("technique_id") or "").strip()
        if not raw_id:
            continue
        norm = normalize_mitre_technique(raw_id, str(m.get("name") or ""), str(m.get("tactic") or ""))
        if norm and norm["technique_id"] not in seen_mitre_ids:
            seen_mitre_ids.add(norm["technique_id"])
            canonical_mitre.append(
                CanonicalMitreObservation(
                    technique_id=norm["technique_id"],
                    name=norm["name"],
                    tactic=norm["tactic"],
                )
            )
    # Sort deterministically by technique_id ASC
    canonical_mitre.sort(key=lambda x: x.technique_id)

    # 5. Deterministic Assessment
    threat_score = int(assessment_data.get("threat_score") or session_data.get("threat_score") or 0)
    raw_sev = str(assessment_data.get("verified_severity") or assessment_data.get("severity") or "").upper()
    if not raw_sev:
        raw_sev = "CRITICAL" if threat_score >= 80 else "HIGH" if threat_score >= 60 else "MEDIUM" if threat_score >= 30 else "LOW"
    skill_level = int(assessment_data.get("skill_level") or session_data.get("skill_level") or 1)
    intent = str(assessment_data.get("intent") or session_data.get("intent") or "Unclassified Activity")

    canonical_assessment = CanonicalAssessment(
        intent=intent,
        threat_score=threat_score,
        verified_severity=raw_sev,
        skill_level=skill_level,
    )

    # 6. Canonical Behavioral Complexity (BCS v1.1 - Authoritative)
    if isinstance(bcs_result, BehavioralComplexityResult):
        bcs_score = bcs_result.behavioral_complexity_score
        bcs_level = bcs_result.complexity_level
        bcs_ver = bcs_result.scoring_version
        factors_dict = {k: round(float(v.score), 2) for k, v in sorted(bcs_result.factors.items())}
    elif isinstance(bcs_result, dict):
        bcs_score = float(bcs_result.get("behavioral_complexity_score") or 0.0)
        bcs_level = str(bcs_result.get("complexity_level") or "LOW")
        bcs_ver = str(bcs_result.get("scoring_version") or BCS_SCORING_VERSION)
        raw_factors = bcs_result.get("factors") or {}
        factors_dict = {}
        for k, v in sorted(raw_factors.items()):
            if isinstance(v, dict):
                factors_dict[k] = round(float(v.get("score", 0.0)), 2)
            elif hasattr(v, "score"):
                factors_dict[k] = round(float(v.score), 2)
            else:
                factors_dict[k] = round(float(v), 2)
    else:
        bcs_score = float(bcs_result)
        bcs_level = "LOW" if bcs_score < 3.0 else "MODERATE" if bcs_score < 6.0 else "HIGH" if bcs_score < 8.0 else "VERY HIGH"
        bcs_ver = BCS_SCORING_VERSION
        factors_dict = {}

    canonical_bcs = CanonicalBehavioralComplexity(
        behavioral_complexity_score=bcs_score,
        complexity_level=bcs_level,
        scoring_version=bcs_ver,
        factors=factors_dict,
    )

    # 7. Canonical Routing (HAR v1 - Volatile routed_at omitted)
    if isinstance(routing_result, RoutingDecision):
        tier = routing_result.analysis_tier
        provider = routing_result.provider
        r_ver = routing_result.routing_version
        thresh = {k: round(float(v), 2) for k, v in sorted(routing_result.thresholds.items())}
    elif isinstance(routing_result, dict):
        tier = str(routing_result.get("analysis_tier") or "RULE_BASED")
        provider = str(routing_result.get("provider") or "rule_engine")
        r_ver = str(routing_result.get("routing_version") or ROUTING_VERSION)
        raw_thresh = routing_result.get("thresholds") or {
            "local_llm_min_bcs": DEFAULT_LOCAL_LLM_MIN_BCS,
            "cloud_llm_min_bcs": DEFAULT_CLOUD_LLM_MIN_BCS,
        }
        thresh = {k: round(float(v), 2) for k, v in sorted(raw_thresh.items())}
    else:
        tier = "RULE_BASED"
        provider = "rule_engine"
        r_ver = ROUTING_VERSION
        thresh = {
            "cloud_llm_min_bcs": DEFAULT_CLOUD_LLM_MIN_BCS,
            "local_llm_min_bcs": DEFAULT_LOCAL_LLM_MIN_BCS,
        }

    canonical_routing = CanonicalRouting(
        analysis_tier=tier,
        provider=provider,
        routing_version=r_ver,
        thresholds=thresh,
    )

    # 8. Canonical Provenance
    canonical_provenance = CanonicalProvenance(
        sensor_id=resolved_sensor,
    )

    return CanonicalForensicEvidence(
        schema_version=EVIDENCE_SCHEMA_VERSION,
        session=canonical_session,
        authentication=canonical_auth,
        commands=canonical_commands,
        mitre_observations=canonical_mitre,
        deterministic_assessment=canonical_assessment,
        behavioral_complexity=canonical_bcs,
        routing=canonical_routing,
        provenance=canonical_provenance,
    )


# =============================================================================
# STALENESS DETECTION HELPER (Part V)
# =============================================================================

def compare_analysis_evidence_hash(
    analysis_hash: Optional[str],
    current_evidence_hash: str,
) -> str:
    """
    Compares the evidence hash embedded in an analysis result with the current evidence hash.
    Returns:
      "CURRENT" if analysis hash matches current evidence state.
      "STALE"   if analysis hash does not match current evidence state or is absent.
    """
    if not analysis_hash or not isinstance(analysis_hash, str):
        return "STALE"
    if analysis_hash.strip().lower() == current_evidence_hash.strip().lower():
        return "CURRENT"
    return "STALE"
