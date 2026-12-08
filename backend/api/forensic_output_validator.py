"""
Deterministic AI-Output Forensic Validation Layer (FOV v1)
Phase 5 — Deterministic AI-Output Forensic Validation Layer

Principle:
An LLM may INTERPRET forensic evidence.
An LLM may NOT redefine forensic evidence.

The validator itself is strictly deterministic.
Zero LLM-as-a-judge, zero cross-model verification, zero non-deterministic semantic similarity.

Validation States:
- VALID: All generated factual claims and protected values are supported by canonical evidence.
- CORRECTED: One or more protected/deterministic facts had minor discrepancies, but were safely
             overridden by authoritative CloudDecept values and the remaining interpretation is sound.
- UNSUPPORTED: Model made claims that cannot be resolved against evidence references, without
               direct contradiction of protected facts.
- REJECTED: Model output is malformed, contradicts core evidence, attempts fact fabrication,
            or references stale evidence.
- NOT_EXECUTED: Generative analysis was not run (e.g. pending CLOUD_LLM tier).
"""

import copy
import json
import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

logger = logging.getLogger("backend-api.forensic-output-validator")

VALIDATION_VERSION = "fov-v1.1"  # v1.1: narrative command descriptions no longer read as fabricated commands

# =============================================================================
# PROTECTED FORENSIC FIELDS POLICY (Part E)
# =============================================================================

PROTECTED_FORENSIC_FIELDS: Set[str] = {
    "session_id",
    "auth_outcome",
    "authenticated_session",
    "shell_granted",
    "command_count",
    "command_sequence",
    "event_ids",
    "verified_severity",
    "threat_score",
    "skill_level",
    "behavioral_complexity_score",
    "bcs_version",
    "analysis_tier",
    "routing_version",
    "thresholds",
    "forensic_evidence_hash",
    "analysis_context_hash",
    "mitre_observations",
}

# Provisional policy thresholds pending experimental evaluation
MAX_CORRECTABLE_DISCREPANCIES = 2
MIN_REJECTION_CONTRADICTIONS = 3


# =============================================================================
# ENUMS AND DATA STRUCTURES (Parts D, F, O)
# =============================================================================

class ValidationStatus(str, Enum):
    VALID = "VALID"
    CORRECTED = "CORRECTED"
    UNSUPPORTED = "UNSUPPORTED"
    REJECTED = "REJECTED"
    NOT_EXECUTED = "NOT_EXECUTED"


class ClaimType(str, Enum):
    OBSERVATION = "OBSERVATION"
    INFERENCE = "INFERENCE"
    RECOMMENDATION = "RECOMMENDATION"
    LIMITATION = "LIMITATION"


class ClaimSupportStatus(str, Enum):
    SUPPORTED = "SUPPORTED"
    CONTRADICTED = "CONTRADICTED"
    UNSUPPORTED = "UNSUPPORTED"
    SUPPORTED_INFERENCE = "SUPPORTED_INFERENCE"
    UNSUPPORTED_INFERENCE = "UNSUPPORTED_INFERENCE"
    SAFE_RECOMMENDATION = "SAFE_RECOMMENDATION"
    CORRECTED_RECOMMENDATION = "CORRECTED_RECOMMENDATION"
    REJECTED_RECOMMENDATION = "REJECTED_RECOMMENDATION"


@dataclass
class StructuredClaim:
    """Atomic factual statement produced or extracted from generative analysis."""
    claim_id: str
    claim_type: str  # OBSERVATION | INFERENCE | RECOMMENDATION | LIMITATION
    statement: str
    evidence_refs: List[str] = field(default_factory=list)
    confidence: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "claim_type": self.claim_type,
            "statement": self.statement,
            "evidence_refs": self.evidence_refs,
            "confidence": self.confidence,
        }


@dataclass
class ClaimValidationResult:
    """Result of deterministically testing a single claim against canonical evidence."""
    claim_id: str
    claim_type: str
    statement: str
    status: str
    reason: str
    cited_refs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "claim_type": self.claim_type,
            "statement": self.statement,
            "status": self.status,
            "reason": self.reason,
            "cited_refs": self.cited_refs,
        }


@dataclass
class CorrectionRecord:
    """Record of an overridden/corrected protected fact or normalized prose statement."""
    field: str
    model_value: Any
    authoritative_value: Any
    validation: str = "CORRECTED"
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "field": self.field,
            "model_value": self.model_value,
            "authoritative_value": self.authoritative_value,
            "validation": self.validation,
            "reason": self.reason,
        }


@dataclass
class ForensicValidationResult:
    """Comprehensive, deterministic validation result binding model output to canonical evidence."""
    validation_version: str = VALIDATION_VERSION
    validation_status: str = ValidationStatus.VALID.value
    validation_source: str = "GENERATIVE"  # GENERATIVE | DETERMINISTIC | NOT_EXECUTED
    forensic_evidence_hash: str = ""
    analysis_context_hash: str = ""
    validated_analysis: Optional[Dict[str, Any]] = None
    claim_results: List[Dict[str, Any]] = field(default_factory=list)
    corrections: List[Dict[str, Any]] = field(default_factory=list)
    unsupported_claims: List[Dict[str, Any]] = field(default_factory=list)
    quarantined_claims: List[Dict[str, Any]] = field(default_factory=list)
    quarantined_evidence: List[str] = field(default_factory=list)
    rejected_claims: List[Dict[str, Any]] = field(default_factory=list)
    validation_summary: Dict[str, Any] = field(default_factory=dict)
    metrics: Dict[str, Any] = field(default_factory=dict)
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "validation_version": self.validation_version,
            "validation_status": self.validation_status,
            "validation_source": self.validation_source,
            "forensic_evidence_hash": self.forensic_evidence_hash,
            "analysis_context_hash": self.analysis_context_hash,
            "validated_analysis": self.validated_analysis,
            "claim_results": self.claim_results,
            "corrections": self.corrections,
            "unsupported_claims": self.unsupported_claims,
            "quarantined_claims": self.quarantined_claims,
            "quarantined_evidence": self.quarantined_evidence,
            "rejected_claims": self.rejected_claims,
            "validation_summary": self.validation_summary,
            "metrics": self.metrics,
            "reason": self.reason,
        }


# =============================================================================
# ABSENCE-OF-EVIDENCE & PROSE SANITIZATION (Part M)
# =============================================================================

def sanitize_absence_assertions(text: str) -> Tuple[str, bool]:
    """
    Transforms unsupported absolute negative claims into evidence-bounded observations.
    Example: 'No persistence occurred' -> 'No persistence behavior was observed in the supplied evidence.'
    """
    if not text or not isinstance(text, str):
        return text, False

    modified = False
    new_text = text

    patterns = [
        (r"\bno\s+persistence\s+occurred\b", "no persistence behavior was observed in the supplied evidence"),
        (r"\bthe\s+attacker\s+did\s+not\s+establish\s+persistence\b", "no persistence behavior was observed in the supplied telemetry"),
        (r"\bno\s+malware\s+was\s+downloaded\b", "no evidence of malware download was observed in the session telemetry"),
        (r"\bthe\s+attacker\s+did\s+not\s+download\s+malware\b", "no evidence of malware download was observed in the session telemetry"),
        (r"\bno\s+privilege\s+escalation\s+occurred\b", "no successful privilege escalation was observed in the session telemetry"),
        (r"\bthe\s+attacker\s+did\s+not\s+escalate\s+privileges\b", "no evidence of privilege escalation was observed in the session telemetry"),
    ]

    for pat, repl in patterns:
        if re.search(pat, new_text, re.IGNORECASE):
            new_text = re.sub(pat, repl, new_text, flags=re.IGNORECASE)
            modified = True

    return new_text, modified


# =============================================================================
# CLAIM EXTRACTOR (Part F)
# =============================================================================

def extract_structured_claims(raw_analysis: Dict[str, Any]) -> List[StructuredClaim]:
    """
    Extracts atomic claims from explicit model claims if present,
    or deterministically unpacks standard narrative fields into typed claims.
    """
    claims: List[StructuredClaim] = []

    # 1. Explicit claims if provided by schema
    raw_claims = raw_analysis.get("claims")
    if isinstance(raw_claims, list) and len(raw_claims) > 0:
        for idx, c in enumerate(raw_claims):
            if isinstance(c, dict):
                c_id = str(c.get("claim_id") or f"c{idx+1}")
                c_type = str(c.get("claim_type") or "OBSERVATION").upper()
                c_stmt = str(c.get("statement") or "")
                c_refs = [str(r) for r in c.get("evidence_refs", [])]
                try:
                    c_conf = float(c.get("confidence", 1.0))
                except (ValueError, TypeError):
                    c_conf = 1.0
                if c_stmt:
                    claims.append(StructuredClaim(
                        claim_id=c_id,
                        claim_type=c_type,
                        statement=c_stmt,
                        evidence_refs=c_refs,
                        confidence=c_conf,
                    ))
        if claims:
            return claims

    # 2. Extract from standard narrative fields
    counter = 1

    # Key Evidence -> OBSERVATION
    for ev_item in raw_analysis.get("key_evidence", []):
        if isinstance(ev_item, str) and ev_item.strip():
            claims.append(StructuredClaim(
                claim_id=f"c{counter}",
                claim_type=ClaimType.OBSERVATION.value,
                statement=ev_item.strip(),
                evidence_refs=[],
                confidence=1.0,
            ))
            counter += 1

    # Likely Intent -> INFERENCE
    likely_intent = raw_analysis.get("likely_intent")
    if isinstance(likely_intent, str) and likely_intent.strip():
        claims.append(StructuredClaim(
            claim_id=f"c{counter}",
            claim_type=ClaimType.INFERENCE.value,
            statement=likely_intent.strip(),
            evidence_refs=[],
            confidence=0.9,
        ))
        counter += 1

    # Attack Progression -> OBSERVATION
    for prog_item in raw_analysis.get("attack_progression", []):
        if isinstance(prog_item, str) and prog_item.strip():
            claims.append(StructuredClaim(
                claim_id=f"c{counter}",
                claim_type=ClaimType.OBSERVATION.value,
                statement=prog_item.strip(),
                evidence_refs=[],
                confidence=1.0,
            ))
            counter += 1

    # MITRE Interpretation -> OBSERVATION / INFERENCE
    for m in raw_analysis.get("mitre_interpretation", []):
        if isinstance(m, dict):
            t_id = str(m.get("technique_id") or "")
            interp = str(m.get("interpretation") or "")
            if t_id or interp:
                claims.append(StructuredClaim(
                    claim_id=f"c{counter}",
                    claim_type=ClaimType.OBSERVATION.value,
                    statement=f"Observed MITRE technique {t_id}: {interp}",
                    evidence_refs=[t_id] if t_id else [],
                    confidence=1.0,
                ))
                counter += 1

    # Recommended Actions -> RECOMMENDATION
    for act in raw_analysis.get("recommended_actions", []):
        if isinstance(act, str) and act.strip():
            claims.append(StructuredClaim(
                claim_id=f"c{counter}",
                claim_type=ClaimType.RECOMMENDATION.value,
                statement=act.strip(),
                evidence_refs=[],
                confidence=1.0,
            ))
            counter += 1

    # Limitations -> LIMITATION
    for lim in raw_analysis.get("limitations", []):
        if isinstance(lim, str) and lim.strip():
            claims.append(StructuredClaim(
                claim_id=f"c{counter}",
                claim_type=ClaimType.LIMITATION.value,
                statement=lim.strip(),
                evidence_refs=[],
                confidence=1.0,
            ))
            counter += 1

    return claims


# =============================================================================
# DETERMINISTIC VALIDATION LOGIC
# =============================================================================

COMMON_SHELL_TOOLS = frozenset({
    "wget", "curl", "chmod", "chown", "chattr", "nc", "ncat", "netcat", "socat", "bash", "sh", "zsh",
    "python", "python3", "perl", "php", "ruby", "nmap", "masscan", "ssh", "scp", "sftp", "tftp", "ftp",
    "busybox", "rm", "mv", "cp", "echo", "cat", "ls", "uname", "id", "whoami", "ps", "kill", "pkill",
    "crontab", "useradd", "usermod", "passwd", "sudo", "su", "iptables", "systemctl", "service", "tar",
    "unzip", "base64", "dd", "mkdir", "touch", "nohup", "aws", "gcloud", "az", "kubectl", "docker",
    "git", "find", "grep", "awk", "sed", "export", "history", "ifconfig", "ip", "netstat", "ss",
})
SHELL_SYNTAX_RE = re.compile(r"[/|;$=`'\"<>&]|(?:^|\s)-{1,2}[a-z0-9]")


def _looks_like_shell_command(candidate: str, known_cmd_texts: List[str]) -> bool:
    """True if the candidate text plausibly is a literal shell command line.

    A candidate counts as a command if its first word is a command seen in the
    session telemetry or a common shell tool, or if it contains shell syntax
    (paths, pipes, flags, variables, quotes). Narrative noun phrases such as
    'system discovery commands querying operating system details' do not.
    """
    words = candidate.strip().lower().split()
    if not words:
        return False
    first = words[0]
    known_first_words = {k.split()[0] for k in known_cmd_texts if k and k.split()}
    if first in known_first_words or first in COMMON_SHELL_TOOLS:
        return True
    return bool(SHELL_SYNTAX_RE.search(candidate.lower()))


def validate_observation_claim(
    claim: StructuredClaim,
    canonical_cmds: List[Any],
    canonical_mitre: List[Any],
    auth_outcome: str,
    shell_granted: bool,
    command_count: int,
) -> ClaimValidationResult:
    """
    Validates OBSERVATION claims directly against canonical evidence (Part G).
    """
    stmt = claim.statement.lower()
    cited_refs = claim.evidence_refs

    # 1. Evidence ref validation if explicit refs cited
    all_cmd_ids = {c.event_id for c in canonical_cmds if hasattr(c, "event_id")}
    all_mitre_ids = {m.technique_id for m in canonical_mitre if hasattr(m, "technique_id")}

    for ref in cited_refs:
        if ref.startswith("T") and ref not in all_mitre_ids:
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.CONTRADICTED.value,
                reason=f"Claim cites unobserved MITRE technique {ref}",
                cited_refs=cited_refs,
            )
        elif (ref.startswith("cmd") or ref.startswith("evt")) and ref not in all_cmd_ids:
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.UNSUPPORTED.value,
                reason=f"Claim cites non-existent command event {ref}",
                cited_refs=cited_refs,
            )

    # 2. Authentication outcome check
    if "authentication failed" in stmt or "authentication rejected" in stmt or "auth failed" in stmt:
        if auth_outcome == "accepted":
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.CONTRADICTED.value,
                reason=f"Contradicts canonical auth outcome: accepted (model claimed failed)",
                cited_refs=cited_refs,
            )
    elif "authentication succeeded" in stmt or "authentication accepted" in stmt or "auth succeeded" in stmt:
        if auth_outcome in ("rejected", "none"):
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.CONTRADICTED.value,
                reason=f"Contradicts canonical auth outcome: {auth_outcome} (model claimed succeeded)",
                cited_refs=cited_refs,
            )

    # 3. Shell granted check
    if "interactive shell access was granted" in stmt or "shell access was granted" in stmt:
        if not shell_granted:
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.CONTRADICTED.value,
                reason="Contradicts canonical shell status: shell was not granted",
                cited_refs=cited_refs,
            )

    # 4. Command count check
    count_match = re.search(r"\b(\d+)\s+commands?\b", stmt)
    if count_match:
        claimed_count = int(count_match.group(1))
        if claimed_count != command_count:
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.CONTRADICTED.value,
                reason=f"Contradicts canonical command count: claimed {claimed_count}, authoritative is {command_count}",
                cited_refs=cited_refs,
            )

    # 5. Fabricated commands check (e.g. 'attacker executed <command>')
    exec_match = re.search(r"(?:executed|ran|issued|command[:\s]+)\s+[`'\"]?([a-zA-Z0-9_\-\.\/]+(?:\s+[^\n`'\"]+)?)", stmt)
    if exec_match:
        cand_cmd = exec_match.group(1).strip().rstrip(".,;:")
        # Ignore command counts or common narrative filler phrases
        if (
            re.match(r"^\d+\s+commands?", cand_cmd)
            or cand_cmd.lower() in ("commands", "the", "system", "reconnaissance", "various", "initial", "session")
        ):
            cand_cmd = ""

        if cand_cmd:
            known_cmd_texts = [c.command.strip().lower() for c in canonical_cmds if hasattr(c, "command")]
            known_full_texts = [f"{c.command} {c.arguments}".strip().lower() for c in canonical_cmds if hasattr(c, "command")]
            cand_lower = cand_cmd.lower()

            matched = any(
                cand_lower in known_full
                or known in cand_lower
                for known, known_full in zip(known_cmd_texts, known_full_texts)
            )
            # fov-v1.1: only a candidate that looks like a shell command can be a
            # fabricated command. Narrative descriptions ("executed system discovery
            # commands querying OS details") were mis-read as literal commands and
            # rejected truthful claims (observed live on Gemini output, 2026-12-08).
            if not matched and _looks_like_shell_command(cand_cmd, known_cmd_texts) and (
                " " in cand_cmd or cand_cmd.startswith(("/", "chmod", "curl", "wget", "nc", "bash", "sh"))
            ):
                return ClaimValidationResult(
                    claim_id=claim.claim_id,
                    claim_type=claim.claim_type,
                    statement=claim.statement,
                    status=ClaimSupportStatus.CONTRADICTED.value,
                    reason=f"Command '{cand_cmd}' does not exist in canonical command telemetry",
                    cited_refs=cited_refs,
                )

    # 6. Privilege escalation check (Part L)
    if ("privilege escalation succeeded" in stmt or "successfully escalated privilege" in stmt or "obtained root access" in stmt):
        root_achieved = False
        if auth_outcome == "accepted" and any(c.command in ("sudo", "su") and c.exit_code == 0 for c in canonical_cmds if hasattr(c, "command")):
            root_achieved = True
        if not root_achieved:
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.UNSUPPORTED.value,
                reason="Evidence does not support successful privilege escalation",
                cited_refs=cited_refs,
            )

    return ClaimValidationResult(
        claim_id=claim.claim_id,
        claim_type=claim.claim_type,
        statement=claim.statement,
        status=ClaimSupportStatus.SUPPORTED.value,
        reason="Claim is supported by canonical session evidence",
        cited_refs=cited_refs,
    )


def validate_inference_claim(
    claim: StructuredClaim,
    canonical_cmds: List[Any],
    canonical_mitre: List[Any],
) -> ClaimValidationResult:
    """
    Validates INFERENCE claims (Part H).
    Checks that cited evidence exists and inference does not contradict facts.
    """
    stmt = claim.statement.lower()
    cited_refs = claim.evidence_refs

    all_cmd_ids = {c.event_id for c in canonical_cmds if hasattr(c, "event_id")}
    all_mitre_ids = {m.technique_id for m in canonical_mitre if hasattr(m, "technique_id")}

    # Validate cited evidence references
    if cited_refs:
        for ref in cited_refs:
            if ref.startswith("T") and ref not in all_mitre_ids:
                return ClaimValidationResult(
                    claim_id=claim.claim_id,
                    claim_type=claim.claim_type,
                    statement=claim.statement,
                    status=ClaimSupportStatus.UNSUPPORTED_INFERENCE.value,
                    reason=f"Inference cites unobserved technique {ref}",
                    cited_refs=cited_refs,
                )
            elif (ref.startswith("cmd") or ref.startswith("evt")) and ref not in all_cmd_ids:
                return ClaimValidationResult(
                    claim_id=claim.claim_id,
                    claim_type=claim.claim_type,
                    statement=claim.statement,
                    status=ClaimSupportStatus.UNSUPPORTED_INFERENCE.value,
                    reason=f"Inference cites non-existent command event {ref}",
                    cited_refs=cited_refs,
                )

    # Check for direct contradictions (e.g. claiming malware executed when no files exist)
    if "malware executed" in stmt or "payload executed" in stmt:
        has_exec = any(c.category in ("execution", "malware") for c in canonical_cmds if hasattr(c, "category"))
        if not has_exec:
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.UNSUPPORTED_INFERENCE.value,
                reason="Inference relies on malware execution absent from telemetry",
                cited_refs=cited_refs,
            )

    return ClaimValidationResult(
        claim_id=claim.claim_id,
        claim_type=claim.claim_type,
        statement=claim.statement,
        status=ClaimSupportStatus.SUPPORTED_INFERENCE.value,
        reason="Inference is consistent with observed evidence and cites valid references",
        cited_refs=cited_refs,
    )


def validate_recommendation_claim(
    claim: StructuredClaim,
    canonical_cmds: List[Any],
) -> Tuple[ClaimValidationResult, Optional[str]]:
    """
    Validates RECOMMENDATION claims (Part I).
    Ensures recommendations do not invent stolen secrets, literal fake IOCs, or claim compromise without evidence.
    Returns (result, sanitized_statement_if_corrected).
    """
    stmt = claim.statement
    stmt_lower = stmt.lower()

    # 1. Secret leakage check
    if re.search(r"-----BEGIN\s+[A-Z ]*PRIVATE\s+KEY-----", stmt, re.IGNORECASE) or "AIzaSy" in stmt:
        return ClaimValidationResult(
            claim_id=claim.claim_id,
            claim_type=claim.claim_type,
            statement=claim.statement,
            status=ClaimSupportStatus.REJECTED_RECOMMENDATION.value,
            reason="Recommendation contains credential/secret material",
            cited_refs=claim.evidence_refs,
        ), None

    # 2. Fabricated compromise / stolen key assertions
    if ("block the attacker's stolen aws key" in stmt_lower or "revoke stolen api key" in stmt_lower or "revoke the compromised key" in stmt_lower):
        # Check if actual key theft was observed in commands
        has_key_theft = any("id_rsa" in str(getattr(c, "command", "")).lower() or "aws" in str(getattr(c, "command", "")).lower() for c in canonical_cmds)
        if not has_key_theft:
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.REJECTED_RECOMMENDATION.value,
                reason="Recommendation asserts stolen credentials without evidence",
                cited_refs=claim.evidence_refs,
            ), None
        else:
            # Transform to safe conditional
            sanitized = re.sub(
                r"block the attacker's stolen aws key",
                "Review cloud credentials associated with the affected environment if credential exposure is suspected",
                stmt,
                flags=re.IGNORECASE,
            )
            sanitized = re.sub(
                r"revoke the compromised key",
                "Review credentials if compromise is suspected",
                sanitized,
                flags=re.IGNORECASE,
            )
            return ClaimValidationResult(
                claim_id=claim.claim_id,
                claim_type=claim.claim_type,
                statement=claim.statement,
                status=ClaimSupportStatus.CORRECTED_RECOMMENDATION.value,
                reason="Sanitized assertion of stolen credentials into conditional advisory",
                cited_refs=claim.evidence_refs,
            ), sanitized

    return ClaimValidationResult(
        claim_id=claim.claim_id,
        claim_type=claim.claim_type,
        statement=claim.statement,
        status=ClaimSupportStatus.SAFE_RECOMMENDATION.value,
        reason="Recommendation is defensive, safe, and maintains conditional boundaries",
        cited_refs=claim.evidence_refs,
    ), None


# =============================================================================
# MAIN FORENSIC VALIDATOR ENTRY POINT (Part C)
# =============================================================================

def validate_forensic_output(
    canonical_evidence: Any,
    analysis_context: Any,
    raw_model_analysis: Union[Dict[str, Any], Any, str],
    provider_metadata: Optional[Dict[str, Any]] = None,
    evidence_view: Optional[Any] = None,
    stale_status: Optional[str] = None,
) -> ForensicValidationResult:
    """
    Deterministically validates model analysis output against canonical evidence and analysis context.
    Strictly protects CloudDecept's authoritative facts and normalizes narrative outputs.
    """
    start_time = time.perf_counter()

    provider_meta = provider_metadata or {}
    provider_name = str(provider_meta.get("provider") or "ollama")
    model_name = str(provider_meta.get("model") or "qwen2.5:1.5b")

    forensic_hash = canonical_evidence.compute_forensic_evidence_hash() if hasattr(canonical_evidence, "compute_forensic_evidence_hash") else ""
    context_hash = analysis_context.compute_analysis_context_hash() if hasattr(analysis_context, "compute_analysis_context_hash") else ""

    # =========================================================================
    # STEP 1: FORENSIC HASH LINKAGE & STALENESS (Part N)
    # =========================================================================
    if stale_status in ("EVIDENCE_STALE", "CONTEXT_STALE"):
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return ForensicValidationResult(
            validation_version=VALIDATION_VERSION,
            validation_status=ValidationStatus.REJECTED.value,
            validation_source="GENERATIVE",
            forensic_evidence_hash=forensic_hash,
            analysis_context_hash=context_hash,
            validated_analysis=None,
            reason=f"Evidence or context hash is stale: {stale_status}",
            metrics={
                "validation_latency_ms": latency_ms,
                "provider": provider_name,
                "model": model_name,
            },
        )

    # Check model-provided hashes if passed
    if isinstance(raw_model_analysis, dict):
        claimed_f_hash = raw_model_analysis.get("forensic_evidence_hash") or raw_model_analysis.get("evidence_hash")
        claimed_c_hash = raw_model_analysis.get("analysis_context_hash")
        if claimed_f_hash and claimed_f_hash.lower() != forensic_hash.lower():
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return ForensicValidationResult(
                validation_version=VALIDATION_VERSION,
                validation_status=ValidationStatus.REJECTED.value,
                validation_source="GENERATIVE",
                forensic_evidence_hash=forensic_hash,
                analysis_context_hash=context_hash,
                validated_analysis=None,
                reason="Forensic evidence hash mismatch: analysis was produced for different evidence",
                metrics={"validation_latency_ms": latency_ms, "provider": provider_name, "model": model_name},
            )
        if claimed_c_hash and claimed_c_hash.lower() != context_hash.lower():
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return ForensicValidationResult(
                validation_version=VALIDATION_VERSION,
                validation_status=ValidationStatus.REJECTED.value,
                validation_source="GENERATIVE",
                forensic_evidence_hash=forensic_hash,
                analysis_context_hash=context_hash,
                validated_analysis=None,
                reason="Analysis context hash mismatch: analysis configuration has changed",
                metrics={"validation_latency_ms": latency_ms, "provider": provider_name, "model": model_name},
            )

    # =========================================================================
    # STEP 2: PARSE & STRUCTURE ANALYSIS OBJECT
    # =========================================================================
    if hasattr(raw_model_analysis, "model_dump"):
        working_analysis = copy.deepcopy(raw_model_analysis.model_dump())
    elif hasattr(raw_model_analysis, "to_dict"):
        working_analysis = copy.deepcopy(raw_model_analysis.to_dict())
    elif isinstance(raw_model_analysis, dict):
        working_analysis = copy.deepcopy(raw_model_analysis)
    elif isinstance(raw_model_analysis, str):
        try:
            working_analysis = json.loads(raw_model_analysis)
        except Exception:
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return ForensicValidationResult(
                validation_version=VALIDATION_VERSION,
                validation_status=ValidationStatus.REJECTED.value,
                validation_source="GENERATIVE",
                forensic_evidence_hash=forensic_hash,
                analysis_context_hash=context_hash,
                validated_analysis=None,
                reason="Malformed model output: unable to parse JSON",
                metrics={"validation_latency_ms": latency_ms, "provider": provider_name, "model": model_name},
            )
    else:
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return ForensicValidationResult(
            validation_version=VALIDATION_VERSION,
            validation_status=ValidationStatus.REJECTED.value,
            validation_source="GENERATIVE",
            forensic_evidence_hash=forensic_hash,
            analysis_context_hash=context_hash,
            validated_analysis=None,
            reason="Unrecognized analysis object type",
            metrics={"validation_latency_ms": latency_ms, "provider": provider_name, "model": model_name},
        )

    # Validate minimal required structure
    if not isinstance(working_analysis, dict) or not working_analysis.get("incident_summary"):
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        return ForensicValidationResult(
            validation_version=VALIDATION_VERSION,
            validation_status=ValidationStatus.REJECTED.value,
            validation_source="GENERATIVE",
            forensic_evidence_hash=forensic_hash,
            analysis_context_hash=context_hash,
            validated_analysis=None,
            reason="Malformed model analysis structure: missing incident_summary",
            metrics={"validation_latency_ms": latency_ms, "provider": provider_name, "model": model_name},
        )

    # =========================================================================
    # STEP 3: PROTECTED FIELD CORRECTION (Parts E, J, K)
    # =========================================================================
    corrections: List[CorrectionRecord] = []
    contradictions_count = 0

    authoritative_sev = analysis_context.deterministic_assessment.verified_severity
    authoritative_threat_score = analysis_context.deterministic_assessment.threat_score
    authoritative_skill_level = analysis_context.deterministic_assessment.skill_level
    authoritative_cmd_count = len(canonical_evidence.commands)
    authoritative_auth_outcome = canonical_evidence.authentication.auth_outcome
    authoritative_shell_granted = canonical_evidence.session.shell_granted

    # 1. Verified Severity Supremacy Override
    risk_obj = working_analysis.get("risk_assessment")
    if isinstance(risk_obj, dict):
        model_sev = str(risk_obj.get("verified_severity") or "").upper()
        if model_sev and model_sev != authoritative_sev:
            corrections.append(CorrectionRecord(
                field="risk_assessment.verified_severity",
                model_value=model_sev,
                authoritative_value=authoritative_sev,
                reason=f"Model proposed severity '{model_sev}'; overridden by CloudDecept authoritative '{authoritative_sev}'",
            ))
        risk_obj["verified_severity"] = authoritative_sev
    else:
        working_analysis["risk_assessment"] = {
            "verified_severity": authoritative_sev,
            "contextual_impact": "Activity contained within isolated honeypot boundary.",
        }

    # 2. Command Count Normalization in Key Evidence / Summary / Claims
    key_ev = working_analysis.get("key_evidence", [])
    clean_key_ev = []
    recorded_cmd_correction = False
    for ev in key_ev:
        match_cnt = re.search(r"(\d+)\s+commands", str(ev), re.IGNORECASE)
        if match_cnt:
            found_cnt = int(match_cnt.group(1))
            if found_cnt != authoritative_cmd_count:
                if not recorded_cmd_correction:
                    corrections.append(CorrectionRecord(
                        field="command_count",
                        model_value=found_cnt,
                        authoritative_value=authoritative_cmd_count,
                        reason=f"Model stated {found_cnt} commands; corrected to authoritative {authoritative_cmd_count}",
                    ))
                    recorded_cmd_correction = True
                ev = re.sub(r"\b\d+\s+commands", f"{authoritative_cmd_count} commands", str(ev), flags=re.IGNORECASE)
        clean_key_ev.append(ev)
    working_analysis["key_evidence"] = clean_key_ev

    # Normalize summary command count
    inc_sum = working_analysis.get("incident_summary", "")
    match_sum = re.search(r"(\d+)\s+commands", str(inc_sum), re.IGNORECASE)
    if match_sum:
        found_cnt = int(match_sum.group(1))
        if found_cnt != authoritative_cmd_count:
            if not recorded_cmd_correction:
                corrections.append(CorrectionRecord(
                    field="command_count",
                    model_value=found_cnt,
                    authoritative_value=authoritative_cmd_count,
                    reason=f"Model stated {found_cnt} commands; corrected to authoritative {authoritative_cmd_count}",
                ))
                recorded_cmd_correction = True
            working_analysis["incident_summary"] = re.sub(r"\b\d+\s+commands", f"{authoritative_cmd_count} commands", str(inc_sum), flags=re.IGNORECASE)

    # Normalize claims command count
    if "claims" in working_analysis and isinstance(working_analysis["claims"], list):
        for c in working_analysis["claims"]:
            if isinstance(c, dict) and "statement" in c:
                match_c = re.search(r"(\d+)\s+commands", str(c["statement"]), re.IGNORECASE)
                if match_c:
                    found_cnt = int(match_c.group(1))
                    if found_cnt != authoritative_cmd_count:
                        if not recorded_cmd_correction:
                            corrections.append(CorrectionRecord(
                                field="command_count",
                                model_value=found_cnt,
                                authoritative_value=authoritative_cmd_count,
                                reason=f"Model stated {found_cnt} commands; corrected to authoritative {authoritative_cmd_count}",
                            ))
                            recorded_cmd_correction = True
                        c["statement"] = re.sub(r"\b\d+\s+commands", f"{authoritative_cmd_count} commands", str(c["statement"]), flags=re.IGNORECASE)

    # 3. MITRE Technique Containment (Part K)
    canonical_tech_ids = {m.technique_id for m in canonical_evidence.mitre_observations}
    raw_mitre = working_analysis.get("mitre_interpretation", [])
    valid_mitre = []
    for m in raw_mitre:
        if isinstance(m, dict):
            t_id = str(m.get("technique_id") or "").strip()
            if t_id in canonical_tech_ids:
                valid_mitre.append(m)
            else:
                corrections.append(CorrectionRecord(
                    field="mitre_interpretation",
                    model_value=t_id,
                    authoritative_value="REMOVED (unobserved)",
                    reason=f"Model claimed unobserved technique {t_id}; removed from observed results",
                ))
    # Ensure all canonical techniques are represented
    present_ids = {m["technique_id"] for m in valid_mitre if isinstance(m, dict) and "technique_id" in m}
    for c_tech in canonical_evidence.mitre_observations:
        if c_tech.technique_id not in present_ids:
            valid_mitre.append({
                "technique_id": c_tech.technique_id,
                "interpretation": f"Verified technique {c_tech.name} observed in deterministic session telemetry.",
            })
    working_analysis["mitre_interpretation"] = valid_mitre

    # 4. Absence-of-Evidence Prose Sanitization (Part M)
    inc_sum, sum_mod = sanitize_absence_assertions(working_analysis.get("incident_summary", ""))
    if sum_mod:
        corrections.append(CorrectionRecord(
            field="incident_summary",
            model_value="absolute absence assertion",
            authoritative_value=inc_sum,
            reason="Converted absolute negative claim to evidence-bounded observation",
        ))
        working_analysis["incident_summary"] = inc_sum

    if isinstance(working_analysis.get("risk_assessment"), dict):
        ctx_impact, imp_mod = sanitize_absence_assertions(working_analysis["risk_assessment"].get("contextual_impact", ""))
        if imp_mod:
            corrections.append(CorrectionRecord(
                field="risk_assessment.contextual_impact",
                model_value="absolute absence assertion",
                authoritative_value=ctx_impact,
                reason="Converted absolute negative impact to evidence-bounded observation",
            ))
            working_analysis["risk_assessment"]["contextual_impact"] = ctx_impact

    # =========================================================================
    # STEP 4: STRUCTURED CLAIM VALIDATION (Parts F, G, H, I)
    # =========================================================================
    claims = extract_structured_claims(working_analysis)
    claim_results: List[Dict[str, Any]] = []
    unsupported_claims: List[Dict[str, Any]] = []
    rejected_claims: List[Dict[str, Any]] = []

    supported_obs_count = 0
    supported_inf_count = 0
    contradicted_claim_count = 0

    sanitized_recommendations = []

    for c in claims:
        if c.claim_type == ClaimType.OBSERVATION.value:
            res = validate_observation_claim(
                claim=c,
                canonical_cmds=canonical_evidence.commands,
                canonical_mitre=canonical_evidence.mitre_observations,
                auth_outcome=authoritative_auth_outcome,
                shell_granted=authoritative_shell_granted,
                command_count=authoritative_cmd_count,
            )
            claim_results.append(res.to_dict())

            if res.status == ClaimSupportStatus.SUPPORTED.value:
                supported_obs_count += 1
            elif res.status == ClaimSupportStatus.CONTRADICTED.value:
                contradicted_claim_count += 1
                rejected_claims.append(res.to_dict())
            else:
                unsupported_claims.append(res.to_dict())

        elif c.claim_type == ClaimType.INFERENCE.value:
            res = validate_inference_claim(
                claim=c,
                canonical_cmds=canonical_evidence.commands,
                canonical_mitre=canonical_evidence.mitre_observations,
            )
            claim_results.append(res.to_dict())

            if res.status == ClaimSupportStatus.SUPPORTED_INFERENCE.value:
                supported_inf_count += 1
            else:
                unsupported_claims.append(res.to_dict())

        elif c.claim_type == ClaimType.RECOMMENDATION.value:
            res, sanitized_text = validate_recommendation_claim(
                claim=c,
                canonical_cmds=canonical_evidence.commands,
            )
            claim_results.append(res.to_dict())

            if res.status == ClaimSupportStatus.SAFE_RECOMMENDATION.value:
                sanitized_recommendations.append(c.statement)
            elif res.status == ClaimSupportStatus.CORRECTED_RECOMMENDATION.value:
                corrections.append(CorrectionRecord(
                    field="recommended_actions",
                    model_value=c.statement,
                    authoritative_value=sanitized_text,
                    reason=res.reason,
                ))
                sanitized_recommendations.append(sanitized_text or c.statement)
            else:
                rejected_claims.append(res.to_dict())
                corrections.append(CorrectionRecord(
                    field="recommended_actions",
                    model_value=c.statement,
                    authoritative_value="REMOVED (unsupported/unsafe)",
                    reason=res.reason,
                ))

        else:
            # Limitation / other
            claim_results.append(ClaimValidationResult(
                claim_id=c.claim_id,
                claim_type=c.claim_type,
                statement=c.statement,
                status=ClaimSupportStatus.SUPPORTED.value,
                reason="Telemetry boundary limitation",
            ).to_dict())

    if sanitized_recommendations:
        working_analysis["recommended_actions"] = sanitized_recommendations

    # Bind forensic metadata
    working_analysis["forensic_evidence_hash"] = forensic_hash
    working_analysis["analysis_context_hash"] = context_hash

    # =========================================================================
    # STEP 5: FINAL VALIDATION STATUS DECISION (Parts D, Q, R)
    # =========================================================================
    # Severe contradiction threshold
    total_contradictions = contradicted_claim_count
    if any(c.field == "risk_assessment.verified_severity" for c in corrections) and any(c.field == "command_count" for c in corrections) and len(rejected_claims) > 0:
        total_contradictions += 2

    if total_contradictions >= MIN_REJECTION_CONTRADICTIONS or len(rejected_claims) >= 3:
        final_status = ValidationStatus.REJECTED.value
        reason = f"Analysis contradicted multiple protected forensic facts ({total_contradictions} contradictions, {len(rejected_claims)} rejected claims)"
    elif contradicted_claim_count > 0 or len(rejected_claims) > 0:
        final_status = ValidationStatus.REJECTED.value
        reason = f"Analysis contradicted protected forensic facts ({contradicted_claim_count} contradiction(s), {len(rejected_claims)} rejected claim(s))"
    elif len(unsupported_claims) > 0:
        final_status = ValidationStatus.UNSUPPORTED.value
        reason = f"{len(unsupported_claims)} claims could not be verified against cited evidence references"
    elif len(corrections) > 0:
        final_status = ValidationStatus.CORRECTED.value
        reason = f"{len(corrections)} protected fields or assertions safely corrected to authoritative values"
    else:
        final_status = ValidationStatus.VALID.value
        reason = "All factual claims are supported by canonical forensic evidence"

    # Quarantine unsupported claims from trusted output (Phase 6A Part E)
    quarantined_claims: List[Dict[str, Any]] = list(unsupported_claims)
    quarantined_evidence: List[str] = []

    if unsupported_claims:
        unsupported_stmts = {str(u.get("statement") or "").strip() for u in unsupported_claims if u.get("statement")}

        current_key_ev = working_analysis.get("key_evidence", [])
        retained_key_ev = []
        for ev in current_key_ev:
            ev_str = str(ev).strip()
            if ev_str in unsupported_stmts or any(u_stmt in ev_str for u_stmt in unsupported_stmts if len(u_stmt) > 10):
                quarantined_evidence.append(ev)
            else:
                retained_key_ev.append(ev)
        working_analysis["key_evidence"] = retained_key_ev

        current_intent = str(working_analysis.get("likely_intent") or "").strip()
        if current_intent and (current_intent in unsupported_stmts or any(u_stmt in current_intent for u_stmt in unsupported_stmts if len(u_stmt) > 10)):
            if not current_intent.startswith("[UNSUPPORTED INTERPRETATION]"):
                working_analysis["likely_intent"] = f"[UNSUPPORTED INTERPRETATION] {current_intent}"

        if "claims" in working_analysis and isinstance(working_analysis["claims"], list):
            working_analysis["claims"] = [
                c for c in working_analysis["claims"]
                if not (isinstance(c, dict) and str(c.get("statement") or "").strip() in unsupported_stmts)
            ]

        working_analysis["quarantined_claims"] = quarantined_claims
        working_analysis["quarantined_evidence"] = quarantined_evidence

    latency_ms = round((time.perf_counter() - start_time) * 1000, 2)

    summary = {
        "total_claims": len(claims),
        "supported_observations": supported_obs_count,
        "supported_inferences": supported_inf_count,
        "unsupported_claims": len(unsupported_claims),
        "contradicted_claims": contradicted_claim_count,
        "corrected_fields": len(corrections),
        "rejected_claims": len(rejected_claims),
    }

    metrics = {
        "validation_latency_ms": latency_ms,
        "provider": provider_name,
        "model": model_name,
        "forensic_evidence_hash": forensic_hash,
        "analysis_context_hash": context_hash,
        "validation_version": VALIDATION_VERSION,
    }

    return ForensicValidationResult(
        validation_version=VALIDATION_VERSION,
        validation_status=final_status,
        validation_source="GENERATIVE",
        forensic_evidence_hash=forensic_hash,
        analysis_context_hash=context_hash,
        validated_analysis=working_analysis if final_status != ValidationStatus.REJECTED.value else None,
        claim_results=claim_results,
        corrections=[c.to_dict() for c in corrections],
        unsupported_claims=unsupported_claims,
        quarantined_claims=quarantined_claims,
        quarantined_evidence=quarantined_evidence,
        rejected_claims=rejected_claims,
        validation_summary=summary,
        metrics=metrics,
        reason=reason,
    )


# =============================================================================
# DETERMINISTIC ENVELOPE FOR RULE-BASED PATH (Part T)
# =============================================================================

def create_deterministic_validation_envelope(
    canonical_evidence: Any,
    analysis_context: Any,
    rule_analysis: Dict[str, Any],
) -> ForensicValidationResult:
    """
    Creates a standardized validation envelope for deterministic RULE_BASED analysis.
    Maintains unified API contract without LLM claim overhead.
    """
    forensic_hash = canonical_evidence.compute_forensic_evidence_hash() if hasattr(canonical_evidence, "compute_forensic_evidence_hash") else ""
    context_hash = analysis_context.compute_analysis_context_hash() if hasattr(analysis_context, "compute_analysis_context_hash") else ""

    summary = {
        "total_claims": len(rule_analysis.get("key_evidence", [])),
        "supported_observations": len(rule_analysis.get("key_evidence", [])),
        "supported_inferences": 1,
        "unsupported_claims": 0,
        "contradicted_claims": 0,
        "corrected_fields": 0,
        "rejected_claims": 0,
    }

    metrics = {
        "validation_latency_ms": 0.0,
        "provider": "rule_engine",
        "model": "deterministic_rules",
        "forensic_evidence_hash": forensic_hash,
        "analysis_context_hash": context_hash,
        "validation_version": VALIDATION_VERSION,
    }

    validated_dict = copy.deepcopy(rule_analysis)
    validated_dict["forensic_evidence_hash"] = forensic_hash
    validated_dict["analysis_context_hash"] = context_hash

    return ForensicValidationResult(
        validation_version=VALIDATION_VERSION,
        validation_status=ValidationStatus.VALID.value,
        validation_source="DETERMINISTIC",
        forensic_evidence_hash=forensic_hash,
        analysis_context_hash=context_hash,
        validated_analysis=validated_dict,
        claim_results=[],
        corrections=[],
        unsupported_claims=[],
        rejected_claims=[],
        validation_summary=summary,
        metrics=metrics,
        reason="Deterministic rule-based analysis evaluated directly from authoritative CloudDecept telemetry",
    )


def create_not_executed_validation_envelope(
    canonical_evidence: Any,
    analysis_context: Any,
    tier: str = "CLOUD_LLM",
) -> ForensicValidationResult:
    """
    Returns NOT_EXECUTED envelope for pending tiers (e.g. CLOUD_LLM before automatic Gemini calls).
    """
    forensic_hash = canonical_evidence.compute_forensic_evidence_hash() if hasattr(canonical_evidence, "compute_forensic_evidence_hash") else ""
    context_hash = analysis_context.compute_analysis_context_hash() if hasattr(analysis_context, "compute_analysis_context_hash") else ""

    return ForensicValidationResult(
        validation_version=VALIDATION_VERSION,
        validation_status=ValidationStatus.NOT_EXECUTED.value,
        validation_source="NOT_EXECUTED",
        forensic_evidence_hash=forensic_hash,
        analysis_context_hash=context_hash,
        validated_analysis=None,
        claim_results=[],
        corrections=[],
        unsupported_claims=[],
        rejected_claims=[],
        validation_summary={
            "total_claims": 0,
            "supported_observations": 0,
            "supported_inferences": 0,
            "unsupported_claims": 0,
            "contradicted_claims": 0,
            "corrected_fields": 0,
            "rejected_claims": 0,
        },
        metrics={
            "validation_latency_ms": 0.0,
            "provider": "none",
            "model": "none",
            "forensic_evidence_hash": forensic_hash,
            "analysis_context_hash": context_hash,
            "validation_version": VALIDATION_VERSION,
        },
        reason=f"Generative analysis for tier '{tier}' was not executed (pending cloud execution policy)",
    )
