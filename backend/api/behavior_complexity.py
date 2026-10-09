"""
Behavioral Complexity Score (BCS) Engine — CloudDecept Patent Research Module

Deterministic, explainable behavioral complexity evaluation for honeypot sessions.
Computes a normalized score (0.0 to 10.0) across 7 orthogonal forensic factors
without invoking external LLMs.

Scoring Version: bcs-v1.1
- Factor key: behavioral_sophistication (replaces behavioral_novelty)
- Domain disjointness: aws sts strictly cloud identity discovery, not host sensitive
- Breadth-bounded ceiling and anti-saturation diminishing returns on correlated trio
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional, Set, Tuple


SCORING_VERSION = "bcs-v1.1"

# =============================================================================
# WEIGHT CONFIGURATION (Easy to tune / research parameterization)
# =============================================================================
WEIGHT_COMMAND_DIVERSITY: float = 1.5
WEIGHT_MITRE_DIVERSITY: float = 1.5
WEIGHT_AUTHENTICATION_COMPLEXITY: float = 1.0
WEIGHT_SENSITIVE_ACTIVITY: float = 2.0
WEIGHT_CLOUD_ACTIVITY: float = 1.5
WEIGHT_BEHAVIORAL_SOPHISTICATION: float = 1.0
WEIGHT_SESSION_COMPLEXITY: float = 1.5

# Total Theoretical Maximum Score: 10.0
MAX_TOTAL_SCORE: float = (
    WEIGHT_COMMAND_DIVERSITY
    + WEIGHT_MITRE_DIVERSITY
    + WEIGHT_AUTHENTICATION_COMPLEXITY
    + WEIGHT_SENSITIVE_ACTIVITY
    + WEIGHT_CLOUD_ACTIVITY
    + WEIGHT_BEHAVIORAL_SOPHISTICATION
    + WEIGHT_SESSION_COMPLEXITY
)

# Descriptive Complexity Bands (Non-routing, descriptive only)
COMPLEXITY_BANDS = [
    (3.0, "LOW"),
    (6.0, "MODERATE"),
    (8.0, "HIGH"),
    (10.0, "VERY HIGH"),
]


# =============================================================================
# DATA STRUCTURES
# =============================================================================

@dataclass
class FactorScore:
    """Individual factor contribution to the Behavioral Complexity Score."""
    score: float
    max_score: float
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": round(self.score, 2),
            "max_score": round(self.max_score, 2),
            "reason": self.reason,
        }


@dataclass
class BehavioralComplexityResult:
    """Comprehensive result of behavioral complexity evaluation."""
    behavioral_complexity_score: float
    complexity_level: str
    factors: Dict[str, FactorScore]
    explanation: List[str]
    scoring_version: str = SCORING_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "behavioral_complexity_score": round(self.behavioral_complexity_score, 2),
            "complexity_level": self.complexity_level,
            "factors": {k: v.to_dict() for k, v in self.factors.items()},
            "explanation": self.explanation,
            "scoring_version": self.scoring_version,
        }


def classify_complexity_level(score: float) -> str:
    """Maps normalized BCS (0.0 - 10.0) to broad descriptive bands."""
    if score <= 3.0:
        return "LOW"
    elif score <= 6.0:
        return "MODERATE"
    elif score <= 8.0:
        return "HIGH"
    else:
        return "VERY HIGH"


# =============================================================================
# COMMAND RECOGNITION PATTERNS & CATEGORIES
# =============================================================================

COMMAND_CATEGORIES = {
    "system_discovery": [
        "whoami", "uname", "hostname", "uptime", "arch", "lscpu",
        "/proc/cpuinfo", "/proc/version", "/proc/meminfo", "which", "whereis"
    ],
    "account_discovery": [
        "id", "groups", "users", "who", "w", "last", "lastlog",
        "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers", "getent"
    ],
    "file_discovery": [
        "pwd", "ls", "dir", "find", "tree", "locate", "stat", "file"
    ],
    "network_discovery": [
        "ip", "ifconfig", "route", "netstat", "ss", "arp", "ping", "traceroute",
        "/etc/hosts", "/etc/resolv.conf", "curl", "wget", "nc", "nmap"
    ],
    "process_discovery": [
        "ps", "top", "htop", "pstree", "pgrep"
    ],
    "cloud_interaction": [
        "aws", "az", "gcloud", "gsutil", "s3cmd", "sts", "ec2", "s3", "iam",
        "describe-instances", "get-caller-identity", "list-buckets", "list-users"
    ],
    "privilege_and_evasion": [
        "sudo", "su", "chmod", "chown", "usermod", "crontab", "systemctl",
        "service", "rm", "shred", "history", "unset"
    ],
    "session_control": [
        "exit", "logout", "clear"
    ],
}

CLOUD_INDICATORS = [
    "aws", "az", "gcloud", "gsutil", "s3cmd",
    "sts", "describe-instances", "describe-vpcs", "get-caller-identity",
    "list-buckets", "list-access-keys", "describe-security-groups",
    "169.254.169.254", "meta-data", "cloud-init"
]

# Sensitive targets strictly focused on host/OS artifacts to ensure domain disjointness
SENSITIVE_TARGETS = {
    "account_enumeration": ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "getent passwd", "getent group"],
    "configuration_inspection": ["/etc/os-release", "/etc/issue", "/proc/", "find /etc", "/etc/hosts", "/etc/resolv.conf", ".bash_history", ".ssh"],
    "privilege_capability_discovery": ["sudo -l", "sudo", "chmod +s", "-perm -4000", "-perm -2000"],
    "privilege_transition_attempt": ["su -", "su root", "su "],
    "credential_harvesting": ["id_rsa", "authorized_keys", "grep -r akia", "env | grep", "mimikatz", "shadow", "masterkey"],
}


# =============================================================================
# HELPER PARSERS
# =============================================================================

def _extract_command_strings(commands: Optional[List[Any]]) -> List[str]:
    """Extract clean string command lines from various input formats."""
    if not commands:
        return []
    result = []
    for c in commands:
        if isinstance(c, str):
            cmd_str = c.strip()
        elif isinstance(c, dict):
            cmd_str = (c.get("command") or c.get("command_text") or c.get("raw_command") or "").strip()
        else:
            cmd_str = getattr(c, "command", "").strip()
        if cmd_str:
            result.append(cmd_str)
    return result


def _extract_binary_name(cmd_line: str) -> str:
    """Extract primary binary or tool invoked in a command line."""
    tokens = cmd_line.strip().split()
    if not tokens:
        return ""
    binary = tokens[0]
    # Remove leading path (e.g. /bin/ls -> ls)
    if "/" in binary:
        binary = binary.split("/")[-1]
    # Multi-word compound tools like 'aws ec2' or 'ip addr'
    if binary in ("aws", "az", "gcloud") and len(tokens) > 1:
        return f"{binary} {tokens[1]}"
    if binary in ("ip", "cat", "find") and len(tokens) > 1:
        if binary == "ip":
            return f"ip {tokens[1]}"
    return binary


def _categorize_command(cmd_line: str) -> Set[str]:
    """Return all categories matching a command line."""
    norm = cmd_line.lower().strip()
    categories = set()
    for cat, patterns in COMMAND_CATEGORIES.items():
        for pat in patterns:
            if pat in norm:
                categories.add(cat)
                break
    if not categories:
        categories.add("general_execution")
    return categories


# =============================================================================
# FACTOR EVALUATION ENGINES
# =============================================================================

def evaluate_command_diversity(commands: List[str]) -> FactorScore:
    """
    Factor 1: COMMAND DIVERSITY (max 1.5)
    Measures diversity of attacker command behavior across unique tools and categories.
    Prevents repetitive commands from inflating score.
    """
    if not commands:
        return FactorScore(
            score=0.0,
            max_score=WEIGHT_COMMAND_DIVERSITY,
            reason="No interactive shell commands executed"
        )

    unique_commands = set(commands)
    tools = {_extract_binary_name(c) for c in commands if _extract_binary_name(c)}
    categories: Set[str] = set()
    for c in commands:
        categories.update(_categorize_command(c))

    # Repetition check: many total commands but only 1 unique tool
    if len(commands) >= 5 and len(tools) <= 1:
        return FactorScore(
            score=0.2,
            max_score=WEIGHT_COMMAND_DIVERSITY,
            reason=f"Repetitive execution of single tool ({list(tools)[0] if tools else 'command'}) across {len(commands)} invocations"
        )

    # Base score on unique tools count
    tool_count = len(tools)
    if tool_count == 1:
        base = 0.2
    elif tool_count == 2:
        base = 0.4
    elif tool_count <= 4:
        base = 0.7
    elif tool_count <= 7:
        base = 1.0
    else:
        base = 1.2

    # Category diversity bonus (breadth across functional categories)
    cat_count = len(categories - {"session_control"})
    if cat_count >= 5:
        cat_bonus = 0.3
    elif cat_count >= 3:
        cat_bonus = 0.2
    elif cat_count >= 2:
        cat_bonus = 0.1
    else:
        cat_bonus = 0.0

    score = min(WEIGHT_COMMAND_DIVERSITY, base + cat_bonus)
    reason = f"{tool_count} distinct tools across {len(categories)} functional categories ({len(commands)} total executions)"
    return FactorScore(score=score, max_score=WEIGHT_COMMAND_DIVERSITY, reason=reason)


def evaluate_mitre_diversity(mitre_techniques: Optional[List[Any]]) -> FactorScore:
    """
    Factor 2: MITRE TECHNIQUE DIVERSITY (max 1.5)
    Measures number and spread of verified ATT&CK techniques across distinct tactics.
    """
    if not mitre_techniques:
        return FactorScore(
            score=0.0,
            max_score=WEIGHT_MITRE_DIVERSITY,
            reason="No verified MITRE ATT&CK techniques associated with session"
        )

    unique_techs: Set[str] = set()
    tactics: Set[str] = set()

    for item in mitre_techniques:
        if isinstance(item, str):
            t_id = item.strip()
            if t_id:
                unique_techs.add(t_id)
        elif isinstance(item, dict):
            t_id = item.get("technique_id") or item.get("id") or ""
            if t_id:
                unique_techs.add(t_id.strip())
            tactic = item.get("tactic") or ""
            if tactic:
                tactics.add(tactic.strip())

    tech_count = len(unique_techs)
    if tech_count == 0:
        return FactorScore(score=0.0, max_score=WEIGHT_MITRE_DIVERSITY, reason="No techniques mapped")
    elif tech_count == 1:
        base = 0.4
    elif tech_count == 2:
        base = 0.7
    elif tech_count <= 4:
        base = 1.0
    else:
        base = 1.2

    tactic_count = len(tactics)
    if tactic_count >= 3:
        tactic_bonus = 0.3
    elif tactic_count >= 2:
        tactic_bonus = 0.2
    elif tactic_count == 1:
        tactic_bonus = 0.1
    else:
        tactic_bonus = 0.0

    score = min(WEIGHT_MITRE_DIVERSITY, base + tactic_bonus)
    reason = f"{tech_count} verified techniques across {max(1, tactic_count)} ATT&CK tactic(s)"
    return FactorScore(score=score, max_score=WEIGHT_MITRE_DIVERSITY, reason=reason)


def evaluate_authentication_complexity(
    auth_attempts: Optional[List[Dict[str, Any]]],
    session_data: Optional[Dict[str, Any]] = None
) -> FactorScore:
    """
    Factor 3: AUTHENTICATION COMPLEXITY (max 1.0)
    Evaluates credential diversity and session handshakes.
    Deduplicates replayed/duplicated raw rows to prevent volume-based score inflation.
    """
    session_data = session_data or {}
    auth_attempts = auth_attempts or []

    unique_users: Set[str] = set()
    unique_attempts: Set[Tuple[str, str]] = set()
    has_success = False

    for a in auth_attempts:
        if isinstance(a, dict):
            u = (a.get("username") or "").strip()
            if u:
                unique_users.add(u)
            m = (a.get("auth_method") or "password").strip()
            unique_attempts.add((u, m))
            if a.get("success") is True or a.get("result") in ("success", "ACCEPTED"):
                has_success = True

    # Check session-level auth outcome
    if not has_success:
        if session_data.get("auth_success") is True or session_data.get("auth_outcome") == "accepted":
            has_success = True

    if not unique_users and not auth_attempts:
        if has_success:
            return FactorScore(
                score=0.3,
                max_score=WEIGHT_AUTHENTICATION_COMPLEXITY,
                reason="Implicit session authentication handshake accepted"
            )
        return FactorScore(
            score=0.0,
            max_score=WEIGHT_AUTHENTICATION_COMPLEXITY,
            reason="No credential attempts recorded"
        )

    # Base score on deduplicated username count (not raw event row count)
    user_count = len(unique_users)
    if user_count <= 1:
        base = 0.2
        desc = "Single credential target"
    elif user_count <= 3:
        base = 0.5
        desc = f"Targeted multi-account probe ({user_count} unique users)"
    else:
        base = 0.7
        desc = f"Broad credential spray ({user_count} unique users)"

    # Interactive session achievement bonus
    success_bonus = 0.3 if has_success else 0.0
    score = min(WEIGHT_AUTHENTICATION_COMPLEXITY, base + success_bonus)
    status_str = "with accepted shell grant" if has_success else "rejected credentials"
    reason = f"{desc} {status_str} ({len(unique_attempts)} unique credential combinations; raw replay volume ignored)"
    return FactorScore(score=score, max_score=WEIGHT_AUTHENTICATION_COMPLEXITY, reason=reason)


def evaluate_sensitive_activity(commands: List[str]) -> FactorScore:
    """
    Factor 4: SENSITIVE ACTIVITY (max 2.0)
    Measures access to sensitive host files, account databases, and privilege probing.
    Strictly restricted to host/OS artifacts to prevent double counting cloud identity probes.
    """
    if not commands:
        return FactorScore(score=0.0, max_score=WEIGHT_SENSITIVE_ACTIVITY, reason="No sensitive commands executed")

    matches_found: Dict[str, List[str]] = {k: [] for k in SENSITIVE_TARGETS}

    for c in commands:
        norm = c.lower().strip()
        for category, patterns in SENSITIVE_TARGETS.items():
            for pat in patterns:
                if pat in norm:
                    matches_found[category].append(pat)
                    break

    score = 0.0
    active_categories = []

    # 1. Account database enumeration (+0.5)
    if matches_found["account_enumeration"]:
        score += 0.5
        active_categories.append("account database inspection (/etc/passwd, /etc/group)")

    # 2. Sensitive configuration inspection (+0.5)
    if matches_found["configuration_inspection"]:
        score += 0.5
        active_categories.append("sensitive configuration inspection (/etc/os-release, /etc/hosts)")

    # 3. Privilege capability discovery (sudo -l, capability probing) (+0.5)
    if matches_found["privilege_capability_discovery"]:
        score += 0.5
        active_categories.append("privilege capability discovery (e.g. sudo enumeration / capability probing)")

    # 4. Attempted privilege transition (su -, su root) (+0.5)
    if matches_found["privilege_transition_attempt"]:
        score += 0.5
        active_categories.append("attempted privilege transition (e.g. su -)")

    # 5. Host credential harvesting (+0.5)
    if matches_found["credential_harvesting"]:
        score += 0.5
        active_categories.append("host credential & key artifact harvesting")

    score = min(WEIGHT_SENSITIVE_ACTIVITY, score)
    if not active_categories:
        reason = "No high-sensitivity host targets or credential artifacts probed"
    else:
        reason = "Sensitive targets touched: " + "; ".join(active_categories)

    return FactorScore(score=score, max_score=WEIGHT_SENSITIVE_ACTIVITY, reason=reason)


def evaluate_cloud_activity(
    commands: List[str],
    mitre_techniques: Optional[List[Any]] = None
) -> FactorScore:
    """
    Factor 5: CLOUD ACTIVITY (max 1.5)
    Measures cloud discovery, cloud CLI execution, and cloud API interactions.
    Factual descriptions used: cloud identity discovery, cloud resource enumeration.
    """
    cloud_cmds = []
    has_sts = False
    has_ec2_or_s3 = False

    for c in commands:
        norm = c.lower().strip()
        for ind in CLOUD_INDICATORS:
            if ind in norm:
                cloud_cmds.append(c)
                if "sts" in norm or "get-caller-identity" in norm:
                    has_sts = True
                if "describe-instances" in norm or "s3" in norm or "ec2" in norm:
                    has_ec2_or_s3 = True
                break

    # Also inspect MITRE techniques for cloud tactics
    cloud_techniques = set()
    if mitre_techniques:
        for t in mitre_techniques:
            tid = t if isinstance(t, str) else (t.get("technique_id") or "")
            if tid in ("T1059.009", "T1059.008", "T1526", "T1550.001", "T1538", "T1580"):
                cloud_techniques.add(tid)

    if not cloud_cmds and not cloud_techniques:
        return FactorScore(
            score=0.0,
            max_score=WEIGHT_CLOUD_ACTIVITY,
            reason="No cloud CLI, cloud metadata, or cloud API interactions observed"
        )

    # Scored progression:
    # Basic single cloud call -> 0.6
    # STS identity check -> 1.0
    # Multi-service cloud discovery (STS + EC2/S3) -> 1.5
    if has_sts and has_ec2_or_s3:
        score = 1.5
        reason = "Multi-service cloud enumeration observed (AWS STS cloud identity discovery + EC2 resource enumeration)"
    elif has_sts:
        score = 1.0
        reason = "Cloud identity discovery observed (AWS STS get-caller-identity)"
    elif len(cloud_cmds) >= 2 or len(cloud_techniques) >= 2:
        score = 1.0
        reason = f"Multiple cloud infrastructure interactions observed ({len(cloud_cmds)} cloud commands)"
    else:
        score = 0.6
        reason = "Basic cloud CLI or cloud API reconnaissance detected"

    score = min(WEIGHT_CLOUD_ACTIVITY, score)
    return FactorScore(score=score, max_score=WEIGHT_CLOUD_ACTIVITY, reason=reason)


def evaluate_behavioral_sophistication(commands: List[str]) -> FactorScore:
    """
    Factor 6: BEHAVIORAL SOPHISTICATION (max 1.0)
    Measures depth beyond trivial automated reconnaissance scripts.
    Identifies non-trivial flags, piping, network exploration, and host-to-cloud bridging.
    Does not make unwarranted claims of historical baseline novelty.
    """
    if not commands:
        return FactorScore(score=0.0, max_score=WEIGHT_BEHAVIORAL_SOPHISTICATION, reason="No command execution observed")

    sophistication_indicators = []
    score = 0.0

    # 1. Non-trivial command flags or targeted arguments (+0.3)
    has_flags = any(
        ("-maxdepth" in c or "-type" in c or "uname -a" in c or "ls -la" in c or "-antp" in c)
        for c in commands
    )
    if has_flags:
        score += 0.3
        sophistication_indicators.append("targeted command flags (e.g. -maxdepth, -type, -la)")

    # 2. Piping, redirection, or command chaining (+0.3)
    has_pipes = any(("|" in c or ">" in c or "&&" in c or ";" in c) for c in commands)
    if has_pipes:
        score += 0.3
        sophistication_indicators.append("command chaining / output piping")

    # 3. Network topology / routing exploration (+0.2)
    has_routing = any(("ip route" in c or "route -n" in c or "cat /etc/hosts" in c or "netstat" in c) for c in commands)
    if has_routing:
        score += 0.2
        sophistication_indicators.append("network routing exploration (ip route, /etc/hosts)")

    # 4. Multi-domain bridge (transition from local OS recon to cloud identity) (+0.2)
    has_os = any(("uname" in c or "whoami" in c or "id" in c) for c in commands)
    has_cloud = any(("aws" in c or "sts" in c or "ec2" in c or "gcloud" in c) for c in commands)
    if has_os and has_cloud:
        score += 0.2
        sophistication_indicators.append("multi-domain bridge from local OS triage to cloud infrastructure")

    score = min(WEIGHT_BEHAVIORAL_SOPHISTICATION, score)
    if not sophistication_indicators:
        reason = "Commands conform to basic scripted reconnaissance without non-trivial flags or pivoting"
    else:
        reason = "Behavioral sophistication traits: " + "; ".join(sophistication_indicators)

    return FactorScore(score=score, max_score=WEIGHT_BEHAVIORAL_SOPHISTICATION, reason=reason)


def evaluate_session_complexity(
    commands: List[str],
    auth_attempts: Optional[List[Dict[str, Any]]] = None,
    session_data: Optional[Dict[str, Any]] = None
) -> FactorScore:
    """
    Factor 7: SESSION COMPLEXITY (max 1.5)
    Measures attack progression across distinct behavioral stages.
    Penalizes blind repetition while rewarding structured execution.
    """
    stages_detected: List[str] = []

    # Stage 1: Authentication Ingress
    if auth_attempts or (session_data and (session_data.get("auth_success") is not None or session_data.get("credentials_tried", 0) > 0)):
        stages_detected.append("Authentication Handshake")

    # Stage 2: Initial Host Triage
    if any(c.lower().strip() in ("whoami", "id", "pwd", "uname", "uname -a") for c in commands):
        stages_detected.append("Initial Host Triage")

    # Stage 3: Systematic Local Enumeration (files, configs, networking, accounts)
    if any(
        ("cat /etc/" in c or "find " in c or "ip " in c or "ls " in c or "ifconfig" in c or "route" in c)
        for c in commands
    ):
        stages_detected.append("Systematic Local Enumeration")

    # Stage 4: Cloud Infrastructure Triage
    if any(("aws " in c or "sts " in c or "ec2 " in c or "s3 " in c or "gcloud " in c) for c in commands):
        stages_detected.append("Cloud Infrastructure Exploration")

    # Notice: Normal termination (exit, logout) contributes zero points and is NOT counted as an attack stage
    stage_count = len(stages_detected)

    # Repetition penalty check: if 10+ commands but only 1-2 unique commands
    unique_cmds = set(commands)
    is_repetitive = len(commands) >= 10 and len(unique_cmds) <= 2

    if stage_count == 0:
        base = 0.0
    elif stage_count == 1:
        base = 0.3
    elif stage_count == 2:
        base = 0.6
    elif stage_count == 3:
        base = 0.9
    elif stage_count >= 4:
        base = 1.3

    # Repetition dampening
    if is_repetitive:
        base = min(0.3, base * 0.4)

    # Command sequence breadth bonus (>10 unique commands indicates diverse sequence)
    breadth_bonus = 0.2 if len(unique_cmds) >= 10 and not is_repetitive else 0.0
    score = min(WEIGHT_SESSION_COMPLEXITY, base + breadth_bonus)

    if is_repetitive:
        reason = f"Repetitive single-stage execution across {len(commands)} commands (progression dampened)"
    else:
        reason = f"Structured progression across {stage_count} security-relevant attack stages ({', '.join(stages_detected)})"

    return FactorScore(score=score, max_score=WEIGHT_SESSION_COMPLEXITY, reason=reason)


# =============================================================================
# MAIN PUBLIC API
# =============================================================================

def compute_behavioral_complexity(
    commands: Optional[List[Any]] = None,
    auth_attempts: Optional[List[Dict[str, Any]]] = None,
    mitre_techniques: Optional[List[Any]] = None,
    session_data: Optional[Dict[str, Any]] = None,
    assessment_data: Optional[Dict[str, Any]] = None,
    case_file: Optional[Dict[str, Any]] = None,
) -> BehavioralComplexityResult:
    """
    Compute deterministic Behavioral Complexity Score (BCS) for a session.

    Accepts either individual components or a reconstructed case_file dict.
    Returns normalized score (0.0 - 10.0), factors breakdown, level, and explanation.
    Includes anti-saturation diminishing returns on correlated factor trio.
    Never modifies input data.
    """
    # Unpack case_file if provided
    if case_file:
        commands = commands or case_file.get("commands", [])
        auth_attempts = auth_attempts or case_file.get("auth_attempts", [])
        if not mitre_techniques:
            ti = case_file.get("threat_intel") or {}
            mitre_techniques = ti.get("techniques", []) or case_file.get("mitre_techniques", [])
        session_data = session_data or case_file.get("session", {})
        assessment_data = assessment_data or case_file.get("assessment", {})

    cmd_strings = _extract_command_strings(commands)

    # 1. Evaluate all 7 orthogonal factors
    f1 = evaluate_command_diversity(cmd_strings)
    f2 = evaluate_mitre_diversity(mitre_techniques)
    f3 = evaluate_authentication_complexity(auth_attempts, session_data)
    f4 = evaluate_sensitive_activity(cmd_strings)
    f5 = evaluate_cloud_activity(cmd_strings, mitre_techniques)
    f6 = evaluate_behavioral_sophistication(cmd_strings)
    f7 = evaluate_session_complexity(cmd_strings, auth_attempts, session_data)

    factors_dict = {
        "command_diversity": f1,
        "mitre_diversity": f2,
        "authentication_complexity": f3,
        "sensitive_activity": f4,
        "cloud_activity": f5,
        "behavioral_sophistication": f6,
        "session_complexity": f7,
    }

    # Anti-saturation calibration: Correlated factor diminishing returns
    # The trio (sensitive_activity, cloud_activity, behavioral_sophistication) can
    # correlate on single commands like cloud discovery or sensitive inspection.
    trio_sum = f4.score + f5.score + f6.score
    if trio_sum > 2.5:
        effective_trio = 2.5 + 0.7 * (trio_sum - 2.5)
    else:
        effective_trio = trio_sum

    independent_sum = f1.score + f2.score + f3.score + f7.score
    calibrated_sum = independent_sum + effective_trio

    # Scope-bounded breadth ceiling to guarantee low-command sessions do not saturate
    unique_cmd_count = len(set(cmd_strings))
    if unique_cmd_count <= 2:
        calibrated_sum = min(calibrated_sum, 3.0)  # Bound to LOW
    elif unique_cmd_count <= 4:
        calibrated_sum = min(calibrated_sum, 5.5)  # Bound to MODERATE

    final_score = round(min(10.0, max(0.0, calibrated_sum)), 2)
    complexity_level = classify_complexity_level(final_score)

    # 2. Build human-readable explanations (factual analyst-facing highlights)
    explanations = []
    if f5.score >= 0.8:
        explanations.append(f"Cloud discovery and API operations substantially increased complexity ({f5.reason})")
    if f4.score >= 0.8:
        explanations.append(f"Targeted sensitive host artifacts and accounts elevated behavioral impact ({f4.reason})")
    if f7.score >= 0.9:
        explanations.append(f"Structured multi-stage attack progression observed ({f7.reason})")
    if f1.score >= 0.8:
        explanations.append(f"High command diversity across multiple tool categories ({f1.reason})")
    if f2.score >= 0.8:
        explanations.append(f"Broad MITRE ATT&CK coverage observed ({f2.reason})")
    if f6.score >= 0.5:
        explanations.append(f"Behavioral sophistication detected beyond basic reconnaissance ({f6.reason})")
    if f3.score >= 0.5:
        explanations.append(f"Meaningful authentication interaction recorded ({f3.reason})")

    if not explanations:
        explanations.append("Session exhibited basic reconnaissance patterns with minimal behavioral diversity")

    return BehavioralComplexityResult(
        behavioral_complexity_score=final_score,
        complexity_level=complexity_level,
        factors=factors_dict,
        explanation=explanations,
        scoring_version=SCORING_VERSION,
    )
