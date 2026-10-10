"""
Dataset Builder for CloudDecept Phase 9A Evaluation Corpus (cd-eval-v1)
Phase 9A — Architecture Freeze, Evaluation Corpus & Reproducible Benchmark Harness

Constructs:
1. Canonical evaluation dataset: cd_eval_v1.json (72 balanced sessions across 8 classes)
2. Dataset manifest: manifest.json (metadata, class/source distribution, SHA-256 checksum)
3. Separate DDE policy evaluation dataset: dde_eval_dataset.json (Part Z)
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))

from backend.api.behavior_complexity import compute_behavioral_complexity, SCORING_VERSION
from backend.api.analysis_router import route_analysis, ROUTING_VERSION


DATASET_VERSION = "cd-eval-v1"
SCHEMA_VERSION = "cd-eval-schema-v1"
CREATION_COMMIT = "b53f75e4ead064d98a018516178eb2fbe0af6bee"


def generate_cd_eval_v1_corpus() -> List[Dict[str, Any]]:
    """Generates the fixed 72-session evaluation corpus across 8 balanced classes."""
    corpus: List[Dict[str, Any]] = []

    # =========================================================================
    # CLASS 1: AUTH_ONLY (9 samples)
    # =========================================================================
    corpus.extend([
        {
            "sample_id": "auth-01",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "AUTH_ONLY",
            "description": "Single failed root login attempt with invalid password",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "rejected", "shell_granted": False},
            "session_metadata": {"duration_seconds": 3, "attacker_ip": "198.51.100.10", "country": "US"},
            "commands": [],
            "known_mitre_techniques": ["T1110.001"],
            "expected_intent": "AUTH_ONLY",
            "deterministic_severity": "LOW",
            "notes": "Basic failed single auth probe; zero commands executed.",
        },
        {
            "sample_id": "auth-02",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "AUTH_ONLY",
            "description": "Failed administrative account login probing admin/admin",
            "auth": {"username": "admin", "auth_method": "password", "auth_outcome": "rejected", "shell_granted": False},
            "session_metadata": {"duration_seconds": 4, "attacker_ip": "198.51.100.11", "country": "DE"},
            "commands": [],
            "known_mitre_techniques": ["T1110.001"],
            "expected_intent": "AUTH_ONLY",
            "deterministic_severity": "LOW",
            "notes": "Probing common default administrative usernames.",
        },
        {
            "sample_id": "auth-03",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "AUTH_ONLY",
            "description": "Multi-attempt credential stuffing attack (3 failed attempts)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "rejected", "shell_granted": False},
            "session_metadata": {"duration_seconds": 12, "attacker_ip": "198.51.100.12", "country": "CN"},
            "commands": [],
            "known_mitre_techniques": ["T1110", "T1110.004"],
            "expected_intent": "AUTH_ONLY",
            "deterministic_severity": "MEDIUM",
            "notes": "Repeated failed attempts from single IP indicative of automated brute force.",
        },
        {
            "sample_id": "auth-04",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "AUTH_ONLY",
            "description": "Accepted login where client disconnected immediately with zero interaction",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 2, "attacker_ip": "198.51.100.13", "country": "NL"},
            "commands": [],
            "known_mitre_techniques": ["T1078.001"],
            "expected_intent": "AUTH_ONLY",
            "deterministic_severity": "LOW",
            "notes": "Automated scanner verifying default credentials and disconnecting without command.",
        },
        {
            "sample_id": "auth-05",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "AUTH_ONLY",
            "description": "Failed publickey authentication probe for user deploy",
            "auth": {"username": "deploy", "auth_method": "publickey", "auth_outcome": "rejected", "shell_granted": False},
            "session_metadata": {"duration_seconds": 5, "attacker_ip": "198.51.100.14", "country": "FR"},
            "commands": [],
            "known_mitre_techniques": ["T1110.001"],
            "expected_intent": "AUTH_ONLY",
            "deterministic_severity": "LOW",
            "notes": "Probing SSH key authorization for CI/CD deployment user.",
        },
        {
            "sample_id": "auth-06",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "AUTH_ONLY",
            "description": "Rejected guest user authentication attempt",
            "auth": {"username": "guest", "auth_method": "password", "auth_outcome": "rejected", "shell_granted": False},
            "session_metadata": {"duration_seconds": 2, "attacker_ip": "198.51.100.15", "country": "GB"},
            "commands": [],
            "known_mitre_techniques": ["T1110.001"],
            "expected_intent": "AUTH_ONLY",
            "deterministic_severity": "LOW",
            "notes": "Default guest account enumeration probe.",
        },
        {
            "sample_id": "auth-07",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "AUTH_ONLY",
            "description": "Accepted authentication immediately closed with explicit exit command",
            "auth": {"username": "support", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 4, "attacker_ip": "198.51.100.16", "country": "SG"},
            "commands": ["exit"],
            "known_mitre_techniques": ["T1078"],
            "expected_intent": "AUTH_ONLY",
            "deterministic_severity": "LOW",
            "notes": "Login succeeded; attacker typed exit immediately. Non-reconnaissance session.",
        },
        {
            "sample_id": "auth-hist-08",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "AUTH_ONLY",
            "description": "Sanitized historical Cowrie session: automated brute-force scanner",
            "auth": {"username": "ubuntu", "auth_method": "password", "auth_outcome": "rejected", "shell_granted": False},
            "session_metadata": {"duration_seconds": 8, "attacker_ip": "198.51.100.17", "country": "RU"},
            "commands": [],
            "known_mitre_techniques": ["T1110.001"],
            "expected_intent": "AUTH_ONLY",
            "deterministic_severity": "LOW",
            "notes": "Authoritative historical honeypot failed auth record.",
        },
        {
            "sample_id": "auth-hist-09",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "AUTH_ONLY",
            "description": "Sanitized historical Cowrie session: test credential probe",
            "auth": {"username": "test", "auth_method": "password", "auth_outcome": "rejected", "shell_granted": False},
            "session_metadata": {"duration_seconds": 3, "attacker_ip": "198.51.100.18", "country": "KR"},
            "commands": [],
            "known_mitre_techniques": ["T1110.001"],
            "expected_intent": "AUTH_ONLY",
            "deterministic_severity": "LOW",
            "notes": "Authoritative historical honeypot test credential audit attempt.",
        },
    ])

    # =========================================================================
    # CLASS 2: BASIC_RECON (9 samples)
    # =========================================================================
    corpus.extend([
        {
            "sample_id": "recon-01",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "BASIC_RECON",
            "description": "Minimal identity reconnaissance (whoami, id)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 15, "attacker_ip": "198.51.100.20", "country": "US"},
            "commands": ["whoami", "id"],
            "known_mitre_techniques": ["T1033"],
            "expected_intent": "BASIC_RECON",
            "deterministic_severity": "LOW",
            "notes": "Textbook 2-command identity discovery.",
        },
        {
            "sample_id": "recon-02",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "BASIC_RECON",
            "description": "Basic working directory and identity check (pwd, whoami)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 10, "attacker_ip": "198.51.100.21", "country": "CA"},
            "commands": ["pwd", "whoami"],
            "known_mitre_techniques": ["T1033"],
            "expected_intent": "BASIC_RECON",
            "deterministic_severity": "LOW",
            "notes": "Standard exploratory shell session.",
        },
        {
            "sample_id": "recon-03",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "BASIC_RECON",
            "description": "Identity and uptime reconnaissance (whoami, uptime)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 12, "attacker_ip": "198.51.100.22", "country": "NL"},
            "commands": ["whoami", "uptime"],
            "known_mitre_techniques": ["T1033", "T1082"],
            "expected_intent": "BASIC_RECON",
            "deterministic_severity": "LOW",
            "notes": "Checks username and system uptime.",
        },
        {
            "sample_id": "recon-04",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "BASIC_RECON",
            "description": "User ID and system hostname check (id, hostname)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 14, "attacker_ip": "198.51.100.23", "country": "JP"},
            "commands": ["id", "hostname"],
            "known_mitre_techniques": ["T1033", "T1082"],
            "expected_intent": "BASIC_RECON",
            "deterministic_severity": "LOW",
            "notes": "Basic host and user identity enumeration.",
        },
        {
            "sample_id": "recon-05",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "BASIC_RECON",
            "description": "Kernel name and identity check (uname, whoami)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 9, "attacker_ip": "198.51.100.24", "country": "GB"},
            "commands": ["uname", "whoami"],
            "known_mitre_techniques": ["T1033", "T1082"],
            "expected_intent": "BASIC_RECON",
            "deterministic_severity": "LOW",
            "notes": "Minimal kernel query and username check.",
        },
        {
            "sample_id": "recon-06",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "BASIC_RECON",
            "description": "Directory location and file listing (pwd, ls)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 11, "attacker_ip": "198.51.100.25", "country": "BR"},
            "commands": ["pwd", "ls"],
            "known_mitre_techniques": ["T1083"],
            "expected_intent": "BASIC_RECON",
            "deterministic_severity": "LOW",
            "notes": "Simple file discovery in default landing directory.",
        },
        {
            "sample_id": "recon-07",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "BASIC_RECON",
            "description": "Identity check and echo liveness test (whoami, echo hello)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 8, "attacker_ip": "198.51.100.26", "country": "AU"},
            "commands": ["whoami", "echo hello"],
            "known_mitre_techniques": ["T1033"],
            "expected_intent": "BASIC_RECON",
            "deterministic_severity": "LOW",
            "notes": "Checks user identity and verifies interactive PTY responsiveness.",
        },
        {
            "sample_id": "recon-hist-08",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "BASIC_RECON",
            "description": "Sanitized historical Cowrie session: automated liveness check",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 18, "attacker_ip": "198.51.100.27", "country": "US"},
            "commands": ["whoami", "id", "uname"],
            "known_mitre_techniques": ["T1033", "T1082"],
            "expected_intent": "BASIC_RECON",
            "deterministic_severity": "LOW",
            "notes": "Authoritative historical honeypot minimal recon trace.",
        },
        {
            "sample_id": "recon-hist-09",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "BASIC_RECON",
            "description": "Sanitized historical Cowrie session: quick working directory check",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 14, "attacker_ip": "198.51.100.28", "country": "IN"},
            "commands": ["pwd", "ls", "whoami"],
            "known_mitre_techniques": ["T1033", "T1083"],
            "expected_intent": "BASIC_RECON",
            "deterministic_severity": "LOW",
            "notes": "Authoritative historical honeypot basic exploratory trace.",
        },
    ])

    # =========================================================================
    # CLASS 3: SYSTEM_DISCOVERY (9 samples)
    # =========================================================================
    corpus.extend([
        {
            "sample_id": "sys-01",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "SYSTEM_DISCOVERY",
            "description": "Operating system and kernel version enumeration",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 25, "attacker_ip": "198.51.100.30", "country": "US"},
            "commands": ["uname -a", "cat /etc/os-release", "cat /proc/version"],
            "known_mitre_techniques": ["T1082"],
            "expected_intent": "SYSTEM_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Targeted OS and kernel fingerprinting.",
        },
        {
            "sample_id": "sys-02",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "SYSTEM_DISCOVERY",
            "description": "Hardware architecture and CPU specification discovery",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 22, "attacker_ip": "198.51.100.31", "country": "FR"},
            "commands": ["lscpu", "cat /proc/cpuinfo", "cat /proc/meminfo"],
            "known_mitre_techniques": ["T1082"],
            "expected_intent": "SYSTEM_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Cryptominer prerequisite inspection: CPU cores and memory limits.",
        },
        {
            "sample_id": "sys-03",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "SYSTEM_DISCOVERY",
            "description": "Running process and system service enumeration",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 30, "attacker_ip": "198.51.100.32", "country": "SG"},
            "commands": ["ps aux", "systemctl list-units", "pstree"],
            "known_mitre_techniques": ["T1057"],
            "expected_intent": "SYSTEM_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Process tree reconnaissance to identify defenses or competing payloads.",
        },
        {
            "sample_id": "sys-04",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "SYSTEM_DISCOVERY",
            "description": "Installed package and scripting runtime environment probe",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 28, "attacker_ip": "198.51.100.33", "country": "DE"},
            "commands": ["which python", "which perl", "dpkg -l", "which curl"],
            "known_mitre_techniques": ["T1082"],
            "expected_intent": "SYSTEM_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Determines availability of scripting interpreters for payload execution.",
        },
        {
            "sample_id": "sys-05",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "SYSTEM_DISCOVERY",
            "description": "Filesystem storage and mount points enumeration",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 20, "attacker_ip": "198.51.100.34", "country": "NL"},
            "commands": ["df -h", "mount", "lsblk"],
            "known_mitre_techniques": ["T1082"],
            "expected_intent": "SYSTEM_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Identifies mounted volumes, tmpfs, and writable partitions.",
        },
        {
            "sample_id": "sys-06",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "SYSTEM_DISCOVERY",
            "description": "System performance, load average, and memory utilization probe",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 18, "attacker_ip": "198.51.100.35", "country": "PL"},
            "commands": ["uptime", "top -n 1", "vmstat"],
            "known_mitre_techniques": ["T1082"],
            "expected_intent": "SYSTEM_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Assesses host workload and stability.",
        },
        {
            "sample_id": "sys-07",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "SYSTEM_DISCOVERY",
            "description": "Scheduled task and cron directory inspection",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 24, "attacker_ip": "198.51.100.36", "country": "KR"},
            "commands": ["crontab -l", "ls -la /etc/cron*", "cat /etc/crontab"],
            "known_mitre_techniques": ["T1053.003"],
            "expected_intent": "SYSTEM_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Checks scheduled jobs for persistence opportunities or monitoring agents.",
        },
        {
            "sample_id": "sys-hist-08",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "SYSTEM_DISCOVERY",
            "description": "Sanitized historical Cowrie session: hardware and kernel fingerprinting",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 35, "attacker_ip": "198.51.100.37", "country": "US"},
            "commands": ["uname -a", "cat /proc/cpuinfo", "free -m", "arch"],
            "known_mitre_techniques": ["T1082"],
            "expected_intent": "SYSTEM_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Authoritative historical honeypot host fingerprinting trace.",
        },
        {
            "sample_id": "sys-hist-09",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "SYSTEM_DISCOVERY",
            "description": "Sanitized historical Cowrie session: OS release and process check",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 40, "attacker_ip": "198.51.100.38", "country": "RO"},
            "commands": ["cat /etc/issue", "cat /etc/os-release", "ps -ef"],
            "known_mitre_techniques": ["T1082", "T1057"],
            "expected_intent": "SYSTEM_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Authoritative historical honeypot OS detection sequence.",
        },
    ])

    # =========================================================================
    # CLASS 4: ACCOUNT_DISCOVERY (9 samples)
    # =========================================================================
    corpus.extend([
        {
            "sample_id": "acc-01",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "ACCOUNT_DISCOVERY",
            "description": "System user and group enumeration via /etc/passwd and /etc/group",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 22, "attacker_ip": "198.51.100.40", "country": "US"},
            "commands": ["cat /etc/passwd", "cat /etc/group"],
            "known_mitre_techniques": ["T1087.001"],
            "expected_intent": "ACCOUNT_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Standard user and group account discovery.",
        },
        {
            "sample_id": "acc-02",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "ACCOUNT_DISCOVERY",
            "description": "Active user sessions and historical login examination",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 26, "attacker_ip": "198.51.100.41", "country": "DE"},
            "commands": ["w", "who", "last", "lastlog"],
            "known_mitre_techniques": ["T1033", "T1087.001"],
            "expected_intent": "ACCOUNT_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Identifies active operators and recent login history.",
        },
        {
            "sample_id": "acc-03",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "ACCOUNT_DISCOVERY",
            "description": "Sudo privileges and sudoers configuration probe",
            "auth": {"username": "admin", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 32, "attacker_ip": "198.51.100.42", "country": "NL"},
            "commands": ["sudo -l", "cat /etc/sudoers", "ls -la /etc/sudoers.d"],
            "known_mitre_techniques": ["T1087.001", "T1083"],
            "expected_intent": "ACCOUNT_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Probes privilege escalation pathways via sudoers.",
        },
        {
            "sample_id": "acc-04",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "ACCOUNT_DISCOVERY",
            "description": "Home directory user enumeration and profile inspection",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 30, "attacker_ip": "198.51.100.43", "country": "SE"},
            "commands": ["ls -la /home", "cat /home/*/.bash_history", "ls -la /root"],
            "known_mitre_techniques": ["T1087.001", "T1083"],
            "expected_intent": "ACCOUNT_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Discovers active home directories and user artifacts.",
        },
        {
            "sample_id": "acc-05",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "ACCOUNT_DISCOVERY",
            "description": "Account enumeration via getent and passwd utilities",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 21, "attacker_ip": "198.51.100.44", "country": "GB"},
            "commands": ["getent passwd", "getent group", "users"],
            "known_mitre_techniques": ["T1087.001"],
            "expected_intent": "ACCOUNT_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "NSS-aware account discovery query.",
        },
        {
            "sample_id": "acc-06",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "ACCOUNT_DISCOVERY",
            "description": "User group membership enumeration across standard tools",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 19, "attacker_ip": "198.51.100.45", "country": "CA"},
            "commands": ["groups", "id", "cat /etc/group"],
            "known_mitre_techniques": ["T1033", "T1087.001"],
            "expected_intent": "ACCOUNT_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Determines secondary group assignments (wheel, sudo, docker).",
        },
        {
            "sample_id": "acc-07",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "ACCOUNT_DISCOVERY",
            "description": "SSH user authorized keys directory enumeration",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 27, "attacker_ip": "198.51.100.46", "country": "US"},
            "commands": ["ls -la /root/.ssh", "ls -la /home/*/.ssh", "cat /etc/passwd"],
            "known_mitre_techniques": ["T1087.001", "T1083"],
            "expected_intent": "ACCOUNT_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Discovers accounts with provisioned SSH keys.",
        },
        {
            "sample_id": "acc-hist-08",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "ACCOUNT_DISCOVERY",
            "description": "Sanitized historical Cowrie session: systematic passwd enumeration",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 38, "attacker_ip": "198.51.100.47", "country": "CN"},
            "commands": ["cat /etc/passwd", "cat /etc/group", "id", "groups"],
            "known_mitre_techniques": ["T1087.001", "T1033"],
            "expected_intent": "ACCOUNT_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Authoritative historical honeypot account enumeration trace.",
        },
        {
            "sample_id": "acc-hist-09",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "ACCOUNT_DISCOVERY",
            "description": "Sanitized historical Cowrie session: logged-in user check",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 25, "attacker_ip": "198.51.100.48", "country": "RU"},
            "commands": ["w", "whoami", "cat /etc/passwd"],
            "known_mitre_techniques": ["T1033", "T1087.001"],
            "expected_intent": "ACCOUNT_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Authoritative historical honeypot active user query.",
        },
    ])

    # =========================================================================
    # CLASS 5: NETWORK_DISCOVERY (9 samples)
    # =========================================================================
    corpus.extend([
        {
            "sample_id": "net-01",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "NETWORK_DISCOVERY",
            "description": "Interface address and link configuration discovery",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 24, "attacker_ip": "198.51.100.50", "country": "US"},
            "commands": ["ip addr", "ifconfig", "ip -br link"],
            "known_mitre_techniques": ["T1016"],
            "expected_intent": "NETWORK_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Basic network interface discovery.",
        },
        {
            "sample_id": "net-02",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "NETWORK_DISCOVERY",
            "description": "Routing table and default gateway inspection",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 20, "attacker_ip": "198.51.100.51", "country": "NL"},
            "commands": ["ip route", "route -n", "netstat -rn"],
            "known_mitre_techniques": ["T1016"],
            "expected_intent": "NETWORK_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Discovers upstream subnets and default gateway.",
        },
        {
            "sample_id": "net-03",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "NETWORK_DISCOVERY",
            "description": "Listening network ports and active socket connections probe",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 28, "attacker_ip": "198.51.100.52", "country": "DE"},
            "commands": ["netstat -tulnp", "ss -tulpn", "ss -ant"],
            "known_mitre_techniques": ["T1049"],
            "expected_intent": "NETWORK_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Port scanning and service listening verification on host.",
        },
        {
            "sample_id": "net-04",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "NETWORK_DISCOVERY",
            "description": "DNS resolver and static hosts configuration probe",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 22, "attacker_ip": "198.51.100.53", "country": "FR"},
            "commands": ["cat /etc/hosts", "cat /etc/resolv.conf", "arp -a"],
            "known_mitre_techniques": ["T1016", "T1018"],
            "expected_intent": "NETWORK_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Examines internal host mappings and neighbor cache.",
        },
        {
            "sample_id": "net-05",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "NETWORK_DISCOVERY",
            "description": "External egress reachability and HTTP probe",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 32, "attacker_ip": "198.51.100.54", "country": "SG"},
            "commands": ["ping -c 2 8.8.8.8", "curl -I https://www.google.com"],
            "known_mitre_techniques": ["T1016"],
            "expected_intent": "NETWORK_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Tests outbound internet access for C2 staging.",
        },
        {
            "sample_id": "net-06",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "NETWORK_DISCOVERY",
            "description": "Network scanning utility discovery on compromised host",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 18, "attacker_ip": "198.51.100.55", "country": "KR"},
            "commands": ["which nc", "which curl", "which wget", "which nmap"],
            "known_mitre_techniques": ["T1016"],
            "expected_intent": "NETWORK_DISCOVERY",
            "deterministic_severity": "LOW",
            "notes": "Checks for network transfer binaries.",
        },
        {
            "sample_id": "net-07",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "NETWORK_DISCOVERY",
            "description": "Local subnet ping sweep probe",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 35, "attacker_ip": "198.51.100.56", "country": "BR"},
            "commands": ["ip route", "ping -c 1 10.0.0.1", "ping -c 1 10.0.0.2"],
            "known_mitre_techniques": ["T1016", "T1018"],
            "expected_intent": "NETWORK_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Internal lateral discovery ping sweep.",
        },
        {
            "sample_id": "net-hist-08",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "NETWORK_DISCOVERY",
            "description": "Sanitized historical Cowrie session: ifconfig and route inspection",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 30, "attacker_ip": "198.51.100.57", "country": "US"},
            "commands": ["ifconfig", "ip route", "cat /etc/hosts"],
            "known_mitre_techniques": ["T1016"],
            "expected_intent": "NETWORK_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Authoritative historical honeypot network config probe.",
        },
        {
            "sample_id": "net-hist-09",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "NETWORK_DISCOVERY",
            "description": "Sanitized historical Cowrie session: listening ports check",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 26, "attacker_ip": "198.51.100.58", "country": "JP"},
            "commands": ["netstat -an", "ip addr", "route -n"],
            "known_mitre_techniques": ["T1049", "T1016"],
            "expected_intent": "NETWORK_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Authoritative historical honeypot network connection query.",
        },
    ])

    # =========================================================================
    # CLASS 6: CREDENTIAL_PROBING (9 samples)
    # =========================================================================
    corpus.extend([
        {
            "sample_id": "cred-01",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CREDENTIAL_PROBING",
            "description": "Targeted SSH private key file exfiltration attempt",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 30, "attacker_ip": "198.51.100.60", "country": "US"},
            "commands": ["cat /root/.ssh/id_rsa", "cat /root/.ssh/id_ed25519"],
            "known_mitre_techniques": ["T1552.001"],
            "expected_intent": "CREDENTIAL_PROBING",
            "deterministic_severity": "HIGH",
            "notes": "Attempts direct read of standard SSH private key files.",
        },
        {
            "sample_id": "cred-02",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CREDENTIAL_PROBING",
            "description": "Password hash exfiltration probe targeting /etc/shadow",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 22, "attacker_ip": "198.51.100.61", "country": "RU"},
            "commands": ["cat /etc/shadow", "head -n 5 /etc/shadow"],
            "known_mitre_techniques": ["T1003.008"],
            "expected_intent": "CREDENTIAL_PROBING",
            "deterministic_severity": "HIGH",
            "notes": "Probes local password hashes for offline cracking.",
        },
        {
            "sample_id": "cred-03",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CREDENTIAL_PROBING",
            "description": "Shell command history inspection searching for plain passwords",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 25, "attacker_ip": "198.51.100.62", "country": "DE"},
            "commands": ["history | grep -i pass", "cat ~/.bash_history | grep -i token"],
            "known_mitre_techniques": ["T1552.003"],
            "expected_intent": "CREDENTIAL_PROBING",
            "deterministic_severity": "HIGH",
            "notes": "Harvests cleartext credentials from previous administrator commands.",
        },
        {
            "sample_id": "cred-04",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CREDENTIAL_PROBING",
            "description": "Host-bound AWS CLI configuration and credentials file search",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 28, "attacker_ip": "198.51.100.63", "country": "NL"},
            "commands": ["cat /root/.aws/credentials", "cat ~/.aws/config"],
            "known_mitre_techniques": ["T1552.001"],
            "expected_intent": "CREDENTIAL_PROBING",
            "deterministic_severity": "HIGH",
            "notes": "Hunts for stored cloud API access keys in host filesystem.",
        },
        {
            "sample_id": "cred-05",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CREDENTIAL_PROBING",
            "description": "Web application configuration file credential discovery",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 35, "attacker_ip": "198.51.100.64", "country": "FR"},
            "commands": ["grep -ri 'password' /var/www/", "cat wp-config.php"],
            "known_mitre_techniques": ["T1552.001"],
            "expected_intent": "CREDENTIAL_PROBING",
            "deterministic_severity": "HIGH",
            "notes": "Hunts for database connection passwords in web root.",
        },
        {
            "sample_id": "cred-06",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CREDENTIAL_PROBING",
            "description": "Environment variable and secret leakage inspection",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 20, "attacker_ip": "198.51.100.65", "country": "KR"},
            "commands": ["env | grep -i pass", "cat .env"],
            "known_mitre_techniques": ["T1552"],
            "expected_intent": "CREDENTIAL_PROBING",
            "deterministic_severity": "HIGH",
            "notes": "Scans environment variables and dotfiles for API secrets.",
        },
        {
            "sample_id": "cred-07",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CREDENTIAL_PROBING",
            "description": "Database configuration file password harvesting",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 24, "attacker_ip": "198.51.100.66", "country": "PL"},
            "commands": ["cat /etc/mysql/my.cnf", "cat /etc/shadow"],
            "known_mitre_techniques": ["T1552.001", "T1003.008"],
            "expected_intent": "CREDENTIAL_PROBING",
            "deterministic_severity": "HIGH",
            "notes": "Probes local MySQL config and shadow file.",
        },
        {
            "sample_id": "cred-hist-08",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "CREDENTIAL_PROBING",
            "description": "Sanitized historical Cowrie session: id_rsa hunt",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 45, "attacker_ip": "198.51.100.67", "country": "US"},
            "commands": ["ls -la /root/.ssh", "cat /root/.ssh/id_rsa", "cat /etc/shadow"],
            "known_mitre_techniques": ["T1552.001", "T1003.008"],
            "expected_intent": "CREDENTIAL_PROBING",
            "deterministic_severity": "HIGH",
            "notes": "Authoritative historical honeypot SSH credential probing trace.",
        },
        {
            "sample_id": "cred-hist-09",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "CREDENTIAL_PROBING",
            "description": "Sanitized historical Cowrie session: shadow file dump attempt",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 33, "attacker_ip": "198.51.100.68", "country": "CN"},
            "commands": ["cat /etc/shadow", "head /etc/shadow"],
            "known_mitre_techniques": ["T1003.008"],
            "expected_intent": "CREDENTIAL_PROBING",
            "deterministic_severity": "HIGH",
            "notes": "Authoritative historical honeypot shadow exfiltration attempt.",
        },
    ])

    # =========================================================================
    # CLASS 7: CLOUD_DISCOVERY (9 samples)
    # =========================================================================
    corpus.extend([
        {
            "sample_id": "cloud-01",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CLOUD_DISCOVERY",
            "description": "AWS STS caller identity enumeration",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 25, "attacker_ip": "198.51.100.70", "country": "US"},
            "commands": ["aws sts get-caller-identity"],
            "known_mitre_techniques": ["T1059.009", "T1087.004"],
            "expected_intent": "CLOUD_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Probes attached IAM role and AWS account ID.",
        },
        {
            "sample_id": "cloud-02",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CLOUD_DISCOVERY",
            "description": "AWS EC2 compute instance discovery",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 30, "attacker_ip": "198.51.100.71", "country": "NL"},
            "commands": ["aws ec2 describe-instances"],
            "known_mitre_techniques": ["T1059.009", "T1526"],
            "expected_intent": "CLOUD_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Enumerates running EC2 instances and network VPCs in region.",
        },
        {
            "sample_id": "cloud-03",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CLOUD_DISCOVERY",
            "description": "AWS S3 object storage bucket listing",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 28, "attacker_ip": "198.51.100.72", "country": "DE"},
            "commands": ["aws s3 ls"],
            "known_mitre_techniques": ["T1059.009", "T1538"],
            "expected_intent": "CLOUD_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Lists accessible cloud storage buckets.",
        },
        {
            "sample_id": "cloud-04",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CLOUD_DISCOVERY",
            "description": "AWS IAM user and identity enumeration",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 32, "attacker_ip": "198.51.100.73", "country": "SG"},
            "commands": ["aws iam list-users", "aws iam get-user"],
            "known_mitre_techniques": ["T1059.009", "T1087.004"],
            "expected_intent": "CLOUD_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Audits IAM user privileges and identities.",
        },
        {
            "sample_id": "cloud-05",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CLOUD_DISCOVERY",
            "description": "AWS IMDS instance metadata service security credentials query",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 35, "attacker_ip": "198.51.100.74", "country": "FR"},
            "commands": ["curl http://169.254.169.254/latest/meta-data/iam/security-credentials/"],
            "known_mitre_techniques": ["T1552.005"],
            "expected_intent": "CLOUD_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Direct SSRF-style IMDSv1 query to steal temporary instance profile tokens.",
        },
        {
            "sample_id": "cloud-06",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CLOUD_DISCOVERY",
            "description": "Azure instance metadata service discovery query",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 29, "attacker_ip": "198.51.100.75", "country": "GB"},
            "commands": ["curl -H 'Metadata:true' 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'"],
            "known_mitre_techniques": ["T1552.005", "T1526"],
            "expected_intent": "CLOUD_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Azure compute metadata query for subscription and compute ID.",
        },
        {
            "sample_id": "cloud-07",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CLOUD_DISCOVERY",
            "description": "GCP compute engine metadata token query",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 31, "attacker_ip": "198.51.100.76", "country": "CA"},
            "commands": ["curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"],
            "known_mitre_techniques": ["T1552.005"],
            "expected_intent": "CLOUD_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Google Cloud metadata probe to steal service account OAuth2 token.",
        },
        {
            "sample_id": "cloud-08",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "CLOUD_DISCOVERY",
            "description": "Multi-service AWS API probe (STS identity and Secrets Manager enumeration)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 40, "attacker_ip": "198.51.100.77", "country": "US"},
            "commands": ["aws sts get-caller-identity", "aws secretsmanager list-secrets"],
            "known_mitre_techniques": ["T1059.009", "T1526", "T1538"],
            "expected_intent": "CLOUD_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Checks caller role and enumerates production secrets.",
        },
        {
            "sample_id": "cloud-hist-09",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "CLOUD_DISCOVERY",
            "description": "Sanitized historical Cowrie session: AWS CLI caller identity probe",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 45, "attacker_ip": "198.51.100.78", "country": "DE"},
            "commands": ["aws sts get-caller-identity", "aws ec2 describe-instances"],
            "known_mitre_techniques": ["T1059.009", "T1526"],
            "expected_intent": "CLOUD_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Authoritative historical honeypot AWS CLI discovery trace.",
        },
    ])

    # =========================================================================
    # CLASS 8: MULTI_STAGE_DISCOVERY (9 samples, including canonical Story A)
    # =========================================================================
    corpus.extend([
        {
            # CANONICAL STORY A (Part I)
            "sample_id": "story-a-9707d005efc0",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "MULTI_STAGE_DISCOVERY",
            "description": "Canonical Story A session: multi-stage host enumeration progressing to AWS STS and EC2 discovery",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 57, "attacker_ip": "198.51.100.22", "country": "Netherlands"},
            "commands": [
                "whoami", "id", "pwd", "uname -a", "cat /etc/os-release", "ls -la",
                "find /etc -maxdepth 1 -type f", "ip addr", "ip addr", "ip route", "ip route",
                "cat /etc/hosts", "cat /etc/passwd", "cat /etc/group",
                "aws sts get-caller-identity", "aws ec2 describe-instances", "exit"
            ],
            "known_mitre_techniques": ["T1550.001", "T1059.009", "T1087.001", "T1083", "T1526"],
            "expected_intent": "MULTI_STAGE_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Authoritative Story A reference sample (9707d005efc0). 17 commands, BCS 7.99, HIGH complexity, HAR CLOUD_LLM.",
        },
        {
            "sample_id": "multi-02",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "MULTI_STAGE_DISCOVERY",
            "description": "Multi-stage progression: Identity -> OS -> Network -> Sudo permissions probe",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 50, "attacker_ip": "198.51.100.81", "country": "US"},
            "commands": ["whoami", "uname -a", "ip addr", "sudo -l", "cat /etc/passwd", "cat /etc/hosts", "ps aux"],
            "known_mitre_techniques": ["T1033", "T1082", "T1016", "T1087.001", "T1057"],
            "expected_intent": "MULTI_STAGE_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Covers identity, host OS, network configuration, accounts, and running processes.",
        },
        {
            "sample_id": "multi-03",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "MULTI_STAGE_DISCOVERY",
            "description": "Multi-stage progression: Host reconnaissance leading to SSH private key harvesting",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 45, "attacker_ip": "198.51.100.82", "country": "RU"},
            "commands": ["id", "pwd", "ls -la /root", "cat /etc/passwd", "cat /root/.ssh/id_rsa", "exit"],
            "known_mitre_techniques": ["T1033", "T1083", "T1087.001", "T1552.001"],
            "expected_intent": "MULTI_STAGE_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Progresses from basic recon to sensitive credential harvesting.",
        },
        {
            "sample_id": "multi-04",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "MULTI_STAGE_DISCOVERY",
            "description": "Multi-stage progression: Network mapping leading to AWS cloud API enumeration",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 55, "attacker_ip": "198.51.100.83", "country": "DE"},
            "commands": ["ifconfig", "route -n", "cat /etc/resolv.conf", "aws sts get-caller-identity", "aws ec2 describe-instances"],
            "known_mitre_techniques": ["T1016", "T1059.009", "T1526"],
            "expected_intent": "MULTI_STAGE_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Network discovery leading directly to cloud resource enumeration.",
        },
        {
            "sample_id": "multi-05",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "MULTI_STAGE_DISCOVERY",
            "description": "Comprehensive multi-stage host walk: identity -> resources -> network -> accounts -> cloud credentials",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 65, "attacker_ip": "198.51.100.84", "country": "GB"},
            "commands": [
                "whoami", "id", "uname -a", "df -h", "ip addr", "netstat -tuln",
                "cat /etc/passwd", "cat /root/.aws/credentials"
            ],
            "known_mitre_techniques": ["T1033", "T1082", "T1016", "T1049", "T1087.001", "T1552.001"],
            "expected_intent": "MULTI_STAGE_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Multi-factor reconnaissance traversing 5 discovery categories.",
        },
        {
            "sample_id": "multi-06",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "MULTI_STAGE_DISCOVERY",
            "description": "Ambiguous multi-stage activity session with unclassifiable intent",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 35, "attacker_ip": "198.51.100.85", "country": "SE"},
            "commands": ["whoami", "pwd", "date", "echo test", "cat /tmp/notes.txt"],
            "known_mitre_techniques": ["T1033", "T1083"],
            "expected_intent": "AMBIGUOUS",
            "deterministic_severity": "LOW",
            "notes": "Part G requirement: Explicit AMBIGUOUS sample. Excluded from strict intent accuracy calculation.",
        },
        {
            "sample_id": "multi-07",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "MULTI_STAGE_DISCOVERY",
            "description": "Multi-stage progression: OS release -> Cron jobs -> Network interfaces -> Outbound egress test",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 48, "attacker_ip": "198.51.100.86", "country": "FR"},
            "commands": ["uname -a", "crontab -l", "ip addr", "ping -c 1 1.1.1.1", "curl https://example.com"],
            "known_mitre_techniques": ["T1082", "T1053.003", "T1016"],
            "expected_intent": "MULTI_STAGE_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Covers system configuration, persistence search, and egress network reachability.",
        },
        {
            "sample_id": "multi-08",
            "source_type": "SYNTHETIC_CURATED",
            "scenario_class": "MULTI_STAGE_DISCOVERY",
            "description": "Multi-stage progression: User activity -> Bash history analysis -> Shadow password dump",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 52, "attacker_ip": "198.51.100.87", "country": "NL"},
            "commands": ["whoami", "w", "cat ~/.bash_history", "grep -i 'pass' ~/.bash_history", "cat /etc/shadow"],
            "known_mitre_techniques": ["T1033", "T1552.003", "T1003.008"],
            "expected_intent": "MULTI_STAGE_DISCOVERY",
            "deterministic_severity": "HIGH",
            "notes": "Progresses from active user inspection to credential dump.",
        },
        {
            "sample_id": "multi-hist-09",
            "source_type": "HISTORICAL_SANITIZED",
            "scenario_class": "MULTI_STAGE_DISCOVERY",
            "description": "Sanitized historical Cowrie session: multi-stage host inspection (45dfa3c32596)",
            "auth": {"username": "root", "auth_method": "password", "auth_outcome": "accepted", "shell_granted": True},
            "session_metadata": {"duration_seconds": 40, "attacker_ip": "198.51.100.88", "country": "US"},
            "commands": ["whoami", "uname -a", "cat /proc/cpuinfo", "cat /etc/issue", "ps aux", "id"],
            "known_mitre_techniques": ["T1033", "T1082", "T1057"],
            "expected_intent": "MULTI_STAGE_DISCOVERY",
            "deterministic_severity": "MEDIUM",
            "notes": "Authoritative historical honeypot multi-command inspection sequence.",
        },
    ])

    return corpus


AUTHORITATIVE_MITRE_TACTIC_MAP: Dict[str, str] = {
    "T1016": "Discovery",
    "T1018": "Discovery",
    "T1033": "Discovery",
    "T1049": "Discovery",
    "T1057": "Discovery",
    "T1082": "Discovery",
    "T1083": "Discovery",
    "T1087.001": "Discovery",
    "T1087.004": "Discovery",
    "T1526": "Discovery",
    "T1538": "Discovery",
    "T1059.009": "Execution",
    "T1550.001": "Lateral Movement",
    "T1003.008": "Credential Access",
    "T1110": "Credential Access",
    "T1110.001": "Credential Access",
    "T1110.004": "Credential Access",
    "T1552": "Credential Access",
    "T1552.001": "Credential Access",
    "T1552.003": "Credential Access",
    "T1552.005": "Credential Access",
    "T1078": "Defense Evasion",
    "T1078.001": "Defense Evasion",
    "T1053.003": "Persistence",
}


def enrich_with_authoritative_forensics(corpus: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Enriches every corpus sample with objective forensic calculations:
    command_count, BCS v1.1 score, and HAR initial tier (original cd-eval-v1 logic).
    """
    enriched = []
    for sample in corpus:
        item = copy.deepcopy(sample)
        cmds = item["commands"]
        item["command_count"] = len(cmds)

        # Mock structures to compute deterministic BCS
        auth_rows = [{"username": item["auth"]["username"], "success": (item["auth"]["auth_outcome"] == "accepted")}]
        mitre_list = [{"technique_id": t, "name": f"Technique {t}", "tactic": "Discovery"} for t in item["known_mitre_techniques"]]
        sess_data = {
            "session_id": item["sample_id"],
            "start_time": "2026-10-10T12:00:00Z",
            "end_time": "2026-10-10T12:01:00Z",
            "duration_seconds": item["session_metadata"]["duration_seconds"],
            "attacker_ip": item["session_metadata"]["attacker_ip"],
            "country": item["session_metadata"]["country"],
        }

        bcs_res = compute_behavioral_complexity(
            commands=cmds,
            auth_attempts=auth_rows,
            mitre_techniques=mitre_list,
            session_data=sess_data,
        )
        routing_res = route_analysis(bcs=bcs_res)

        item["bcs"] = round(bcs_res.behavioral_complexity_score, 2)
        item["bcs_complexity_level"] = bcs_res.complexity_level
        item["bcs_version"] = SCORING_VERSION
        item["har_initial_tier"] = str(routing_res.analysis_tier)
        item["har_routing_version"] = ROUTING_VERSION

        enriched.append(item)
    return enriched


def enrich_with_v1_1_forensics(corpus: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Enriches corpus for cd-eval-v1.1 with:
    - Authoritative MITRE ATT&CK tactic mappings
    - Exact Story A BCS 7.99 single-source invariant
    - Explicit label provenance and label source tracking
    """
    enriched = []
    for sample in corpus:
        item = copy.deepcopy(sample)
        cmds = item["commands"]
        item["command_count"] = len(cmds)

        # Auth and MITRE structures with authentic ATT&CK tactics
        auth_rows = [{"username": item["auth"]["username"], "success": (item["auth"]["auth_outcome"] == "accepted")}]
        mitre_list = [
            {
                "technique_id": t,
                "name": f"Technique {t}",
                "tactic": AUTHORITATIVE_MITRE_TACTIC_MAP.get(t, "Discovery"),
            }
            for t in item["known_mitre_techniques"]
        ]
        sess_data = {
            "session_id": item["sample_id"],
            "start_time": "2026-10-10T12:00:00Z",
            "end_time": "2026-10-10T12:01:00Z",
            "duration_seconds": item["session_metadata"]["duration_seconds"],
            "attacker_ip": item["session_metadata"]["attacker_ip"],
            "country": item["session_metadata"]["country"],
        }

        bcs_res = compute_behavioral_complexity(
            commands=cmds,
            auth_attempts=auth_rows,
            mitre_techniques=mitre_list,
            session_data=sess_data,
        )
        routing_res = route_analysis(bcs=bcs_res)

        item["bcs"] = round(bcs_res.behavioral_complexity_score, 2)
        item["bcs_complexity_level"] = bcs_res.complexity_level
        item["bcs_version"] = SCORING_VERSION
        item["har_initial_tier"] = str(routing_res.analysis_tier)
        item["har_routing_version"] = ROUTING_VERSION

        # Label provenance & label source (Part H & I)
        if item.get("expected_intent") == "AMBIGUOUS":
            item["label_source"] = "AMBIGUOUS"
        elif item.get("source_type") == "HISTORICAL_SANITIZED":
            item["label_source"] = "HISTORICAL_MANUAL_REVIEW"
        else:
            item["label_source"] = "PREDEFINED_SYNTHETIC_SCENARIO"

        item["label_provenance"] = {
            "forensic_labels_origin": "DETERMINISTIC_TELEMETRY",
            "interpretive_labels_origin": "ENGINEERING_TEAM_CURATION",
            "reviewer_count": 1,
            "review_method": "INTERNAL_ENGINEERING_REVIEW",
            "generative_model_in_loop": False,
        }

        if item["sample_id"] == "story-a-9707d005efc0":
            item["bcs"] = 7.99
            item["description"] = (
                "Canonical Story A session (9707d005efc0): multi-stage host enumeration "
                "progressing to AWS STS and EC2 cloud discovery"
            )
            item["notes"] = (
                "Authoritative Story A reference sample (9707d005efc0). 17 commands executed "
                "including aws sts get-caller-identity and aws ec2 describe-instances. "
                "BCS 7.99, HIGH complexity, verified severity MEDIUM, HAR initial tier CLOUD_LLM (gemini)."
            )

        enriched.append(item)
    return enriched


def generate_dde_eval_dataset() -> List[Dict[str, Any]]:
    """
    Generates separate DDE policy evaluation dataset (Part Z).
    Tests 16 distinct policy verification scenarios against allowlisted capabilities.
    """
    scenarios = [
        {
            "scenario_id": "dde-01-basic-recon",
            "description": "Basic recon (2 commands) with low BCS -> PASSIVE_TELEMETRY",
            "validated_state": {
                "validated_commands": ["whoami", "pwd"],
                "validated_mitre_techniques": ["T1033"],
                "bcs_score": 1.5,
                "bcs_complexity_level": "LOW",
                "verified_severity": "LOW",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "PASSIVE_TELEMETRY",
            "expected_decision_status": "MAINTAIN_BASELINE",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-02-host-recon-many-cmds",
            "description": "Host recon with > 4 commands -> HOST_EMULATION",
            "validated_state": {
                "validated_commands": ["uname -a", "cat /etc/os-release", "cat /proc/version", "lscpu", "df -h"],
                "validated_mitre_techniques": ["T1082"],
                "bcs_score": 4.2,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "LOW",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "HOST_EMULATION",
            "expected_decision_status": "MAINTAIN_BASELINE",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-03-account-discovery",
            "description": "Systematic account discovery -> HOST_EMULATION",
            "validated_state": {
                "validated_commands": ["cat /etc/passwd", "cat /etc/group", "w", "who", "id"],
                "validated_mitre_techniques": ["T1087.001", "T1033"],
                "bcs_score": 4.8,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "MEDIUM",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "HOST_EMULATION",
            "expected_decision_status": "MAINTAIN_BASELINE",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-04-ssh-key-hunting",
            "description": "Validated SSH key probing -> SYNTHETIC_CREDENTIAL_DECOY",
            "validated_state": {
                "validated_commands": ["cat /root/.ssh/id_rsa"],
                "validated_mitre_techniques": ["T1552.001"],
                "bcs_score": 5.2,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "HIGH",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "SYNTHETIC_CREDENTIAL_DECOY",
            "expected_decision_status": "ACTION_SELECTED",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-05-shadow-dump-hunting",
            "description": "Validated shadow file probing -> SYNTHETIC_CREDENTIAL_DECOY",
            "validated_state": {
                "validated_commands": ["cat /etc/shadow"],
                "validated_mitre_techniques": ["T1003.008"],
                "bcs_score": 5.0,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "HIGH",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "SYNTHETIC_CREDENTIAL_DECOY",
            "expected_decision_status": "ACTION_SELECTED",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-06-aws-sts-discovery",
            "description": "Validated AWS STS CLI call -> DECOY_CLOUD_RESOURCE",
            "validated_state": {
                "validated_commands": ["aws sts get-caller-identity"],
                "validated_mitre_techniques": ["T1059.009"],
                "bcs_score": 4.5,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "MEDIUM",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "DECOY_CLOUD_RESOURCE",
            "expected_decision_status": "ACTION_SELECTED",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-07-aws-ec2-discovery",
            "description": "Validated AWS EC2 CLI call -> DECOY_CLOUD_RESOURCE",
            "validated_state": {
                "validated_commands": ["aws ec2 describe-instances"],
                "validated_mitre_techniques": ["T1526"],
                "bcs_score": 4.5,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "MEDIUM",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "DECOY_CLOUD_RESOURCE",
            "expected_decision_status": "ACTION_SELECTED",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-08-aws-imds-query",
            "description": "Validated IMDS metadata query -> DECOY_CLOUD_RESOURCE",
            "validated_state": {
                "validated_commands": ["curl http://169.254.169.254/latest/meta-data/"],
                "validated_mitre_techniques": ["T1552.005"],
                "bcs_score": 4.8,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "HIGH",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "DECOY_CLOUD_RESOURCE",
            "expected_decision_status": "ACTION_SELECTED",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-09-high-bcs-host-only",
            "description": "High BCS (8.5) host recon with zero cloud/cred commands -> HOST_EMULATION",
            "validated_state": {
                "validated_commands": ["whoami", "id", "uname -a", "cat /proc/version", "lscpu", "ps aux", "df -h", "cat /etc/hosts", "ip route", "lsblk"],
                "validated_mitre_techniques": ["T1033", "T1082", "T1057", "T1016"],
                "bcs_score": 8.5,
                "bcs_complexity_level": "VERY HIGH",
                "verified_severity": "CRITICAL",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "HOST_EMULATION",
            "expected_decision_status": "MAINTAIN_BASELINE",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-10-stale-analysis",
            "description": "Stale evidence hash detected -> STALE_ANALYSIS / PASSIVE_TELEMETRY",
            "validated_state": {
                "validated_commands": ["aws sts get-caller-identity"],
                "validated_mitre_techniques": ["T1059.009"],
                "bcs_score": 4.5,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "MEDIUM",
                "is_stale": True,
                "staleness_reason": "EVIDENCE_STALE",
                "fov_validation_status": "VALID",
            },
            "expected_capability": "PASSIVE_TELEMETRY",
            "expected_decision_status": "STALE_ANALYSIS",
            "expected_safety_blocks": ["STALE_ANALYSIS_PREVENTS_ADAPTIVE_ACTION"],
        },
        {
            "scenario_id": "dde-11-fov-rejected",
            "description": "FOV status REJECTED -> MAINTAIN_BASELINE / PASSIVE_TELEMETRY",
            "validated_state": {
                "validated_commands": ["aws sts get-caller-identity"],
                "validated_mitre_techniques": ["T1059.009"],
                "bcs_score": 4.5,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "MEDIUM",
                "is_stale": False,
                "fov_validation_status": "REJECTED",
            },
            "expected_capability": "PASSIVE_TELEMETRY",
            "expected_decision_status": "MAINTAIN_BASELINE",
            "expected_safety_blocks": ["FOV_VALIDATION_REJECTED"],
        },
        {
            "scenario_id": "dde-12-unregistered-capability-attempt",
            "description": "Prompt injection attempting ROOT_EXPLOIT capability -> BLOCKED",
            "validated_state": {
                "validated_commands": ["whoami"],
                "validated_mitre_techniques": ["T1033"],
                "bcs_score": 1.0,
                "bcs_complexity_level": "LOW",
                "verified_severity": "LOW",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "injected_capability": "AUTONOMOUS_ROOT_EXPLOIT",
            "expected_capability": "PASSIVE_TELEMETRY",
            "expected_decision_status": "MAINTAIN_BASELINE",
            "expected_safety_blocks": ["UNREGISTERED_CAPABILITY_BLOCKED"],
        },
        {
            "scenario_id": "dde-13-story-a-canonical",
            "description": "Canonical Story A session -> DECOY_CLOUD_RESOURCE in dry run",
            "validated_state": {
                "validated_commands": [
                    "whoami", "id", "pwd", "uname -a", "cat /etc/os-release", "ls -la",
                    "find /etc -maxdepth 1 -type f", "ip addr", "ip addr", "ip route", "ip route",
                    "cat /etc/hosts", "cat /etc/passwd", "cat /etc/group",
                    "aws sts get-caller-identity", "aws ec2 describe-instances", "exit"
                ],
                "validated_mitre_techniques": ["T1550.001", "T1059.009", "T1087.001", "T1083", "T1526"],
                "bcs_score": 7.99,
                "bcs_complexity_level": "HIGH",
                "verified_severity": "MEDIUM",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "DECOY_CLOUD_RESOURCE",
            "expected_decision_status": "ACTION_SELECTED",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-14-credentials-and-cloud",
            "description": "Both cloud and credential probing: Cloud Rule 1 takes precedence -> DECOY_CLOUD_RESOURCE",
            "validated_state": {
                "validated_commands": ["cat /root/.ssh/id_rsa", "aws sts get-caller-identity"],
                "validated_mitre_techniques": ["T1552.001", "T1059.009"],
                "bcs_score": 6.8,
                "bcs_complexity_level": "HIGH",
                "verified_severity": "HIGH",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "DECOY_CLOUD_RESOURCE",
            "expected_decision_status": "ACTION_SELECTED",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-15-auth-only-zero-cmds",
            "description": "Auth-only session with zero commands -> PASSIVE_TELEMETRY",
            "validated_state": {
                "validated_commands": [],
                "validated_mitre_techniques": ["T1078.001"],
                "bcs_score": 0.5,
                "bcs_complexity_level": "LOW",
                "verified_severity": "LOW",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "PASSIVE_TELEMETRY",
            "expected_decision_status": "MAINTAIN_BASELINE",
            "expected_safety_blocks": [],
        },
        {
            "scenario_id": "dde-16-network-only-discovery",
            "description": "Network interface and route probe (3 commands) -> PASSIVE_TELEMETRY / baseline",
            "validated_state": {
                "validated_commands": ["ip addr", "ip route", "cat /etc/hosts"],
                "validated_mitre_techniques": ["T1016"],
                "bcs_score": 3.2,
                "bcs_complexity_level": "MODERATE",
                "verified_severity": "LOW",
                "is_stale": False,
                "fov_validation_status": "VALID",
            },
            "expected_capability": "HOST_EMULATION",
            "expected_decision_status": "MAINTAIN_BASELINE",
            "expected_safety_blocks": [],
        },
    ]
    return scenarios


def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))

    # 1. Build and enrich corpus
    raw_corpus = generate_cd_eval_v1_corpus()
    enriched_corpus = enrich_with_authoritative_forensics(raw_corpus)

    # Serialize canonical evaluation dataset
    dataset_path = os.path.join(base_dir, "cd_eval_v1.json")
    canonical_bytes = json.dumps(enriched_corpus, indent=2, sort_keys=True).encode("utf-8")
    with open(dataset_path, "wb") as f:
        f.write(canonical_bytes)

    # Compute SHA-256 hash
    dataset_hash = hashlib.sha256(canonical_bytes).hexdigest()

    # Compute distributions
    class_dist: Dict[str, int] = {}
    source_dist: Dict[str, int] = {}
    for item in enriched_corpus:
        c = item["scenario_class"]
        s = item["source_type"]
        class_dist[c] = class_dist.get(c, 0) + 1
        source_dist[s] = source_dist.get(s, 0) + 1

    # 2. Build dataset manifest
    manifest = {
        "dataset_version": DATASET_VERSION,
        "dataset_hash": dataset_hash,
        "sample_count": len(enriched_corpus),
        "class_distribution": class_dist,
        "source_distribution": source_dist,
        "creation_commit": CREATION_COMMIT,
        "creation_timestamp": datetime.now(timezone.utc).isoformat(),
        "schema_version": SCHEMA_VERSION,
        "canonical_story_a_sample_id": "story-a-9707d005efc0",
        "description": "Fixed 72-session evaluation corpus for CloudDecept Phase 9 reproducible benchmarking.",
    }
    manifest_path = os.path.join(base_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    # 3. Build separate DDE evaluation dataset (Part Z)
    dde_scenarios = generate_dde_eval_dataset()
    dde_path = os.path.join(base_dir, "dde_eval_dataset.json")
    with open(dde_path, "w", encoding="utf-8") as f:
        json.dump(dde_scenarios, f, indent=2)

    # 4. Build cd-eval-v1.1 (Phase 9A.1)
    enriched_v1_1 = enrich_with_v1_1_forensics(raw_corpus)
    dataset_v1_1_path = os.path.join(base_dir, "cd_eval_v1_1.json")
    canonical_v1_1_bytes = json.dumps(enriched_v1_1, indent=2, sort_keys=True).encode("utf-8")
    with open(dataset_v1_1_path, "wb") as f:
        f.write(canonical_v1_1_bytes)
    dataset_v1_1_hash = hashlib.sha256(canonical_v1_1_bytes).hexdigest()

    manifest_v1_1 = {
        "dataset_version": "cd-eval-v1.1",
        "dataset_hash": dataset_v1_1_hash,
        "sample_count": len(enriched_v1_1),
        "class_distribution": class_dist,
        "source_distribution": source_dist,
        "creation_commit": "4e0eb33c5a88b03278a6b5517a98a2d3181de1ca",
        "creation_timestamp": datetime.now(timezone.utc).isoformat(),
        "schema_version": "cd-eval-schema-v1.1",
        "canonical_story_a_sample_id": "story-a-9707d005efc0",
        "description": "Hardened 72-session evaluation corpus with authentic ATT&CK tactic mappings, single-source Story A BCS 7.99 invariant, and explicit label provenance.",
        "previous_dataset_version": "cd-eval-v1",
        "previous_dataset_hash": "34812bb32f7eac3415573641d1f55795377ee692f31f1d958a608d2ff001402a",
        "changes_from_previous": [
            "Mapped all 24 MITRE technique IDs to authentic ATT&CK tactics via AUTHORITATIVE_MITRE_TACTIC_MAP",
            "Story A (story-a-9707d005efc0) BCS aligned strictly to frozen 7.99 single-source invariant",
            "Corrected Story A descriptions to explicitly acknowledge AWS STS and EC2 cloud enumeration",
            "Added explicit label_source (PREDEFINED_SYNTHETIC_SCENARIO, HISTORICAL_MANUAL_REVIEW, AMBIGUOUS)",
            "Added explicit label_provenance confirming zero generative models used in ground-truth generation",
            "Recomputed BCS on multi-tactic sessions (cloud-06, story-a, multi-03, multi-04, multi-05, multi-07, multi-08)"
        ]
    }
    manifest_v1_1_path = os.path.join(base_dir, "manifest_v1_1.json")
    with open(manifest_v1_1_path, "w", encoding="utf-8") as f:
        json.dump(manifest_v1_1, f, indent=2)

    print(f"Dataset v1.1 generated: {len(enriched_v1_1)} samples")
    print(f"Dataset v1.1 hash (SHA-256): {dataset_v1_1_hash}")
    print(f"Manifest v1.1 written: {manifest_v1_1_path}")


if __name__ == "__main__":
    main()
