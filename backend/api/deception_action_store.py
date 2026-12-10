"""
Durable record of deception decisions and their outcomes (G9).

Before G9, DDE v1 decisions and apply outcomes existed only in the HTTP response
and in process memory, so nothing could later say what was decided or whether
anything was carried out. Each /deception/decide and /deception/apply call now
appends one row to ClickHouse `deception_actions`.

Rules:
- Append-only; rows are never updated or deleted by the application.
- `environment_changed` is copied from the apply outcome. It is 1 only when an
  adapter actually performed and verified a change. In this deployment no
  adapter does, so it is always 0 (see deception_controller.apply_deception_action).
- Writes are best-effort: a storage failure is logged and never changes the API
  response.
- Values of secret-looking parameters are masked before storage.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

logger = logging.getLogger("backend-api.deception-action-store")

DECEPTION_ACTIONS_TABLE = "deception_actions"

DECEPTION_ACTIONS_DDL = """
        CREATE TABLE IF NOT EXISTS deception_actions (
            event_id String,
            recorded_at DateTime64(6),
            session_id String,
            endpoint LowCardinality(String),
            policy_version String,
            decision_status LowCardinality(String),
            selected_capability LowCardinality(String),
            execution_mode LowCardinality(String),
            reason_codes String,
            action_fingerprint String,
            forensic_evidence_hash String,
            analysis_context_hash String,
            application_status LowCardinality(String),
            dry_run UInt8,
            environment_changed UInt8,
            action_parameters String,
            application_details String
        ) ENGINE = MergeTree() ORDER BY (session_id, recorded_at)
        PARTITION BY toYYYYMM(recorded_at)
        """

COLUMNS = [
    "event_id", "recorded_at", "session_id", "endpoint", "policy_version", "decision_status",
    "selected_capability", "execution_mode", "reason_codes", "action_fingerprint",
    "forensic_evidence_hash", "analysis_context_hash", "application_status", "dry_run",
    "environment_changed", "action_parameters", "application_details",
]

_SECRET_HINTS = ("secret", "password", "passwd", "token", "private_key", "apikey")
# Name parts that mark a value as key material (api_key, key, signing-key, ...).
_SECRET_PARTS = frozenset({"key", "pwd", "pass", "credentials", "creds"})
# Identifiers, not secrets: kept so a record stays useful. access_key_id is the synthetic
# decoy ID (NON_PRODUCTION_HONEY_TOKEN) the engine generates.
_NOT_SECRET = frozenset({"access_key_id", "key_id"})


def _is_secret_name(name: Any) -> bool:
    n = str(name).lower()
    if n in _NOT_SECRET:
        return False
    if any(h in n for h in _SECRET_HINTS):
        return True
    return any(p in _SECRET_PARTS for p in re.split(r"[^a-z0-9]+", n))


def _mask(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("[masked]" if _is_secret_name(k) else _mask(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask(v) for v in value]
    return value


def _dumps(obj: Any) -> str:
    try:
        return json.dumps(_mask(obj), sort_keys=True, default=str)[:20000]
    except Exception:
        return "{}"


def build_deception_action_row(
    endpoint: str,
    decision: Dict[str, Any],
    application: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    endpoint: "decide" or "apply".
    decision: DeceptionDecision.to_dict().
    application: the "application" part of DeceptionApplicationResult (apply only).
    """
    app = application or {}
    details = app.get("details") or {}
    return {
        "event_id": str(uuid.uuid4()),
        "recorded_at": datetime.now(timezone.utc),
        "session_id": str(decision.get("session_id") or ""),
        "endpoint": endpoint,
        "policy_version": str(decision.get("deception_policy_version") or ""),
        "decision_status": str(decision.get("decision_status") or ""),
        "selected_capability": str(decision.get("selected_capability") or ""),
        "execution_mode": str(decision.get("execution_mode") or ""),
        "reason_codes": _dumps(decision.get("reason_codes") or []),
        "action_fingerprint": str(decision.get("action_fingerprint") or ""),
        "forensic_evidence_hash": str(decision.get("forensic_evidence_hash") or ""),
        "analysis_context_hash": str(decision.get("analysis_context_hash") or ""),
        # A decision alone is never an application.
        "application_status": str(app.get("status") or ("NOT_APPLIED" if endpoint == "decide" else "")),
        "dry_run": 1 if details.get("dry_run") else 0,
        "environment_changed": 1 if app.get("environment_changed") is True else 0,
        "action_parameters": _dumps(decision.get("action_parameters") or {}),
        "application_details": _dumps(details),
    }


LIVE_ENDPOINT = "live:cowrie"
LIVE_KEY_ID_RE = re.compile(r"^AKIA[A-Z2-7]{16}$")
LIVE_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{12}$")
LIVE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,255}$")
LIVE_EVENT_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
LIVE_SESSION_RE = re.compile(r"^([0-9a-f]{8,64}|unattributed)$")


def validate_live_delivery(p: Dict[str, Any]) -> Optional[str]:
    """None if the honeytoken delivery payload is well formed, else the reason."""
    checks = (
        ("event_id", LIVE_EVENT_ID_RE),
        ("session_id", LIVE_SESSION_RE),
        ("path", LIVE_PATH_RE),
        ("access_key_id", LIVE_KEY_ID_RE),
        ("fingerprint", LIVE_FINGERPRINT_RE),
    )
    for field, rx in checks:
        if not isinstance(p.get(field), str) or not rx.match(p[field]):
            return f"invalid {field}"
    if p.get("synthetic_marker") != "NON_PRODUCTION_HONEY_TOKEN":
        return "invalid synthetic_marker"
    if not isinstance(p.get("policy_version"), str) or not re.match(r"^[a-z0-9.-]{1,40}$", p["policy_version"]):
        return "invalid policy_version"
    ts = p.get("delivered_at")
    if not isinstance(ts, (int, float)) or not (1.6e9 < float(ts) < 4.1e9):
        return "invalid delivered_at"
    return None


def build_live_delivery_row(p: Dict[str, Any]) -> Dict[str, Any]:
    """
    A credential honeytoken the SSH honeypot actually served (G10). Unlike decide/apply,
    this is a real change to what the attacker saw, so environment_changed is 1.
    The secret part of the key is never received; only its 12-hex fingerprint is.
    """
    params = {
        "path": p["path"],
        "access_key_id": p["access_key_id"],  # synthetic decoy ID, kept for reuse matching
        "fingerprint": p["fingerprint"],
        "synthetic_marker": p["synthetic_marker"],
    }
    return {
        "event_id": p["event_id"],
        "recorded_at": datetime.fromtimestamp(float(p["delivered_at"]), tz=timezone.utc),
        "session_id": p["session_id"],
        "endpoint": LIVE_ENDPOINT,
        "policy_version": p["policy_version"],
        "decision_status": "DELIVERED",
        "selected_capability": "SYNTHETIC_CREDENTIAL_DECOY",
        "execution_mode": "LIVE_INLINE",
        "reason_codes": _dumps(["CREDENTIAL_FILE_READ"]),
        "action_fingerprint": "",
        "forensic_evidence_hash": "",
        "analysis_context_hash": "",
        "application_status": "DELIVERED",
        "dry_run": 0,
        "environment_changed": 1,
        "action_parameters": _dumps(_mask(params)),
        "application_details": _dumps({"delivered_by": "cowrie", "served_once_per_session_and_path": True}),
    }


def insert_deception_action(client: Any, row: Dict[str, Any]) -> None:
    """Insert one row; raises on failure (the caller reports it so the sender retries)."""
    if client is None:
        raise RuntimeError("no ClickHouse client")
    client.insert(DECEPTION_ACTIONS_TABLE, [[row[c] for c in COLUMNS]], column_names=COLUMNS)


def persist_deception_action(client: Any, row: Dict[str, Any]) -> bool:
    """Insert one row; never raises. Returns True on success."""
    if client is None:
        logger.warning(f"deception_actions not recorded for {row.get('session_id')}: no ClickHouse client")
        return False
    try:
        client.insert(DECEPTION_ACTIONS_TABLE, [[row[c] for c in COLUMNS]], column_names=COLUMNS)
        return True
    except Exception as e:
        logger.error(f"Failed to record deception action for {row.get('session_id')} ({row.get('endpoint')}): {e}")
        return False


def shape_action(r: Dict[str, Any]) -> Dict[str, Any]:
    """Row -> API item. JSON columns are parsed; unparseable ones are returned as null."""
    def load(s):
        try:
            return json.loads(s) if s else None
        except Exception:
            return None

    return {
        "event_id": r.get("event_id"),
        "recorded_at": str(r.get("recorded_at") or ""),
        "session_id": r.get("session_id"),
        "endpoint": r.get("endpoint"),
        "policy_version": r.get("policy_version") or None,
        "decision_status": r.get("decision_status") or None,
        "selected_capability": r.get("selected_capability") or None,
        "execution_mode": r.get("execution_mode") or None,
        "reason_codes": load(r.get("reason_codes")) or [],
        "action_fingerprint": r.get("action_fingerprint") or None,
        "forensic_evidence_hash": r.get("forensic_evidence_hash") or None,
        "analysis_context_hash": r.get("analysis_context_hash") or None,
        "application_status": r.get("application_status") or None,
        "dry_run": bool(r.get("dry_run")),
        "environment_changed": bool(r.get("environment_changed")),
        "action_parameters": load(r.get("action_parameters")),
        "application_details": load(r.get("application_details")),
    }
