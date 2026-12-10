"""
CloudDecept live credential honeytokens (G10): pure logic, no Cowrie imports.

A session that reads /root/.aws/credentials in the SSH honeypot is served AWS-style keys
unique to that session. They are derived with HMAC-SHA256 from the session ID and a secret
that exists only on the honeypot host, so:
  * they are synthetic: never issued by AWS, valid nowhere, granting no access;
  * they are reproducible: the same session always gets the same keys;
  * they are traceable: a key ID seen later (in any session's commands) identifies the
    session it was served to.
Only the access key ID and a short SHA-256 fingerprint of the secret part are ever logged
or recorded; the secret part itself is shown only to the attacker who reads the file.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import uuid
from typing import Any, Dict, Mapping, Tuple

SYNTHETIC_MARKER = "NON_PRODUCTION_HONEY_TOKEN"
POLICY_VERSION = "live-honeytoken-v1"
CAPABILITY = "SYNTHETIC_CREDENTIAL_DECOY"
EVENT_ID = "cowrie.deception.honeytoken"

DECOY_DIR = "/root/.aws"
CREDENTIALS_PATH = "/root/.aws/credentials"
CONFIG_PATH = "/root/.aws/config"
CONFIG_BYTES = b"[default]\nregion = us-east-1\noutput = json\n"
# Stored in the fake filesystem node; replaced by the per-session file when read. If a
# session overwrites the file, its own content no longer equals this and is served as is.
PLACEHOLDER = b"\x00cd-honeytoken-placeholder\x00"

MIN_SECRET_LEN = 32
KEY_ID_RE = re.compile(r"^AKIA[A-Z2-7]{16}$")
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{12}$")
SESSION_RE = re.compile(r"^[0-9a-f]{8,64}$")
UNATTRIBUTED = "unattributed"


def _mac(secret: bytes, session_id: str, label: str) -> bytes:
    return hmac.new(secret, f"{label}:{session_id}".encode(), hashlib.sha256).digest()


def derive(secret: bytes, session_id: str) -> Tuple[str, str]:
    """(access_key_id, secret_access_key) for one session. Deterministic."""
    if len(secret) < MIN_SECRET_LEN:
        raise ValueError("honeytoken secret too short")
    key_id = "AKIA" + base64.b32encode(_mac(secret, session_id, "id")).decode()[:16]
    material = _mac(secret, session_id, "secret") + _mac(secret, session_id, "secret-2")
    secret_key = base64.b64encode(material).decode()[:40]
    return key_id, secret_key


def fingerprint(secret_key: str) -> str:
    """Short, non-reversible reference to the secret part, safe to record."""
    return hashlib.sha256(secret_key.encode()).hexdigest()[:12]


def render(key_id: str, secret_key: str) -> bytes:
    return (
        "[default]\n"
        f"aws_access_key_id = {key_id}\n"
        f"aws_secret_access_key = {secret_key}\n"
    ).encode()


# Every rendered file has the same length, so `ls -l` shows a stable, believable size.
CREDENTIALS_SIZE = len(render("AKIA" + "A" * 16, "x" * 40))


def enabled(env: Mapping[str, str]) -> bool:
    """On only when explicitly switched on AND a long enough secret is configured."""
    on = str(env.get("CD_HONEYTOKENS", "off")).strip().lower() in ("on", "1", "true", "yes")
    return on and len(str(env.get("CD_HONEYTOKEN_SECRET", ""))) >= MIN_SECRET_LEN


def session_label(session_id: Any) -> str:
    s = str(session_id or "")
    return s if SESSION_RE.match(s) else UNATTRIBUTED


def delivery_event_id(session_id: str, path: str) -> str:
    """Stable ID: retries and re-reads of the same file in one session are one delivery."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"clouddecept:honeytoken:{session_id}:{path}"))


def delivery_payload(session_id: str, path: str, key_id: str, secret_key: str, delivered_at: float) -> Dict[str, Any]:
    """What is posted to the API and written to the Cowrie log. Never contains the secret."""
    return {
        "event_id": delivery_event_id(session_id, path),
        "session_id": session_id,
        "path": path,
        "access_key_id": key_id,
        "fingerprint": fingerprint(secret_key),
        "synthetic_marker": SYNTHETIC_MARKER,
        "policy_version": POLICY_VERSION,
        "delivered_at": float(delivered_at),
    }
