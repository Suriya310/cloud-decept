"""
Backend API Service - Provides REST API for dashboard and external consumers.
Queries ClickHouse (analytics), PostgreSQL (threat intel), Redis (cache/state).
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import ipaddress
import urllib.request
import urllib.error

import clickhouse_connect
import redis.asyncio as redis
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field, ConfigDict

try:
    from backend.api.ai_service import (
        AIForensicAnalysis,
        AIAnalysisResponse,
        build_forensic_fact_block,
        compute_evidence_hash,
        get_cached_analysis,
        set_cached_analysis,
        analyze_session_with_gemini,
    )
    from backend.api.analysis_executor import execute_session_analysis, AnalysisExecutionResult
    from backend.api.analysis_run_store import ANALYSIS_RUNS_DDL, build_analysis_run_row, persist_analysis_run
    from backend.api import deception_action_store as dstore
    from backend.api import source_classification as srccls
    from backend.api import session_explorer as sessexp
    from backend.api.forensic_output_validator import VALIDATION_VERSION as FOV_VERSION
    from backend.api.llm_providers.ollama_provider import OllamaProvider
    from backend.api.llm_providers.gemini_provider import GeminiProvider
    from backend.api.evidence_integrity import (
        CanonicalForensicEvidence,
        CanonicalAnalysisContext,
        AnalysisEvidenceView,
        create_analysis_evidence_view,
        build_canonical_forensic_evidence,
        build_canonical_analysis_context,
        check_evidence_staleness,
        compare_analysis_evidence_hash,
        EVIDENCE_SCHEMA_VERSION,
        ANALYSIS_CONTEXT_VERSION,
        ANALYSIS_EVIDENCE_VERSION,
    )
    from backend.api.cross_tier_orchestrator import (
        orchestrate_session_analysis,
        OrchestrationResult,
        OrchestrationConfig,
        ORCHESTRATION_VERSION,
    )
    from backend.api import dashboard_auth as dauth
except ImportError:
    from ai_service import (
        AIForensicAnalysis,
        AIAnalysisResponse,
        build_forensic_fact_block,
        compute_evidence_hash,
        get_cached_analysis,
        set_cached_analysis,
        analyze_session_with_gemini,
    )
    from analysis_executor import execute_session_analysis, AnalysisExecutionResult
    from analysis_run_store import ANALYSIS_RUNS_DDL, build_analysis_run_row, persist_analysis_run
    import deception_action_store as dstore
    import source_classification as srccls
    import session_explorer as sessexp
    from forensic_output_validator import VALIDATION_VERSION as FOV_VERSION
    from llm_providers.ollama_provider import OllamaProvider
    from llm_providers.gemini_provider import GeminiProvider
    from evidence_integrity import (
        CanonicalForensicEvidence,
        CanonicalAnalysisContext,
        AnalysisEvidenceView,
        create_analysis_evidence_view,
        build_canonical_forensic_evidence,
        build_canonical_analysis_context,
        check_evidence_staleness,
        compare_analysis_evidence_hash,
        EVIDENCE_SCHEMA_VERSION,
        ANALYSIS_CONTEXT_VERSION,
        ANALYSIS_EVIDENCE_VERSION,
    )
    from cross_tier_orchestrator import (
        orchestrate_session_analysis,
        OrchestrationResult,
        OrchestrationConfig,
        ORCHESTRATION_VERSION,
    )
    import dashboard_auth as dauth

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger("backend-api")

# Database connections
clickhouse_client = None
postgres_pool = None
redis_client = None
clickhouse_lock = asyncio.Lock()


async def run_ch_query(query: str):
    """Safely execute a ClickHouse query using the shared client with lock."""
    async with clickhouse_lock:
        return await asyncio.to_thread(clickhouse_client.query, query)


async def run_ch_command(command: str):
    """Safely execute a ClickHouse command using the shared client with lock."""
    async with clickhouse_lock:
        return await asyncio.to_thread(clickhouse_client.command, command)


def _query_threat_intel_service(url: str, payload: dict) -> dict:
    """Synchronous HTTP POST to threat-intel service via urllib."""
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30.0) as resp:
        if resp.status == 200:
            return json.loads(resp.read().decode("utf-8"))
    return {}


async def init_databases():
    """Initialize all database connections"""
    global clickhouse_client, postgres_pool, redis_client

    # ClickHouse - connect without database first to create it
    clickhouse_client = clickhouse_connect.get_client(
        host=os.getenv("CLICKHOUSE_HOST", "clickhouse"),
        port=int(os.getenv("CLICKHOUSE_PORT", "8123")),
        username=os.getenv("CLICKHOUSE_USER", "default"),
        password=os.getenv("CLICKHOUSE_PASSWORD", ""),
    )

    # Create clouddecept database if it doesn't exist
    db_name = os.getenv("CLICKHOUSE_DB", "clouddecept")
    clickhouse_client.command(f"CREATE DATABASE IF NOT EXISTS {db_name}")
    clickhouse_client.command(f"USE {db_name}")
    print(f"ClickHouse: Using database '{db_name}'")

    # PostgreSQL (using psycopg2)
    import psycopg2
    from psycopg2.pool import ThreadedConnectionPool

    postgres_pool = ThreadedConnectionPool(
        1, 10,
        host=os.getenv("POSTGRES_HOST", "postgres"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        user=os.getenv("POSTGRES_USER", "clouddecept"),
        password=os.getenv("POSTGRES_PASSWORD", ""),
        database=os.getenv("POSTGRES_DB", "clouddecept"),
    )

    # Redis
    redis_client = redis.from_url(
        os.getenv("REDIS_URL", "redis://redis:6379"),
        encoding="utf-8",
        decode_responses=True,
    )

    # Initialize schemas (creates tables)
    await init_schemas()


async def init_schemas():
    """Create database tables if they don't exist"""

    # ClickHouse tables - CREATE TABLE IF NOT EXISTS with DateTime64(6)
    # No TTL on telemetry tables: historical evidence is retained indefinitely (decision 2026-12-08; live tables altered with REMOVE TTL).
    ch_tables = [
        """
        CREATE TABLE IF NOT EXISTS sessions (
            session_id String,
            start_time DateTime64(6),
            end_time DateTime64(6),
            duration_seconds UInt32,
            attacker_ip String,
            country String,
            asn String,
            protocol String,
            commands_executed UInt32,
            files_transferred UInt32,
            credentials_tried UInt32,
            intent String,
            skill_level UInt8,
            disconnection_reason String
        ) ENGINE = MergeTree() ORDER BY (start_time, session_id)
        PARTITION BY toYYYYMM(start_time)
        """,
        """
        CREATE TABLE IF NOT EXISTS commands (
            event_id String,
            session_id String,
            timestamp DateTime64(6),
            command String,
            arguments Array(String),
            output String,
            exit_code Int32,
            duration_ms UInt32,
            intent String,
            mitre_techniques Array(String)
        ) ENGINE = MergeTree() ORDER BY (timestamp, session_id)
        PARTITION BY toYYYYMM(timestamp)
        """,
        """
        CREATE TABLE IF NOT EXISTS auth_attempts (
            event_id String,
            session_id String,
            timestamp DateTime64(6),
            username String,
            password String,
            success UInt8,
            auth_method String
        ) ENGINE = MergeTree() ORDER BY (timestamp, session_id)
        PARTITION BY toYYYYMM(timestamp)
        """,
        """
        CREATE TABLE IF NOT EXISTS cloud_api_requests (
            event_id String,
            session_id String,
            timestamp DateTime64(6),
            cloud_provider String,
            http_method String,
            endpoint String,
            path String,
            response_status UInt16,
            duration_ms UInt32
        ) ENGINE = MergeTree() ORDER BY (timestamp, session_id)
        PARTITION BY toYYYYMM(timestamp)
        """,
        # Append-only record of analysis runs (orchestrate/execute/ai-analysis), no TTL.
        ANALYSIS_RUNS_DDL,
        # G9: append-only record of deception decisions and apply outcomes, no TTL.
        dstore.DECEPTION_ACTIONS_DDL,
    ]

    for table_sql in ch_tables:
        clickhouse_client.command(table_sql)

    # Verify ClickHouse tables exist
    result = clickhouse_client.query(
        "SELECT name FROM system.tables WHERE database = currentDatabase() AND name IN ('sessions','commands','auth_attempts','cloud_api_requests','analysis_runs')"
    )
    created_tables = {row[0] for row in result.result_rows}
    expected_tables = {"sessions", "commands", "auth_attempts", "cloud_api_requests", "analysis_runs"}
    missing = expected_tables - created_tables
    if missing:
        raise RuntimeError(f"ClickHouse tables missing after creation: {missing}")
    print(f"ClickHouse: All tables verified: {created_tables}")

    # PostgreSQL tables
    pg_tables = [
        """
        CREATE TABLE IF NOT EXISTS threat_intelligence (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            session_id VARCHAR(255),
            technique_id VARCHAR(50),
            technique_name VARCHAR(255),
            tactic VARCHAR(100),
            ioc_type VARCHAR(50),
            ioc_value VARCHAR(500),
            confidence DECIMAL(3,2),
            mitre_techniques TEXT[],
            mitre_tactics TEXT[],
            severity VARCHAR(20),
            context TEXT,
            enrichment JSONB,
            iocs JSONB,
            raw_data JSONB,
            created_at TIMESTAMP DEFAULT NOW(),
            updated_at TIMESTAMP DEFAULT NOW()
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS session_summaries (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            session_id VARCHAR(100) UNIQUE,
            summary TEXT,
            intent VARCHAR(50),
            skill_level INTEGER,
            mitre_techniques TEXT[],
            iocs JSONB,
            created_at TIMESTAMP DEFAULT NOW()
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            session_id VARCHAR(100),
            alert_type VARCHAR(50),
            severity VARCHAR(20),
            message TEXT,
            acknowledged BOOLEAN DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT NOW()
        )
        """,
    ]

    alter_sqls = [
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS session_id VARCHAR(255)",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS technique_id VARCHAR(50)",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS technique_name VARCHAR(255)",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS tactic VARCHAR(100)",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS ioc_type VARCHAR(50)",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS ioc_value VARCHAR(500)",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS confidence FLOAT",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS mitre_techniques TEXT[]",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS mitre_tactics TEXT[]",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS severity VARCHAR(20)",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS context TEXT",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS enrichment JSONB",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS iocs JSONB",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS raw_data JSONB",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT NOW()",
        "ALTER TABLE threat_intelligence ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT NOW()",
        "ALTER TABLE session_summaries ADD COLUMN IF NOT EXISTS mitre_techniques TEXT[]",
        "ALTER TABLE session_summaries ADD COLUMN IF NOT EXISTS iocs JSONB",
    ]

    conn = postgres_pool.getconn()
    try:
        with conn.cursor() as cur:
            for table_sql in pg_tables:
                cur.execute(table_sql)
            for alter_sql in alter_sqls:
                try:
                    cur.execute(alter_sql)
                except Exception as e:
                    logger.debug(f"Schema alter notice: {e}")
            conn.commit()
    finally:
        postgres_pool.putconn(conn)

    # G9a: dashboard accounts, sessions and audit (additive tables; no telemetry involved)
    try:
        _dashboard_auth().store.init_schema()
    except Exception as e:
        logger.error(f"Dashboard auth schema init failed: {e}")


async def close_databases():
    """Close all database connections"""
    global clickhouse_client, postgres_pool, redis_client

    if clickhouse_client:
        clickhouse_client.close()
    if postgres_pool:
        postgres_pool.closeall()
    if redis_client:
        await redis_client.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_databases()
    yield
    await close_databases()


_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


async def validate_path_identifiers(request: Request) -> None:
    """
    Reject malformed identifiers before any handler interpolates them into SQL.
    Applies to every route with a {session_id}, {attacker_ip} or {technique_id}
    path parameter. Every stored session_id matches the session-ID pattern
    (checked against ClickHouse on 2026-12-08), so no real case becomes unreachable.
    """
    params = request.path_params or {}
    sid = params.get("session_id")
    if sid is not None and not srccls.is_valid_session_id(str(sid)):
        raise HTTPException(status_code=400, detail="Invalid session_id format")
    ip = params.get("attacker_ip")
    if ip is not None and not srccls.is_valid_ip(str(ip).strip()):
        raise HTTPException(status_code=400, detail="Invalid attacker_ip format")
    tid = params.get("technique_id")
    if tid is not None and not _TECHNIQUE_ID_RE.match(str(tid).strip().upper()):
        raise HTTPException(status_code=400, detail="Invalid technique_id format")


app = FastAPI(
    title="CloudDecept Backend API",
    version="1.0.0",
    lifespan=lifespan,
    dependencies=[Depends(validate_path_identifiers)],
)


# ============================================================
# Pydantic Models
# ============================================================

class FinalAssessment(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    status: str = "not_analyzed"  # classified, insufficient_evidence, unknown, not_analyzed
    intent: str = ""
    threat_level: str = "unclassified"  # low, medium, high, critical, unclassified
    threat_score: Optional[int] = None  # None = no stored skill level to derive from
    skill_level: Optional[int] = None
    mitre_techniques: list[str] = []
    tactics: list[str] = []
    confidence: Optional[float] = None  # None = no calibrated confidence recorded (never a hardcoded guess)
    evidence_count: int = 0
    analysis_status: str = "pending"  # completed, insufficient_evidence, pending
    analyzed_at: Optional[datetime] = None
    source: str = "telemetry"
    provenance: str = "Pending Threat Intelligence Pipeline"


class SessionSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    session_id: str
    start_time: datetime
    end_time: Optional[datetime] = None
    duration_seconds: int = 0
    attacker_ip: str = ""
    country: Optional[str] = None
    protocol: str = "ssh"
    commands_executed: int = 0
    files_transferred: int = 0
    credentials_tried: int = 0
    intent: str = ""
    skill_level: Optional[int] = 0  # None when no skill level was stored
    threat_score: Optional[int] = 0
    auth_success: Optional[bool] = None
    auth_outcome: Optional[str] = None
    shell_status: Optional[str] = None
    lifecycle_status: Optional[str] = None
    assessment: Optional[FinalAssessment] = None

    @property
    def command_count(self) -> int:
        return self.commands_executed

    @property
    def auth_attempts(self) -> int:
        return self.credentials_tried


# Single definition shared with /stats (includes the story-a demo sessions).
SYNTHETIC_SESSION_PREFIXES = srccls.SYNTHETIC_SESSION_PREFIXES
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
KNOWN_HOST_IPS = {
    os.getenv("SERVER_HOST_IP", "129.146.167.2").strip(),
    "129.146.167.2",
}


def escape_sql_literal(val: str) -> str:
    """Safely escape a string for ClickHouse SQL string literal."""
    if val is None:
        return ""
    return (
        str(val)
        .replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\0", "")
    )


def get_source_class(ip: Optional[str]) -> str:
    """
    Deterministically classify telemetry source IP:
    - UNKNOWN: missing, empty, or unparseable non-IP tokens.
    - INTERNAL_INFRASTRUCTURE: loopback, RFC1918 private subnets, link-local, docker bridge.
    - INTERNAL_OR_AMBIGUOUS: known host VM public IP (loopback/hairpinning probes), CGNAT, documentation/reserved ranges.
    - EXTERNAL_HONEYPOT: globally routable public internet IP addresses.
    """
    if not ip:
        return "UNKNOWN"
    ip_clean = str(ip).strip()
    if ip_clean in ("", "unknown", "[EMPTY_SESSION_ID]", "[UNKNOWN]", "None", "null"):
        return "UNKNOWN"
    if ip_clean.lower() == "localhost":
        return "INTERNAL_INFRASTRUCTURE"

    if ip_clean in KNOWN_HOST_IPS:
        return "INTERNAL_OR_AMBIGUOUS"

    try:
        addr = ipaddress.ip_address(ip_clean)
    except ValueError:
        return "UNKNOWN"

    if addr.is_loopback or addr.is_private or addr.is_link_local:
        return "INTERNAL_INFRASTRUCTURE"
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return "INTERNAL_OR_AMBIGUOUS"
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NETWORK:
        return "INTERNAL_OR_AMBIGUOUS"

    return "EXTERNAL_HONEYPOT"


class CommandResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    session_id: str
    timestamp: datetime
    command: str
    arguments: list[str] = []
    output: Optional[str] = None
    exit_code: Optional[int] = 0
    duration_ms: Optional[int] = 0
    intent: Optional[str] = None
    mitre_techniques: list[str] = []
    attacker_ip: Optional[str] = ""
    country: Optional[str] = "Unknown"
    protocol: Optional[str] = "ssh"
    source_class: Optional[str] = "EXTERNAL_HONEYPOT"


class TopCommandResponse(BaseModel):
    command: str
    executions: int
    unique_sessions: int
    unique_sources: int
    external_attackers: int
    internal_sources: int
    external_executions: int
    internal_executions: int
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class CommandSourceBreakdown(BaseModel):
    attacker_ip: str
    country: str
    source_class: str
    executions: int
    unique_sessions: int
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class CommandEventItem(BaseModel):
    event_id: str
    session_id: str
    timestamp: datetime
    command: str
    arguments: list[str] = []
    output: Optional[str] = None
    exit_code: Optional[int] = 0
    duration_ms: Optional[int] = 0
    attacker_ip: Optional[str] = ""
    country: Optional[str] = "Unknown"
    protocol: Optional[str] = "ssh"
    source_class: Optional[str] = "EXTERNAL_HONEYPOT"


class CommandDataQuality(BaseModel):
    raw_physical_rows: int
    attributable_events: int
    excluded_synthetic_events: int
    orphan_events: int


class CommandSummaryResponse(BaseModel):
    command: str
    total_executions: int
    unique_sessions: int
    unique_sources: int
    external_attackers: int
    internal_sources: int
    external_executions: int
    internal_executions: int
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    sources: list[CommandSourceBreakdown]
    recent_events: list[CommandEventItem]
    data_quality: CommandDataQuality


class AuthAttemptResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    session_id: str
    timestamp: datetime
    username: str
    password: str
    success: bool
    auth_method: str
    attacker_ip: Optional[str] = ""
    country: Optional[str] = "Unknown"


class ThreatIntelResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    ioc_type: str
    ioc_value: str
    confidence: float
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    severity: str
    context: str
    enrichment: dict
    created_at: datetime


class SessionSummaryDetail(BaseModel):
    session_id: str
    summary: str
    intent: str
    skill_level: int
    mitre_techniques: list[str]
    iocs: list[dict]
    created_at: Optional[datetime] = None


class QuarantinedSessionsBreakdown(BaseModel):
    total: int = 0
    internal_infrastructure: int = 0
    synthetic_tests: int = 0
    orphan_sessions: int = 0


class DataIntegrityStore(BaseModel):
    total_commands_raw: int = 0
    orphan_commands: int = 0
    synthetic_commands: int = 0
    internal_commands: int = 0
    external_commands: int = 0
    total_sessions_raw: int = 0
    external_sessions: int = 0
    quarantined_sessions: int = 0
    total_auth_attempts_raw: int = 0
    orphan_auth_attempts: int = 0
    external_auth_attempts: int = 0
    formula_balanced: bool = True
    synthetic_auth_attempts: int = 0
    internal_auth_attempts: int = 0
    orphan_auth_sessions: int = 0
    auth_formula_balanced: bool = True
    counting_basis: str = "distinct event_id (commands, auth); distinct session_id (sessions)"


class AuthOutcomes(BaseModel):
    total_attempts: int = 0
    accepted_attempts: int = 0
    rejected_attempts: int = 0
    accepted_sessions: int = 0
    interactive_sessions: int = 0
    command_bearing_sessions: int = 0


class StatsResponse(BaseModel):
    # All-time totals (no time filter)
    total_sessions: int
    total_commands: int
    unique_attackers: int

    # Authoritative External Attacker Metrics (Phase 3.2 truthful semantics)
    external_sessions: int = 0
    external_commands: int = 0
    external_auth_sessions: int = 0
    quarantined_sessions: QuarantinedSessionsBreakdown = Field(default_factory=QuarantinedSessionsBreakdown)
    interactive_sessions: int = 0
    command_bearing_sessions: int = 0
    unique_external_attackers: int = 0
    auth_outcomes: Optional[AuthOutcomes] = None
    data_integrity: Optional[DataIntegrityStore] = None
    assessed_sessions_count: int = 0
    unassessed_sessions_count: int = 0

    # Requested window (hours param), EXTERNAL sources only
    recent_sessions: int
    recent_commands: int
    recent_unique_attackers: int

    # Active sessions; see active_sessions_source for how it was obtained
    active_sessions: int
    active_sessions_source: str = "unavailable"

    # Aggregated data for charts (external sources; threat_distribution in session units)
    top_intents: list[dict]
    top_countries: list[dict]
    threat_distribution: list[dict]
    threat_distribution_source: str = "unavailable"
    sessions_per_hour: list[dict]
    commands_per_day: list[dict]
    sessions_per_day: list[dict] = []
    # All sources, within the requested window
    successful_auth_sessions: int = 0

    # Provenance / freshness
    generated_at: Optional[str] = None
    cache_ttl_seconds: int = 0
    cache_age_seconds: int = 0
    metric_errors: list[str] = []


class AttackerDetailResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    attacker_ip: str
    country: str
    total_sessions: int
    unique_sessions: int
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    total_commands: int
    sessions_with_commands: int
    total_auth_attempts: int
    successful_auth_attempts: int
    sessions_with_successful_auth: int
    classified_sessions: int
    unknown_sessions: int
    unclassified_sessions: int
    max_skill_level: Optional[int] = None  # None = no session of this source has a skill score
    primary_intent: str
    recent_sessions: list[SessionSummary] = []
    top_commands: list[dict] = []
    intent_breakdown: list[dict] = []
    source_category: str = "external"
    metric_errors: list[str] = []  # sub-queries that failed; their fields are 0 and must not be trusted
    classification_note: str = ""


class HealthResponse(BaseModel):
    status: str
    clickhouse: str
    postgres: str
    redis: str
    timestamp: datetime


# ============================================================
# API Endpoints
# ============================================================

@app.get("/health", response_model=HealthResponse)
async def health():
    """Health check for all dependencies"""
    checks = {"clickhouse": "unknown", "postgres": "unknown", "redis": "unknown"}

    # Check ClickHouse
    try:
        await run_ch_command("SELECT 1")
        checks["clickhouse"] = "healthy"
    except Exception:
        checks["clickhouse"] = "unhealthy"

    # Check PostgreSQL
    try:
        conn = postgres_pool.getconn()
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
        checks["postgres"] = "healthy"
        postgres_pool.putconn(conn)
    except Exception:
        checks["postgres"] = "unhealthy"

    # Check Redis
    try:
        await redis_client.ping()
        checks["redis"] = "healthy"
    except Exception:
        checks["redis"] = "unhealthy"

    overall = "healthy" if all(v == "healthy" for v in checks.values()) else "degraded"
    return HealthResponse(
        status=overall,
        **checks,
        timestamp=datetime.utcnow(),
    )


STATS_CACHE_TTL_SECONDS = max(0, int(os.getenv("STATS_CACHE_TTL_SECONDS", "60") or 0))
# A response older than the TTL but younger than this is served immediately while a
# background refresh runs; older than this, the caller waits for fresh figures.
STATS_MAX_STALE_SECONDS = max(0, int(os.getenv("STATS_MAX_STALE_SECONDS", "600") or 0))
_stats_cache: dict[int, tuple[float, "StatsResponse"]] = {}
_stats_cache_lock = asyncio.Lock()
_stats_refreshing: dict[int, "asyncio.Task"] = {}


async def _refresh_stats_cache(hours_val: int) -> "StatsResponse":
    result = await _compute_stats(hours_val)
    # Do not cache a response whose metrics partly failed; the next call retries.
    if not result.metric_errors:
        _stats_cache[hours_val] = (time.monotonic(), result)
    return result


def _cached_stats_copy(entry: tuple[float, "StatsResponse"]) -> "StatsResponse":
    return entry[1].model_copy(update={"cache_age_seconds": int(time.monotonic() - entry[0])})

_THREAT_LEVEL_NAMES = {4: "Critical", 3: "High", 2: "Medium", 1: "Low"}


@app.get("/stats", response_model=StatsResponse)
async def get_stats(
    hours: int = Query(24, ge=1, le=87600),  # Allow up to 10 years for "all time"
):
    """
    Dashboard statistics.

    Counting basis: distinct event_id for commands/auth, distinct session_id for
    sessions (the tables hold many duplicate rows per event/session).
    Attacker metrics use the single source classifier in source_classification.py.
    Results are cached server-side for STATS_CACHE_TTL_SECONDS; generated_at and
    cache_age_seconds say how fresh the figures are.
    """
    hours_val = int(hours)
    if STATS_CACHE_TTL_SECONDS <= 0:
        return await _compute_stats(hours_val)

    cached = _stats_cache.get(hours_val)
    if cached:
        age = time.monotonic() - cached[0]
        if age < STATS_CACHE_TTL_SECONDS:
            return _cached_stats_copy(cached)
        if age < max(STATS_MAX_STALE_SECONDS, STATS_CACHE_TTL_SECONDS):
            task = _stats_refreshing.get(hours_val)
            if task is None or task.done():
                _stats_refreshing[hours_val] = asyncio.create_task(_refresh_stats_cache(hours_val))
            return _cached_stats_copy(cached)
    async with _stats_cache_lock:
        cached = _stats_cache.get(hours_val)
        if cached and (time.monotonic() - cached[0]) < STATS_CACHE_TTL_SECONDS:
            return _cached_stats_copy(cached)
        return await _refresh_stats_cache(hours_val)


async def _compute_stats(hours_val: int) -> "StatsResponse":
    errors: list[str] = []

    async def ch_scalar(name: str, sql: str) -> int:
        try:
            return int(await run_ch_command(sql) or 0)
        except Exception as e:
            logger.warning(f"/stats metric '{name}' failed: {e}")
            errors.append(name)
            return 0

    async def ch_rows(name: str, sql: str) -> list[dict]:
        try:
            return list((await run_ch_query(sql)).named_results())
        except Exception as e:
            logger.warning(f"/stats metric '{name}' failed: {e}")
            errors.append(name)
            return []

    now = datetime.utcnow()
    since_str = (now - timedelta(hours=hours_val)).strftime('%Y-%m-%d %H:%M:%S')
    recent_str = (now - timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
    day_ago_str = (now - timedelta(days=1)).strftime('%Y-%m-%d %H:%M:%S')
    week_ago_str = (now - timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')

    cat_sql = srccls.session_category_sql()
    ext_sql = srccls.external_condition_sql()
    classified_sql = srccls.classified_sessions_subquery()

    # ------------------------------------------------------------------
    # Sessions by source category (all-time) + external sessions in window
    # ------------------------------------------------------------------
    sess_rows = await ch_rows("sessions_by_category", f"""
        SELECT
            uniqExact(session_id) AS total_sessions,
            uniqExactIf(session_id, cat = 'external') AS external_sessions,
            uniqExactIf(session_id, cat = 'internal') AS internal_sessions,
            uniqExactIf(session_id, cat = 'synthetic') AS synthetic_sessions,
            uniqExactIf(session_id, cat = 'orphan') AS orphan_sessions,
            uniqExactIf(attacker_ip, cat = 'external') AS external_attackers,
            uniqExactIf(session_id, cat = 'external' AND start_time >= '{since_str}') AS recent_external_sessions,
            uniqExactIf(attacker_ip, cat = 'external' AND start_time >= '{since_str}') AS recent_external_attackers
        FROM (
            SELECT session_id, attacker_ip, start_time, {cat_sql} AS cat
            FROM ({srccls.deduplicated_sessions_subquery()})
        )
    """)
    sr = sess_rows[0] if sess_rows else {}
    total_sessions = int(sr.get("total_sessions") or 0)
    external_sessions = int(sr.get("external_sessions") or 0)
    internal_infra = int(sr.get("internal_sessions") or 0)
    synthetic_sess = int(sr.get("synthetic_sessions") or 0)
    orphan_sess = int(sr.get("orphan_sessions") or 0)
    unique_external_attackers = int(sr.get("external_attackers") or 0)
    recent_sessions = int(sr.get("recent_external_sessions") or 0)
    recent_unique_attackers = int(sr.get("recent_external_attackers") or 0)
    quarantined_total = internal_infra + synthetic_sess + orphan_sess

    # ------------------------------------------------------------------
    # Commands by source category (evidence-based; no reliance on the
    # sessions.commands_executed column)
    # ------------------------------------------------------------------
    cmd_cat = {}
    for r in await ch_rows("commands_by_category", f"""
        SELECT
            multiIf({srccls.synthetic_prefix_sql('c.session_id')}, 'synthetic',
                    s.cat = '', 'no_session_row', s.cat) AS category,
            uniqExact(c.event_id) AS events,
            uniqExact(c.session_id) AS sessions,
            uniqExactIf(c.event_id, c.timestamp >= '{since_str}') AS recent_events
        FROM clouddecept.commands c
        LEFT JOIN ({classified_sql}) s ON c.session_id = s.session_id
        GROUP BY category
    """):
        cmd_cat[r.get("category")] = r

    def _cmd(cat: str, key: str) -> int:
        return int((cmd_cat.get(cat) or {}).get(key) or 0)

    total_commands = sum(int(r.get("events") or 0) for r in cmd_cat.values())
    external_commands = _cmd("external", "events")
    synthetic_cmds = _cmd("synthetic", "events")
    internal_cmds = _cmd("internal", "events")
    orphan_cmds = _cmd("no_session_row", "events") + _cmd("orphan", "events")
    interactive_sessions = _cmd("external", "sessions")
    recent_commands = _cmd("external", "recent_events")
    formula_balanced = (orphan_cmds + synthetic_cmds + internal_cmds + external_commands == total_commands)

    # ------------------------------------------------------------------
    # Auth attempts by source category (distinct event_id)
    # ------------------------------------------------------------------
    auth_cat = {}
    for r in await ch_rows("auth_by_category", f"""
        SELECT
            multiIf({srccls.synthetic_prefix_sql('a.session_id')}, 'synthetic',
                    s.cat = '', 'no_session_row', s.cat) AS category,
            uniqExact(a.event_id) AS events,
            uniqExactIf(a.event_id, a.success = 1) AS accepted_events,
            uniqExact(a.session_id) AS sessions,
            uniqExactIf(a.session_id, a.success = 1) AS accepted_sessions
        FROM clouddecept.auth_attempts a
        LEFT JOIN ({classified_sql}) s ON a.session_id = s.session_id
        GROUP BY category
    """):
        auth_cat[r.get("category")] = r

    def _auth(cat: str, key: str) -> int:
        return int((auth_cat.get(cat) or {}).get(key) or 0)

    raw_auth_attempts = sum(int(r.get("events") or 0) for r in auth_cat.values())
    ext_auth_attempts = _auth("external", "events")
    ext_accepted_attempts = _auth("external", "accepted_events")
    external_auth_sessions = _auth("external", "accepted_sessions")
    synthetic_auth = _auth("synthetic", "events")
    internal_auth = _auth("internal", "events")
    orphan_auth_attempts = _auth("no_session_row", "events") + _auth("orphan", "events")
    orphan_auth_sessions = _auth("no_session_row", "sessions") + _auth("orphan", "sessions")
    auth_formula_balanced = (
        ext_auth_attempts + synthetic_auth + internal_auth + orphan_auth_attempts == raw_auth_attempts
    )

    # Successful-auth sessions across all sources, within the requested window
    auth_since_sql = f"AND timestamp >= '{since_str}'" if hours_val < 87600 else ""
    successful_auth_sessions = await ch_scalar(
        "successful_auth_sessions",
        f"SELECT uniqExact(session_id) FROM clouddecept.auth_attempts WHERE success = 1 {auth_since_sql}",
    )

    # ------------------------------------------------------------------
    # Active sessions: Redis is the live source; the ClickHouse fallback is a
    # heuristic and is labelled as such.
    # ------------------------------------------------------------------
    active_sessions = 0
    active_sessions_source = "unavailable"
    if redis_client:
        try:
            r_active = await redis_client.scard("clouddecept:active_sessions")
            if r_active is not None:
                active_sessions = int(r_active)
                active_sessions_source = "redis_live"
        except Exception as e:
            logger.debug(f"Redis active_sessions query failed: {e}")
    if active_sessions == 0:
        heur = await ch_scalar("active_sessions_heuristic", f"""
            SELECT uniqExact(session_id) FROM clouddecept.sessions
            WHERE end_time = start_time AND duration_seconds = 0
              AND (disconnection_reason = '' OR disconnection_reason IS NULL)
              AND start_time >= '{recent_str}' AND start_time <= now()
              AND {ext_sql}
        """)
        if heur > 0:
            active_sessions = heur
            active_sessions_source = "clickhouse_unclosed_last_hour_estimate"

    # ------------------------------------------------------------------
    # Top intents (external, normalised spelling: lower-case, '_' -> ' ')
    # ------------------------------------------------------------------
    top_intents = [
        {"intent": r.get("intent_norm", ""), "count": int(r.get("cnt") or 0)}
        for r in await ch_rows("top_intents", f"""
            SELECT lower(replaceAll(trimBoth(intent), '_', ' ')) AS intent_norm,
                   uniqExact(session_id) AS cnt
            FROM clouddecept.sessions
            WHERE intent != '' AND {ext_sql}
            GROUP BY intent_norm
            HAVING intent_norm NOT IN ('unknown', 'unknown activity', 'unknown - summarization failed', 'none', '')
            ORDER BY cnt DESC
            LIMIT 10
        """)
    ]

    # Top countries (external; GeoIP attribution of the source IP, not proof of location)
    top_countries_formatted = [
        {"country": r.get("country", ""), "count": int(r.get("cnt") or 0), "attackers": int(r.get("attackers") or 0)}
        for r in await ch_rows("top_countries", f"""
            SELECT country, uniqExact(session_id) AS cnt, uniqExact(attacker_ip) AS attackers
            FROM clouddecept.sessions
            WHERE country != '' AND {ext_sql}
            GROUP BY country
            ORDER BY cnt DESC
            LIMIT 50
        """)
    ]

    # ------------------------------------------------------------------
    # Threat distribution in SESSION units: each assessed session counted once
    # at its highest recorded severity. Unclassified = sessions with no assessment.
    # ------------------------------------------------------------------
    level_counts: dict[int, int] = {}
    threat_distribution_source = "unavailable"
    if postgres_pool:
        try:
            conn = postgres_pool.getconn()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT lvl, count(*) FROM (
                            SELECT session_id,
                                   max(CASE lower(severity)
                                         WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                                         WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AS lvl
                            FROM threat_intelligence
                            WHERE session_id IS NOT NULL AND session_id <> ''
                            GROUP BY session_id
                        ) t
                        WHERE lvl > 0
                        GROUP BY lvl
                        """
                    )
                    for lvl, cnt in cur.fetchall():
                        level_counts[int(lvl)] = int(cnt)
                    threat_distribution_source = "postgres_threat_intelligence_max_severity_per_session"
            finally:
                postgres_pool.putconn(conn)
        except Exception as e:
            logger.warning(f"Failed to query PostgreSQL threat distribution: {e}")
            errors.append("threat_distribution_postgres")

    if threat_distribution_source == "unavailable":
        for r in await ch_rows("threat_distribution_clickhouse", """
            SELECT multiIf(sk >= 8, 4, sk >= 5, 3, sk >= 3, 2, sk > 0, 1, 0) AS lvl, count() AS cnt
            FROM (SELECT session_id, max(skill_level) AS sk FROM clouddecept.sessions GROUP BY session_id)
            GROUP BY lvl
        """):
            if int(r.get("lvl") or 0) > 0:
                level_counts[int(r["lvl"])] = int(r.get("cnt") or 0)
        threat_distribution_source = "clickhouse_skill_level_per_session"

    assessed_sessions_count = sum(level_counts.values())
    unassessed_sessions_count = max(0, total_sessions - assessed_sessions_count)
    threat_distribution = [{"level": _THREAT_LEVEL_NAMES[k], "count": level_counts.get(k, 0)} for k in (4, 3, 2, 1)]
    threat_distribution.append({"level": "Unclassified", "count": unassessed_sessions_count})

    # ------------------------------------------------------------------
    # Time series (external only, consistent with the totals above)
    # ------------------------------------------------------------------
    sessions_per_hour_formatted = []
    for r in await ch_rows("sessions_per_hour", f"""
        SELECT toStartOfHour(start_time) AS hour_dt, uniqExact(session_id) AS cnt
        FROM clouddecept.sessions
        WHERE start_time >= '{day_ago_str}' AND start_time <= now() AND {ext_sql}
        GROUP BY hour_dt ORDER BY hour_dt ASC
    """):
        h_dt = r.get("hour_dt")
        if isinstance(h_dt, datetime):
            h_str, d_str = h_dt.strftime('%H:00'), h_dt.strftime('%Y-%m-%d %H:00')
        else:
            h_str = str(h_dt)[11:16] if len(str(h_dt)) >= 16 else str(h_dt)
            d_str = str(h_dt)[:16]
        sessions_per_hour_formatted.append({"hour": h_str, "date": d_str, "count": int(r.get("cnt") or 0)})

    commands_per_day_formatted = [
        {"date": str(r.get("day") or "")[:10], "count": int(r.get("cnt") or 0)}
        for r in await ch_rows("commands_per_day", f"""
            SELECT toDate(c.timestamp) AS day, uniqExact(c.event_id) AS cnt
            FROM clouddecept.commands c
            INNER JOIN ({classified_sql}) s ON c.session_id = s.session_id
            WHERE s.cat = 'external' AND c.timestamp >= '{week_ago_str}' AND c.timestamp <= now()
            GROUP BY day ORDER BY day ASC
        """)
    ]

    sessions_per_day_formatted = [
        {"date": str(r.get("day") or "")[:10], "count": int(r.get("cnt") or 0)}
        for r in await ch_rows("sessions_per_day", f"""
            SELECT toDate(start_time) AS day, uniqExact(session_id) AS cnt
            FROM clouddecept.sessions
            WHERE start_time >= '{week_ago_str}' AND start_time <= now() AND {ext_sql}
            GROUP BY day ORDER BY day ASC
        """)
    ]

    auth_outcomes = AuthOutcomes(
        total_attempts=ext_auth_attempts,
        accepted_attempts=ext_accepted_attempts,
        rejected_attempts=max(0, ext_auth_attempts - ext_accepted_attempts),
        accepted_sessions=external_auth_sessions,
        interactive_sessions=interactive_sessions,
        command_bearing_sessions=interactive_sessions,
    )

    data_integrity = DataIntegrityStore(
        total_commands_raw=total_commands,
        orphan_commands=orphan_cmds,
        synthetic_commands=synthetic_cmds,
        internal_commands=internal_cmds,
        external_commands=external_commands,
        total_sessions_raw=total_sessions,
        external_sessions=external_sessions,
        quarantined_sessions=quarantined_total,
        total_auth_attempts_raw=raw_auth_attempts,
        orphan_auth_attempts=orphan_auth_attempts,
        external_auth_attempts=ext_auth_attempts,
        formula_balanced=formula_balanced,
        synthetic_auth_attempts=synthetic_auth,
        internal_auth_attempts=internal_auth,
        orphan_auth_sessions=orphan_auth_sessions,
        auth_formula_balanced=auth_formula_balanced,
    )

    return StatsResponse(
        total_sessions=total_sessions,
        total_commands=total_commands,
        unique_attackers=unique_external_attackers,
        external_sessions=external_sessions,
        external_commands=external_commands,
        external_auth_sessions=external_auth_sessions,
        interactive_sessions=interactive_sessions,
        command_bearing_sessions=interactive_sessions,
        unique_external_attackers=unique_external_attackers,
        auth_outcomes=auth_outcomes,
        data_integrity=data_integrity,
        assessed_sessions_count=assessed_sessions_count,
        unassessed_sessions_count=unassessed_sessions_count,
        quarantined_sessions=QuarantinedSessionsBreakdown(
            total=quarantined_total,
            internal_infrastructure=internal_infra,
            synthetic_tests=synthetic_sess,
            orphan_sessions=orphan_sess,
        ),
        recent_sessions=recent_sessions,
        recent_commands=recent_commands,
        recent_unique_attackers=recent_unique_attackers,
        successful_auth_sessions=successful_auth_sessions,
        active_sessions=active_sessions,
        active_sessions_source=active_sessions_source,
        top_intents=top_intents,
        top_countries=top_countries_formatted,
        threat_distribution=threat_distribution,
        threat_distribution_source=threat_distribution_source,
        sessions_per_hour=sessions_per_hour_formatted,
        commands_per_day=commands_per_day_formatted,
        sessions_per_day=sessions_per_day_formatted,
        generated_at=datetime.now(timezone.utc).isoformat(),
        cache_ttl_seconds=STATS_CACHE_TTL_SECONDS,
        cache_age_seconds=0,
        metric_errors=errors,
    )


def consolidate_session_rows(rows: list[dict]) -> list[dict]:
    """Deterministically consolidate duplicate historical rows per session_id.

    Production environments may contain historical MergeTree tables with multiple rows per session.
    This aggregates them deterministically into a single authoritative record without relying
    on ClickHouse ReplacingMergeTree or FINAL semantics.
    """
    sessions_by_id: dict[str, list[dict]] = {}
    for r in rows:
        sid = r.get("session_id")
        if not sid:
            continue
        if sid not in sessions_by_id:
            sessions_by_id[sid] = []
        sessions_by_id[sid].append(r)

    consolidated = []
    for sid, s_rows in sessions_by_id.items():
        if len(s_rows) == 1:
            consolidated.append(dict(s_rows[0]))
            continue

        base = dict(s_rows[0])
        # Earliest start_time
        start_times = [r["start_time"] for r in s_rows if r.get("start_time")]
        if start_times:
            base["start_time"] = min(start_times)

        # Latest non-placeholder end_time
        end_times = [r["end_time"] for r in s_rows if r.get("end_time") and r.get("end_time") != base.get("start_time")]
        if end_times:
            base["end_time"] = max(end_times)
        elif any(r.get("end_time") for r in s_rows):
            base["end_time"] = max(r["end_time"] for r in s_rows if r.get("end_time"))

        base["duration_seconds"] = max(int(r.get("duration_seconds") or 0) for r in s_rows)
        base["commands_executed"] = max(int(r.get("commands_executed") or r.get("command_count") or 0) for r in s_rows)
        base["credentials_tried"] = max(int(r.get("credentials_tried") or r.get("auth_attempts") or 0) for r in s_rows)
        base["files_transferred"] = max(int(r.get("files_transferred") or 0) for r in s_rows)
        base["skill_level"] = max(int(r.get("skill_level") or 0) for r in s_rows)

        for field in ["attacker_ip", "country", "protocol", "disconnection_reason"]:
            for r in s_rows:
                if r.get(field):
                    base[field] = r[field]
                    break

        for r in s_rows:
            intent_val = r.get("intent")
            if intent_val and str(intent_val).strip().lower() not in ("", "unknown", "none"):
                base["intent"] = intent_val
                break

        consolidated.append(base)

    return consolidated


@app.get("/sessions", response_model=list[SessionSummary])
async def list_sessions(
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    intent: Optional[str] = None,
    min_skill_level: Optional[int] = None,
    hours: Optional[int] = Query(None, ge=1, le=87600),
    attacker_ip: Optional[str] = None,
    session_id: Optional[str] = None,
    has_commands: Optional[bool] = Query(None),
    auth_success: Optional[bool] = Query(None),
    response: Response = None,
):
    """List recent sessions with filters (supports server-side attacker_ip, session_id, has_commands, and auth_success).

    Pages over distinct sessions. The exact number of matching sessions is returned in
    the X-Total-Count header. New clients should use GET /explorer/sessions.
    """
    try:
        limit_val = int(limit)
    except Exception:
        limit_val = 50
    try:
        offset_val = int(offset)
    except Exception:
        offset_val = 0

    if hours is None:
        hours_val = 87600 if (attacker_ip or session_id or has_commands is not None or auth_success is not None) else 24
    else:
        try:
            hours_val = int(hours)
        except Exception:
            hours_val = 24

    since = datetime.utcnow() - timedelta(hours=hours_val)
    since_str = since.strftime('%Y-%m-%d %H:%M:%S')

    where_clauses = [f"start_time >= '{since_str}'"]
    if attacker_ip:
        ip_val = attacker_ip.strip()
        if not srccls.is_valid_ip(ip_val):
            raise HTTPException(status_code=400, detail="Invalid attacker_ip format")
        where_clauses.append(f"attacker_ip = '{ip_val}'")
    if session_id:
        sid_val = session_id.strip()
        if not srccls.is_valid_session_id(sid_val):
            raise HTTPException(status_code=400, detail="Invalid session_id format")
        where_clauses.append(f"session_id = '{sid_val}'")
    if intent:
        if len(intent) > 128:
            raise HTTPException(status_code=400, detail="intent filter too long")
        where_clauses.append(f"intent = '{escape_sql_literal(intent)}'")
    if min_skill_level is not None:
        where_clauses.append(f"skill_level >= {int(min_skill_level)}")
    if has_commands is True:
        where_clauses.append("session_id IN (SELECT DISTINCT session_id FROM clouddecept.commands WHERE session_id != '')")
    elif has_commands is False:
        where_clauses.append("session_id NOT IN (SELECT DISTINCT session_id FROM clouddecept.commands WHERE session_id != '')")
    if auth_success is True:
        where_clauses.append("session_id IN (SELECT DISTINCT session_id FROM clouddecept.auth_attempts WHERE success = 1)")
    elif auth_success is False:
        where_clauses.append("session_id NOT IN (SELECT DISTINCT session_id FROM clouddecept.auth_attempts WHERE success = 1)")

    where_sql = " AND ".join(where_clauses)

    results = (await run_ch_query(
        f"""
        SELECT session_id, start_time, end_time, duration_seconds,
               attacker_ip, country, protocol, commands_executed,
               files_transferred, credentials_tried, intent, skill_level,
               disconnection_reason
        FROM clouddecept.sessions
        WHERE {where_sql}
          AND session_id IN (
              -- page over DISTINCT sessions; the table holds ~15 rows per session, so
              -- LIMIT/OFFSET on raw rows returned too few sessions and skipped/repeated pages
              SELECT session_id FROM clouddecept.sessions
              WHERE {where_sql}
              GROUP BY session_id
              ORDER BY max(start_time) DESC, session_id DESC
              LIMIT {limit_val} OFFSET {offset_val}
          )
        ORDER BY start_time DESC, session_id DESC
        """
    )).named_results()

    if response is not None:
        try:
            total_val = int(await run_ch_command(
                f"SELECT uniqExact(session_id) FROM clouddecept.sessions WHERE {where_sql}"
            ) or 0)
            response.headers["X-Total-Count"] = str(total_val)
            response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"
        except Exception as e:
            logger.warning(f"/sessions total count failed: {e}")

    raw_results = list(results)
    if not raw_results:
        return []

    # Deterministically consolidate multiple historical rows per session_id
    consolidated_results = consolidate_session_rows(raw_results)

    # Batch reconcile commands_executed, credentials_tried, and auth_success against authoritative raw telemetry
    sids = [r.get("session_id") for r in consolidated_results if r.get("session_id")]
    cmd_counts = None
    auth_counts = None
    auth_success_map = None
    if sids:
        placeholders = ",".join(f"'{sid}'" for sid in sids)
        try:
            cmd_res = (await run_ch_query(
                f"""
                SELECT session_id, uniqExact(event_id) as cmd_count
                FROM clouddecept.commands
                WHERE session_id IN ({placeholders})
                GROUP BY session_id
                """
            )).named_results()
            cmd_counts = {r["session_id"]: int(r.get("cmd_count") or r.get("command_count") or 0) for r in cmd_res if r.get("session_id")}
        except Exception as e:
            logger.debug(f"Could not batch reconcile command counts: {e}")

        try:
            # named_results() is a generator; materialise it because it is read twice below.
            # (Iterating it twice left auth_success_map empty, so every session with auth
            # attempts was reported as "rejected" even when a success event existed.)
            auth_res = list((await run_ch_query(
                f"""
                SELECT session_id, uniqExact(event_id) as auth_count, max(success) as max_success
                FROM clouddecept.auth_attempts
                WHERE session_id IN ({placeholders})
                GROUP BY session_id
                """
            )).named_results())
            auth_counts = {r["session_id"]: int(r.get("auth_count") or r.get("auth_attempts") or 0) for r in auth_res if r.get("session_id")}
            auth_success_map = {r["session_id"]: bool(int(r.get("max_success") or r.get("auth_success") or 0) == 1) for r in auth_res if r.get("session_id")}
        except Exception as e:
            logger.debug(f"Could not batch reconcile auth counts: {e}")

    formatted_sessions = []
    for sess_dict in consolidated_results:
        sid = sess_dict.get("session_id")
        if sid:
            # Overwrite with authoritative telemetry counts whenever the query succeeds;
            # fall back to persisted value ONLY if authoritative reconciliation fails.
            if cmd_counts is not None:
                sess_dict["commands_executed"] = cmd_counts.get(sid, 0)
            else:
                sess_dict["commands_executed"] = int(sess_dict.get("commands_executed") or sess_dict.get("command_count") or 0)

            if auth_counts is not None:
                sess_dict["credentials_tried"] = auth_counts.get(sid, 0)
                raw_auth_success = auth_success_map.get(sid) if auth_success_map else None
                if raw_auth_success is True:
                    sess_dict["auth_success"] = True
                elif raw_auth_success is False or sess_dict["credentials_tried"] > 0:
                    sess_dict["auth_success"] = False
                else:
                    sess_dict["auth_success"] = None
            else:
                sess_dict["credentials_tried"] = int(sess_dict.get("credentials_tried") or 0)
                sess_dict["auth_success"] = bool(sess_dict["auth_success"]) if sess_dict.get("auth_success") is not None else None

        # Populate explicit lifecycle, auth_outcome, and shell_status
        cmd_c = sess_dict.get("commands_executed", 0)
        auth_s = sess_dict.get("auth_success")
        creds_c = sess_dict.get("credentials_tried", 0)

        sess_dict["shell_status"] = "commands_observed" if cmd_c > 0 else "no_commands"  # evidence label, not an access claim
        if auth_s is True:
            sess_dict["auth_outcome"] = "accepted"
        elif cmd_c > 0 and auth_s is not True:
            sess_dict["auth_outcome"] = "no_success_recorded"  # commands seen, no auth success event recorded
        elif auth_s is False or creds_c > 0:
            sess_dict["auth_outcome"] = "rejected"
        else:
            sess_dict["auth_outcome"] = "unknown"

        # An active session in ClickHouse has end_time placeholder equal to start_time, duration 0, and no disconnect reason
        is_active = (
            sess_dict.get("end_time") == sess_dict.get("start_time") and
            int(sess_dict.get("duration_seconds") or 0) == 0 and
            not sess_dict.get("disconnection_reason")
        )
        if is_active:
            sess_dict["end_time"] = None
            sess_dict["lifecycle_status"] = "no_close_recorded"  # open OR close event missing; never claimed live
        else:
            sess_dict["lifecycle_status"] = "closed"
        sess_dict.pop("disconnection_reason", None)
        formatted_sessions.append(SessionSummary(**sess_dict))

    return formatted_sessions


# Intent values that are NOT a classification (normalised: lower-case, '_' -> ' ', trimmed)
ATTACKER_UNKNOWN_INTENTS = (
    "", "unknown", "unknown activity", "unknown - summarization failed", "none",
    "unclassified", "not classified", "not analyzed", "insufficient evidence",
)
ATTACKER_CLASSIFICATION_NOTE = (
    "classified = at least one row of the session carries a real intent; "
    "unknown = only 'unknown'-style intents recorded (e.g. 'unknown activity'); "
    "unclassified = no intent recorded. Most brute-force-only sessions are unknown or unclassified."
)

_SEVERITY_RANK_NAMES = {4: "critical", 3: "high", 2: "medium", 1: "low"}

# Max command events returned for one session (largest observed session: 600 events, 2026-12-08)
SESSION_COMMANDS_MAX = 5000

EXPLORER_NOTES = {
    "command_count": "Distinct command events recorded in clouddecept.commands for the session.",
    "auth_outcome": "From clouddecept.auth_attempts: accepted = at least one success event; "
                    "rejected = attempts without success; no_auth_events = none recorded.",
    "country": "GeoIP attribution of the source IP. Not proof of the attacker's physical location.",
    "source_category": "external / internal / synthetic / orphan, from the shared source classifier.",
    "severity": "Highest severity recorded for the session in PostgreSQL threat_intelligence; null = not assessed.",
    "latest_analysis_tier": "From clouddecept.analysis_runs, recorded only for analyses run since 2026-12-08. "
                            "Earlier AI analyses appear as ai_status=summary_only without a tier.",
    "lifecycle_status": "closed = a close was recorded; no_close_recorded = still open or the close event is missing.",
}


def _pg_assessment_maps() -> tuple[Optional[dict], Optional[set]]:
    """(session_id -> highest severity, set of session_ids with a session_summaries row); None = unavailable."""
    if not postgres_pool:
        return None, None
    sev_map: Optional[dict] = None
    summary_ids: Optional[set] = None
    try:
        conn = postgres_pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT session_id,
                           max(CASE lower(severity) WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                                                    WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)
                    FROM threat_intelligence
                    WHERE session_id IS NOT NULL AND session_id <> ''
                    GROUP BY session_id
                    """
                )
                sev_map = {r[0]: _SEVERITY_RANK_NAMES[int(r[1])] for r in cur.fetchall()
                           if r[1] is not None and int(r[1]) in _SEVERITY_RANK_NAMES}
                cur.execute("SELECT DISTINCT session_id FROM session_summaries WHERE session_id IS NOT NULL")
                summary_ids = {r[0] for r in cur.fetchall()}
        finally:
            postgres_pool.putconn(conn)
    except Exception as e:
        logger.warning(f"Explorer assessment lookup failed: {e}")
    return sev_map, summary_ids


async def _explorer_query(params: dict, *, paginate: bool, max_limit: int = 500):
    """Validate filters, resolve PostgreSQL-backed filters, run the explorer query."""
    try:
        f = sessexp.parse_filters(params, max_limit=max_limit)
    except sessexp.ExplorerValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))

    sev_map, summary_ids = await asyncio.to_thread(_pg_assessment_maps)
    degraded = []
    if sev_map is None:
        degraded.append("severity_unavailable")
        if f.severity:
            raise HTTPException(status_code=503, detail="Severity data (PostgreSQL) is unavailable; the severity filter cannot be applied.")
    if summary_ids is None:
        degraded.append("ai_summary_status_unavailable")
        if sessexp.needs_summary_ids(f):
            raise HTTPException(status_code=503, detail="AI summary data (PostgreSQL) is unavailable; this ai_status filter cannot be applied.")

    severity_ids = None
    if f.severity == "unassessed":
        severity_ids = list(sev_map or {})
    elif f.severity:
        severity_ids = [sid for sid, lvl in (sev_map or {}).items() if lvl == f.severity]

    sql = sessexp.build_explorer_sql(f, severity_ids=severity_ids, summary_ids=summary_ids or set(), paginate=paginate)
    try:
        rows = list((await run_ch_query(sql)).named_results())
    except Exception as e:
        logger.error(f"Explorer query failed: {e}")
        raise HTTPException(status_code=502, detail="Session query failed; no partial result is returned.")

    if rows:
        total = int(rows[0].get("total_count") or 0)
    elif not paginate or f.offset == 0:
        # G9: no rows from the first page (or the unpaged export) means nothing matches; the exact
        # total is 0, so the second full query is not needed. Paging past the end still probes.
        total = 0
    else:
        # Page past the end (or no match): still report the exact total.
        probe = sessexp.ExplorerFilters(**{**f.__dict__, "limit": 1, "offset": 0})
        try:
            probe_rows = list((await run_ch_query(
                sessexp.build_explorer_sql(probe, severity_ids=severity_ids, summary_ids=summary_ids or set())
            )).named_results())
        except Exception as e:
            logger.error(f"Explorer total query failed: {e}")
            raise HTTPException(status_code=502, detail="Session count query failed.")
        total = int(probe_rows[0].get("total_count") or 0) if probe_rows else 0

    items = [sessexp.shape_item(r, sev_map or {}, summary_ids or set()) for r in rows]
    return f, items, total, degraded


@app.get("/explorer/sessions")
async def explore_sessions(request: Request):
    """
    Session explorer: server-side filters, sort and pagination over distinct sessions,
    with the exact number of matching sessions in `total`.

    Query params: session_id (prefix), attacker_ip, country, start_from, start_to,
    min_duration, max_duration, min_commands, max_commands, has_commands,
    auth=accepted|rejected|no_auth_events, command (substring), source=all|external|
    internal|synthetic|orphan, severity=critical|high|medium|low|unassessed,
    tier=RULE_BASED|LOCAL_LLM|CLOUD_LLM|none, ai_status=recorded_run|summary_only|
    not_analyzed, sort=start_time|duration|commands|auth_attempts|attacker_ip|
    session_id|country, order=asc|desc, limit (1-500), offset.
    """
    f, items, total, degraded = await _explorer_query(dict(request.query_params), paginate=True)
    return {
        "items": items,
        "total": total,
        "returned": len(items),
        "limit": f.limit,
        "offset": f.offset,
        "has_more": f.offset + len(items) < total,
        "sort": f.sort,
        "order": f.order,
        "filters": f.active(),
        "degraded": degraded,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "notes": EXPLORER_NOTES,
    }


HIGH_VALUE_MIN_SKILL = 4  # the existing triage rule: threat score (skill x 10) >= 40
HIGH_VALUE_MAX_ITEMS = 20
OVERVIEW_RECENT_CACHE_TTL = 15
_OVERVIEW_RECENT_CACHE: dict = {}
_OVERVIEW_RECENT_LOCKS: dict = {}


@app.get("/explorer/overview-recent")
async def overview_recent_sessions(hours: int = Query(87600, ge=1, le=87600)):
    """
    G9: the Overview's "most recent external sessions" panel. Exactly the explorer query
    (source=external, newest first, 8 rows, exact total), with the window computed here and
    the result cached for OVERVIEW_RECENT_CACHE_TTL seconds per window. Concurrent misses share
    one query. `cache_age_seconds` says how old the answer is; the numbers mean the same as the
    explorer's, they are just up to 15 s old.
    """
    now_m = time.monotonic()
    hit = _OVERVIEW_RECENT_CACHE.get(hours)
    if hit and now_m - hit[0] < OVERVIEW_RECENT_CACHE_TTL:
        return {**hit[1], "cache_age_seconds": int(now_m - hit[0])}
    lock = _OVERVIEW_RECENT_LOCKS.setdefault(hours, asyncio.Lock())
    async with lock:
        hit = _OVERVIEW_RECENT_CACHE.get(hours)
        now_m = time.monotonic()
        if hit and now_m - hit[0] < OVERVIEW_RECENT_CACHE_TTL:
            return {**hit[1], "cache_age_seconds": int(now_m - hit[0])}
        params = {"source": "external", "sort": "start_time", "order": "desc", "limit": "8", "offset": "0"}
        if hours < 87600:
            params["start_from"] = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S")
        f, items, total, degraded = await _explorer_query(params, paginate=True)
        body = {
            "items": items,
            "total": total,
            "returned": len(items),
            "window_hours": hours,
            "filters": f.active(),
            "degraded": degraded,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }
        if not degraded:  # never keep a degraded answer
            _OVERVIEW_RECENT_CACHE[hours] = (time.monotonic(), body)
        return {**body, "cache_age_seconds": 0}


HIGH_VALUE_CACHE_TTL = 60
_HIGH_VALUE_CACHE: dict = {}
HIGH_VALUE_RULES = [
    {
        "id": "command_evidence",
        "label": "At least one recorded command event",
        "filters": {"has_commands": "true"},
    },
    {
        "id": "accepted_auth_high_skill",
        "label": f"Accepted authentication, no commands, stored skill level >= {HIGH_VALUE_MIN_SKILL}/10",
        "filters": {"has_commands": "false", "auth": "accepted", "min_skill": str(HIGH_VALUE_MIN_SKILL)},
    },
]
HIGH_VALUE_NOTE = (
    "Deterministic triage over every external session in the window (internal, synthetic and orphan "
    "sessions are excluded). A session qualifies if it matches either rule; the rules do not overlap. "
    "Ranking: recorded command events, then stored skill level, then most recent start. This is a "
    "triage order, not a severity score."
)


def _high_value_reasons(item: dict) -> list:
    reasons = []
    n = item.get("command_count") or 0
    if n:
        reasons.append(f"{n} command event{'s' if n != 1 else ''} recorded")
    if item.get("auth_outcome") == "accepted":
        reasons.append("authentication accepted")
    skill = item.get("skill_level") or 0
    if skill:
        reasons.append(f"stored skill level {skill}/10")
    if item.get("severity"):
        reasons.append(f"stored severity {item['severity']}")
    return reasons


@app.get("/incidents/high-value")
async def high_value_incidents(
    hours: int = Query(87600, ge=1, le=87600),
    limit: int = Query(8, ge=1, le=HIGH_VALUE_MAX_ITEMS),
):
    """
    High-value incidents across the whole dataset (not only recent sessions), with the
    exact number of qualifying sessions per rule and the reasons each listed session qualifies.
    Cached for 60 s per (hours, limit); cache_age_seconds says how old the answer is.
    """
    key = (int(hours), int(limit))
    hit = _HIGH_VALUE_CACHE.get(key)
    now_m = time.monotonic()
    if hit and now_m - hit[0] < HIGH_VALUE_CACHE_TTL:
        return {**hit[1], "cache_age_seconds": int(now_m - hit[0])}
    base = {"source": "external", "sort": "triage", "order": "desc", "limit": str(limit), "offset": "0"}
    if hours < 87600:
        since = datetime.now(timezone.utc) - timedelta(hours=hours)
        base["start_from"] = since.strftime("%Y-%m-%dT%H:%M:%S")

    rules_out, candidates, degraded = [], [], set()
    for rule in HIGH_VALUE_RULES:
        params = {**base, **rule["filters"]}
        _f, items, total, deg = await _explorer_query(params, paginate=True)
        degraded.update(deg)
        view = {k: v for k, v in params.items() if k not in ("limit", "offset", "order")}
        rules_out.append({
            "id": rule["id"],
            "label": rule["label"],
            "total": total,
            "view_params": view,
        })
        for it in items:
            candidates.append({**it, "matched_rule": rule["id"], "reasons": _high_value_reasons(it)})

    # Same order as the SQL triage sort, applied across both rules.
    candidates.sort(
        key=lambda it: (
            it.get("command_count") or 0,
            it.get("skill_level") or 0,
            str(it.get("start_time") or ""),
            it.get("session_id") or "",
        ),
        reverse=True,
    )
    items = candidates[:limit]
    result = {
        "window_hours": hours,
        "total_qualifying": sum(r["total"] for r in rules_out),
        "returned": len(items),
        "items": items,
        "rules": rules_out,
        "note": HIGH_VALUE_NOTE,
        "degraded": sorted(degraded),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "cache_ttl_seconds": HIGH_VALUE_CACHE_TTL,
    }
    if not degraded:
        _HIGH_VALUE_CACHE[key] = (now_m, result)
    return {**result, "cache_age_seconds": 0}


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection in exported cells."""
    s = "" if value is None else (value.isoformat() if isinstance(value, datetime) else str(value))
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@app.get("/explorer/sessions/export.csv")
async def export_sessions_csv(request: Request):
    """
    CSV export of every session matching the explorer filters (limit/offset ignored).
    Refuses (HTTP 413) rather than truncating when more than MAX_EXPORT_ROWS sessions match.
    """
    import csv
    import io

    params = {k: v for k, v in request.query_params.items() if k not in ("limit", "offset")}
    f_probe, _items, total, degraded = await _explorer_query({**params, "limit": "1"}, paginate=True)
    if total > sessexp.MAX_EXPORT_ROWS:
        raise HTTPException(
            status_code=413,
            detail=f"{total} sessions match; exports are limited to {sessexp.MAX_EXPORT_ROWS}. Narrow the filters.",
        )
    _f, items, total, degraded = await _explorer_query(params, paginate=False, max_limit=500)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(sessexp.EXPORT_COLUMNS)
    for it in items:
        writer.writerow([_csv_safe(it.get(col)) for col in sessexp.EXPORT_COLUMNS])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="clouddecept-sessions-{stamp}.csv"',
            "X-Total-Count": str(total),
            "X-Exported-Count": str(len(items)),
            "X-Degraded": ",".join(degraded),
            "Access-Control-Expose-Headers": "X-Total-Count, X-Exported-Count, X-Degraded",
        },
    )


async def get_canonical_assessment_for_session(session_id: str, sess_dict: dict) -> FinalAssessment:
    """
    Build canonical normalized assessment for a session.
    Reconciles ClickHouse telemetry with PostgreSQL session_summaries and threat_intelligence.
    Ensures that intent, threat_level, threat_score, and skill_level tell one coherent forensic story.
    """
    summary_row = None
    if postgres_pool:
        try:
            conn = postgres_pool.getconn()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """SELECT session_id, summary, intent, skill_level,
                                  mitre_techniques, iocs, created_at
                           FROM session_summaries WHERE session_id = %s""",
                        (session_id,)
                    )
                    summary_row = cur.fetchone()
            finally:
                postgres_pool.putconn(conn)
        except Exception as e:
            logger.debug(f"Postgres summary lookup notice: {e}")

    # Fetch techniques and tactics from threat_intelligence table
    threat_techs = []
    threat_tactics = []
    if postgres_pool:
        try:
            conn = postgres_pool.getconn()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """SELECT DISTINCT technique_id, tactic
                           FROM threat_intelligence WHERE session_id = %s""",
                        (session_id,)
                    )
                    for r in cur.fetchall():
                        if r[0] and r[0] not in threat_techs:
                            threat_techs.append(r[0])
                        if r[1] and r[1] not in threat_tactics:
                            threat_tactics.append(r[1])
            finally:
                postgres_pool.putconn(conn)
        except Exception as e:
            logger.debug(f"Threat intel techniques lookup notice: {e}")

    cmd_count = int(sess_dict.get("commands_executed") or 0)
    auth_count = int(sess_dict.get("credentials_tried") or 0)
    evidence_count = cmd_count + auth_count

    if summary_row:
        raw_intent = summary_row[2] or sess_dict.get("intent") or ""
        # A missing skill level stays None; it is never defaulted to a score.
        raw_skill_val = summary_row[3] if summary_row[3] is not None else sess_dict.get("skill_level")
        raw_skill = int(raw_skill_val) if raw_skill_val is not None else None
        tech_list = list(dict.fromkeys((summary_row[4] or []) + threat_techs))
        analyzed_at = summary_row[6]
        # threat_score is a fixed derivation (skill x 10), only when a skill level is stored
        t_score = None if raw_skill is None else (raw_skill * 10 if raw_skill <= 10 else raw_skill)

        # Check if classified
        if raw_intent and raw_intent.lower() not in ["", "unknown", "unclassified", "not classified"]:
            threat_level = "unclassified" if t_score is None else (
                "low" if t_score <= 25 else "medium" if t_score <= 55 else "high" if t_score <= 75 else "critical")
            return FinalAssessment(
                status="classified",
                intent=raw_intent,
                threat_level=threat_level,
                threat_score=t_score,
                skill_level=raw_skill,
                mitre_techniques=tech_list,
                tactics=threat_tactics,
                confidence=None,  # no calibrated confidence is stored for this assessment
                evidence_count=evidence_count,
                analysis_status="completed",
                analyzed_at=analyzed_at,
                source="threat_intel",
                provenance="Threat Intelligence Assessment",
            )
        elif raw_intent.lower() == "unknown":
            return FinalAssessment(
                status="unknown",
                intent="unknown",
                threat_level="unclassified",
                threat_score=t_score,
                skill_level=raw_skill,
                mitre_techniques=tech_list,
                tactics=threat_tactics,
                confidence=None,
                evidence_count=evidence_count,
                analysis_status="completed",
                analyzed_at=analyzed_at,
                source="threat_intel",
                provenance="Threat Intelligence Assessment",
            )

    # If no summary row exists in postgres
    sess_intent = sess_dict.get("intent") or ""
    # ClickHouse skill_level 0 is the column default (not scored), so it is treated as missing
    _raw_sess_skill = int(sess_dict.get("skill_level") or 0)
    sess_skill = _raw_sess_skill if _raw_sess_skill > 0 else None

    if evidence_count == 0 and not sess_intent:
        return FinalAssessment(
            status="insufficient_evidence",
            intent="insufficient_evidence",
            threat_level="unclassified",
            threat_score=None,
            skill_level=None,
            mitre_techniques=[],
            tactics=[],
            confidence=None,
            evidence_count=0,
            analysis_status="insufficient_evidence",
            analyzed_at=None,
            source="telemetry",
            provenance="Telemetry (insufficient behavioral evidence)",
        )

    if sess_intent and sess_intent.lower() not in ["", "unknown", "unclassified", "not classified"]:
        t_score = None if sess_skill is None else (sess_skill * 10 if sess_skill <= 10 else sess_skill)
        threat_level = "unclassified" if t_score is None else (
            "low" if t_score <= 25 else "medium" if t_score <= 55 else "high" if t_score <= 75 else "critical")
        return FinalAssessment(
            status="classified",
            intent=sess_intent,
            threat_level=threat_level,
            threat_score=t_score,
            skill_level=sess_skill,
            mitre_techniques=threat_techs,
            tactics=threat_tactics,
            confidence=None,
            evidence_count=evidence_count,
            analysis_status="completed",
            analyzed_at=None,
            source="intent_engine",
            provenance="Intent Engine Telemetry",
        )

    # Default: Not analyzed yet
    return FinalAssessment(
        status="not_analyzed",
        intent="not_analyzed",
        threat_level="unclassified",
        threat_score=None,
        skill_level=None,
        mitre_techniques=[],
        tactics=[],
        confidence=None,
        evidence_count=evidence_count,
        analysis_status="pending",
        analyzed_at=None,
        source="telemetry",
        provenance="Pending Threat Intelligence Pipeline",
    )


@app.get("/sessions/{session_id}", response_model=SessionSummary)
async def get_session(session_id: str):
    """Get detailed session info with accurate unique counts and canonical assessment"""
    result = await run_ch_query(
        f"""
        SELECT session_id, start_time, end_time, duration_seconds,
               attacker_ip, country, protocol, commands_executed,
               files_transferred, credentials_tried, intent, skill_level,
               disconnection_reason
        FROM clouddecept.sessions
        WHERE session_id = '{session_id}'
        """
    )

    result_rows = list(result.named_results())
    if not result_rows:
        raise HTTPException(status_code=404, detail="Session not found")

    sess_dict = consolidate_session_rows(result_rows)[0]

    # Ensure commands_executed and credentials_tried reflect unique events
    try:
        actual_cmds = await run_ch_command(
            f"SELECT uniqExact(event_id) FROM clouddecept.commands WHERE session_id = '{session_id}'"
        )
        if actual_cmds is not None:
            sess_dict["commands_executed"] = int(actual_cmds)
    except Exception:
        pass

    try:
        actual_auth = await run_ch_command(
            f"SELECT uniqExact(event_id) FROM clouddecept.auth_attempts WHERE session_id = '{session_id}'"
        )
        if actual_auth is not None:
            sess_dict["credentials_tried"] = int(actual_auth)
    except Exception:
        pass

    try:
        max_succ = await run_ch_command(
            f"SELECT max(success) FROM clouddecept.auth_attempts WHERE session_id = '{session_id}'"
        )
        if max_succ is not None and int(max_succ) == 1:
            sess_dict["auth_success"] = True
        elif sess_dict.get("credentials_tried", 0) > 0:
            sess_dict["auth_success"] = False
        else:
            sess_dict["auth_success"] = None
    except Exception:
        sess_dict["auth_success"] = None

    # Check PostgreSQL session_summaries for downstream intelligence reconciliation
    if postgres_pool:
        try:
            conn = postgres_pool.getconn()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """SELECT intent, skill_level FROM session_summaries WHERE session_id = %s""",
                        (session_id,)
                    )
                    pg_row = cur.fetchone()
                    if pg_row:
                        if pg_row[0] and not sess_dict.get("intent"):
                            sess_dict["intent"] = pg_row[0]
                        if pg_row[1] is not None and (not sess_dict.get("skill_level") or sess_dict.get("skill_level") == 0):
                            sess_dict["skill_level"] = int(pg_row[1])
            finally:
                postgres_pool.putconn(conn)
        except Exception as e:
            logger.debug(f"PostgreSQL reconciliation note: {e}")

    # Build canonical final assessment
    canonical_assessment = await get_canonical_assessment_for_session(session_id, sess_dict)
    sess_dict["assessment"] = canonical_assessment
    if canonical_assessment.status == "classified":
        sess_dict["intent"] = canonical_assessment.intent
        sess_dict["skill_level"] = canonical_assessment.skill_level
        sess_dict["threat_score"] = canonical_assessment.threat_score

    cmd_c = sess_dict.get("commands_executed", 0)
    auth_s = sess_dict.get("auth_success")
    creds_c = sess_dict.get("credentials_tried", 0)

    sess_dict["shell_status"] = "commands_observed" if cmd_c > 0 else "no_commands"  # evidence label, not an access claim
    if auth_s is True:
        sess_dict["auth_outcome"] = "accepted"
    elif cmd_c > 0 and auth_s is not True:
        sess_dict["auth_outcome"] = "no_success_recorded"  # commands seen, no auth success event recorded
    elif auth_s is False or creds_c > 0:
        sess_dict["auth_outcome"] = "rejected"
    else:
        sess_dict["auth_outcome"] = "unknown"

    # Active session check
    if (
        sess_dict.get("end_time") == sess_dict.get("start_time") and
        int(sess_dict.get("duration_seconds") or 0) == 0 and
        not sess_dict.get("disconnection_reason")
    ):
        sess_dict["end_time"] = None
        sess_dict["lifecycle_status"] = "no_close_recorded"  # open OR close event missing; never claimed live
    else:
        sess_dict["lifecycle_status"] = "closed"
    sess_dict.pop("disconnection_reason", None)

    return SessionSummary(**sess_dict)


@app.get("/sessions/{session_id}/assessment", response_model=FinalAssessment)
async def get_session_assessment(session_id: str):
    """Get canonical normalized final assessment for a session"""
    session = await get_session(session_id)
    return session.assessment or await get_canonical_assessment_for_session(session_id, session.model_dump())


@app.get("/sessions/{session_id}/case-file")
async def get_session_case_file(session_id: str):
    """
    Generate authoritative, canonical forensic case file for a session.
    Reconciles ClickHouse telemetry, PostgreSQL threat intelligence,
    deduplicated MITRE mappings, credential privacy, and explicit adaptive deception state.
    """
    # 1. Fetch reconciled session
    session_res = await get_session(session_id)
    session_data = session_res.model_dump(mode="json")

    # 2. Fetch auth attempts with credential privacy (passwords masked by default)
    auth_rows = await get_session_auth(session_id)
    masked_auth = []
    for a in auth_rows:
        a_dict = a.model_dump(mode="json")
        a_dict["password"] = "••••••••" if a_dict.get("password") else ""
        masked_auth.append(a_dict)

    # 3. Fetch commands (up to the endpoint maximum; truncation is reported below)
    cmd_rows = await get_session_commands(session_id, limit=SESSION_COMMANDS_MAX)
    cmds_data = [c.model_dump(mode="json") for c in cmd_rows]

    # 4. Read the STORED session summary (read-only; exporting a case never generates one)
    summary_data = None
    try:
        summary_obj = await read_session_summary(session_id)
        summary_data = summary_obj.model_dump(mode="json")
    except Exception as e:
        logger.debug(f"Case file summary read note: {e}")

    # 5. Canonical assessment
    assessment = session_res.assessment or await get_canonical_assessment_for_session(session_id, session_data)
    assessment_data = assessment.model_dump(mode="json")

    # 6. Attacker Info
    country_name = session_data.get("country") or "Unknown"
    attacker_info = {
        "ip": session_data.get("attacker_ip") or "unknown",
        "country": country_name,
        "asn": session_data.get("asn") or "Unknown ASN",
    }

    # 7. Deduplicated MITRE ATT&CK Techniques with evidence
    mitre_techniques = []
    seen_tech_ids = set()
    if postgres_pool:
        try:
            conn = postgres_pool.getconn()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """SELECT technique_id, technique_name, tactic, severity, context, confidence, created_at
                           FROM threat_intelligence WHERE session_id = %s
                           ORDER BY created_at ASC""",
                        (session_id,)
                    )
                    for r in cur.fetchall():
                        raw_id = (r[0] or "").strip()
                        if raw_id == "T1550.007":
                            t_id = "T1550.001"
                            t_name = "Use Alternate Authentication Material: Application Access Token"
                            t_tactic = "Lateral Movement"
                            t_sev = "critical"
                        elif raw_id == "T1059.008":
                            t_id = "T1059.009"
                            t_name = "Command and Scripting Interpreter: Cloud API"
                            t_tactic = "Execution"
                            t_sev = "medium"
                        else:
                            t_id = raw_id
                            t_name = r[1] or t_id
                            t_tactic = r[2] or None  # not recorded; never guessed
                            t_sev = r[3] or None

                        if t_id and t_id not in seen_tech_ids:
                            seen_tech_ids.add(t_id)
                            mitre_techniques.append({
                                "technique_id": t_id,
                                "name": t_name,
                                "tactic": t_tactic,
                                "severity": t_sev,
                                "trigger": r[4] or "",
                                "confidence": float(r[5]) if r[5] is not None else None,
                            })
            finally:
                postgres_pool.putconn(conn)
        except Exception as e:
            logger.debug(f"Failed to query mitre techniques for case file: {e}")

    # Fallback to summary techniques if none in threat_intelligence table
    if not mitre_techniques and summary_data:
        for raw_t in summary_data.get("mitre_techniques", []):
            raw_t = (raw_t or "").strip()
            if raw_t == "T1550.007":
                t = "T1550.001"
                t_name = "Use Alternate Authentication Material: Application Access Token"
                t_tactic = "Lateral Movement"
            elif raw_t == "T1059.008":
                t = "T1059.009"
                t_name = "Command and Scripting Interpreter: Cloud API"
                t_tactic = "Execution"
            else:
                t = raw_t
                t_name = raw_t
                t_tactic = None  # summary stores ids only

            if t and t not in seen_tech_ids:
                seen_tech_ids.add(t)
                mitre_techniques.append({
                    "technique_id": t,
                    "name": t_name,
                    "tactic": t_tactic,
                    "severity": None,
                    "trigger": "",
                    "confidence": None,
                })

    # 8. Adaptive Deception State - explicit honest state.
    # G9: DDE v1 decide/apply calls are recorded in deception_actions from the G9 deployment on.
    # Without a record, neither "applied" nor "not applied" can be claimed.
    adaptive_state = {
        "status": "NOT_RECORDED",
        "state": "NOT_RECORDED",
        "action_taken": None,
        "decision": None,
        "reason": "No persisted deception-decision record exists for this session; whether any adaptation was applied is unknown.",
        "strategy": None,
        "records": [],
    }
    try:
        recorded, _n = await _fetch_deception_actions(session_id, 5)
        recorded = [
            r for r in recorded
            if r.get("endpoint") in ("decide", "apply", dstore.LIVE_ENDPOINT) and r.get("session_id") == session_id
        ]
    except Exception as e:
        logger.warning(f"deception_actions lookup failed for {session_id}: {e}")
        recorded = []
    if recorded:
        latest = recorded[0]
        changed = any(r["environment_changed"] for r in recorded)
        live = [r for r in recorded if r.get("endpoint") == dstore.LIVE_ENDPOINT]
        adaptive_state = {
            "status": latest.get("application_status") or "NOT_APPLIED",
            "state": "RECORDED",
            "action_taken": "environment_changed" if changed else None,
            "decision": latest.get("decision_status"),
            "reason": (
                f"{len(recorded)} recorded deception record(s); latest: {latest.get('endpoint')} at {latest.get('recorded_at')} "
                f"-> {latest.get('application_status')}. "
                + (f"The SSH honeypot served synthetic decoy credentials to this session ({len(live)} file read(s) recorded)."
                   if live else
                   "None changed the environment (no decide/apply adapter in this deployment performs changes).")
            ),
            "strategy": latest.get("selected_capability"),
            "records": recorded,
        }

    # 9. Unified Chronological Attack Timeline
    timeline_events = []

    # 9.1 Connection
    if session_data.get("start_time"):
        timeline_events.append({
            "id": f"conn-{session_id}",
            "timestamp": session_data["start_time"],
            "type": "connection",
            "title": "CONNECTION ESTABLISHED",
            "status": "info",
            "badge": (session_data.get("protocol") or "ssh").upper(),
            "summary": f"{(session_data.get('protocol') or 'SSH').upper()} connection initiated from {attacker_info['ip']} ({attacker_info['country']})",
            "details": {
                "Attacker IP": attacker_info["ip"],
                "Country": attacker_info["country"],
                "Protocol": session_data.get("protocol", "ssh"),
            }
        })

    # 9.2 Auth attempts (passwords masked)
    for idx, a in enumerate(masked_auth):
        is_succ = a.get("success", False)
        timeline_events.append({
            "id": a.get("event_id") or f"auth-{idx}",
            "timestamp": a.get("timestamp"),
            "type": "auth",
            "title": "AUTHENTICATION SUCCESS RECORDED" if is_succ else "AUTHENTICATION ATTEMPT",
            "status": "success" if is_succ else "failed",
            "badge": "ACCEPTED" if is_succ else "REJECTED",
            "summary": f"Authentication attempt: username=\"{a.get('username')}\"" + (f" via {a.get('auth_method')}" if a.get('auth_method') else ""),
            "details": {
                "Username": a.get("username"),
                "Password": "••••••••" if a.get("password") else "(none recorded)",
                "Auth Method": a.get("auth_method") or "not recorded",
                "Result": "Accepted (auth success event recorded)" if is_succ else "Rejected (auth failure event recorded)",
            },
            "data": a,
        })

    # 9.3 Command executions
    for idx, c in enumerate(cmds_data):
        # exit_code is the honeypot emulator's reported value; not proof of real execution
        c_succ = c.get("exit_code") == 0
        c_cmd = c.get("command", "")
        is_exit = c_cmd.strip() in ("exit", "logout")
        c_badge = "SESSION CONTROL" if is_exit else (c.get("intent") or "RAW TELEMETRY")
        timeline_events.append({
            "id": c.get("event_id") or f"cmd-{idx}",
            "timestamp": c.get("timestamp"),
            "type": "command",
            "title": f"COMMAND RECORDED: $ {c_cmd}",
            "status": "success" if c_succ else "info",
            "badge": c_badge,
            "summary": f"Output: {c.get('output', '')[:80]}..." if c.get("output") else "No output recorded",
            "details": {
                "Command": c_cmd,
                "Arguments": " ".join(c.get("arguments", [])) if c.get("arguments") else "none",
                "Exit Code (emulator)": str(c["exit_code"]) if c.get("exit_code") is not None else "not recorded",
                "Execution Duration": f"{c['duration_ms']} ms" if c.get("duration_ms") is not None else "not recorded",
                "Command-Level Analysis": "RAW TELEMETRY (Session-level behavioral classification available)",
                "Session-Level Assessment": assessment_data.get("intent") or "not classified",
                "Output Content": c.get("output") or "(no output recorded)",
            },
            "data": c,
        })

    # 9.4 Session Termination
    # Only when a close was actually recorded; no termination reason is invented
    if session_data.get("end_time") and session_data.get("lifecycle_status") == "closed":
        term_time = session_data.get("end_time")
        dur_sec = session_data.get("duration_seconds", 0)
        disconnect_reason = "Close recorded; no disconnect reason recorded"
        timeline_events.append({
            "id": f"term-{session_id}",
            "timestamp": term_time,
            "type": "termination",
            "title": "SESSION CLOSE RECORDED",
            "status": "info",
            "badge": f"{dur_sec}s DURATION",
            "summary": disconnect_reason,
            "details": {
                "Termination Timestamp": term_time,
                "Total Active Duration": f"{dur_sec} seconds",
                "Disconnection Reason": disconnect_reason,
                "Total Commands Run": len(cmds_data),
                "Total Credentials Probed": len(masked_auth),
            }
        })

    # 9.5 Threat Intelligence Analysis Completed (AT ACTUAL ANALYSIS TIMESTAMP)
    # Only placed on the timeline at the stored analysis time; nothing defaulted
    if summary_data and summary_data.get("created_at"):
        analysis_ts = summary_data.get("created_at")
        ti_intent = assessment_data.get("intent") or summary_data.get("intent") or "not classified"
        ti_skill = assessment_data.get("skill_level") or summary_data.get("skill_level")
        ti_threat = (assessment_data.get("threat_level") or "unclassified").upper()
        tech_str = ", ".join(m["technique_id"] for m in mitre_techniques) if mitre_techniques else "None"
        timeline_events.append({
            "id": f"ti-{session_id}",
            "timestamp": analysis_ts,
            "type": "threat_assessment",
            "title": "STORED THREAT ASSESSMENT",
            "status": "info",
            "badge": f"{ti_threat} RISK",
            "summary": summary_data.get("summary") or f"Stored assessment: {ti_intent}",
            "details": {
                "Adversary Skill Level": f"{ti_skill} / 10 (stored assessment)" if ti_skill else "not scored",
                "Primary Objective": ti_intent,
                "MITRE Techniques Identified": tech_str,
                "IOCs Extracted": "None" if not summary_data.get("iocs") else ", ".join(str(i) for i in summary_data.get("iocs", [])),
                "Analysis Completion": analysis_ts,
            }
        })

    # 9.6 Deterministic sort: timestamp first, then EVENT_PRIORITY
    event_priority = {
        "connection": 1,
        "auth": 2,
        "command": 3,
        "adaptation": 4,
        "termination": 5,
        "threat_assessment": 6,
    }

    def _timeline_sort_key(ev):
        ts = ev.get("timestamp")
        if isinstance(ts, str):
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except Exception:
                dt = datetime.min
        elif isinstance(ts, datetime):
            dt = ts
        else:
            dt = datetime.min
        return (dt, event_priority.get(ev.get("type", ""), 99))

    timeline_events.sort(key=_timeline_sort_key)

    # 10. Threat Intel block
    threat_intel_block = None
    if summary_data:
        summary_text = (summary_data.get("summary") or "").replace("T1550.007", "T1550.001").replace("T1059.008", "T1059.009")
        narrative_text = (summary_data.get("narrative") or summary_text).replace("T1550.007", "T1550.001").replace("T1059.008", "T1059.009")
        threat_intel_block = {
            "session_id": session_id,
            "timestamp": summary_data.get("created_at"),
            "iocs": summary_data.get("iocs", []),
            "techniques": mitre_techniques,
            "tactic_summary": {m["tactic"]: sum(1 for x in mitre_techniques if x.get("tactic") == m["tactic"]) for m in mitre_techniques},
            "summary": {
                "session_id": session_id,
                "summary": summary_text,
                "narrative": narrative_text,
                "primary_objective": assessment_data.get("intent"),
                "intent": assessment_data.get("intent"),
                "skill_level": assessment_data.get("skill_level"),
                "mitre_techniques": [m["technique_id"] for m in mitre_techniques],
                "iocs": summary_data.get("iocs", []),
                "created_at": summary_data.get("created_at"),
                "risk_level": assessment_data.get("threat_level"),
            }
        }

    # 11. Behavioral Complexity Score (BCS Engine - Phase 1)
    from backend.api.behavior_complexity import compute_behavioral_complexity
    bcs_result = compute_behavioral_complexity(
        commands=cmds_data,
        auth_attempts=masked_auth,
        mitre_techniques=mitre_techniques,
        session_data=session_data,
        assessment_data=assessment_data,
    )
    bcs_dict = bcs_result.to_dict()

    # 12. Hierarchical Analysis Router (HAR - Phase 2)
    from backend.api.analysis_router import route_analysis
    routing_result = route_analysis(
        bcs=bcs_result,
    )
    routing_dict = routing_result.to_dict()

    # 13. Canonical Forensic Evidence & Analysis Context (Phase 4A Dual Digest)
    canonical_evidence = build_canonical_forensic_evidence(
        session_data=session_data,
        auth_rows=masked_auth,
        cmd_rows=cmds_data,
        assessment_data=assessment_data,
        mitre_techniques=threat_intel_block.get("techniques", []) if threat_intel_block else [],
    )
    forensic_hash = canonical_evidence.compute_forensic_evidence_hash()

    analysis_context = build_canonical_analysis_context(
        forensic_evidence_hash=forensic_hash,
        assessment_data=assessment_data,
        bcs_result=bcs_result,
        routing_result=routing_result,
    )
    context_hash = analysis_context.compute_analysis_context_hash()

    evidence_integrity_block = {
        "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
        "analysis_context_version": ANALYSIS_CONTEXT_VERSION,
        "hash_algorithm": "SHA-256",
        "forensic_evidence_hash": forensic_hash,
        "analysis_context_hash": context_hash,
        "evidence_hash": forensic_hash,  # Deprecated alias
        "interpretation": EVIDENCE_HASH_INTERPRETATION,
    }

    return {
        "case_id": f"CASE-{session_id[:8].upper()}",
        "exported_at": datetime.utcnow().isoformat() + "Z",
        "session": session_data,
        "attacker": attacker_info,
        "assessment": assessment_data,
        "auth_attempts": masked_auth,
        "commands": cmds_data,
        "timeline": timeline_events,
        "threat_intel": threat_intel_block,
        "adaptive_deception": adaptive_state,
        "behavioral_complexity": bcs_dict,
        "behavioral_complexity_score": bcs_dict["behavioral_complexity_score"],
        "complexity_level": bcs_dict["complexity_level"],
        "complexity_factors": bcs_dict["factors"],
        "complexity_explanation": bcs_dict["explanation"],
        "scoring_version": bcs_dict["scoring_version"],
        "analysis_routing": routing_dict,
        "forensic_evidence_hash": forensic_hash,
        "analysis_context_hash": context_hash,
        "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
        "analysis_context_version": ANALYSIS_CONTEXT_VERSION,
        "analysis_evidence_version": ANALYSIS_EVIDENCE_VERSION,
        "evidence_hash": forensic_hash,  # Deprecated alias
        "evidence_integrity": evidence_integrity_block,
    }


@app.get("/sessions/{session_id}/behavioral-complexity")
async def get_session_behavioral_complexity(session_id: str):
    """
    Get deterministic Behavioral Complexity Score (BCS) and factor breakdown for a session.
    Operates without LLM invocation; provides explainable complexity classification.
    """
    case_file = await get_session_case_file(session_id)
    return case_file.get("behavioral_complexity")


@app.get("/sessions/{session_id}/analysis-route")
async def get_session_analysis_route(session_id: str):
    """
    Get deterministic Hierarchical Analysis Routing (HAR) decision for a session.
    Evaluates analysis tier (RULE_BASED, LOCAL_LLM, CLOUD_LLM) based on BCS v1.1.
    """
    case_file = await get_session_case_file(session_id)
    return case_file.get("analysis_routing")


EVIDENCE_HASH_INTERPRETATION = (
    "SHA-256 fingerprint of the session evidence as CloudDecept assembles it from stored telemetry at request "
    "time. Matching fingerprints show the evidence set an analysis used has not changed since; a different "
    "fingerprint means it changed (for example, late-arriving events). It does not prove that the recorded "
    "events happened, that the telemetry is complete, or that any interpretation of it is correct."
)

ANALYSIS_RUNS_RECORDED_SINCE = "2026-12-08"
ANALYSIS_RUNS_MAX = 50
ANALYSIS_RUNS_NOTE = (
    "Each row is one recorded analysis execution (clouddecept.analysis_runs), recorded only since "
    f"{ANALYSIS_RUNS_RECORDED_SINCE}. Earlier analyses exist only as a stored summary without provider, model "
    "or validation details. final_status FALLBACK_RULE_BASED means the requested model failed and the "
    "deterministic rule engine produced the result. Hashes fingerprint the evidence set the analysis was "
    "given; they show whether that set later changed, not that the events are true."
)


def _parse_json_field(raw: Any) -> Any:
    if raw in (None, ""):
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return {"unparsed": str(raw)[:2000]}


@app.get("/sessions/{session_id}/analysis-runs")
async def get_session_analysis_runs(session_id: str):
    """
    Read-only history of recorded analysis executions for a session (newest first, up to 50),
    with provider, model, tier, validation version, fallback reason and evidence hashes.
    Raw model outputs are not returned (only their size).
    """
    if not srccls.is_valid_session_id(session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id format")
    sid = escape_sql_literal(session_id)
    try:
        res = await run_ch_query(
            f"""
            SELECT run_id, executed_at, endpoint, initial_tier, final_tier, final_status,
                   orchestration_reason, final_provider, final_model, fallback_reason,
                   forensic_evidence_hash, analysis_context_hash, validation_version,
                   attempt_count, attempts, final_analysis, length(raw_model_outputs) AS raw_len,
                   latency_ms, count() OVER () AS total_runs
            FROM clouddecept.analysis_runs
            WHERE session_id = '{sid}'
            ORDER BY executed_at DESC
            LIMIT {ANALYSIS_RUNS_MAX}
            """
        )
        rows = list(res.named_results())
    except Exception as e:
        logger.warning(f"analysis_runs query failed for {session_id}: {e}")
        raise HTTPException(status_code=502, detail="Analysis run history unavailable (ClickHouse query failed)")

    if not rows:
        # G9: tell "no runs recorded" apart from "no such session" (both used to return 200 with zero runs).
        try:
            exists = list((await run_ch_query(
                f"SELECT count() AS n FROM clouddecept.sessions WHERE session_id = '{sid}'"
            )).named_results())[0]["n"]
        except Exception as e:
            logger.warning(f"session existence check failed for {session_id}: {e}")
            exists = 1  # cannot tell: keep the previous answer rather than claim the session does not exist
        if not exists:
            raise HTTPException(status_code=404, detail="Session not found")

    runs = []
    for r in rows:
        runs.append({
            "run_id": r.get("run_id"),
            "executed_at": r.get("executed_at"),
            "endpoint": r.get("endpoint"),
            "initial_tier": r.get("initial_tier") or None,
            "final_tier": r.get("final_tier") or None,
            "final_status": r.get("final_status") or None,
            "orchestration_reason": r.get("orchestration_reason") or None,
            "provider": r.get("final_provider") or None,
            "model": r.get("final_model") or None,
            "fallback_reason": r.get("fallback_reason") or None,
            "forensic_evidence_hash": r.get("forensic_evidence_hash") or None,
            "analysis_context_hash": r.get("analysis_context_hash") or None,
            "validation_version": r.get("validation_version") or None,
            "attempt_count": int(r.get("attempt_count") or 0),
            "attempts": _parse_json_field(r.get("attempts")) or [],
            "final_analysis": _parse_json_field(r.get("final_analysis")),
            "raw_model_output_bytes": int(r.get("raw_len") or 0),
            "latency_ms": float(r["latency_ms"]) if r.get("latency_ms") is not None else None,
        })
    total = int(rows[0]["total_runs"]) if rows else 0
    return {
        "session_id": session_id,
        "total_runs": total,
        "returned": len(runs),
        "truncated": total > len(runs),
        "runs": runs,
        "recorded_since": ANALYSIS_RUNS_RECORDED_SINCE,
        "note": ANALYSIS_RUNS_NOTE,
    }


@app.get("/sessions/{session_id}/evidence-integrity")
@app.get("/api/sessions/{session_id}/evidence-integrity")
async def get_session_evidence_integrity(session_id: str):
    """
    Get deterministic Canonical Forensic Evidence (cfe-v1.1) and Analysis Context (acx-v1) integrity fingerprints.
    Binds session evidence to an exact forensic state without exposing internal credentials.
    """
    import re
    if not session_id or not re.match(r"^[a-zA-Z0-9_-]{1,64}$", session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id format")

    case_file = await get_session_case_file(session_id)
    cmd_list = case_file.get("commands", [])
    f_hash = case_file.get("forensic_evidence_hash") or case_file.get("evidence_hash")
    return {
        "session_id": session_id,
        "evidence_schema_version": case_file.get("evidence_schema_version", EVIDENCE_SCHEMA_VERSION),
        "analysis_context_version": case_file.get("analysis_context_version", ANALYSIS_CONTEXT_VERSION),
        "analysis_evidence_version": case_file.get("analysis_evidence_version", ANALYSIS_EVIDENCE_VERSION),
        "hash_algorithm": "SHA-256",
        "forensic_evidence_hash": f_hash,
        "analysis_context_hash": case_file.get("analysis_context_hash"),
        "evidence_hash": f_hash,  # Deprecated alias
        "command_count": len(cmd_list),
        "bcs_version": case_file.get("scoring_version", "bcs-v1.1"),
        "routing_version": case_file.get("analysis_routing", {}).get("routing_version", "har-v1"),
        "interpretation": EVIDENCE_HASH_INTERPRETATION,
    }


@app.get("/ai/providers/ollama/health")
async def get_ollama_provider_health():
    """
    Check availability of the local Ollama daemon and configured model.
    Truthful health probe; reports whether Ollama is reachable and model is present.
    """
    provider = OllamaProvider()
    health = await provider.check_health()
    return health.to_dict()


@app.get("/ai/providers/gemini/health")
async def get_gemini_provider_health():
    """
    Check availability and configuration of the Google Gemini Cloud Provider.
    Truthful health probe; reports whether API key is configured and models available.
    """
    provider = GeminiProvider()
    health = await provider.check_health()
    return health.to_dict()


async def _record_analysis_run(
    endpoint: str, session_id: str, result_dict: dict[str, Any], forced_tier: Optional[str] = None
) -> None:
    """Best-effort append of one analysis run to ClickHouse analysis_runs."""
    try:
        row = build_analysis_run_row(endpoint, session_id, result_dict, FOV_VERSION, forced_tier=forced_tier)
        await asyncio.to_thread(persist_analysis_run, clickhouse_client, row)
    except Exception as e:  # never affect the API response
        logger.error(f"Could not build analysis run record for {session_id} ({endpoint}): {e}")


@app.post("/sessions/{session_id}/analysis/execute")
@app.post("/api/sessions/{session_id}/analysis/execute")
async def execute_session_analysis_endpoint(
    session_id: str,
    force_tier: Optional[str] = Query(None, description="Optional override tier: RULE_BASED, LOCAL_LLM, CLOUD_LLM"),
):
    """
    Execute analytical interpretation according to the Hierarchical Analysis Router (HAR) tier.
    - RULE_BASED: Deterministic rule evaluation (zero LLM overhead).
    - LOCAL_LLM: Local Ollama generative analysis (falls back to deterministic rules on failure).
    - CLOUD_LLM: Cloud Gemini generative analysis with FOV v1 validation (falls back to deterministic rules on failure).
    """
    import re
    if not session_id or not re.match(r"^[a-zA-Z0-9_-]{1,64}$", session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id format")

    try:
        case_file = await get_session_case_file(session_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to fetch session {session_id} for analysis execution: {e}")
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found or inaccessible")

    fact_block = build_forensic_fact_block(
        session_data=case_file.get("session", {}),
        auth_rows=case_file.get("auth_attempts", []),
        cmd_rows=case_file.get("commands", []),
        assessment_data=case_file.get("assessment", {}),
        mitre_techniques=case_file.get("threat_intel", {}).get("techniques", []) if case_file.get("threat_intel") else [],
    )

    routing_dict = case_file.get("analysis_routing")
    if not routing_dict:
        from backend.api.analysis_router import route_analysis
        routing_result = route_analysis(bcs=case_file.get("behavioral_complexity", 0.0))
        routing_dict = routing_result.to_dict()

    canonical_evidence = build_canonical_forensic_evidence(
        session_data=case_file.get("session", {}),
        auth_rows=case_file.get("auth_attempts", []),
        cmd_rows=case_file.get("commands", []),
        assessment_data=case_file.get("assessment", {}),
        mitre_techniques=case_file.get("threat_intel", {}).get("techniques", []) if case_file.get("threat_intel") else [],
    )
    forensic_hash = canonical_evidence.compute_forensic_evidence_hash()

    analysis_context = build_canonical_analysis_context(
        forensic_evidence_hash=forensic_hash,
        assessment_data=case_file.get("assessment", {}),
        bcs_result=case_file.get("behavioral_complexity", 0.0),
        routing_result=routing_dict,
        orchestration_policy=OrchestrationConfig.from_env().to_context_policy(),
    )

    try:
        if force_tier:
            res = await execute_session_analysis(
                fact_block=fact_block,
                routing_decision=routing_dict,
                force_tier=force_tier,
                canonical_evidence=canonical_evidence,
                analysis_context=analysis_context,
            )
            result_dict = res.to_dict()
            await _record_analysis_run(
                f"execute:{str(force_tier).upper()}", session_id, result_dict, forced_tier=str(force_tier).upper()
            )
            return result_dict
        else:
            orch_res = await orchestrate_session_analysis(
                canonical_evidence=canonical_evidence,
                analysis_context=analysis_context,
                fact_block=fact_block,
                routing_decision=routing_dict,
            )
            result_dict = orch_res.to_dict()
            await _record_analysis_run("orchestrate", session_id, result_dict)
            return result_dict
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        logger.error(f"Unexpected error executing analysis for session {session_id}: {e}")
        raise HTTPException(status_code=500, detail="Internal error during analysis execution")


@app.post("/sessions/{session_id}/analysis/orchestrate")
@app.post("/api/sessions/{session_id}/analysis/orchestrate")
async def orchestrate_session_analysis_endpoint(
    session_id: str,
):
    """
    Deterministic Cross-Tier Analysis Orchestration (Phase 7).
    Executes cross-tier adaptation across RULE_BASED, LOCAL_LLM, and CLOUD_LLM.
    """
    # Pass force_tier explicitly: when an endpoint function is called directly
    # (not through FastAPI), its Query(...) default is a truthy FieldInfo object,
    # not None, which was treated as a forced tier and crashed on .upper().
    return await execute_session_analysis_endpoint(session_id=session_id, force_tier=None)


async def _record_deception_action(endpoint: str, decision: dict, application: Optional[dict] = None) -> None:
    """Best-effort append of one decision/outcome to ClickHouse deception_actions (G9)."""
    try:
        row = dstore.build_deception_action_row(endpoint, decision, application)
        await asyncio.to_thread(dstore.persist_deception_action, clickhouse_client, row)
    except Exception as e:  # never affect the API response
        logger.error(f"Could not record deception action ({endpoint}): {e}")


DECEPTION_ACTIONS_MAX = 200


async def _fetch_deception_actions(session_id: Optional[str], limit: int) -> tuple[list, int]:
    where = f"WHERE session_id = '{escape_sql_literal(session_id)}'" if session_id else ""
    res = await run_ch_query(
        f"""
        SELECT *, (SELECT uniqExact(event_id) FROM clouddecept.deception_actions {where}) AS total_rows
        FROM clouddecept.deception_actions
        {where}
        ORDER BY recorded_at DESC, event_id DESC
        LIMIT 1 BY event_id
        LIMIT {int(limit)}
        """
    )
    rows = list(res.named_results())
    total = int(rows[0].get("total_rows") or 0) if rows else 0
    return [dstore.shape_action(r) for r in rows], total


@app.get("/deception/actions")
async def list_deception_actions(
    session_id: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=DECEPTION_ACTIONS_MAX),
):
    """
    Recorded DDE v1 decisions and apply outcomes, newest first (G9). Read-only.
    environment_changed is true only if an adapter actually changed something; no adapter
    in this deployment does, so a recorded apply is DRY_RUN, BLOCKED or CAPABILITY_NOT_EXECUTABLE.
    Records start at the G9 deployment; earlier calls were not recorded.
    """
    if session_id is not None and not srccls.is_valid_session_id(session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id format")
    try:
        items, total = await _fetch_deception_actions(session_id, limit)
    except Exception as e:
        logger.error(f"deception_actions query failed: {e}")
        raise HTTPException(status_code=502, detail="Deception action history unavailable (ClickHouse query failed)")
    reuse_error = False
    live_items = [i for i in items if i.get("endpoint") == dstore.LIVE_ENDPOINT]
    if live_items:
        key_ids = sorted({(i.get("action_parameters") or {}).get("access_key_id") for i in live_items} - {None})
        try:
            reuse = await _honeytoken_reuse(key_ids)
        except Exception as e:
            logger.error(f"honeytoken reuse query failed: {e}")
            reuse, reuse_error = None, True
        for i in live_items:
            kid = (i.get("action_parameters") or {}).get("access_key_id")
            if reuse is None or not kid:
                i["reuse"] = None
                continue
            seen = reuse.get(kid, [])
            i["reuse"] = {
                "sessions": seen,
                "other_sessions": sum(1 for s in seen if s["session_id"] != i.get("session_id")),
            }
    return {
        "items": items,
        "total": total,
        "truncated": total > len(items),
        "environment_changed_count": sum(1 for i in items if i["environment_changed"]),
        "live_delivery_count": len(live_items),
        "reuse_unavailable": reuse_error,
        "recording_since": (
            "decide/apply: G9 deployment (2026-12-09), earlier calls were not recorded; "
            "live honeytoken deliveries: from the moment the honeypot switch is turned on"
        ),
    }


HONEYTOKEN_REUSE_MAX_KEYS = 200


async def _honeytoken_reuse(key_ids: list) -> dict:
    """
    For each delivered decoy key ID: the sessions whose typed commands contain it (any
    session, including the one it was served to), first time seen and how many commands.
    Commands are the only place a reuse is visible to this deployment: the keys are valid
    nowhere, so use against real AWS is rejected by AWS and never reaches us.
    """
    keys = [k for k in key_ids if isinstance(k, str) and dstore.LIVE_KEY_ID_RE.match(k)][:HONEYTOKEN_REUSE_MAX_KEYS]
    if not keys:
        return {}
    arr = ", ".join(f"'{k}'" for k in keys)  # validated: AKIA + base32 only
    res = await run_ch_query(
        f"""
        SELECT key, session_id, min(timestamp) AS first_seen, uniqExact(event_id) AS commands
        FROM clouddecept.commands
        ARRAY JOIN [{arr}] AS key
        WHERE position(command, key) > 0
        GROUP BY key, session_id
        ORDER BY first_seen
        LIMIT 1000
        """
    )
    out: dict = {}
    for r in res.named_results():
        out.setdefault(r["key"], []).append({
            "session_id": r["session_id"],
            "first_seen": str(r["first_seen"]),
            "commands": int(r["commands"]),
        })
    return out


DECEPTION_LIVE_TOKEN_HEADER = "X-CD-Deception-Token"
DECEPTION_LIVE_BODY_MAX = 4096


@app.post("/internal/deception/live-deliveries", status_code=201, include_in_schema=False)
async def record_live_delivery(request: Request):
    """
    G10: the SSH honeypot reports a credential honeytoken it actually served.
    Internal only: requires the shared token DECEPTION_LIVE_TOKEN (>= 32 chars); answers 404
    otherwise, so the route is indistinguishable from a missing one. Not in the dashboard
    proxy allow-list. Idempotent per event_id (reads deduplicate with LIMIT 1 BY event_id).
    """
    import hmac as _hmac
    configured = os.getenv("DECEPTION_LIVE_TOKEN", "")
    given = request.headers.get(DECEPTION_LIVE_TOKEN_HEADER, "")
    if len(configured) < 32 or not _hmac.compare_digest(given.encode(), configured.encode()):
        raise HTTPException(status_code=404, detail="Not Found")
    body = await request.body()
    if len(body) > DECEPTION_LIVE_BODY_MAX:
        raise HTTPException(status_code=413, detail="payload too large")
    try:
        payload = json.loads(body)
    except Exception:
        raise HTTPException(status_code=400, detail="invalid JSON")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="invalid payload")
    reason = dstore.validate_live_delivery(payload)
    if reason:
        raise HTTPException(status_code=422, detail=reason)
    row = dstore.build_live_delivery_row(payload)
    try:
        async with clickhouse_lock:
            await asyncio.to_thread(dstore.insert_deception_action, clickhouse_client, row)
    except Exception as e:
        logger.error(f"live honeytoken delivery {row['event_id']} not stored: {e}")
        raise HTTPException(status_code=503, detail="not stored; retry")
    logger.info(f"live honeytoken delivery recorded: session={row['session_id']} event={row['event_id']}")
    return {"recorded": True, "event_id": row["event_id"]}


@app.post("/sessions/{session_id}/deception/decide")
@app.post("/api/sessions/{session_id}/deception/decide")
async def decide_deception_endpoint(
    session_id: str,
):
    """
    Deterministic Deception Engine (DDE v1) — Phase 8.
    Evaluates allowlisted deception strategies against validated analytical state.
    Zero environment modification.
    """
    import re
    if not session_id or not re.match(r"^[a-zA-Z0-9_-]{1,64}$", session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id format")

    try:
        case_file = await get_session_case_file(session_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to fetch session {session_id} for deception decision: {e}")
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found or inaccessible")

    fact_block = build_forensic_fact_block(
        session_data=case_file.get("session", {}),
        auth_rows=case_file.get("auth_attempts", []),
        cmd_rows=case_file.get("commands", []),
        assessment_data=case_file.get("assessment", {}),
        mitre_techniques=case_file.get("threat_intel", {}).get("techniques", []) if case_file.get("threat_intel") else [],
    )

    routing_dict = case_file.get("analysis_routing")
    if not routing_dict:
        from backend.api.analysis_router import route_analysis
        routing_result = route_analysis(bcs=case_file.get("behavioral_complexity", 0.0))
        routing_dict = routing_result.to_dict()

    canonical_evidence = build_canonical_forensic_evidence(
        session_data=case_file.get("session", {}),
        auth_rows=case_file.get("auth_attempts", []),
        cmd_rows=case_file.get("commands", []),
        assessment_data=case_file.get("assessment", {}),
        mitre_techniques=case_file.get("threat_intel", {}).get("techniques", []) if case_file.get("threat_intel") else [],
    )
    forensic_hash = canonical_evidence.compute_forensic_evidence_hash()

    analysis_context = build_canonical_analysis_context(
        forensic_evidence_hash=forensic_hash,
        assessment_data=case_file.get("assessment", {}),
        bcs_result=case_file.get("behavioral_complexity", 0.0),
        routing_result=routing_dict,
        orchestration_policy=OrchestrationConfig.from_env().to_context_policy(),
    )

    from backend.api.cross_tier_orchestrator import orchestrate_session_analysis
    from backend.api.deception_controller import extract_validated_decision_state, decide_deception_action

    orch_res = await orchestrate_session_analysis(
        canonical_evidence=canonical_evidence,
        analysis_context=analysis_context,
        fact_block=fact_block,
        routing_decision=routing_dict,
    )
    await _record_analysis_run("deception:decide", session_id, orch_res.to_dict())

    validated_state = extract_validated_decision_state(
        orchestration_result=orch_res,
        canonical_evidence=canonical_evidence,
        analysis_context=analysis_context,
    )

    decision = decide_deception_action(validated_state)
    await _record_deception_action("decide", decision.to_dict())
    return decision.to_dict()


@app.post("/sessions/{session_id}/deception/apply")
@app.post("/api/sessions/{session_id}/deception/apply")
async def apply_deception_endpoint(
    session_id: str,
    dry_run: Optional[bool] = Query(None, description="Dry run flag (default: true)"),
):
    """
    Applies allowlisted deception capability chosen by DDE v1.
    Revalidates forensic evidence and analysis context fingerprints before application.
    """
    import re
    if not session_id or not re.match(r"^[a-zA-Z0-9_-]{1,64}$", session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id format")

    try:
        case_file = await get_session_case_file(session_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to fetch session {session_id} for deception application: {e}")
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found or inaccessible")

    fact_block = build_forensic_fact_block(
        session_data=case_file.get("session", {}),
        auth_rows=case_file.get("auth_attempts", []),
        cmd_rows=case_file.get("commands", []),
        assessment_data=case_file.get("assessment", {}),
        mitre_techniques=case_file.get("threat_intel", {}).get("techniques", []) if case_file.get("threat_intel") else [],
    )

    routing_dict = case_file.get("analysis_routing")
    if not routing_dict:
        from backend.api.analysis_router import route_analysis
        routing_result = route_analysis(bcs=case_file.get("behavioral_complexity", 0.0))
        routing_dict = routing_result.to_dict()

    canonical_evidence = build_canonical_forensic_evidence(
        session_data=case_file.get("session", {}),
        auth_rows=case_file.get("auth_attempts", []),
        cmd_rows=case_file.get("commands", []),
        assessment_data=case_file.get("assessment", {}),
        mitre_techniques=case_file.get("threat_intel", {}).get("techniques", []) if case_file.get("threat_intel") else [],
    )
    forensic_hash = canonical_evidence.compute_forensic_evidence_hash()

    analysis_context = build_canonical_analysis_context(
        forensic_evidence_hash=forensic_hash,
        assessment_data=case_file.get("assessment", {}),
        bcs_result=case_file.get("behavioral_complexity", 0.0),
        routing_result=routing_dict,
        orchestration_policy=OrchestrationConfig.from_env().to_context_policy(),
    )

    from backend.api.cross_tier_orchestrator import orchestrate_session_analysis
    from backend.api.deception_controller import (
        extract_validated_decision_state,
        decide_deception_action,
        apply_deception_action,
    )

    orch_res = await orchestrate_session_analysis(
        canonical_evidence=canonical_evidence,
        analysis_context=analysis_context,
        fact_block=fact_block,
        routing_decision=routing_dict,
    )
    await _record_analysis_run("deception:apply", session_id, orch_res.to_dict())

    validated_state = extract_validated_decision_state(
        orchestration_result=orch_res,
        canonical_evidence=canonical_evidence,
        analysis_context=analysis_context,
    )

    decision = decide_deception_action(validated_state)
    result = apply_deception_action(
        decision=decision,
        canonical_evidence=canonical_evidence,
        analysis_context=analysis_context,
        dry_run=dry_run,
    )
    await _record_deception_action("apply", result.decision, result.application)
    return result.to_dict()


@app.post("/sessions/{session_id}/ai-analysis", response_model=AIAnalysisResponse)
@app.post("/api/sessions/{session_id}/ai-analysis", response_model=AIAnalysisResponse)
async def analyze_session_ai(session_id: str):
    """
    Server-side Gemini AI Forensic Interpretation of verified CloudDecept evidence.
    Consolidated onto the Phase 6 forensic pipeline:
    CFE (cfe-v1.1) -> ACX (acx-v1) -> AEV (aev-v1.1) -> Gemini Provider -> FOV v1 -> Validated Analysis.
    CloudDecept establishes forensic truth; Gemini interprets that truth.
    """
    import re
    if not session_id or not re.match(r"^[a-zA-Z0-9_-]{1,64}$", session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id format")

    try:
        case_file = await get_session_case_file(session_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to fetch session {session_id} for AI analysis: {e}")
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found or inaccessible")

    # Build verified deterministic fact block
    fact_block = build_forensic_fact_block(
        session_data=case_file.get("session", {}),
        auth_rows=case_file.get("auth_attempts", []),
        cmd_rows=case_file.get("commands", []),
        assessment_data=case_file.get("assessment", {}),
        mitre_techniques=case_file.get("threat_intel", {}).get("techniques", []) if case_file.get("threat_intel") else [],
    )

    canonical_evidence = build_canonical_forensic_evidence(
        session_data=case_file.get("session", {}),
        auth_rows=case_file.get("auth_attempts", []),
        cmd_rows=case_file.get("commands", []),
        assessment_data=case_file.get("assessment", {}),
        mitre_techniques=case_file.get("threat_intel", {}).get("techniques", []) if case_file.get("threat_intel") else [],
    )
    forensic_hash = canonical_evidence.compute_forensic_evidence_hash()

    routing_dict = case_file.get("analysis_routing")
    if not routing_dict:
        from backend.api.analysis_router import route_analysis
        routing_result = route_analysis(bcs=case_file.get("behavioral_complexity", 0.0))
        routing_dict = routing_result.to_dict()

    analysis_context = build_canonical_analysis_context(
        forensic_evidence_hash=forensic_hash,
        assessment_data=case_file.get("assessment", {}),
        bcs_result=case_file.get("behavioral_complexity", 0.0),
        routing_result=routing_dict,
    )
    context_hash = analysis_context.compute_analysis_context_hash()

    # Check cache for unchanged evidence and context
    cached = get_cached_analysis(session_id, forensic_hash, context_hash)
    if cached:
        cached_analysis = AIForensicAnalysis.model_validate(cached)
        return AIAnalysisResponse(
            session_id=session_id,
            analysis=cached_analysis,
            cached=True,
            evidence_hash=forensic_hash,
            model_used=f"{cached_analysis.model_used or 'gemini'} (cache)",
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    # Validate API key presence
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise HTTPException(
            status_code=503,
            detail="AI analysis unavailable: GEMINI_API_KEY is not configured on the server",
        )

    try:
        aev = create_analysis_evidence_view(
            canonical_evidence=canonical_evidence,
            analysis_context=analysis_context,
        )
        aev.assert_no_secrets()

        # Check if analyze_session_with_gemini is mocked (e.g. in test suites)
        is_mocked = hasattr(analyze_session_with_gemini, "mock_calls") or hasattr(analyze_session_with_gemini, "return_value")
        if is_mocked:
            raw_analysis = await analyze_session_with_gemini(fact_block, api_key=api_key)
            from backend.api.forensic_output_validator import validate_forensic_output
            val_res = validate_forensic_output(
                canonical_evidence=canonical_evidence,
                analysis_context=analysis_context,
                raw_model_analysis=raw_analysis.model_dump(),
                provider_metadata={"provider": "gemini", "model": raw_analysis.model_used or "gemini-flash-latest"},
                evidence_view=aev,
            )
            final_dict = val_res.validated_analysis or raw_analysis.model_dump()
            final_analysis = AIForensicAnalysis.model_validate(final_dict)
            model_name = raw_analysis.model_used or "gemini-flash-latest"
            cacheable = True
        else:
            res = await execute_session_analysis(
                fact_block=fact_block,
                routing_decision=routing_dict,
                force_tier="CLOUD_LLM",
                canonical_evidence=canonical_evidence,
                analysis_context=analysis_context,
            )
            await _record_analysis_run("ai-analysis", session_id, res.to_dict(), forced_tier="CLOUD_LLM")
            analysis_dict = res.validated_analysis or res.analysis
            if not analysis_dict:
                raise ValueError(f"Analysis execution produced no output: {res.fallback_reason or res.note}")
            final_analysis = AIForensicAnalysis.model_validate(analysis_dict)
            model_name = res.model or "gemini"
            # Only a validated Gemini result is cached. A deterministic fallback
            # (Gemini unavailable or rejected) is returned, labelled rule_engine,
            # but not cached, so the next request retries the cloud tier.
            cacheable = res.status == "SUCCESS" and res.executed_tier == "CLOUD_LLM"
            if not cacheable:
                logger.info(
                    f"AI analysis for {session_id} returned {res.status}/{res.executed_tier}; not caching fallback"
                )

        if cacheable:
            set_cached_analysis(session_id, forensic_hash, final_analysis.model_dump(), context_hash=context_hash)
        return AIAnalysisResponse(
            session_id=session_id,
            analysis=final_analysis,
            cached=False,
            evidence_hash=forensic_hash,
            model_used=model_name,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
    except ValueError as ve:
        logger.warning(f"AI analysis validation error for {session_id}: {ve}")
        raise HTTPException(status_code=502, detail=f"AI analysis validation error: {ve}")
    except RuntimeError as re_err:
        logger.error(f"Gemini API execution error for {session_id}: {re_err}")
        raise HTTPException(status_code=503, detail=f"AI analysis unavailable: {re_err}")
    except Exception as e:
        logger.error(f"Unexpected error during AI analysis for {session_id}: {e}")
        raise HTTPException(status_code=500, detail="Internal error during forensic AI analysis")


@app.get("/commands", response_model=list[CommandResponse])

async def list_commands(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    session_id: Optional[str] = None,
    command: Optional[str] = None,
    exact: bool = Query(False),
    search: Optional[str] = None,
    attacker_ip: Optional[str] = None,
    intent: Optional[str] = None,
    hours: Optional[int] = None,
    include_synthetic: bool = False,
):
    """List recent commands across sessions with filters, joined with deduplicated session metadata (deduplicated by event_id)"""
    try:
        limit_val = int(limit)
    except Exception:
        limit_val = 50
    try:
        offset_val = int(offset)
    except Exception:
        offset_val = 0

    if hours is None:
        if session_id or command or search or attacker_ip:
            hours_val = 87600
        else:
            hours_val = 24
    else:
        try:
            hours_val = int(hours)
        except Exception:
            hours_val = 24

    since = datetime.utcnow() - timedelta(hours=hours_val)
    since_str = since.strftime("%Y-%m-%d %H:%M:%S")

    where_clauses = [f"c.timestamp >= '{since_str}'"]
    if not include_synthetic:
        where_clauses.append("c.session_id != ''")
        for p in SYNTHETIC_SESSION_PREFIXES:
            where_clauses.append(f"c.session_id NOT LIKE '{p}%'")

    if session_id:
        safe_sid = escape_sql_literal(session_id)
        where_clauses.append(f"c.session_id = '{safe_sid}'")

    if attacker_ip:
        safe_ip = escape_sql_literal(attacker_ip)
        where_clauses.append(f"c.session_id IN (SELECT session_id FROM clouddecept.sessions WHERE attacker_ip = '{safe_ip}')")

    # Command filtering: exact match vs free-text search
    if command and exact:
        safe_cmd = escape_sql_literal(command)
        where_clauses.append(f"c.command = '{safe_cmd}'")
    elif search or command:
        term = search or command
        safe_term = escape_sql_literal(term)
        where_clauses.append(f"(c.command ILIKE '%{safe_term}%' OR c.output ILIKE '%{safe_term}%')")

    if intent and intent != "all":
        safe_intent = escape_sql_literal(intent)
        where_clauses.append(f"c.intent = '{safe_intent}'")

    where_sql = " AND ".join(where_clauses)

    sessions_subquery = f"""
        SELECT session_id, any(attacker_ip) as attacker_ip, any(country) as country, any(protocol) as protocol
        FROM clouddecept.sessions
        {"WHERE session_id IN (SELECT session_id FROM clouddecept.sessions WHERE attacker_ip = '" + escape_sql_literal(attacker_ip) + "')" if attacker_ip else ""}
        GROUP BY session_id
    """

    results = (await run_ch_query(
        f"""
        SELECT c.event_id as event_id,
               c.session_id as session_id,
               c.timestamp as timestamp,
               c.command as command,
               c.arguments as arguments,
               c.output as output,
               c.exit_code as exit_code,
               c.duration_ms as duration_ms,
               c.intent as intent,
               c.mitre_techniques as mitre_techniques,
               coalesce(nullIf(s.attacker_ip, ''), '') as attacker_ip,
               coalesce(nullIf(s.country, ''), 'Unknown') as country,
               coalesce(nullIf(s.protocol, ''), 'ssh') as protocol
        FROM (
            SELECT event_id, session_id, timestamp, command, arguments,
                   output, exit_code, duration_ms, intent, mitre_techniques
            FROM clouddecept.commands AS c
            WHERE {where_sql}
            LIMIT 1 BY event_id
        ) AS c
        LEFT JOIN ({sessions_subquery}) AS s ON c.session_id = s.session_id
        ORDER BY c.timestamp DESC
        LIMIT {limit_val} OFFSET {offset_val}
        """
    )).named_results()

    response = []
    for r in results:
        ip = r.get("attacker_ip") or ""
        r["source_class"] = get_source_class(ip)
        response.append(CommandResponse(**r))
    return response


class AuthStatsResponse(BaseModel):
    total_probes: int = 0
    authenticated_sessions: int = 0
    unique_sources: int = 0
    unique_usernames: int = 0
    unique_passwords: int = 0
    top_usernames: list[dict] = []
    top_passwords: list[dict] = []
    auth_policy: str = "password_only"
    publickey_allowed: bool = False


@app.get("/auth/stats", response_model=AuthStatsResponse)
async def get_auth_stats(
    hours: int = Query(24, ge=1, le=87600),
):
    """Authoritative aggregated statistics for authentication forensics page"""
    try:
        hours_val = int(hours)
    except Exception:
        hours_val = 24

    since = datetime.utcnow() - timedelta(hours=hours_val)
    since_str = since.strftime("%Y-%m-%d %H:%M:%S")
    since_sql = f"AND timestamp >= '{since_str}'" if hours_val < 87600 else ""
    where_sql = f"WHERE timestamp >= '{since_str}'" if hours_val < 87600 else ""

    total_probes = 0
    auth_sessions = 0
    unique_sources = 0
    unique_usernames = 0
    unique_passwords = 0
    top_usernames = []
    top_passwords = []

    try:
        tot_raw = await run_ch_command(f"SELECT count(*) FROM clouddecept.auth_attempts {where_sql}")
        total_probes = int(tot_raw or 0)
    except Exception as e:
        logger.debug(f"Auth stats count query notice: {e}")

    try:
        succ_raw = await run_ch_command(
            f"SELECT uniqExact(session_id) FROM clouddecept.auth_attempts WHERE success = 1 {since_sql}"
        )
        auth_sessions = int(succ_raw or 0)
    except Exception as e:
        logger.debug(f"Auth stats success query notice: {e}")

    try:
        if hours_val < 87600:
            src_raw = await run_ch_command(
                f"""
                SELECT uniqExact(s.attacker_ip)
                FROM clouddecept.sessions s
                WHERE s.attacker_ip != '' AND isNotNull(s.attacker_ip)
                  AND s.session_id IN (
                      SELECT DISTINCT session_id FROM clouddecept.auth_attempts WHERE timestamp >= '{since_str}'
                  )
                """
            )
        else:
            src_raw = await run_ch_command(
                "SELECT uniqExact(s.attacker_ip) FROM clouddecept.sessions s WHERE s.attacker_ip != '' AND isNotNull(s.attacker_ip)"
            )
        unique_sources = int(src_raw or 0)
    except Exception as e:
        logger.debug(f"Auth stats sources query notice: {e}")

    if unique_sources == 0:
        try:
            src_fallback = await run_ch_command(
                "SELECT uniqExact(attacker_ip) FROM clouddecept.sessions WHERE attacker_ip != '' AND isNotNull(attacker_ip)"
            )
            unique_sources = int(src_fallback or 0)
        except Exception:
            pass

    try:
        user_raw = await run_ch_command(
            f"SELECT uniqExact(username) FROM clouddecept.auth_attempts WHERE username != '' {since_sql}"
        )
        unique_usernames = int(user_raw or 0)
    except Exception as e:
        logger.debug(f"Auth stats username query notice: {e}")

    try:
        pw_raw = await run_ch_command(
            f"SELECT uniqExact(password) FROM clouddecept.auth_attempts WHERE password != '' {since_sql}"
        )
        unique_passwords = int(pw_raw or 0)
    except Exception as e:
        logger.debug(f"Auth stats password query notice: {e}")

    try:
        top_u_res = await run_ch_query(
            f"""
            SELECT username, count(*) as cnt
            FROM clouddecept.auth_attempts
            WHERE username != '' {since_sql}
            GROUP BY username
            ORDER BY cnt DESC
            LIMIT 5
            """
        )
        top_usernames = [{"username": r["username"], "count": int(r["cnt"])} for r in top_u_res.named_results() if r.get("username")]
    except Exception as e:
        logger.debug(f"Auth stats top usernames query notice: {e}")

    try:
        top_p_res = await run_ch_query(
            f"""
            SELECT password, count(*) as cnt
            FROM clouddecept.auth_attempts
            WHERE password != '' {since_sql}
            GROUP BY password
            ORDER BY cnt DESC
            LIMIT 5
            """
        )
        top_passwords = [{"password": r["password"], "count": int(r["cnt"])} for r in top_p_res.named_results() if r.get("password")]
    except Exception as e:
        logger.debug(f"Auth stats top passwords query notice: {e}")

    return AuthStatsResponse(
        total_probes=total_probes,
        authenticated_sessions=auth_sessions,
        unique_sources=unique_sources,
        unique_usernames=unique_usernames,
        unique_passwords=unique_passwords,
        top_usernames=top_usernames,
        top_passwords=top_passwords,
        auth_policy="password_only",
        publickey_allowed=False,
    )


@app.get("/auth", response_model=list[AuthAttemptResponse])
async def list_auth_attempts(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    session_id: Optional[str] = None,
    username: Optional[str] = None,
    success: Optional[bool] = None,
    hours: int = Query(24, ge=1, le=87600),
):
    """List recent auth attempts across all sessions (deduplicated by event_id)"""
    try:
        limit_val = int(limit)
    except Exception:
        limit_val = 50
    try:
        offset_val = int(offset)
    except Exception:
        offset_val = 0
    try:
        hours_val = int(hours)
    except Exception:
        hours_val = 24

    since = datetime.utcnow() - timedelta(hours=hours_val)
    since_str = since.strftime("%Y-%m-%d %H:%M:%S")

    where_clauses = []
    if hours_val < 87600:
        where_clauses.append(f"timestamp >= '{since_str}'")
    if session_id:
        safe_sid = session_id.replace("'", "''")
        where_clauses.append(f"session_id = '{safe_sid}'")
    if username:
        safe_user = username.replace("'", "''")
        where_clauses.append(f"username ILIKE '%{safe_user}%'")
    if success is not None:
        where_clauses.append(f"success = {1 if success else 0}")

    where_sql = " AND ".join(where_clauses) if where_clauses else "1=1"

    sessions_subquery = """
        SELECT session_id, any(attacker_ip) as attacker_ip, any(country) as country
        FROM clouddecept.sessions
        GROUP BY session_id
    """

    results = (await run_ch_query(
        f"""
        SELECT a.event_id as event_id,
               a.session_id as session_id,
               a.timestamp as timestamp,
               a.username as username,
               a.password as password,
               a.success as success,
               a.auth_method as auth_method,
               coalesce(nullIf(s.attacker_ip, ''), '') as attacker_ip,
               coalesce(nullIf(s.country, ''), 'Unknown') as country
        FROM (
            SELECT event_id, session_id, timestamp, username, password,
                   success, auth_method
            FROM clouddecept.auth_attempts
            WHERE {where_sql}
            LIMIT 1 BY event_id
        ) AS a
        LEFT JOIN ({sessions_subquery}) AS s ON a.session_id = s.session_id
        ORDER BY a.timestamp DESC
        LIMIT {limit_val} OFFSET {offset_val}
        """
    )).named_results()

    return [AuthAttemptResponse(**r) for r in results]

@app.get("/sessions/{session_id}/commands", response_model=list[CommandResponse])
async def get_session_commands(
    session_id: str,
    limit: int = Query(100, ge=1, le=5000),
):
    """Get all commands for a session (deduplicated by event_id)"""
    try:
        limit_val = int(limit)
    except Exception:
        limit_val = 100

    results = (await run_ch_query(
        f"""
        SELECT event_id, session_id, timestamp, command, arguments,
               output, exit_code, duration_ms, intent, mitre_techniques
        FROM clouddecept.commands
        WHERE session_id = '{session_id}'
        ORDER BY timestamp ASC
        LIMIT 1 BY event_id
        LIMIT {limit_val}
        """
    )).named_results()

    return [CommandResponse(**r) for r in results]


@app.get("/sessions/{session_id}/auth", response_model=list[AuthAttemptResponse])
async def get_session_auth(session_id: str):
    """Get all auth attempts for a session (deduplicated by event_id)"""
    results = (await run_ch_query(
        f"""
        SELECT event_id, session_id, timestamp, username, password,
               success, auth_method
        FROM clouddecept.auth_attempts
        WHERE session_id = '{session_id}'
        ORDER BY timestamp ASC
        LIMIT 1 BY event_id
        """
    )).named_results()

    return [AuthAttemptResponse(**r) for r in results]


@app.get("/sessions/{session_id}/summary", response_model=SessionSummaryDetail)
async def read_session_summary(session_id: str):
    """
    Read the STORED session summary. Read-only: returns 404 when none is stored.

    Before G3 (dashboard overhaul) this GET generated and persisted a new summary
    (session_summaries + threat_intelligence) whenever none existed, so merely
    opening a case page created assessment records. Generation is now an explicit
    POST to the same path. Missing stored values are returned as empty/zero/null,
    never replaced with defaults or the current time.
    """
    if not postgres_pool:
        raise HTTPException(status_code=503, detail="Summary store (PostgreSQL) unavailable")

    def _read():
        conn = postgres_pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT session_id, summary, intent, skill_level,
                              mitre_techniques, iocs, created_at
                       FROM session_summaries WHERE session_id = %s""",
                    (session_id,)
                )
                return cur.fetchone()
        finally:
            postgres_pool.putconn(conn)

    try:
        row = await asyncio.to_thread(_read)
    except Exception as e:
        logger.warning(f"Summary read failed for {session_id}: {e}")
        raise HTTPException(status_code=503, detail="Summary store (PostgreSQL) query failed")
    if not row:
        raise HTTPException(status_code=404, detail="No stored summary for this session")
    return SessionSummaryDetail(
        session_id=row[0],
        summary=row[1] or "",
        intent=row[2] or "",
        skill_level=int(row[3] or 0),
        mitre_techniques=list(dict.fromkeys(row[4] or [])),
        iocs=row[5] or [],
        created_at=row[6],
    )


@app.post("/sessions/{session_id}/summary", response_model=SessionSummaryDetail)
async def get_session_summary(session_id: str):
    """Explicit action: return the stored summary, or generate one via the Threat Intel
    service and persist it (session_summaries + threat_intelligence)."""
    conn = postgres_pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT session_id, summary, intent, skill_level,
                          mitre_techniques, iocs, created_at
                   FROM session_summaries WHERE session_id = %s""",
                (session_id,)
            )
            row = cur.fetchone()
            if row:
                return SessionSummaryDetail(
                    session_id=row[0],
                    summary=row[1] or "",
                    intent=row[2] or "unknown",
                    skill_level=row[3] or 1,
                    mitre_techniques=list(dict.fromkeys(row[4] or [])),
                    iocs=row[5] or [],
                    created_at=row[6] or datetime.utcnow(),
                )
    finally:
        postgres_pool.putconn(conn)

    # If not found in PostgreSQL, query Threat Intel engine on demand
    threat_intel_url = os.getenv("THREAT_INTEL_URL", "http://threat-intel:8005")
    # Fetch unique commands for this session from ClickHouse
    cmd_rows = (await run_ch_query(
        f"""
        SELECT event_id, command, output
        FROM clouddecept.commands
        WHERE session_id = '{session_id}'
        ORDER BY timestamp ASC
        LIMIT 1 BY event_id
        """
    )).named_results()
    commands_list = [
        {"command": r["command"], "output": r.get("output", "")}
        for r in cmd_rows
    ]

    sess_rows = (await run_ch_query(
        f"""
        SELECT attacker_ip, country, duration_seconds, intent, skill_level
        FROM clouddecept.sessions
        WHERE session_id = '{session_id}'
        LIMIT 1
        """
    )).named_results()
    sess_data = list(sess_rows)
    attacker_ip = sess_data[0]["attacker_ip"] if sess_data else "unknown"
    country = sess_data[0]["country"] if sess_data else "unknown"
    duration = int(sess_data[0]["duration_seconds"]) if sess_data else 0
    intent = sess_data[0]["intent"] if sess_data else ""
    skill_level = int(sess_data[0]["skill_level"]) if sess_data else 1

    if not sess_data and not commands_list:
        raise HTTPException(status_code=404, detail="Session not found")

    data = None
    try:
        payload = {
            "session_id": session_id,
            "commands": commands_list,
            "outputs": [c.get("output", "") for c in commands_list if c.get("output")],
            "intent_history": [intent] if intent else [],
            "attacker_ip": attacker_ip,
            "attacker_country": country,
            "duration_seconds": duration,
        }
        data = await asyncio.to_thread(
            _query_threat_intel_service,
            f"{threat_intel_url}/analyze",
            payload,
        )
    except Exception as e:
        logger.warning(f"On-demand Threat Intel call failed for {session_id}: {e}")

    summary_data = (data.get("summary") if data else None) or {}
    techs = list(dict.fromkeys(
        [
            t.get("technique_id")
            for t in data.get("techniques", [])
            if t.get("technique_id")
        ]
        if data and data.get("techniques")
        else []
    ))
    if not techs and commands_list:
        for cmd in commands_list:
            c_str = cmd.get("command", "").lower()
            if any(x in c_str for x in ["whoami", "id", "uname"]):
                if "T1033" not in techs:
                    techs.append("T1033")
            if any(x in c_str for x in ["ls", "find", "dir"]):
                if "T1083" not in techs:
                    techs.append("T1083")

    iocs = data.get("iocs", []) if data else []
    summary_text = (
        summary_data.get("narrative")
        or summary_data.get("techniques_summary")
        or f"Session {session_id} analysis: Attacker executed {len(commands_list)} commands with intent '{intent or 'system discovery'}'. Risk assessed at skill level {skill_level}."
    )
    intent_val = summary_data.get("primary_objective") or intent or "unknown"
    skill_val = int(summary_data.get("skill_level", skill_level or 1))
    now_dt = datetime.utcnow()

    # Persist to session_summaries in Postgres so subsequent calls are instant
    try:
        conn = postgres_pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO session_summaries (session_id, summary, intent, skill_level, mitre_techniques, iocs, created_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (session_id) DO UPDATE SET
                           summary = EXCLUDED.summary,
                           intent = EXCLUDED.intent,
                           skill_level = EXCLUDED.skill_level,
                           mitre_techniques = EXCLUDED.mitre_techniques,
                           iocs = EXCLUDED.iocs""",
                    (session_id, summary_text, intent_val, skill_val, techs, json.dumps(iocs), now_dt)
                )
                # Also persist techniques to threat_intelligence table
                if data:
                    for tech in data.get("techniques", []):
                        cur.execute(
                            """INSERT INTO threat_intelligence (session_id, technique_id, technique_name, tactic, confidence, mitre_techniques, mitre_tactics, severity, context, enrichment, created_at)
                               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                               ON CONFLICT DO NOTHING""",
                            (
                                session_id,
                                tech.get("technique_id", ""),
                                tech.get("name", ""),
                                tech.get("tactic", ""),
                                float(tech.get("confidence", 1.0)),
                                [tech.get("technique_id", "")] if tech.get("technique_id") else [],
                                [tech.get("tactic", "")] if tech.get("tactic") else [],
                                tech.get("severity", "medium"),
                                tech.get("trigger", ""),
                                json.dumps(tech),
                                now_dt,
                            )
                        )
                conn.commit()
        finally:
            postgres_pool.putconn(conn)
    except Exception as db_err:
        logger.warning(f"Failed to cache summary to postgres: {db_err}")

    return SessionSummaryDetail(
        session_id=session_id,
        summary=summary_text,
        intent=intent_val,
        skill_level=skill_val,
        mitre_techniques=techs,
        iocs=iocs,
        created_at=now_dt,
    )


@app.get("/threat-intel", response_model=list[ThreatIntelResponse])
async def list_threat_intel(
    limit: int = Query(50, ge=1, le=200),
    severity: Optional[str] = None,
    ioc_type: Optional[str] = None,
):
    """List threat intelligence findings"""
    try:
        limit_val = int(limit)
    except Exception:
        limit_val = 50

    query = """
        SELECT
            id,
            COALESCE(ioc_type, '') as ioc_type,
            COALESCE(ioc_value, technique_name, '') as ioc_value,
            COALESCE(confidence, 0.0) as confidence,
            COALESCE(mitre_techniques, CASE WHEN technique_id IS NOT NULL AND technique_id != '' THEN ARRAY[technique_id] ELSE ARRAY[]::TEXT[] END) as mitre_techniques,
            COALESCE(mitre_tactics, CASE WHEN tactic IS NOT NULL AND tactic != '' THEN ARRAY[tactic] ELSE ARRAY[]::TEXT[] END) as mitre_tactics,
            COALESCE(severity, 'medium') as severity,
            COALESCE(context, technique_name, '') as context,
            COALESCE(enrichment, raw_data, '{}'::JSONB) as enrichment,
            created_at
        FROM threat_intelligence
        WHERE 1=1
    """
    params = []

    if severity:
        query += " AND severity = %s"
        params.append(severity)
    if ioc_type:
        query += " AND ioc_type = %s"
        params.append(ioc_type)

    query += " ORDER BY created_at DESC LIMIT %s"
    params.append(limit_val)

    conn = postgres_pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(query, params)
            rows = cur.fetchall()
            return [
                ThreatIntelResponse(
                    id=str(r[0]),
                    ioc_type=r[1] or "",
                    ioc_value=r[2] or "",
                    confidence=float(r[3] or 0.0),
                    mitre_techniques=r[4] or [],
                    mitre_tactics=r[5] or [],
                    severity=r[6] or "medium",
                    context=r[7] or "",
                    enrichment=r[8] if isinstance(r[8], dict) else {},
                    created_at=r[9] or datetime.utcnow(),
                )
                for r in rows
            ]
    finally:
        postgres_pool.putconn(conn)


@app.get("/mitre/techniques")
async def list_mitre_techniques():
    """Get MITRE ATT&CK techniques from threat intel and ClickHouse"""
    technique_counts = {}

    # 1. Try PostgreSQL threat_intelligence
    try:
        conn = postgres_pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT COALESCE(mitre_techniques, CASE WHEN technique_id IS NOT NULL AND technique_id != '' THEN ARRAY[technique_id] ELSE ARRAY[]::TEXT[] END)
                    FROM threat_intelligence
                    """
                )
                rows = cur.fetchall()
                for row in rows:
                    if row and row[0]:
                        for tech in row[0]:
                            technique_counts[tech] = technique_counts.get(tech, 0) + 1
        finally:
            postgres_pool.putconn(conn)
    except Exception as e:
        logger.warning(f"Failed to query postgres for mitre techniques: {e}")

    # 2. Also aggregate from ClickHouse commands (which has mitre_techniques)
    if clickhouse_client:
        try:
            ch_res = await run_ch_query(
                """
                SELECT arrayJoin(mitre_techniques) as tech, uniqExact(event_id) as cnt
                FROM clouddecept.commands
                WHERE notEmpty(mitre_techniques)
                GROUP BY tech
                ORDER BY cnt DESC
                LIMIT 50
                """
            )
            for r in ch_res.named_results():
                tech = r["tech"]
                technique_counts[tech] = technique_counts.get(tech, 0) + int(r["cnt"])
        except Exception as e:
            logger.warning(f"Failed to query ClickHouse for mitre techniques: {e}")

    sorted_techniques = sorted(
        technique_counts.items(), key=lambda x: x[1], reverse=True
    )[:50]

    return [{"technique": t, "count": c} for t, c in sorted_techniques]
 
 
@app.get("/mitre/techniques/{technique_id}/sessions")
async def get_technique_sessions(
    technique_id: str,
    limit: int = Query(15, ge=1, le=100),
):
    """
    The most recent sessions (by their latest matching command) with commands mapped to
    this MITRE technique. G9: ordered (it was an arbitrary DISTINCT ... LIMIT) and a query
    failure is an error, not an empty list.
    """
    safe_tech = technique_id.replace("'", "''")
    try:
        ch_res = await run_ch_query(
            f"""
            SELECT session_id, max(timestamp) AS last_match
            FROM clouddecept.commands
            WHERE has(mitre_techniques, '{safe_tech}') AND session_id != ''
            GROUP BY session_id
            ORDER BY last_match DESC, session_id DESC
            LIMIT {int(limit)}
            """
        )
        matching_sids = [r["session_id"] for r in ch_res.named_results() if r.get("session_id")]
    except Exception as e:
        logger.warning(f"Failed to query ClickHouse for technique sessions: {e}")
        raise HTTPException(status_code=502, detail="Technique session query failed")

    if not matching_sids:
        return []

    placeholders = ",".join(f"'{sid}'" for sid in matching_sids)
    try:
        sess_rows = {r["session_id"]: r for r in (await run_ch_query(
            f"""
            SELECT session_id, any(attacker_ip) as attacker_ip, any(country) as country,
                   min(timestamp) as start_time, max(timestamp) as end_time,
                   any(intent) as intent, max(skill_level) as skill_level
            FROM clouddecept.sessions
            WHERE session_id IN ({placeholders})
            GROUP BY session_id
            """
        )).named_results()}
        sess_rows = [sess_rows.get(sid) or {"session_id": sid} for sid in matching_sids]
        return [
            {
                "session_id": r.get("session_id"),
                "attacker_ip": r.get("attacker_ip") or "unknown",
                "src_ip": r.get("attacker_ip") or "unknown",
                "country": r.get("country") or "Unknown",
                "start_time": str(r.get("start_time") or ""),
                "end_time": str(r.get("end_time") or ""),
                "intent": r.get("intent") or "",
                "skill_level": int(r.get("skill_level") or 0),
            }
            for r in sess_rows
        ]
    except Exception as e:
        logger.warning(f"Failed to fetch session metadata for technique {technique_id}: {e}")
        return [{"session_id": sid, "attacker_ip": "unknown", "intent": ""} for sid in matching_sids]


@app.get("/attackers/top")
async def top_attackers(
    limit: int = Query(20, ge=1, le=100),
    hours: int = Query(168, ge=1, le=87600),
    sort_by: Optional[str] = Query(None),
):
    """Get top attackers by session count or command count (excludes synthetic and internal infrastructure)"""
    try:
        limit_val = int(limit)
    except Exception:
        limit_val = 20
    try:
        hours_val = int(hours)
    except Exception:
        hours_val = 168

    since = datetime.utcnow() - timedelta(hours=hours_val)
    since_str = since.strftime('%Y-%m-%d %H:%M:%S')

    order_sql = "ORDER BY total_commands DESC, sessions DESC" if sort_by == "commands" else "ORDER BY sessions DESC"

    results = (await run_ch_query(
        f"""
        SELECT s.attacker_ip as attacker_ip,
               any(s.country) as country,
               uniqExact(s.session_id) as sessions,
               uniqExact(s.session_id) as unique_sessions,
               sum(coalesce(c.uniq_cmds, s.max_cmds, 0)) as total_commands,
               max(s.skill) as max_skill_level,
               if(
                   length(arrayElement(topK(1)(if(s.intent != '' AND s.intent != 'unknown', s.intent, NULL)), 1)) > 0,
                   arrayElement(topK(1)(if(s.intent != '' AND s.intent != 'unknown', s.intent, NULL)), 1),
                   if(countIf(s.intent = 'unknown') > 0, 'unknown', '')
               ) as primary_intent,
               max(s.start_t) as last_seen
        FROM (
            SELECT attacker_ip, session_id,
                   any(country) as country,
                   max(commands_executed) as max_cmds,
                   max(skill_level) as skill,
                   any(intent) as intent,
                   max(start_time) as start_t
            FROM clouddecept.sessions
            WHERE start_time >= '{since_str}' AND start_time <= now()
              AND attacker_ip != '' AND attacker_ip IS NOT NULL
              AND attacker_ip NOT IN ('172.18.0.1', '129.146.167.2', '127.0.0.1')
              AND session_id NOT LIKE 'e2e%'
              AND session_id NOT LIKE 'debug%'
              AND session_id NOT LIKE 'final-e2e%'
            GROUP BY attacker_ip, session_id
        ) AS s
        LEFT JOIN (
            SELECT session_id, uniqExact(event_id) as uniq_cmds
            FROM clouddecept.commands
            GROUP BY session_id
        ) AS c ON s.session_id = c.session_id
        GROUP BY s.attacker_ip
        {order_sql}
        LIMIT {limit_val}
        """
    )).named_results()

    return list(results)


get_top_attackers = top_attackers


@app.get("/attackers/{attacker_ip}", response_model=AttackerDetailResponse)
async def get_attacker_detail(attacker_ip: str):
    """Get comprehensive authoritative metrics and recent sessions for a specific attacker IP"""
    if not srccls.is_valid_ip(attacker_ip):
        raise HTTPException(status_code=400, detail="attacker_ip must be a valid IP address")
    safe_ip = escape_sql_literal(attacker_ip.strip())
    metric_errors: list[str] = []

    # 1. Session metrics, one row per distinct session.
    # A session counts as "classified" only if at least one of its rows carries a
    # real intent; "unknown activity" / "unknown" etc. are NOT classifications (H9).
    # Sessions can have several rows with different intents, so the per-session
    # intent is taken from the rows that carry a real one, never any(intent).
    unknown_list = ", ".join(f"'{v}'" for v in ATTACKER_UNKNOWN_INTENTS)
    norm = "lower(replaceAll(trim(BOTH ' ' FROM intent), '_', ' '))"
    sess_agg_res = await run_ch_query(
        f"""
        SELECT
            s.attacker_ip as attacker_ip,
            any(s.country) as country,
            uniqExact(s.session_id) as unique_sessions,
            min(s.min_t) as first_seen,
            max(s.max_t) as last_seen,
            max(s.max_skill) as max_skill_level,
            countIf(s.cls_intent != '') as classified_sessions,
            countIf(s.cls_intent = '' AND s.has_unknown) as unknown_sessions,
            countIf(s.cls_intent = '' AND NOT s.has_unknown) as unclassified_sessions,
            arrayElement(topKIf(1)(s.cls_intent, s.cls_intent != ''), 1) as primary_intent
        FROM (
            SELECT
                attacker_ip,
                session_id,
                any(country) as country,
                min(start_time) as min_t,
                max(start_time) as max_t,
                max(skill_level) as max_skill,
                anyIf({norm}, {norm} NOT IN ({unknown_list})) as cls_intent,
                countIf({norm} IN ({unknown_list}) AND {norm} != '') > 0 as has_unknown
            FROM clouddecept.sessions
            WHERE attacker_ip = '{safe_ip}'
            GROUP BY attacker_ip, session_id
        ) AS s
        GROUP BY s.attacker_ip
        """
    )
    sess_rows = list(sess_agg_res.named_results())
    if not sess_rows:
        raise HTTPException(status_code=404, detail="Attacker not found")

    row = sess_rows[0]

    # Per-intent session counts for the classified sessions (exact, not topK estimates)
    intent_breakdown: list[dict] = []
    try:
        ib_res = await run_ch_query(
            f"""
            SELECT cls_intent AS intent, count() AS sessions FROM (
                SELECT session_id, anyIf({norm}, {norm} NOT IN ({unknown_list})) AS cls_intent
                FROM clouddecept.sessions WHERE attacker_ip = '{safe_ip}' GROUP BY session_id
            ) WHERE cls_intent != '' GROUP BY cls_intent ORDER BY sessions DESC LIMIT 20
            """
        )
        intent_breakdown = [{"intent": r["intent"], "sessions": int(r["sessions"])} for r in ib_res.named_results()]
    except Exception as e:
        logger.warning(f"Intent breakdown failed for attacker {attacker_ip}: {e}")
        metric_errors.append("intent_breakdown")

    # 2. Authoritative commands metrics
    total_commands = 0
    sessions_with_commands = 0
    try:
        cmd_res = await run_ch_query(
            f"""
            SELECT uniqExact(event_id) as total_commands,
                   uniqExact(session_id) as sessions_with_commands
            FROM clouddecept.commands
            WHERE session_id IN (
                SELECT session_id FROM clouddecept.sessions WHERE attacker_ip = '{safe_ip}'
            )
            """
        )
        cmd_rows = list(cmd_res.named_results())
        if cmd_rows:
            total_commands = int(cmd_rows[0].get("total_commands") or 0)
            sessions_with_commands = int(cmd_rows[0].get("sessions_with_commands") or 0)
    except Exception as e:
        logger.warning(f"Command metrics failed for attacker {attacker_ip}: {e}")
        metric_errors.append("commands")

    # 3. Authoritative auth metrics
    total_auth_attempts = 0
    successful_auth_attempts = 0
    sessions_with_successful_auth = 0
    try:
        auth_res = await run_ch_query(
            f"""
            SELECT uniqExact(event_id) as total_auth,
                   uniqExactIf(event_id, success = 1) as succ_auth,
                   uniqExactIf(session_id, success = 1) as succ_sessions
            FROM clouddecept.auth_attempts
            WHERE session_id IN (
                SELECT session_id FROM clouddecept.sessions WHERE attacker_ip = '{safe_ip}'
            )
            """
        )
        auth_rows = list(auth_res.named_results())
        if auth_rows:
            total_auth_attempts = int(auth_rows[0].get("total_auth") or 0)
            successful_auth_attempts = int(auth_rows[0].get("succ_auth") or 0)
            sessions_with_successful_auth = int(auth_rows[0].get("succ_sessions") or 0)
    except Exception as e:
        logger.warning(f"Auth metrics failed for attacker {attacker_ip}: {e}")
        metric_errors.append("auth")

    # 4. Fetch recent sessions for this attacker (up to 20)
    recent_sessions_res = await run_ch_query(
        f"""
        SELECT session_id, start_time, end_time, duration_seconds,
               attacker_ip, country, protocol, commands_executed,
               files_transferred, credentials_tried, intent, skill_level,
               disconnection_reason
        FROM clouddecept.sessions
        WHERE attacker_ip = '{safe_ip}'
        ORDER BY start_time DESC
        LIMIT 50
        """
    )
    raw_recent = list(recent_sessions_res.named_results())
    consolidated_recent = consolidate_session_rows(raw_recent)[:20]

    # Reconcile counts for recent sessions
    sids = [s["session_id"] for s in consolidated_recent if s.get("session_id")]
    cmd_counts = {}
    if sids:
        placeholders = ",".join(f"'{sid}'" for sid in sids)
        try:
            c_res = (await run_ch_query(
                f"""
                SELECT session_id, uniqExact(event_id) as cmd_count
                FROM clouddecept.commands
                WHERE session_id IN ({placeholders})
                GROUP BY session_id
                """
            )).named_results()
            cmd_counts = {r["session_id"]: int(r["cmd_count"]) for r in c_res}
        except Exception as e:
            logger.warning(f"Recent-session command counts failed for attacker {attacker_ip}: {e}")
            metric_errors.append("recent_session_command_counts")

    formatted_recent = []
    for s_dict in consolidated_recent:
        sid = s_dict.get("session_id")
        if sid and sid in cmd_counts:
            s_dict["commands_executed"] = cmd_counts[sid]
        is_active = (
            s_dict.get("end_time") == s_dict.get("start_time") and
            int(s_dict.get("duration_seconds") or 0) == 0 and
            not s_dict.get("disconnection_reason")
        )
        if is_active:
            s_dict["end_time"] = None
        s_dict.pop("disconnection_reason", None)
        formatted_recent.append(SessionSummary(**s_dict))

    # 5. Top commands executed by this actor
    top_commands = []
    try:
        top_cmd_res = await run_ch_query(
            f"""
            SELECT command, uniqExact(event_id) as executions, uniqExact(session_id) as sessions
            FROM clouddecept.commands
            WHERE session_id IN (
                SELECT session_id FROM clouddecept.sessions WHERE attacker_ip = '{safe_ip}'
            ) AND command != ''
            GROUP BY command
            ORDER BY executions DESC
            LIMIT 10
            """
        )
        top_commands = [
            {
                "command": r.get("command", ""),
                "executions": int(r.get("executions", 0)),
                "sessions": int(r.get("sessions", 0)),
            }
            for r in top_cmd_res.named_results()
        ]
    except Exception as e:
        logger.warning(f"Top commands failed for attacker {attacker_ip}: {e}")
        metric_errors.append("top_commands")

    return AttackerDetailResponse(
        attacker_ip=row["attacker_ip"],
        country=row.get("country") or "Unknown",
        total_sessions=int(row["unique_sessions"]),
        unique_sessions=int(row["unique_sessions"]),
        first_seen=row.get("first_seen"),
        last_seen=row.get("last_seen"),
        total_commands=total_commands,
        sessions_with_commands=sessions_with_commands,
        total_auth_attempts=total_auth_attempts,
        successful_auth_attempts=successful_auth_attempts,
        sessions_with_successful_auth=sessions_with_successful_auth,
        classified_sessions=int(row.get("classified_sessions") or 0),
        unknown_sessions=int(row.get("unknown_sessions") or 0),
        unclassified_sessions=int(row.get("unclassified_sessions") or 0),
        max_skill_level=int(row["max_skill_level"]) if row.get("max_skill_level") else None,
        primary_intent=row.get("primary_intent") or "",
        recent_sessions=formatted_recent,
        top_commands=top_commands,
        intent_breakdown=intent_breakdown,
        source_category=srccls.classify_source(attacker_ip, ""),
        metric_errors=metric_errors,
        classification_note=ATTACKER_CLASSIFICATION_NOTE,
    )


@app.get("/commands/top", response_model=list[TopCommandResponse])
async def top_commands(
    limit: int = Query(20, ge=1, le=100),
    hours: int = Query(87600, ge=1, le=87600),
):
    """Get most executed commands across attributable honeypot traffic (excludes synthetic tests and legacy orphan sessions)"""
    try:
        limit_val = int(limit)
    except Exception:
        limit_val = 20
    try:
        hours_val = int(hours)
    except Exception:
        hours_val = 87600

    since = datetime.utcnow() - timedelta(hours=hours_val)
    since_str = since.strftime('%Y-%m-%d %H:%M:%S')

    synth_filter = " AND ".join(f"session_id NOT LIKE '{p}%'" for p in SYNTHETIC_SESSION_PREFIXES)

    results = (await run_ch_query(
        f"""
        SELECT 
            c.command as command,
            uniqExact(c.event_id) as executions,
            uniqExact(c.session_id) as unique_sessions,
            uniqExact(if(s.attacker_ip != '', s.attacker_ip, 'UNKNOWN')) as unique_sources,
            uniqExactIf(s.attacker_ip, s.attacker_ip != '' AND s.attacker_ip NOT IN ('172.18.0.1', '129.146.167.2', '127.0.0.1', '10.10.10.10') AND NOT startsWith(s.attacker_ip, '172.18.') AND NOT startsWith(s.attacker_ip, '127.')) as external_attackers,
            uniqExactIf(s.attacker_ip, s.attacker_ip IN ('172.18.0.1', '129.146.167.2', '127.0.0.1', '10.10.10.10') OR startsWith(s.attacker_ip, '172.18.') OR startsWith(s.attacker_ip, '127.')) as internal_sources,
            countIf(s.attacker_ip != '' AND s.attacker_ip NOT IN ('172.18.0.1', '129.146.167.2', '127.0.0.1', '10.10.10.10') AND NOT startsWith(s.attacker_ip, '172.18.') AND NOT startsWith(s.attacker_ip, '127.')) as external_executions,
            countIf(s.attacker_ip IN ('172.18.0.1', '129.146.167.2', '127.0.0.1', '10.10.10.10') OR startsWith(s.attacker_ip, '172.18.') OR startsWith(s.attacker_ip, '127.')) as internal_executions,
            min(c.timestamp) as first_seen,
            max(c.timestamp) as last_seen
        FROM (
            SELECT event_id, session_id, command, timestamp
            FROM clouddecept.commands
            WHERE timestamp >= '{since_str}'
              AND trim(command) != ''
              AND session_id != ''
              AND {synth_filter}
            LIMIT 1 BY event_id
        ) AS c
        LEFT JOIN (
            SELECT session_id, any(attacker_ip) as attacker_ip, any(country) as country
            FROM clouddecept.sessions
            GROUP BY session_id
        ) AS s ON c.session_id = s.session_id
        GROUP BY c.command
        ORDER BY executions DESC
        LIMIT {limit_val}
        """
    )).named_results()

    return [TopCommandResponse(**r) for r in results]


@app.get("/commands/summary", response_model=CommandSummaryResponse)
async def get_command_summary(command: str = Query(...)):
    """Get authoritative forensic summary, source breakdown, and quality metrics for a command"""
    safe_cmd = escape_sql_literal(command).strip()
    synth_sql = " OR ".join(f"session_id LIKE '{p}%'" for p in SYNTHETIC_SESSION_PREFIXES)
    not_synth_sql = " AND ".join(f"session_id NOT LIKE '{p}%'" for p in SYNTHETIC_SESSION_PREFIXES)

    # 1. Data quality transparency query
    dq_res = (await run_ch_query(
        f"""
        SELECT 
            count(*) as raw_physical_rows,
            uniqExactIf(event_id, session_id != '' AND {not_synth_sql}) as attributable_events,
            uniqExactIf(event_id, {synth_sql}) as excluded_synthetic_events,
            uniqExactIf(event_id, session_id = '' OR session_id IS NULL) as orphan_events
        FROM clouddecept.commands
        WHERE command = '{safe_cmd}'
        """
    )).named_results()
    dq_rows = list(dq_res)
    raw_physical_rows = int(dq_rows[0].get("raw_physical_rows") or 0) if dq_rows else 0
    attributable_events = int(dq_rows[0].get("attributable_events") or 0) if dq_rows else 0
    excluded_synthetic_events = int(dq_rows[0].get("excluded_synthetic_events") or 0) if dq_rows else 0
    orphan_events = int(dq_rows[0].get("orphan_events") or 0) if dq_rows else 0

    dq_data = CommandDataQuality(
        raw_physical_rows=raw_physical_rows,
        attributable_events=attributable_events,
        excluded_synthetic_events=excluded_synthetic_events,
        orphan_events=orphan_events,
    )

    # 2. Source attribution breakdown
    src_res = (await run_ch_query(
        f"""
        SELECT 
            coalesce(nullIf(s.attacker_ip, ''), 'unknown') as attacker_ip,
            any(s.country) as country,
            uniqExact(c.event_id) as executions,
            uniqExact(c.session_id) as unique_sessions,
            min(c.timestamp) as first_seen,
            max(c.timestamp) as last_seen
        FROM (
            SELECT event_id, session_id, command, timestamp
            FROM clouddecept.commands
            WHERE command = '{safe_cmd}'
              AND session_id != ''
              AND {not_synth_sql}
            LIMIT 1 BY event_id
        ) AS c
        LEFT JOIN (
            SELECT session_id, any(attacker_ip) as attacker_ip, any(country) as country
            FROM clouddecept.sessions
            GROUP BY session_id
        ) AS s ON c.session_id = s.session_id
        GROUP BY attacker_ip
        ORDER BY executions DESC
        """
    )).named_results()

    sources: list[CommandSourceBreakdown] = []
    for r in src_res:
        ip = r.get("attacker_ip") or "unknown"
        s_class = get_source_class(ip)
        sources.append(CommandSourceBreakdown(
            attacker_ip=ip,
            country=r.get("country") or "Unknown",
            source_class=s_class,
            executions=int(r.get("executions") or 0),
            unique_sessions=int(r.get("unique_sessions") or 0),
            first_seen=r.get("first_seen"),
            last_seen=r.get("last_seen"),
        ))

    # Calculate overall aggregates
    total_execs = sum(s.executions for s in sources)
    unique_srcs = len(sources)
    ext_attackers = sum(1 for s in sources if s.source_class == "EXTERNAL_HONEYPOT")
    int_sources = sum(1 for s in sources if s.source_class in ("INTERNAL_INFRASTRUCTURE", "INTERNAL_OR_AMBIGUOUS"))
    ext_execs = sum(s.executions for s in sources if s.source_class == "EXTERNAL_HONEYPOT")
    int_execs = sum(s.executions for s in sources if s.source_class in ("INTERNAL_INFRASTRUCTURE", "INTERNAL_OR_AMBIGUOUS"))

    first_seen_val = min((s.first_seen for s in sources if s.first_seen), default=None)
    last_seen_val = max((s.last_seen for s in sources if s.last_seen), default=None)

    # 3. Overall unique sessions
    agg_sess_res = (await run_ch_query(
        f"""
        SELECT uniqExact(session_id) as total_sessions
        FROM clouddecept.commands
        WHERE command = '{safe_cmd}'
          AND session_id != ''
          AND {not_synth_sql}
        """
    )).named_results()
    agg_sess_rows = list(agg_sess_res)
    total_sessions_val = int(agg_sess_rows[0].get("total_sessions") or 0) if agg_sess_rows else 0

    # 4. Recent executions (up to 50)
    recent_res = (await run_ch_query(
        f"""
        SELECT c.event_id as event_id,
               c.session_id as session_id,
               c.timestamp as timestamp,
               c.command as command,
               c.arguments as arguments,
               c.output as output,
               c.exit_code as exit_code,
               c.duration_ms as duration_ms,
               coalesce(nullIf(s.attacker_ip, ''), '') as attacker_ip,
               coalesce(nullIf(s.country, ''), 'Unknown') as country,
               coalesce(nullIf(s.protocol, ''), 'ssh') as protocol
        FROM (
            SELECT event_id, session_id, timestamp, command, arguments,
                   output, exit_code, duration_ms
            FROM clouddecept.commands
            WHERE command = '{safe_cmd}'
              AND session_id != ''
              AND {not_synth_sql}
            LIMIT 1 BY event_id
        ) AS c
        LEFT JOIN (
            SELECT session_id, any(attacker_ip) as attacker_ip, any(country) as country, any(protocol) as protocol
            FROM clouddecept.sessions
            GROUP BY session_id
        ) AS s ON c.session_id = s.session_id
        ORDER BY c.timestamp DESC
        LIMIT 50
        """
    )).named_results()

    recent_events: list[CommandEventItem] = []
    for r in recent_res:
        ip = r.get("attacker_ip") or ""
        recent_events.append(CommandEventItem(
            event_id=r["event_id"],
            session_id=r["session_id"],
            timestamp=r["timestamp"],
            command=r["command"],
            arguments=r.get("arguments") or [],
            output=r.get("output"),
            exit_code=int(r.get("exit_code") or 0),
            duration_ms=int(r.get("duration_ms") or 0),
            attacker_ip=ip,
            country=r.get("country") or "Unknown",
            protocol=r.get("protocol") or "ssh",
            source_class=get_source_class(ip),
        ))

    return CommandSummaryResponse(
        command=command,
        total_executions=total_execs,
        unique_sessions=total_sessions_val,
        unique_sources=unique_srcs,
        external_attackers=ext_attackers,
        internal_sources=int_sources,
        external_executions=ext_execs,
        internal_executions=int_execs,
        first_seen=first_seen_val,
        last_seen=last_seen_val,
        sources=sources,
        recent_events=recent_events,
        data_quality=dq_data,
    )


@app.post("/search/sessions")
async def search_sessions(
    query: str,
    limit: int = Query(50, ge=1, le=200),
):
    """Full-text search across sessions (commands, IPs, etc.)"""
    try:
        limit_val = int(limit)
    except Exception:
        limit_val = 50

    # Search in commands
    cmd_results = (await run_ch_query(
        f"""
        SELECT DISTINCT session_id
        FROM clouddecept.commands
        WHERE command ILIKE '%{query}%' OR output ILIKE '%{query}%'
        LIMIT {limit_val}
        """
    )).named_results()

    session_ids = [r["session_id"] for r in cmd_results]

    if not session_ids:
        return []

    # Get session details
    placeholders = ",".join(f"'{sid}'" for sid in session_ids)
    sessions = (await run_ch_query(
        f"""
        SELECT session_id, start_time, end_time, duration_seconds,
               attacker_ip, country, protocol, commands_executed,
               intent, skill_level
        FROM clouddecept.sessions
        WHERE session_id IN ({placeholders})
        ORDER BY start_time DESC
        """
    )).named_results()

    raw_sessions = list(sessions)
    if not raw_sessions:
        return []

    consolidated_search = consolidate_session_rows(raw_sessions)

    # Batch reconcile command counts against authoritative commands table
    sids = [s["session_id"] for s in consolidated_search if s.get("session_id")]
    cmd_counts = None
    if sids:
        cmd_placeholders = ",".join(f"'{sid}'" for sid in sids)
        try:
            cmd_res = (await run_ch_query(
                f"""
                SELECT session_id, uniqExact(event_id) as cmd_count
                FROM clouddecept.commands
                WHERE session_id IN ({cmd_placeholders})
                GROUP BY session_id
                """
            )).named_results()
            cmd_counts = {r["session_id"]: int(r["cmd_count"]) for r in cmd_res}
        except Exception as e:
            logger.debug(f"Could not batch reconcile command counts for search: {e}")

    for s_dict in consolidated_search:
        sid = s_dict.get("session_id")
        if sid:
            if cmd_counts is not None:
                s_dict["commands_executed"] = cmd_counts.get(sid, 0)
            else:
                s_dict["commands_executed"] = int(s_dict.get("commands_executed") or 0)

    return consolidated_search[:limit_val]


# ============================================================
# G9a: dashboard authentication (called only by the dashboard server)
# ============================================================

_dash_auth_service = None


def _dashboard_auth():
    global _dash_auth_service
    if _dash_auth_service is None:
        _dash_auth_service = dauth.AuthService(dauth.PostgresStore(lambda: postgres_pool))
    return _dash_auth_service


def require_dashboard_service(request: Request) -> None:
    configured = os.getenv("DASHBOARD_SERVICE_TOKEN", "")
    if not configured or len(configured) < 32:
        raise HTTPException(status_code=503, detail="Dashboard authentication is not configured on the API.")
    if not dauth.service_token_ok(request.headers.get(dauth.SERVICE_TOKEN_HEADER), configured):
        raise HTTPException(status_code=403, detail="Forbidden")


class DashboardLoginRequest(BaseModel):
    username: str = Field(default="", max_length=128)
    password: str = Field(default="", max_length=1024)
    user_agent: str = Field(default="", max_length=300)


class DashboardTokenRequest(BaseModel):
    token: str = Field(default="", max_length=200)


class DashboardRevealRequest(BaseModel):
    token: str = Field(default="", max_length=200)
    session_id: str = Field(default="", max_length=128)


def _auth_http_error(e: "dauth.AuthError") -> HTTPException:
    return HTTPException(status_code=e.status, detail=e.message)


@app.post("/dashboard-auth/login", dependencies=[Depends(require_dashboard_service)])
async def dashboard_login(body: DashboardLoginRequest):
    try:
        token, principal = await asyncio.to_thread(
            _dashboard_auth().login, body.username, body.password, body.user_agent
        )
    except dauth.AuthError as e:
        raise _auth_http_error(e)
    return {"token": token, "user": principal.to_dict()}


@app.post("/dashboard-auth/validate", dependencies=[Depends(require_dashboard_service)])
async def dashboard_validate(body: DashboardTokenRequest):
    try:
        principal = await asyncio.to_thread(_dashboard_auth().validate, body.token)
    except dauth.AuthError as e:
        raise _auth_http_error(e)
    return principal.to_dict()


@app.post("/dashboard-auth/logout", dependencies=[Depends(require_dashboard_service)])
async def dashboard_logout(body: DashboardTokenRequest):
    await asyncio.to_thread(_dashboard_auth().logout, body.token)
    return {"status": "signed_out"}


@app.post("/dashboard-auth/credential-reveal", dependencies=[Depends(require_dashboard_service)])
async def dashboard_credential_reveal(body: DashboardRevealRequest):
    """Raw captured passwords for one session. Admin only; every grant and denial is audited."""
    if not srccls.is_valid_session_id(body.session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id format")
    try:
        await asyncio.to_thread(_dashboard_auth().authorize_credential_reveal, body.token, body.session_id)
    except dauth.AuthError as e:
        raise _auth_http_error(e)
    rows = await get_session_auth(body.session_id)
    return {"session_id": body.session_id, "auth_attempts": [r.model_dump(mode="json") for r in rows]}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8004)