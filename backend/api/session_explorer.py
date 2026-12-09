"""
Session explorer query builder (dashboard overhaul G2).

Server-side filtering, sorting and pagination over DISTINCT sessions with an
exact total, so no session is silently omitted because a row limit was reached.

Evidence rules
--------------
* "has commands" / command counts come from clouddecept.commands (distinct
  event_id), never from the sessions.commands_executed column and never from
  authentication success.
* Auth outcome comes from clouddecept.auth_attempts (distinct event_id):
  accepted = at least one success event; rejected = attempts but no success;
  no_auth_events = nothing recorded.
* country is GeoIP attribution of the source IP, not proof of physical location.
* Detection tier / status come from clouddecept.analysis_runs, which is only
  populated for analyses run since run recording was added (2026-12-08).
  Sessions analysed earlier appear as ai_status='summary_only' (PostgreSQL
  session_summaries) with no tier.

Every user-supplied value is validated (allow-list, regex, integer or parsed
datetime) and string values are escaped before they reach SQL.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Optional

try:
    from backend.api import source_classification as srccls
except ImportError:  # pragma: no cover - flat layout inside the container
    import source_classification as srccls

MAX_PAGE_SIZE = 500
MAX_EXPORT_ROWS = 250_000

SORT_COLUMNS = {
    "start_time": "start_time",
    "duration": "duration_seconds",
    "commands": "command_count",
    "auth_attempts": "auth_attempts",
    "attacker_ip": "toUInt32(toIPv4OrZero(attacker_ip))",
    "session_id": "session_id",
    "country": "country",
    # High-value triage order: recorded commands, then stored skill level, then most recent.
    "triage": ("command_count", "skill_level", "start_time"),
}
SOURCES = ("all", "external", "internal", "synthetic", "orphan")
AUTH_OUTCOMES = ("accepted", "rejected", "no_auth_events")
SEVERITIES = ("critical", "high", "medium", "low", "unassessed")
TIERS = ("RULE_BASED", "LOCAL_LLM", "CLOUD_LLM", "none")
AI_STATUSES = ("recorded_run", "summary_only", "not_analyzed")

_SID_PREFIX_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$")


class ExplorerValidationError(ValueError):
    """Raised for invalid filter input; the endpoint maps it to HTTP 400."""


def _escape(val: str) -> str:
    return (
        str(val).replace("\\", "\\\\").replace("'", "\\'")
        .replace("\n", "\\n").replace("\r", "\\r").replace("\0", "")
    )


def _parse_dt(value: Optional[str], name: str) -> Optional[str]:
    if value in (None, ""):
        return None
    v = str(value).strip()
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise ExplorerValidationError(f"{name} must be an ISO-8601 date or datetime")
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _nonneg(value, name: str) -> Optional[int]:
    if value in (None, ""):
        return None
    try:
        iv = int(value)
    except (TypeError, ValueError):
        raise ExplorerValidationError(f"{name} must be an integer")
    if iv < 0:
        raise ExplorerValidationError(f"{name} must be >= 0")
    return iv


def _bool(value, name: str) -> Optional[bool]:
    if value in (None, ""):
        return None
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    raise ExplorerValidationError(f"{name} must be true or false")


def _choice(value, allowed: Iterable[str], name: str, default: Optional[str] = None, upper: bool = False):
    if value in (None, ""):
        return default
    v = str(value).strip()
    v = v.upper() if upper else v.lower()
    if v not in allowed:
        raise ExplorerValidationError(f"{name} must be one of: {', '.join(allowed)}")
    return v


@dataclass
class ExplorerFilters:
    session_id: Optional[str] = None        # prefix match
    attacker_ip: Optional[str] = None       # exact
    country: Optional[str] = None           # ISO-3166 alpha-2 (GeoIP)
    start_from: Optional[str] = None        # 'YYYY-MM-DD HH:MM:SS' UTC
    start_to: Optional[str] = None
    min_duration: Optional[int] = None
    max_duration: Optional[int] = None
    min_commands: Optional[int] = None
    max_commands: Optional[int] = None
    has_commands: Optional[bool] = None
    min_skill: Optional[int] = None         # stored skill level (1-10); 0 = not scored
    auth: Optional[str] = None              # accepted | rejected | no_auth_events
    command: Optional[str] = None           # case-insensitive substring of a command
    source: str = "all"
    severity: Optional[str] = None
    tier: Optional[str] = None
    ai_status: Optional[str] = None
    sort: str = "start_time"
    order: str = "desc"
    limit: int = 50
    offset: int = 0

    def active(self) -> dict:
        """Filters that narrow the result (for active-filter indicators)."""
        out = {}
        for k in ("session_id", "attacker_ip", "country", "start_from", "start_to", "min_duration",
                  "max_duration", "min_commands", "max_commands", "has_commands", "min_skill", "auth", "command",
                  "severity", "tier", "ai_status"):
            v = getattr(self, k)
            if v is not None:
                out[k] = v
        if self.source != "all":
            out["source"] = self.source
        return out


KNOWN_PARAMS = frozenset({
    "session_id", "attacker_ip", "country", "start_from", "start_to", "min_duration", "max_duration",
    "min_commands", "max_commands", "has_commands", "min_skill", "auth", "command", "source", "severity",
    "tier", "ai_status", "sort", "order", "limit", "offset",
})


def parse_filters(params: dict, *, max_limit: int = MAX_PAGE_SIZE) -> ExplorerFilters:
    # G9: an unknown parameter (for example ?intent=) used to be ignored, so a hand-edited URL
    # could look filtered while returning the unfiltered total. Refuse it instead.
    unknown = sorted(k for k in params if k not in KNOWN_PARAMS)
    if unknown:
        raise ExplorerValidationError("unknown filter parameter(s): " + ", ".join(unknown[:5]))
    f = ExplorerFilters()
    sid = params.get("session_id")
    if sid not in (None, ""):
        sid = str(sid).strip()
        if not _SID_PREFIX_RE.match(sid):
            raise ExplorerValidationError("session_id may contain only letters, digits and . _ : -")
        f.session_id = sid
    ip = params.get("attacker_ip")
    if ip not in (None, ""):
        ip = str(ip).strip()
        if not srccls.is_valid_ip(ip):
            raise ExplorerValidationError("attacker_ip must be a valid IP address")
        f.attacker_ip = ip
    cc = params.get("country")
    if cc not in (None, ""):
        cc = str(cc).strip()
        if not _COUNTRY_RE.match(cc):
            raise ExplorerValidationError("country must be a 2-letter ISO code")
        f.country = cc.upper()
    f.start_from = _parse_dt(params.get("start_from"), "start_from")
    f.start_to = _parse_dt(params.get("start_to"), "start_to")
    f.min_duration = _nonneg(params.get("min_duration"), "min_duration")
    f.max_duration = _nonneg(params.get("max_duration"), "max_duration")
    f.min_commands = _nonneg(params.get("min_commands"), "min_commands")
    f.max_commands = _nonneg(params.get("max_commands"), "max_commands")
    f.has_commands = _bool(params.get("has_commands"), "has_commands")
    f.min_skill = _nonneg(params.get("min_skill"), "min_skill")
    if f.min_skill is not None and not 1 <= f.min_skill <= 10:
        raise ExplorerValidationError("min_skill must be between 1 and 10")
    f.auth = _choice(params.get("auth"), AUTH_OUTCOMES, "auth")
    cmd = params.get("command")
    if cmd not in (None, ""):
        cmd = str(cmd)
        if len(cmd) > 200:
            raise ExplorerValidationError("command search is limited to 200 characters")
        f.command = cmd
    f.source = _choice(params.get("source"), SOURCES, "source", default="all")
    f.severity = _choice(params.get("severity"), SEVERITIES, "severity")
    tier = params.get("tier")
    if tier not in (None, ""):
        f.tier = "none" if str(tier).strip().lower() == "none" else _choice(tier, TIERS[:-1], "tier", upper=True)
    f.ai_status = _choice(params.get("ai_status"), AI_STATUSES, "ai_status")
    f.sort = _choice(params.get("sort"), tuple(SORT_COLUMNS), "sort", default="start_time")
    f.order = _choice(params.get("order"), ("asc", "desc"), "order", default="desc")
    limit = _nonneg(params.get("limit"), "limit")
    f.limit = 50 if limit is None else limit
    if not 1 <= f.limit <= max_limit:
        raise ExplorerValidationError(f"limit must be between 1 and {max_limit}")
    off = _nonneg(params.get("offset"), "offset")
    f.offset = off or 0
    if f.start_from and f.start_to and f.start_from > f.start_to:
        raise ExplorerValidationError("start_from must not be after start_to")
    return f


def needs_severity_ids(f: ExplorerFilters) -> bool:
    return f.severity is not None


def needs_summary_ids(f: ExplorerFilters) -> bool:
    return f.ai_status in ("summary_only", "not_analyzed")


def _id_list(ids: Iterable[str]) -> str:
    safe = [i for i in ids if i and srccls.is_valid_session_id(i)]
    return ", ".join(f"'{i}'" for i in sorted(set(safe))) or "''"


def build_explorer_sql(
    f: ExplorerFilters,
    *,
    severity_ids: Optional[Iterable[str]] = None,
    summary_ids: Optional[Iterable[str]] = None,
    paginate: bool = True,
) -> str:
    """
    severity_ids: for severity=critical/high/medium/low the sessions at that level;
                  for severity=unassessed every assessed session (to exclude).
    summary_ids:  sessions with a PostgreSQL session_summaries row.
    """
    row_where = ["session_id != ''"]
    if f.attacker_ip:
        row_where.append(f"attacker_ip = '{_escape(f.attacker_ip)}'")
    if f.country:
        row_where.append(f"country = '{f.country}'")
    if f.session_id:
        row_where.append(f"startsWith(session_id, '{_escape(f.session_id)}')")

    having = []
    if f.start_from:
        having.append(f"s_start >= toDateTime('{f.start_from}')")
    if f.start_to:
        having.append(f"s_start <= toDateTime('{f.start_to}')")

    cmd_filter = ""
    if f.command:
        cmd_filter = (
            "s.session_id IN (SELECT DISTINCT session_id FROM clouddecept.commands "
            f"WHERE positionCaseInsensitiveUTF8(command, '{_escape(f.command)}') > 0)"
        )

    outer = []
    if f.source != "all":
        outer.append(f"source_category = '{f.source}'")
    if f.min_duration is not None:
        outer.append(f"duration_seconds >= {f.min_duration}")
    if f.max_duration is not None:
        outer.append(f"duration_seconds <= {f.max_duration}")
    if f.has_commands is True:
        outer.append("command_count > 0")
    elif f.has_commands is False:
        outer.append("command_count = 0")
    if f.min_commands is not None:
        outer.append(f"command_count >= {f.min_commands}")
    if f.max_commands is not None:
        outer.append(f"command_count <= {f.max_commands}")
    if f.min_skill is not None:
        outer.append(f"skill_level >= {int(f.min_skill)}")
    if f.auth == "accepted":
        outer.append("auth_success_events > 0")
    elif f.auth == "rejected":
        outer.append("auth_attempts > 0 AND auth_success_events = 0")
    elif f.auth == "no_auth_events":
        outer.append("auth_attempts = 0")
    if cmd_filter:
        outer.append(cmd_filter)
    if f.severity is not None:
        ids = _id_list(severity_ids or [])
        outer.append(("s.session_id NOT IN" if f.severity == "unassessed" else "s.session_id IN") + f" ({ids})")
    if f.tier == "none":
        outer.append("latest_tier = ''")
    elif f.tier:
        outer.append(f"latest_tier = '{f.tier}'")
    if f.ai_status == "recorded_run":
        outer.append("latest_tier != ''")
    elif f.ai_status == "summary_only":
        outer.append(f"latest_tier = '' AND s.session_id IN ({_id_list(summary_ids or [])})")
    elif f.ai_status == "not_analyzed":
        outer.append(f"latest_tier = '' AND s.session_id NOT IN ({_id_list(summary_ids or [])})")

    direction = "ASC" if f.order == "asc" else "DESC"
    sort_cols = SORT_COLUMNS[f.sort]
    if isinstance(sort_cols, tuple):
        sort_expr = f" {direction}, ".join(sort_cols)
    else:
        sort_expr = sort_cols
    page = f"LIMIT {int(f.limit)} OFFSET {int(f.offset)}" if paginate else ""

    return f"""
        SELECT
            s.session_id AS session_id,
            s.s_start AS start_time,
            s.s_end AS end_time,
            s.s_dur AS duration_seconds,
            s.s_ip AS attacker_ip,
            s.s_cc AS country,
            s.s_proto AS protocol,
            s.s_intent AS intent,
            s.s_skill AS skill_level,
            s.s_disc AS disconnection_reason,
            {srccls.session_category_sql('s.s_ip', 's.session_id')} AS source_category,
            ifNull(c.n, 0) AS command_count,
            ifNull(a.n, 0) AS auth_attempts,
            ifNull(a.ok, 0) AS auth_success_events,
            ifNull(r.tier, '') AS latest_tier,
            ifNull(r.status, '') AS latest_status,
            r.last_run AS latest_run_at,
            count() OVER () AS total_count
        FROM (
            -- aggregate aliases are deliberately not the column names: ClickHouse would
            -- otherwise resolve WHERE attacker_ip = ... to the aggregate.
            SELECT session_id,
                   any(attacker_ip) AS s_ip,
                   any(country) AS s_cc,
                   any(protocol) AS s_proto,
                   min(start_time) AS s_start,
                   max(end_time) AS s_end,
                   max(duration_seconds) AS s_dur,
                   anyIf(intent, intent NOT IN ('', 'unknown', 'none')) AS s_intent,
                   max(skill_level) AS s_skill,
                   max(disconnection_reason) AS s_disc
            FROM clouddecept.sessions
            WHERE {' AND '.join(row_where)}
            GROUP BY session_id
            {('HAVING ' + ' AND '.join(having)) if having else ''}
        ) AS s
        LEFT JOIN (
            SELECT session_id, uniqExact(event_id) AS n
            FROM clouddecept.commands GROUP BY session_id
        ) AS c ON c.session_id = s.session_id
        LEFT JOIN (
            SELECT session_id, uniqExact(event_id) AS n, uniqExactIf(event_id, success = 1) AS ok
            FROM clouddecept.auth_attempts GROUP BY session_id
        ) AS a ON a.session_id = s.session_id
        LEFT JOIN (
            SELECT session_id,
                   argMax(final_tier, executed_at) AS tier,
                   argMax(final_status, executed_at) AS status,
                   max(executed_at) AS last_run
            FROM clouddecept.analysis_runs GROUP BY session_id
        ) AS r ON r.session_id = s.session_id
        {('WHERE ' + ' AND '.join(outer)) if outer else ''}
        ORDER BY {sort_expr} {direction}, session_id {direction}
        {page}
    """


def shape_item(row: dict, severity_by_id: dict, summary_ids: set) -> dict:
    """Map one explorer row to the API item; labels state only what the evidence shows."""
    sid = row.get("session_id")
    attempts = int(row.get("auth_attempts") or 0)
    successes = int(row.get("auth_success_events") or 0)
    if successes > 0:
        auth_outcome = "accepted"
    elif attempts > 0:
        auth_outcome = "rejected"
    else:
        auth_outcome = "no_auth_events"
    start, end = row.get("start_time"), row.get("end_time")
    closed = bool(row.get("disconnection_reason")) or int(row.get("duration_seconds") or 0) > 0 or (end and end != start)
    tier = row.get("latest_tier") or None
    if tier:
        ai_status = "recorded_run"
    elif sid in summary_ids:
        ai_status = "summary_only"
    else:
        ai_status = "not_analyzed"
    return {
        "session_id": sid,
        "start_time": start,
        "end_time": end if closed else None,
        "duration_seconds": int(row.get("duration_seconds") or 0),
        "attacker_ip": row.get("attacker_ip") or "",
        "country": row.get("country") or None,
        "protocol": row.get("protocol") or "",
        "source_category": row.get("source_category"),
        "command_count": int(row.get("command_count") or 0),
        "auth_attempts": attempts,
        "auth_success_events": successes,
        "auth_outcome": auth_outcome,
        "lifecycle_status": "closed" if closed else "no_close_recorded",
        "intent": row.get("intent") or "",
        "skill_level": int(row.get("skill_level") or 0),
        "severity": severity_by_id.get(sid),
        "ai_status": ai_status,
        "latest_analysis_tier": tier,
        "latest_analysis_status": row.get("latest_status") or None,
        "latest_analysis_at": row.get("latest_run_at") if tier else None,
    }


EXPORT_COLUMNS = [
    "session_id", "start_time", "end_time", "duration_seconds", "attacker_ip", "country", "protocol",
    "source_category", "command_count", "auth_attempts", "auth_success_events", "auth_outcome",
    "lifecycle_status", "intent", "skill_level", "severity", "ai_status", "latest_analysis_tier",
    "latest_analysis_status",
]
