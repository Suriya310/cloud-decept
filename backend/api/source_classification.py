"""
Shared source classification for dashboard statistics.

One definition of "external attacker traffic" used by every query that
reports attacker metrics, so that totals, per-hour/per-day series, country
breakdowns and command/auth attribution agree with each other.

Categories (mutually exclusive, evaluated in this order):

  synthetic  - session_id carries a known test prefix (e2e, debug, final-e2e,
               story-a) OR the source IP is in an RFC 5737 documentation range
               (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which no real
               Internet host can use.
  orphan     - no source IP recorded for the session.
  internal   - source IP is non-routable/infrastructure: RFC 1918 private
               (10/8, 172.16/12, 192.168/16), loopback (127/8), link-local
               (169.254/16), CGNAT (100.64/10), "this network" (0/8),
               multicast/reserved (224/3), or this server's own public IP.
  external   - everything else.

This module only classifies. It never modifies or filters raw telemetry;
callers use it to choose which rows a metric counts.
"""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Iterable

SYNTHETIC_SESSION_PREFIXES: tuple[str, ...] = ("e2e", "debug", "final-e2e", "story-a")

INTERNAL_NETWORKS: tuple[str, ...] = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
)

DOCUMENTATION_NETWORKS: tuple[str, ...] = (
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
)

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def known_host_ips() -> tuple[str, ...]:
    """This deployment's own public IP(s); validated so they are safe to embed in SQL."""
    candidates = {os.getenv("SERVER_HOST_IP", "").strip(), "129.146.167.2"}
    out = []
    for c in sorted(candidates):
        if not c:
            continue
        try:
            out.append(str(ipaddress.IPv4Address(c)))
        except ValueError:
            continue
    return tuple(out)


def is_valid_session_id(value: str) -> bool:
    return bool(value) and bool(_SESSION_ID_RE.match(value))


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _in_networks(ip: ipaddress.IPv4Address, networks: Iterable[str]) -> bool:
    return any(ip in ipaddress.ip_network(n) for n in networks)


def classify_source(attacker_ip: str | None, session_id: str | None) -> str:
    """Python mirror of session_category_sql(); returns synthetic|orphan|internal|external."""
    sid = (session_id or "").strip()
    ip_s = (attacker_ip or "").strip()
    if any(sid.startswith(p) for p in SYNTHETIC_SESSION_PREFIXES):
        return "synthetic"
    ip = None
    if ip_s:
        try:
            ip = ipaddress.IPv4Address(ip_s)
        except ValueError:
            ip = None
    if ip is not None and _in_networks(ip, DOCUMENTATION_NETWORKS):
        return "synthetic"
    if not ip_s:
        return "orphan"
    if ip is None:
        # Non-IPv4 text (IPv6 or malformed). IPv6 is treated as external unless private.
        try:
            ip6 = ipaddress.ip_address(ip_s)
            return "internal" if (ip6.is_private or ip6.is_loopback or ip6.is_link_local) else "external"
        except ValueError:
            return "orphan"
    if _in_networks(ip, INTERNAL_NETWORKS) or ip_s in known_host_ips():
        return "internal"
    return "external"


# ---------------------------------------------------------------------------
# ClickHouse SQL fragments. Only constants and validated values are embedded.
# ---------------------------------------------------------------------------

def _range_sql(ip_col: str, networks: Iterable[str]) -> str:
    parts = []
    for n in networks:
        net = ipaddress.IPv4Network(n)
        lo, hi = int(net.network_address), int(net.broadcast_address)
        parts.append(f"(toUInt32(toIPv4OrZero({ip_col})) BETWEEN {lo} AND {hi})")
    return "(" + " OR ".join(parts) + ")"


def synthetic_prefix_sql(sid_col: str = "session_id") -> str:
    return "(" + " OR ".join(f"startsWith({sid_col}, '{p}')" for p in SYNTHETIC_SESSION_PREFIXES) + ")"


def session_category_sql(ip_col: str = "attacker_ip", sid_col: str = "session_id") -> str:
    """Expression yielding 'synthetic' | 'orphan' | 'internal' | 'external' (see module docstring)."""
    return f"if({synthetic_prefix_sql(sid_col)}, 'synthetic', {ip_category_sql(ip_col)})"


def ip_category_sql(ip_col: str = "attacker_ip") -> str:
    """IP-only part of the classifier: 'synthetic' (RFC 5737) | 'orphan' | 'internal' | 'external'."""
    hosts = known_host_ips()
    host_sql = f" OR {ip_col} IN ({', '.join(repr(h) for h in hosts)})" if hosts else ""
    return (
        "multiIf("
        f"{ip_col} != '' AND {_range_sql(ip_col, DOCUMENTATION_NETWORKS)}, 'synthetic', "
        f"{ip_col} = '' OR isNull({ip_col}), 'orphan', "
        f"{_range_sql(ip_col, INTERNAL_NETWORKS)}{host_sql}, 'internal', "
        "'external')"
    )


def external_ips_subquery() -> str:
    """
    Distinct external source IPs. Classifies ~thousands of distinct IPs instead of
    millions of rows. Written as an array filter on purpose: with a plain
    `SELECT ... FROM (SELECT DISTINCT ...) WHERE <ip ranges>` ClickHouse pushes the
    range predicate into the scan and evaluates it per row (measured 1.18 s vs 0.17 s
    on 3.4M rows, 2026-12-08).
    """
    return (
        f"SELECT arrayJoin(arrayFilter(ip -> {ip_category_sql('ip')} = 'external', "
        "groupUniqArray(attacker_ip))) FROM clouddecept.sessions"
    )


def external_condition_sql(ip_col: str = "attacker_ip", sid_col: str = "session_id") -> str:
    """Row filter equivalent to session_category_sql(...) = 'external'."""
    return f"(NOT {synthetic_prefix_sql(sid_col)} AND {ip_col} IN ({external_ips_subquery()}))"


def deduplicated_sessions_subquery() -> str:
    """One row per session_id (the sessions table holds ~15 rows per session)."""
    return (
        "SELECT session_id, any(attacker_ip) AS attacker_ip, min(start_time) AS start_time "
        "FROM clouddecept.sessions GROUP BY session_id"
    )


def classified_sessions_subquery() -> str:
    """One row per session_id with its category."""
    return (
        f"SELECT session_id, {session_category_sql()} AS cat "
        f"FROM ({deduplicated_sessions_subquery()})"
    )
