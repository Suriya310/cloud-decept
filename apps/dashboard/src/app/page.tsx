'use client';

import { useEffect, useState, useMemo, useCallback } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Shield,
  Activity,
  Terminal,
  Target,
  KeyRound,
  AlertTriangle,
  Globe,
  Radio,
  Clock,
  ArrowRight,
  ExternalLink,
  ChevronRight,
  RefreshCw,
  Zap,
  Play,
  Pause,
  AlertOctagon,
  CheckCircle2,
  Lock,
  Cpu,
  Flame,
} from 'lucide-react';
import { cn, formatTimestamp, formatDuration } from '@/lib/utils';
import { useDashboardStore } from '@/lib/store';
import { GeographicMap } from '@/components/GeographicMap';
import { getCountryName } from '@/lib/countries';
import { normalizeIntent } from '@/lib/intents';
import { evaluateThreat } from '@/lib/threatScore';
import { api } from '@/lib/api';
import { ExplorerItem, HighValueResponse } from '@/lib/types';

export default function OverviewPage() {
  const router = useRouter();
  const {
    stats: storeStats,
    statsHours,
    statsLoading,
    statsError,
    fetchStats,
    topAttackers,
    fetchTopAttackers,
    topCommands,
    fetchTopCommands,
    realTimeEvents,
    isLiveConnected,
    lastLiveEventAt,
    liveConnectedAt,
    timeWindowHours,
    connectionStatus,
    fetchConnectionStatus,
  } = useDashboardStore();

  const [livePaused, setLivePaused] = useState(false);
  // Figures are shown only for the window they were computed for; while another window's
  // figures are in the store, the cards show a loading state rather than mislabelled numbers.
  const stats = storeStats && statsHours === timeWindowHours ? storeStats : null;

  const [highValue, setHighValue] = useState<HighValueResponse | null>(null);
  const [highValueError, setHighValueError] = useState<string | null>(null);
  const [recent, setRecent] = useState<{ items: ExplorerItem[]; total: number } | null>(null);
  const [recentError, setRecentError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  // The live event stream is opened once by the Header for every page; this page only reads it.

  // High-value incidents: server-side triage over every external session in the window.
  useEffect(() => {
    const ctrl = new AbortController();
    setHighValueError(null);
    api.getHighValueIncidents(timeWindowHours, 8, ctrl.signal)
      .then(setHighValue)
      .catch((e) => { if (e?.name !== 'AbortError') { setHighValue(null); setHighValueError(e?.message || 'request failed'); } });
    return () => ctrl.abort();
  }, [timeWindowHours, reloadKey]);

  // Most recent external sessions in the window (exact total from the explorer).
  useEffect(() => {
    const ctrl = new AbortController();
    setRecentError(null);
    const p: Record<string, string> = { source: 'external', sort: 'start_time', order: 'desc', limit: '8', offset: '0' };
    if (timeWindowHours < 87600) p.start_from = new Date(Date.now() - timeWindowHours * 3600_000).toISOString().slice(0, 19);
    api.explorerSessions(p, ctrl.signal)
      .then((r) => setRecent({ items: r.items, total: r.total }))
      .catch((e) => { if (e?.name !== 'AbortError') { setRecent(null); setRecentError(e?.message || 'request failed'); } });
    return () => ctrl.abort();
  }, [timeWindowHours, reloadKey]);

  // Fetch authoritative REST telemetry on mount & time window change
  useEffect(() => {
    fetchStats(timeWindowHours);
    fetchTopAttackers(timeWindowHours, 12, 'commands');
    fetchTopCommands(timeWindowHours, 10);
    fetchConnectionStatus();
  }, [fetchStats, fetchTopAttackers, fetchTopCommands, fetchConnectionStatus, timeWindowHours]);

  const windowLabel =
    timeWindowHours >= 87600 ? 'ALL-TIME' :
    timeWindowHours === 1 ? 'LAST 1 HOUR' :
    timeWindowHours === 24 ? 'LAST 24 HOURS' :
    timeWindowHours === 168 ? 'LAST 7 DAYS' :
    timeWindowHours === 720 ? 'LAST 30 DAYS' : `LAST ${timeWindowHours}H`;

  // Filtered live events for display
  const displayedLiveEvents = useMemo(() => {
    if (livePaused) return [];
    return (realTimeEvents || []).slice(0, 15);
  }, [realTimeEvents, livePaused]);

  // Latest recorded activity: the last live event received, else the newest external session
  // start in the window. Never the health-check time.
  const latestEvent = lastLiveEventAt
    ? { label: 'LAST LIVE EVENT', time: lastLiveEventAt }
    : recent?.items?.[0]?.start_time
    ? { label: 'NEWEST SESSION START', time: recent.items[0].start_time }
    : null;
  // Some /stats figures are all-time regardless of the selected window; they say so.
  const windowed = timeWindowHours < 87600;
  const windowFrom = windowed ? new Date(Date.now() - timeWindowHours * 3600_000).toISOString().slice(0, 19) : '';
  const allTimeTag = windowed ? (
    <span className="ml-1 px-1 rounded border border-slate-600 text-[8px] text-slate-400" title="This figure covers all recorded data; it does not follow the selected window.">ALL-TIME</span>
  ) : null;
  const statsFreshness = !stats
    ? (statsLoading ? `loading ${windowLabel.toLowerCase()} figures…` : statsError ? `figures unavailable: ${statsError}` : '')
    : stats.generated_at
    ? `as of ${formatTimestamp(stats.generated_at)} UTC${stats.cache_age_seconds ? ` (server cache, ${stats.cache_age_seconds}s old)` : ''}`
    : '';

  // Threat analyzed sessions count (sum of assessed severity levels)
  const analyzedSessionsCount = useMemo(() => {
    const dist = stats?.threat_distribution || [];
    return dist.reduce((acc, curr) => {
      const lvl = curr.level.toLowerCase();
      if (lvl === 'critical' || lvl === 'high' || lvl === 'medium' || lvl === 'low') {
        return acc + curr.count;
      }
      return acc;
    }, 0);
  }, [stats]);

  // Internal test run count from top commands
  const internalTestRunsCount = useMemo(() => {
    return (topCommands || []).reduce((acc, curr) => acc + (curr.internal_executions ?? 0), 0);
  }, [topCommands]);

  // Priority Attackers: prioritize interactive post-auth actors over pure brute-force sprayers
  const prioritizedAttackers = useMemo(() => {
    const raw = topAttackers || [];
    return [...raw].sort((a, b) => {
      const cmdsA = a.total_commands ?? 0;
      const cmdsB = b.total_commands ?? 0;
      // If one has executed commands and the other hasn't, prioritize the interactive one
      if (cmdsA > 0 && cmdsB === 0) return -1;
      if (cmdsB > 0 && cmdsA === 0) return 1;
      // If both have commands, sort by command count
      if (cmdsA !== cmdsB) return cmdsB - cmdsA;
      // Otherwise sort by total sessions
      const sessA = a.total_sessions || a.sessions || a.unique_sessions || 0;
      const sessB = b.total_sessions || b.sessions || b.unique_sessions || 0;
      return sessB - sessA;
    }).slice(0, 6);
  }, [topAttackers]);

  // Country data for geographic map
  const mapData = useMemo(() => {
    return (stats?.top_countries || []).map((c) => ({
      country: c.country,
      count: c.count,
    }));
  }, [stats]);

  const handleCountrySelect = useCallback((countryCode: string) => {
    router.push(`/sessions?country=${encodeURIComponent(countryCode)}`);
  }, [router]);

  return (
    <div className="space-y-5 font-mono pb-12">
      {/* 1. GLOBAL SECURITY HEADER */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-3 border-b border-cyan-500/20">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-lg bg-cyan-950/60 border border-cyan-500/40">
              <Shield className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <h1 className="text-lg sm:text-xl font-bold tracking-wider text-white uppercase flex items-center gap-2">
                <span>CLOUDDECEPT</span>
                <span className="text-slate-500 font-normal">|</span>
                <span className="text-cyan-400 font-semibold text-xs tracking-widest bg-cyan-950/50 px-2 py-0.5 rounded border border-cyan-500/30">
                  CYBER DECEPTION SOC
                </span>
              </h1>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Active Honeypot Telemetry & Adversary Deception Pipeline • Scope: <span className="text-cyan-300 font-semibold">{windowLabel}</span>
              </p>
            </div>
          </div>
        </div>

        {/* Real-time System Indicators (Truthful Telemetry) */}
        <div className="flex flex-wrap items-center gap-2 text-[10px]">
          {/* API Health */}
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#070e22] border border-cyan-500/20">
            <span className={cn('w-1.5 h-1.5 rounded-full', connectionStatus?.connected ? 'bg-emerald-400' : 'bg-rose-400')} />
            <span className="text-slate-400">API:</span>
            <span className={cn('font-bold', connectionStatus?.connected ? 'text-emerald-300' : 'text-rose-300')}>
              {connectionStatus?.connected ? 'ONLINE' : 'OFFLINE'}
            </span>
          </div>

          {/* ClickHouse Status */}
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#070e22] border border-cyan-500/20">
            <span className={cn('w-1.5 h-1.5 rounded-full', connectionStatus?.clickhouse === 'healthy' ? 'bg-emerald-400' : 'bg-amber-400')} />
            <span className="text-slate-400">CLICKHOUSE:</span>
            <span className="text-slate-200 font-bold uppercase">{connectionStatus?.clickhouse ?? 'checking'}</span>
          </div>

          {/* Live SSE Stream */}
          <div
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#070e22] border border-cyan-500/20"
            title={isLiveConnected ? 'New events stream in as they are recorded.' : 'Live stream not connected; figures come from periodic database queries.'}
          >
            <Radio className={cn('w-3 h-3', isLiveConnected ? 'text-emerald-400' : 'text-slate-500')} />
            <span className="text-slate-400">LIVE STREAM:</span>
            <span className={cn('font-bold', isLiveConnected ? 'text-emerald-300' : 'text-slate-400')}>
              {isLiveConnected ? 'CONNECTED' : 'OFF'}
            </span>
          </div>

          {/* Latest Event Time */}
          {latestEvent && (
            <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#070e22] border border-cyan-500/20 text-slate-400">
              <Clock className="w-3 h-3 text-cyan-400" />
              <span>{latestEvent.label}:</span>
              <span className="text-cyan-300 font-bold">{formatTimestamp(latestEvent.time)} UTC</span>
            </div>
          )}

          <button
            onClick={() => {
              fetchStats(timeWindowHours);
              fetchTopAttackers(timeWindowHours, 12, 'commands');
              fetchTopCommands(timeWindowHours, 10);
              fetchConnectionStatus();
              setReloadKey((k) => k + 1);
            }}
            className="p-1.5 rounded-md bg-[#070e22] border border-cyan-500/25 text-slate-300 hover:text-cyan-300 hover:border-cyan-400 transition-all"
            title="Refresh dashboard telemetry"
          >
            <RefreshCw className={cn('w-3.5 h-3.5 text-cyan-400', statsLoading && 'animate-spin')} />
          </button>
        </div>
      </div>

      {/* ADVERSARY INVESTIGATION WORKFLOW STRIP */}
      <div className="p-3 rounded-xl bg-[#070e22] border border-cyan-500/20 flex flex-col md:flex-row items-start md:items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-cyan-400" />
          <span className="text-slate-400 font-bold uppercase tracking-wider text-[10px]">
            FORENSIC ATTACK PATHWAY:
          </span>
          <span className="text-slate-200 font-semibold text-[11px]">
            Attacker IP → Auth Probe → Shell Commands → MITRE ATT&CK → Case File
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <Link
            href="/attackers"
            className="px-2.5 py-1 rounded bg-cyan-950/80 hover:bg-cyan-900 border border-cyan-500/30 text-cyan-300 font-bold flex items-center gap-1 transition-all"
          >
            <span>External Attackers</span>
            <ChevronRight className="w-3 h-3" />
          </Link>
          <Link
            href="/sessions?has_commands=true"
            className="px-2.5 py-1 rounded bg-emerald-950/80 hover:bg-emerald-900 border border-emerald-500/30 text-emerald-300 font-bold flex items-center gap-1 transition-all"
          >
            <span>Interactive Sessions (With Commands)</span>
            <ChevronRight className="w-3 h-3" />
          </Link>
        </div>
      </div>

      {/* 2. CORE METRICS: database totals for the selected window, external sources only */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-500 -mb-2">
        <span>
          Recorded totals · {windowLabel.toLowerCase()} · external sources (internal/test shown separately) · click a card for the matching records
        </span>
        <span>{statsFreshness}{stats?.metric_errors && stats.metric_errors.length > 0 ? ` · unavailable: ${stats.metric_errors.join(', ')}` : ''}</span>
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
        {/* External Attackers */}
        <Link
          href="/attackers"
          className="p-3 rounded-lg bg-[#070e22] border border-cyan-500/20 hover:border-cyan-400 transition-all block group"
        >
          <div className="text-[10px] text-slate-400 uppercase flex items-center justify-between">
            <span>EXTERNAL ATTACKERS</span>
            <Target className="w-3 h-3 text-cyan-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-xl font-bold text-white mt-1">
            {timeWindowHours >= 87600
              ? (stats?.unique_attackers != null ? stats.unique_attackers.toLocaleString() : "—")
              : (stats?.recent_unique_attackers != null ? stats.recent_unique_attackers.toLocaleString() : "—")}
          </div>
          <div className="text-[9px] text-cyan-300 font-semibold mt-0.5 tracking-wider flex items-center gap-1">
            <span>UNIQUE SOURCES</span>
            <ChevronRight className="w-2.5 h-2.5 opacity-60" />
          </div>
        </Link>

        {/* External Attacker Sessions */}
        <Link
          href={windowed ? `/sessions?start_from=${windowFrom}` : '/sessions'}
          className="p-3 rounded-lg bg-[#070e22] border border-cyan-500/20 hover:border-cyan-400 transition-all block group"
          title={stats?.quarantined_sessions?.total != null ? `External sessions. Excludes ${stats.quarantined_sessions.total.toLocaleString()} internal/test/orphan sessions.` : 'External sessions.'}
        >
          <div className="text-[10px] text-slate-400 uppercase flex items-center justify-between">
            <span>ATTACKER SESSIONS</span>
            <Activity className="w-3 h-3 text-cyan-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-xl font-bold text-white mt-1">
            {timeWindowHours >= 87600
              ? (stats?.external_sessions != null ? stats.external_sessions.toLocaleString() : (stats?.total_sessions ? (stats.quarantined_sessions?.total != null ? (stats.total_sessions - stats.quarantined_sessions.total).toLocaleString() : '—') : '—'))
              : (stats?.recent_sessions != null ? stats.recent_sessions.toLocaleString() : "—")}
          </div>
          <div className="text-[9px] text-slate-400 mt-0.5 tracking-wider">
            {stats?.active_sessions ? (
              <span className="text-emerald-400 font-bold" title={`Sessions open right now per collector state (source: ${stats.active_sessions_source ?? 'unknown'})`}>{stats.active_sessions} OPEN NOW (COLLECTOR)</span>
            ) : stats?.external_sessions != null ? (
              <span>{windowed ? `${stats.external_sessions.toLocaleString()} ALL-TIME` : 'EXTERNAL SESSIONS'}</span>
            ) : (
              <span>EXTERNAL SESSIONS</span>
            )}
          </div>
        </Link>

        {/* External Command Executions */}
        <Link
          href="/commands"
          className="p-3 rounded-lg bg-[#070e22] border border-cyan-500/20 hover:border-cyan-400 transition-all block group"
          title="Authoritative deduplicated external command executions. Excludes internal loopback and synthetic e2e runs."
        >
          <div className="text-[10px] text-slate-400 uppercase flex items-center justify-between">
            <span>COMMAND RUNS</span>
            <Terminal className="w-3 h-3 text-emerald-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-xl font-bold text-emerald-400 mt-1">
            {timeWindowHours >= 87600
              ? (stats?.external_commands != null ? stats.external_commands.toLocaleString() : '—')
              : (stats?.recent_commands != null ? stats.recent_commands.toLocaleString() : "—")}
          </div>
          <div className="text-[9px] text-emerald-300/80 font-semibold mt-0.5 tracking-wider">
            {windowed && stats?.external_commands != null ? `${stats.external_commands.toLocaleString()} ALL-TIME` : 'EXTERNAL COMMAND EVENTS'}
          </div>
        </Link>

        {/* Successful Auth Sessions */}
        <Link
          href="/sessions?auth=accepted"
          className="p-3 rounded-lg bg-[#070e22] border border-cyan-500/20 hover:border-cyan-400 transition-all block group"
          title="External sessions with at least one accepted authentication event (all recorded data)."
        >
          <div className="text-[10px] text-slate-400 uppercase flex items-center justify-between">
            <span>AUTH ACCEPTED{allTimeTag}</span>
            <KeyRound className="w-3 h-3 text-amber-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-xl font-bold text-amber-300 mt-1">
            {stats?.external_auth_sessions != null ? stats.external_auth_sessions.toLocaleString() : '—'}
          </div>
          <div className="text-[9px] text-amber-400/80 font-semibold mt-0.5 tracking-wider">
            {!windowed && stats?.successful_auth_sessions != null
              ? `${stats.successful_auth_sessions.toLocaleString()} INCL. INTERNAL/TEST`
              : 'EXTERNAL SESSIONS'}
          </div>
        </Link>

        {/* Threat-Analyzed Sessions */}
        <Link
          href="/threat-intel"
          className="p-3 rounded-lg bg-[#070e22] border border-cyan-500/20 hover:border-cyan-400 transition-all block group"
          title={`Sessions with a stored threat assessment (source: ${stats?.threat_distribution_source ?? 'unknown'}). Includes internal/test sessions that were assessed.`}
        >
          <div className="text-[10px] text-slate-400 uppercase flex items-center justify-between">
            <span>ASSESSED SESSIONS{allTimeTag}</span>
            <Shield className="w-3 h-3 text-purple-400 group-hover:scale-110 transition-transform" />
          </div>
          <div className="text-xl font-bold text-purple-300 mt-1">
            {stats ? analyzedSessionsCount.toLocaleString() : "—"}
          </div>
          <div className="text-[9px] text-purple-400/80 font-semibold mt-0.5 tracking-wider">
            STORED ASSESSMENTS
          </div>
        </Link>

        {/* Internal / Test Runs (Quarantined) */}
        <div
          className="p-3 rounded-lg bg-[#070e22] border border-slate-700/60 relative overflow-hidden group"
          title={`Dataset-wide Quarantined: ${stats?.quarantined_sessions?.internal_infrastructure ?? '—'} internal infrastructure, ${stats?.quarantined_sessions?.synthetic_tests ?? '—'} synthetic tests, ${stats?.quarantined_sessions?.orphan_sessions ?? '—'} orphan`}
        >
          <div className="text-[10px] text-slate-400 uppercase flex items-center justify-between">
            <span>INTERNAL / TEST{allTimeTag}</span>
            <Cpu className="w-3 h-3 text-slate-500" />
          </div>
          <div className="text-xl font-bold text-slate-300 mt-1">
            {stats?.quarantined_sessions?.total != null ? stats.quarantined_sessions.total.toLocaleString() : '—'}
          </div>
          <div className="text-[9px] text-slate-400 mt-0.5 tracking-wider font-semibold truncate" title="Quarantined test and infrastructure sessions">
            {stats?.quarantined_sessions ? (
              `${stats.quarantined_sessions.internal_infrastructure} INFRA • ${stats.quarantined_sessions.synthetic_tests} TEST • ${stats.quarantined_sessions.orphan_sessions} ORPHAN`
            ) : (
              'QUARANTINED SESSIONS'
            )}
          </div>
        </div>
      </div>

      {/* 3. HIGH-VALUE INCIDENTS: server-side deterministic triage over every external session in the window */}
      <div className="rounded-xl border border-cyan-500/25 bg-[#070e22] overflow-hidden">
        <div className="p-3 bg-[#040816] border-b border-cyan-500/20 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Flame className="w-4 h-4 text-rose-400" />
            <h2 className="text-xs font-bold text-white uppercase tracking-wider">
              HIGH-VALUE INCIDENTS ({windowLabel})
            </h2>
            {highValue && (
              <span className="text-[10px] text-slate-400">
                top {highValue.returned} of {highValue.total_qualifying.toLocaleString()} qualifying sessions
              </span>
            )}
          </div>
          {highValue && (
            <div className="flex flex-wrap items-center gap-2 text-[10px]">
              {highValue.rules.map((r) => (
                <Link
                  key={r.id}
                  href={`/sessions?${new URLSearchParams(r.view_params).toString()}`}
                  className="px-2 py-0.5 rounded border border-cyan-500/25 text-cyan-300 hover:border-cyan-400 hover:text-white"
                  title={`Open all ${r.total.toLocaleString()} sessions matching: ${r.label}`}
                >
                  {r.label}: <span className="font-bold">{r.total.toLocaleString()}</span> →
                </Link>
              ))}
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-cyan-500/15">
          {highValueError ? (
            <div className="col-span-full p-6 text-center text-xs text-rose-300">
              High-value incidents could not be loaded ({highValueError}). This does not mean there are none.
            </div>
          ) : !highValue ? (
            <div className="col-span-full p-6 text-center text-xs text-slate-500">Ranking sessions across the full dataset…</div>
          ) : highValue.items.length === 0 ? (
            <div className="col-span-full p-6 text-center text-xs text-slate-500">
              No external session in this window matches either rule.
            </div>
          ) : (
            highValue.items.map((s) => {
              const threat = evaluateThreat(s.skill_level || null);
              const intent = normalizeIntent(s.intent);
              const authLabel = s.auth_outcome === 'accepted' ? 'ACCEPTED' : s.auth_outcome === 'rejected' ? 'REJECTED' : 'NO AUTH EVENTS';
              return (
                <div key={s.session_id} className="p-3.5 space-y-2.5 hover:bg-cyan-950/20 transition-all flex flex-col justify-between">
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-[11px]">
                      <Link href={`/attackers/${encodeURIComponent(s.attacker_ip)}`} className="font-bold text-white font-mono hover:text-cyan-300 hover:underline">
                        {s.attacker_ip}
                      </Link>
                      <span className={cn('px-1.5 py-0.5 rounded text-[9px] font-bold border', threat.badgeClass)} title="Band from the stored skill level (not the stored severity)">
                        SKILL {threat.label.toUpperCase()}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 text-[10px] text-slate-400">
                      <span title="GeoIP estimate">{getCountryName(s.country)}</span>
                      <span>•</span>
                      <span>{formatTimestamp(s.start_time)} UTC</span>
                    </div>
                    <div className="p-2 rounded bg-[#040816] border border-cyan-500/15 space-y-1 text-[11px]">
                      <div className="flex items-center justify-between text-slate-300">
                        <span className="text-slate-500 text-[10px]">COMMANDS:</span>
                        <span className="font-bold text-emerald-400">{s.command_count.toLocaleString()}</span>
                      </div>
                      <div className="flex items-center justify-between text-slate-300">
                        <span className="text-slate-500 text-[10px]">AUTH:</span>
                        <span className={cn('font-semibold', s.auth_outcome === 'accepted' ? 'text-emerald-300' : s.auth_outcome === 'rejected' ? 'text-rose-400' : 'text-slate-400')}>
                          {authLabel}
                        </span>
                      </div>
                      <div className="flex items-center justify-between text-slate-300">
                        <span className="text-slate-500 text-[10px]">INTENT:</span>
                        <span className="text-cyan-300 font-semibold truncate max-w-[140px]">{intent.label}</span>
                      </div>
                    </div>
                    <div className="text-[10px] text-slate-400 leading-snug">
                      <span className="text-slate-500">Why listed: </span>
                      {s.reasons.join(' · ')}
                    </div>
                  </div>
                  <Link
                    href={`/sessions/${s.session_id}`}
                    className="w-full flex items-center justify-center gap-1.5 py-1.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-[10px] font-bold text-cyan-300 transition-all uppercase"
                  >
                    <span>INVESTIGATE CASE-{s.session_id.slice(0, 8).toUpperCase()}</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </Link>
                </div>
              );
            })
          )}
        </div>
        {highValue && (
          <div className="px-3 py-2 border-t border-cyan-500/15 text-[10px] text-slate-500 leading-snug">
            {highValue.note}
            {highValue.cache_age_seconds > 0 && ` Server cache: ${highValue.cache_age_seconds}s old.`}
            {highValue.degraded.length > 0 && <span className="text-amber-400"> Degraded: {highValue.degraded.join(', ')}.</span>}
          </div>
        )}
      </div>

      {/* 4. GEOGRAPHIC ATTACK ORIGINS & REAL-TIME EVENT STREAM */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left: World Attack Map */}
        <div className="lg:col-span-8 rounded-xl border border-cyan-500/20 bg-[#070e22] overflow-hidden flex flex-col">
          <div className="p-3 bg-[#040816] border-b border-cyan-500/15 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-cyan-400" />
              <span className="text-xs font-bold text-white uppercase tracking-wider">
                SOURCE COUNTRIES (GEOIP ESTIMATE)
              </span>
            </div>
            <span className="text-[10px] text-slate-400">
              Country of the source IP per GeoIP, not proof of location · click to filter sessions
            </span>
          </div>

          <div className="flex-1 p-2 min-h-[340px] relative">
            <GeographicMap
              data={mapData}
              totalSessions={stats?.recent_sessions || stats?.total_sessions || 1}
              isLoading={!stats && statsLoading}
              onCountrySelect={handleCountrySelect}
            />
          </div>
        </div>

        {/* Right: Live Attack Activity Stream */}
        <div className="lg:col-span-4 rounded-xl border border-cyan-500/20 bg-[#070e22] overflow-hidden flex flex-col">
          <div className="p-3 bg-[#040816] border-b border-cyan-500/15 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Radio className={cn('w-4 h-4', isLiveConnected ? 'text-emerald-400' : 'text-slate-500')} />
              <span className="text-xs font-bold text-white uppercase tracking-wider">
                LIVE EVENT STREAM
              </span>
              <span className={cn('text-[10px] font-bold', isLiveConnected ? 'text-emerald-300' : 'text-slate-500')}>
                {isLiveConnected ? 'CONNECTED' : 'NOT CONNECTED'}
              </span>
            </div>

            <button
              onClick={() => setLivePaused(!livePaused)}
              className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-bold"
            >
              {livePaused ? <Play className="w-3 h-3" /> : <Pause className="w-3 h-3" />}
              <span>{livePaused ? 'RESUME' : 'PAUSE'}</span>
            </button>
          </div>

          <div className="flex-1 p-3 space-y-2 overflow-y-auto max-h-[380px] scrollbar-thin">
            {!isLiveConnected && (
              <div className="p-2 rounded bg-slate-900/60 border border-slate-700 text-[10px] text-slate-300">
                The live stream is not connected (retrying every 15 s). The figures on this page come from database
                queries and refresh on the header&apos;s interval.
              </div>
            )}

            {livePaused ? (
              <div className="p-8 text-center text-xs text-slate-500">Display paused. Events are still being received.</div>
            ) : displayedLiveEvents.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500 space-y-2">
                <Clock className="w-6 h-6 text-slate-600 mx-auto" />
                {isLiveConnected ? (
                  <p>No new events since the stream connected{liveConnectedAt ? ` at ${formatTimestamp(liveConnectedAt)} UTC` : ''}.</p>
                ) : (
                  <p>No live events received in this browser session.</p>
                )}
                <p className="text-[10px] text-slate-600">Only events recorded after connection are streamed; history is in Sessions.</p>
              </div>
            ) : (
              displayedLiveEvents.map((evt, idx) => {
                const data = (evt.data as any) || {};
                const eventType = evt.type || data.event_type || 'event';
                const sessionId = (evt as any).session_id || data.session_id || '';
                const attackerIp = (evt as any).attacker_ip || data.attacker_ip || 'unknown';

                return (
                  <div
                    key={idx}
                    className="p-2.5 rounded-lg bg-[#040816] border border-cyan-500/15 text-xs space-y-1 hover:border-cyan-500/40 transition-all font-mono"
                  >
                    <div className="flex items-center justify-between text-[10px]">
                      <span className="text-cyan-400 font-bold uppercase">{eventType}</span>
                      <span className="text-slate-500">{evt.timestamp ? `${formatTimestamp(evt.timestamp)} UTC` : 'time not in event'}</span>
                    </div>

                    <div className="flex items-center justify-between">
                      <span className="font-bold text-white">{attackerIp}</span>
                      {sessionId && (
                        <Link
                          href={`/sessions/${sessionId}`}
                          className="text-cyan-400 hover:underline text-[10px] flex items-center gap-0.5"
                        >
                          <span>{sessionId.slice(0, 8)}</span>
                          <ExternalLink className="w-2.5 h-2.5" />
                        </Link>
                      )}
                    </div>

                    {data.command && (
                      <div className="text-[11px] text-emerald-300 truncate bg-[#02050f] p-1 rounded">
                        $ {data.command}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>

      {/* 5. PRIORITY ATTACKERS & TOP EXECUTED COMMANDS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Priority Attackers (Differentiating Command Actors vs High-Volume Sprayers) */}
        <div className="rounded-xl border border-cyan-500/20 bg-[#070e22] overflow-hidden">
          <div className="p-3 bg-[#040816] border-b border-cyan-500/15 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Target className="w-4 h-4 text-cyan-400" />
              <span className="text-xs font-bold text-white uppercase tracking-wider">
                SOURCES BY RECORDED COMMANDS ({windowLabel})
              </span>
            </div>
            <Link
              href="/attackers"
              className="text-[10px] text-cyan-400 hover:underline flex items-center gap-1 font-bold"
            >
              <span>All sources</span>
              <ChevronRight className="w-3 h-3" />
            </Link>
          </div>

          <div className="divide-y divide-cyan-500/10">
            {prioritizedAttackers.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No external attacker activity recorded in this time window.
              </div>
            ) : (
              prioritizedAttackers.map((att) => {
                const threat = evaluateThreat(att.max_skill_level ?? null);
                const country = getCountryName(att.country);
                const totalCmds = att.total_commands ?? 0;
                const totalSess = att.total_sessions || att.sessions || att.unique_sessions || 0;
                const isInteractive = totalCmds > 0;

                return (
                  <div
                    key={att.attacker_ip}
                    className="p-3 flex items-center justify-between hover:bg-cyan-950/20 transition-all text-xs"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-white">{att.attacker_ip}</span>
                        <span className="text-slate-600">•</span>
                        <span className="text-slate-400 text-[11px]">{country}</span>
                        {isInteractive ? (
                          <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-emerald-950/80 text-emerald-300 border border-emerald-500/30">
                            COMMANDS RECORDED
                          </span>
                        ) : (
                          <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-slate-900 text-slate-400 border border-slate-700">
                            NO COMMANDS RECORDED
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] text-slate-500 flex items-center gap-2">
                        <span>{normalizeIntent(att.primary_intent).label}</span>
                        <span>•</span>
                        <span className={cn('font-bold', threat.badgeClass)}>
                          SKILL: {threat.label.toUpperCase()}
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-3">
                      <div className="text-right">
                        <span className="text-cyan-300 font-bold block">
                          {totalSess.toLocaleString()} Sessions
                        </span>
                        <span className={cn('text-[10px] font-bold block', isInteractive ? 'text-emerald-400' : 'text-slate-500')}>
                          {totalCmds.toLocaleString()} Cmds
                        </span>
                      </div>

                      <Link
                        href={`/attackers/${encodeURIComponent(att.attacker_ip)}`}
                        className="p-1 rounded bg-cyan-500/15 text-cyan-300 hover:bg-cyan-500/30"
                        title="Investigate Attacker Dossier"
                      >
                        <ChevronRight className="w-4 h-4" />
                      </Link>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Top Executed Commands (Exact Phase 2B Verified) */}
        <div className="rounded-xl border border-cyan-500/20 bg-[#070e22] overflow-hidden">
          <div className="p-3 bg-[#040816] border-b border-cyan-500/15 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span className="text-xs font-bold text-white uppercase tracking-wider">
                ACTIVE BEHAVIORS / TOP COMMANDS ({windowLabel})
              </span>
            </div>
            <Link
              href="/commands"
              className="text-[10px] text-cyan-400 hover:underline flex items-center gap-1 font-bold"
            >
              <span>Command Explorer</span>
              <ChevronRight className="w-3 h-3" />
            </Link>
          </div>

          <div className="divide-y divide-cyan-500/10">
            {(topCommands || []).length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No shell commands executed in this time window.
              </div>
            ) : (
              (topCommands || []).slice(0, 6).map((cmd) => (
                <div
                  key={cmd.command}
                  className="p-3 flex items-center justify-between hover:bg-cyan-950/20 transition-all text-xs"
                >
                  <div className="space-y-1 truncate max-w-sm">
                    <div className="flex items-center gap-1.5 truncate">
                      <span className="text-emerald-400 font-bold">$</span>
                      <span className="font-bold text-white font-mono truncate">{cmd.command}</span>
                    </div>
                    <div className="text-[10px] text-slate-500 flex items-center gap-2">
                      <span className="text-emerald-400 font-semibold">{cmd.external_executions ?? cmd.executions} External Runs</span>
                      <span>•</span>
                      <span>{cmd.unique_sources ?? cmd.unique_sessions} External Sources</span>
                    </div>
                  </div>

                  <div className="flex items-center gap-3 flex-shrink-0">
                    <div className="text-right">
                      <span className="text-emerald-400 font-bold block">
                        {cmd.unique_sessions} Sessions
                      </span>
                    </div>

                    <Link
                      href={`/commands?command=${encodeURIComponent(cmd.command)}&exact=true`}
                      className="p-1 rounded bg-cyan-500/15 text-cyan-300 hover:bg-cyan-500/30"
                      title="Explore exact command forensic dossier"
                    >
                      <ChevronRight className="w-4 h-4" />
                    </Link>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* 6. RECENT EXTERNAL SESSIONS (explorer: exact total, consistent lifecycle + auth labels) */}
      <div className="rounded-xl border border-cyan-500/20 bg-[#070e22] overflow-hidden">
        <div className="p-3 bg-[#040816] border-b border-cyan-500/15 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            <span className="text-xs font-bold text-white uppercase tracking-wider">
              NEWEST EXTERNAL SESSIONS ({windowLabel})
            </span>
            {recent && (
              <span className="text-[10px] text-slate-400">
                {recent.items.length} of {recent.total.toLocaleString()}
              </span>
            )}
          </div>
          <Link
            href="/sessions"
            className="text-[10px] text-cyan-400 hover:underline flex items-center gap-1 font-bold"
          >
            <span>View all{recent ? ` ${recent.total.toLocaleString()}` : ''}</span>
            <ExternalLink className="w-2.5 h-2.5" />
          </Link>
        </div>

        <div className="overflow-x-auto">
          {recentError ? (
            <div className="p-6 text-center text-xs text-rose-300">Recent sessions could not be loaded ({recentError}).</div>
          ) : !recent ? (
            <div className="p-6 text-center text-xs text-slate-500">Loading…</div>
          ) : recent.items.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">No external session started in this window.</div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="bg-[#040816] text-[10px] text-slate-400 uppercase border-b border-cyan-500/15">
                <tr>
                  <th className="py-2.5 px-4">STARTED (UTC)</th>
                  <th className="py-2.5 px-4">CASE FILE</th>
                  <th className="py-2.5 px-4">SOURCE IP</th>
                  <th className="py-2.5 px-4">COUNTRY (GEOIP)</th>
                  <th className="py-2.5 px-4">AUTH</th>
                  <th className="py-2.5 px-4">COMMANDS</th>
                  <th className="py-2.5 px-4">LIFECYCLE</th>
                  <th className="py-2.5 px-4">INTENT</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyan-500/10 font-mono">
                {recent.items.map((s) => (
                  <tr key={s.session_id} className="hover:bg-cyan-950/20 transition-all">
                    <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">{formatTimestamp(s.start_time)}</td>
                    <td className="py-2.5 px-4 font-bold">
                      <Link href={`/sessions/${s.session_id}`} className="text-cyan-400 hover:underline">
                        CASE-{s.session_id.slice(0, 8).toUpperCase()}
                      </Link>
                    </td>
                    <td className="py-2.5 px-4 text-slate-200">
                      <Link href={`/attackers/${encodeURIComponent(s.attacker_ip)}`} className="hover:text-cyan-300 hover:underline">
                        {s.attacker_ip}
                      </Link>
                    </td>
                    <td className="py-2.5 px-4 text-slate-400">{getCountryName(s.country)}</td>
                    <td className="py-2.5 px-4">
                      <span className={cn(
                        'px-2 py-0.5 rounded text-[9px] font-bold border',
                        s.auth_outcome === 'accepted' ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                          : s.auth_outcome === 'rejected' ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                          : 'bg-slate-900 text-slate-400 border-slate-700'
                      )}>
                        {s.auth_outcome === 'accepted' ? 'ACCEPTED' : s.auth_outcome === 'rejected' ? 'REJECTED' : 'NONE RECORDED'}
                      </span>
                    </td>
                    <td className="py-2.5 px-4">
                      <span className={s.command_count > 0 ? 'text-emerald-400 font-bold' : 'text-slate-600'}>{s.command_count}</span>
                    </td>
                    <td className="py-2.5 px-4">
                      {s.lifecycle_status === 'closed' ? (
                        <span className="text-[10px] text-slate-300">CLOSED</span>
                      ) : (
                        <span className="text-[10px] text-amber-300" title="Still open, or the close event is missing">NO CLOSE RECORDED</span>
                      )}
                    </td>
                    <td className="py-2.5 px-4">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-900 border border-slate-700 text-slate-300">
                        {normalizeIntent(s.intent).label}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
