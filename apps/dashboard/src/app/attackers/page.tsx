'use client';

import { Suspense, useEffect, useState, useMemo, useCallback } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import Link from 'next/link';
import {
  Target,
  Search,
  Globe,
  Terminal,
  Activity,
  Shield,
  KeyRound,
  ExternalLink,
  ChevronRight,
  Copy,
  Check,
  RefreshCw,
  AlertTriangle,
  Clock,
  Layers,
  CheckCircle2,
  XCircle,
  Filter,
} from 'lucide-react';
import { cn, formatTimestamp, formatDuration } from '@/lib/utils';
import { useDashboardStore } from '@/lib/store';
import { api } from '@/lib/api';
import { AttackerDetail } from '@/lib/types';
import { getCountryName } from '@/lib/countries';
import { normalizeIntent } from '@/lib/intents';
import { evaluateThreat } from '@/lib/threatScore';
import { safeCopyToClipboard } from '@/lib/clipboard';
import { SourceSessionsPreview } from '@/components/SourceSessionsPreview';

function getSourceClass(ip?: string): 'EXTERNAL_ATTACKER' | 'INTERNAL_OR_AMBIGUOUS' | 'UNKNOWN' {
  if (!ip || ip === 'unknown' || ip === '0.0.0.0') return 'UNKNOWN';
  if (
    ip === '172.18.0.1' ||
    ip === '129.146.167.2' ||
    ip === '127.0.0.1' ||
    ip === 'localhost' ||
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    ip.startsWith('172.16.')
  ) {
    return 'INTERNAL_OR_AMBIGUOUS';
  }
  return 'EXTERNAL_ATTACKER';
}

const ROSTER_LIMIT = 100;

function AttackersPageContent() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const urlIp = searchParams.get('ip') || searchParams.get('search') || '';

  // Old deep links (/attackers?ip=X) now open the dedicated source profile
  const legacyIp = searchParams.get('ip');
  useEffect(() => {
    if (legacyIp) router.replace(`/attackers/${encodeURIComponent(legacyIp)}`);
  }, [legacyIp, router]);

  const { topAttackers, fetchTopAttackers, timeWindowHours } = useDashboardStore();
  const [searchQuery, setSearchQuery] = useState(urlIp);
  const [selectedIp, setSelectedIp] = useState<string | null>(urlIp || null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [behaviorFilter, setBehaviorFilter] = useState<'all' | 'commands' | 'sprayers'>('all');
  const [attackerDetail, setAttackerDetail] = useState<AttackerDetail | null>(null);
  const [attackerDetailLoading, setAttackerDetailLoading] = useState(false);

  const loadAttackerDetail = useCallback((ip: string) => {
    let cancelled = false;
    setAttackerDetailLoading(true);
    api.getAttackerDetail(ip)
      .then((detail) => {
        if (!cancelled) {
          setAttackerDetail(detail);
          setAttackerDetailLoading(false);
        }
      })
      .catch((err) => {
        console.warn('Failed to load attacker detail for', ip, err);
        if (!cancelled) {
          setAttackerDetail(null);
          setAttackerDetailLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (selectedIp) {
      return loadAttackerDetail(selectedIp);
    } else {
      setAttackerDetail(null);
    }
  }, [selectedIp, loadAttackerDetail]);

  useEffect(() => {
    fetchTopAttackers(timeWindowHours, ROSTER_LIMIT);
  }, [fetchTopAttackers, timeWindowHours]);

  const attackersList = topAttackers || [];

  // If no attacker is explicitly selected, default to the first one
  useEffect(() => {
    if (!selectedIp && attackersList.length > 0) {
      setSelectedIp(attackersList[0].attacker_ip);
    }
  }, [attackersList, selectedIp]);

  const copyToClipboard = useCallback(async (text: string, key: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    const ok = await safeCopyToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    }
  }, []);

  // Filtered attackers with behavior mode filtering
  const filteredAttackers = useMemo(() => {
    return attackersList.filter((a) => {
      const q = searchQuery.toLowerCase();
      const matchesSearch =
        !q ||
        a.attacker_ip.toLowerCase().includes(q) ||
        (a.country && a.country.toLowerCase().includes(q)) ||
        (a.primary_intent && a.primary_intent.toLowerCase().includes(q));

      const totalCmds = a.total_commands ?? 0;
      const matchesBehavior =
        behaviorFilter === 'all' ||
        (behaviorFilter === 'commands' && totalCmds > 0) ||
        (behaviorFilter === 'sprayers' && totalCmds === 0);

      return matchesSearch && matchesBehavior;
    });
  }, [attackersList, searchQuery, behaviorFilter]);

  // Selected source: the roster row if listed, otherwise only the IP (figures come from the
  // detail request; nothing is filled in with placeholder values).
  const selectedAttacker = useMemo(() => {
    if (!selectedIp) return null;
    return attackersList.find((a) => a.attacker_ip === selectedIp) || { attacker_ip: selectedIp, country: '' };
  }, [attackersList, selectedIp]);

  const countryName = getCountryName(attackerDetail?.country || selectedAttacker?.country);
  const effectiveSkillLevel = attackerDetail?.max_skill_level ?? selectedAttacker?.max_skill_level ?? null;
  const threat = evaluateThreat(effectiveSkillLevel);
  const primaryIntent = normalizeIntent(attackerDetail?.primary_intent || selectedAttacker?.primary_intent);
  const sel = selectedAttacker as (typeof attackersList)[number] | null;
  const effectiveTotalSessions =
    attackerDetail?.unique_sessions ?? sel?.total_sessions ?? sel?.unique_sessions ?? 0;
  const effectiveTotalCommands = attackerDetail?.total_commands ?? sel?.total_commands ?? 0;
  const effectiveSourceClass = getSourceClass(selectedIp || undefined);

  // Observed activity: recorded counts only. Commands alone do not prove authentication or shell
  // access, and sessions without commands are not labelled with a motive.
  const behaviorMode = useMemo(() => {
    const cmdText = `${effectiveTotalCommands.toLocaleString()} command event${effectiveTotalCommands === 1 ? '' : 's'}`;
    const parts = [`${effectiveTotalSessions.toLocaleString()} session${effectiveTotalSessions === 1 ? '' : 's'}`];
    if (attackerDetail) {
      parts.push(`${attackerDetail.total_auth_attempts.toLocaleString()} auth attempts (${attackerDetail.sessions_with_successful_auth.toLocaleString()} session${attackerDetail.sessions_with_successful_auth === 1 ? '' : 's'} with an accepted login)`);
      parts.push(`${cmdText} in ${attackerDetail.sessions_with_commands.toLocaleString()} session${attackerDetail.sessions_with_commands === 1 ? '' : 's'}`);
    } else {
      parts.push(cmdText);
    }
    const summary = `Recorded: ${parts.join(' · ')}.`;
    if (effectiveTotalCommands > 0) {
      return { label: 'COMMANDS RECORDED', badgeClass: 'bg-emerald-950/80 text-emerald-300 border border-emerald-500/30', summary };
    }
    return { label: 'NO COMMANDS RECORDED', badgeClass: 'bg-slate-900 text-slate-300 border border-slate-700', summary };
  }, [effectiveTotalCommands, effectiveTotalSessions, attackerDetail]);

  return (
    <div className="space-y-5 font-mono pb-12">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-3 border-b border-cyan-500/20">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold tracking-wider text-white uppercase flex items-center gap-2.5">
            <Target className="w-5 h-5 text-cyan-400" />
            <span>THREAT ACTOR DOSSIER & BEHAVIORAL PROFILING</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Profiling aggressive threat actors, autonomous scanners, and interactive adversaries ({timeWindowHours >= 87600 ? 'All-Time' : `Last ${timeWindowHours}h`})
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => {
              fetchTopAttackers(timeWindowHours, ROSTER_LIMIT);
              if (selectedIp) {
                loadAttackerDetail(selectedIp);
              }
            }}
            className="p-2 rounded-lg bg-[#070e22] border border-cyan-500/25 text-slate-300 hover:text-cyan-300 transition-all"
            title="Refresh threat actor rosters"
          >
            <RefreshCw className={cn('w-4 h-4 text-cyan-400', attackerDetailLoading && 'animate-spin')} />
          </button>
        </div>
      </div>

      {/* Main Split Interface */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left Column: Attacker Roster & Triage */}
        <div className="lg:col-span-4 space-y-3">
          <div className="p-3 bg-[#070e22] rounded-xl border border-cyan-500/20 space-y-2">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-cyan-400/60" />
              <input
                type="search"
                placeholder="Search IP, country, intent..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg bg-[#040816] border border-cyan-500/25 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
              />
            </div>

            {/* Quick Filter: All vs Command-bearing vs Sprayers */}
            <div className="flex items-center gap-1.5 text-[10px]">
              <button
                onClick={() => setBehaviorFilter('all')}
                className={cn(
                  'px-2 py-0.5 rounded border transition-all',
                  behaviorFilter === 'all'
                    ? 'bg-cyan-500/20 text-cyan-300 border-cyan-400 font-bold'
                    : 'bg-[#040816] text-slate-400 border-cyan-500/15 hover:text-slate-200'
                )}
              >
                LISTED ({attackersList.length})
              </button>
              <button
                onClick={() => setBehaviorFilter('commands')}
                className={cn(
                  'px-2 py-0.5 rounded border transition-all',
                  behaviorFilter === 'commands'
                    ? 'bg-emerald-500/20 text-emerald-300 border-emerald-400 font-bold'
                    : 'bg-[#040816] text-slate-400 border-cyan-500/15 hover:text-slate-200'
                )}
              >
                WITH COMMANDS
              </button>
              <button
                onClick={() => setBehaviorFilter('sprayers')}
                className={cn(
                  'px-2 py-0.5 rounded border transition-all',
                  behaviorFilter === 'sprayers'
                    ? 'bg-slate-800 text-slate-200 border-slate-600 font-bold'
                    : 'bg-[#040816] text-slate-400 border-cyan-500/15 hover:text-slate-200'
                )}
              >
                NO COMMANDS
              </button>
            </div>
            <p className="text-[10px] text-slate-500 leading-snug">
              The {ROSTER_LIMIT} sources with the most sessions in this window. Filters apply to this list only;
              use Sessions to search every source.
            </p>
          </div>

          <div className="space-y-2 max-h-[720px] overflow-y-auto scrollbar-thin pr-1">
            {filteredAttackers.length === 0 ? (
              <div className="p-6 text-center rounded-xl bg-[#070e22] border border-cyan-500/15 text-slate-500 text-xs">
                No threat actors matched your filter criteria.
              </div>
            ) : (
              filteredAttackers.map((a) => {
                const isSelected = selectedIp === a.attacker_ip;
                const aThreat = evaluateThreat(a.max_skill_level ?? null);
                const aCountry = getCountryName(a.country);
                const aCmds = a.total_commands ?? 0;
                const aSess = a.total_sessions || a.sessions || a.unique_sessions || 0;
                const aClass = getSourceClass(a.attacker_ip);

                return (
                  <div
                    key={a.attacker_ip}
                    onClick={() => setSelectedIp(a.attacker_ip)}
                    className={cn(
                      'p-3 rounded-xl border cursor-pointer transition-all',
                      isSelected
                        ? 'bg-cyan-950/40 border-cyan-400 shadow-md shadow-cyan-950/50'
                        : 'bg-[#070e22] border-cyan-500/15 hover:border-cyan-500/30'
                    )}
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs font-bold text-white font-mono">{a.attacker_ip}</span>
                        {aClass === 'INTERNAL_OR_AMBIGUOUS' && (
                          <span className="px-1 py-0.2 rounded text-[8px] font-bold bg-amber-950 text-amber-300 border border-amber-500/30">
                            TEST
                          </span>
                        )}
                      </div>
                      <span className={cn('px-1.5 py-0.2 rounded text-[9px] font-bold border', aThreat.badgeClass)}>
                        {aThreat.label.toUpperCase()}
                      </span>
                    </div>

                    <div className="flex items-center justify-between text-[10px] text-slate-400 mt-1.5">
                      <span>{aCountry}</span>
                      <span className="text-cyan-300 font-bold" title="Excludes sessions whose id marks them as tests (e2e / debug); the profile counts every session.">{aSess.toLocaleString()} Sessions</span>
                    </div>

                    <div className="flex items-center justify-between text-[10px] text-slate-500 mt-1 pt-1 border-t border-cyan-500/10">
                      <span className={cn('font-bold', aCmds > 0 ? 'text-emerald-400' : 'text-slate-500')}>
                        {aCmds.toLocaleString()} Cmds
                      </span>
                      <span className="text-slate-400">{normalizeIntent(a.primary_intent).label}</span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right Column: Deep Attacker Profile Dossier */}
        <div className="lg:col-span-8 space-y-4">
          {selectedAttacker ? (
            <div className="space-y-4">
              {/* Dossier Card Header */}
              <div className="p-4 rounded-xl bg-[#070e22] border border-cyan-500/20 space-y-3.5">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-3 border-b border-cyan-500/15">
                  <div className="flex items-center gap-3">
                    <div className="p-2.5 rounded-lg bg-cyan-950/50 border border-cyan-500/30">
                      <Target className="w-6 h-6 text-cyan-400" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-base sm:text-lg font-bold text-white tracking-wide font-mono">
                          {selectedAttacker.attacker_ip}
                        </span>
                        <button
                          onClick={(e) => copyToClipboard(selectedAttacker.attacker_ip, 'ip-copy', e)}
                          className="text-slate-500 hover:text-cyan-300 p-1"
                          title="Copy IP"
                        >
                          {copiedKey === 'ip-copy' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                        </button>
                        {effectiveSourceClass === 'EXTERNAL_ATTACKER' ? (
                          <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-rose-950/80 text-rose-300 border border-rose-500/30">
                            EXTERNAL ATTACKER
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-amber-950/80 text-amber-300 border border-amber-500/30">
                            INTERNAL / TEST INFRASTRUCTURE
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5 flex items-center gap-2">
                        <span>{countryName}</span>
                        <span>•</span>
                        <span>{primaryIntent.label}</span>
                        {attackerDetail?.first_seen && (
                          <>
                            <span>•</span>
                            <span>First seen: {formatTimestamp(attackerDetail.first_seen)}</span>
                          </>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <Link
                      href={`/attackers/${encodeURIComponent(selectedAttacker.attacker_ip)}`}
                      className="px-3 py-1.5 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-xs text-cyan-300 hover:border-cyan-400 flex items-center gap-1.5"
                    >
                      <span>OPEN PROFILE &amp; ALL SESSIONS</span>
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  </div>
                </div>

                {/* Behavioral Mode Banner */}
                <div className="p-3 rounded-lg bg-[#040816] border border-cyan-500/15 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <span className="text-[10px] text-slate-500 uppercase block">OBSERVED BEHAVIOR MODE:</span>
                    <span className="text-xs text-slate-300">{behaviorMode.summary}</span>
                  </div>
                  <span className={cn('px-2.5 py-1 rounded text-[10px] font-bold tracking-wider uppercase w-fit', behaviorMode.badgeClass)}>
                    {behaviorMode.label}
                  </span>
                </div>

                {/* Metric Strip */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                  <div className="p-2.5 rounded-lg bg-[#040816] border border-cyan-500/15">
                    <span className="text-[10px] text-slate-400 uppercase block" title="Every recorded session from this IP, including any whose id marks them as tests (the roster excludes those).">TOTAL SESSIONS (ALL)</span>
                    <span className="text-base font-bold text-white mt-0.5 block">
                      {effectiveTotalSessions.toLocaleString()}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#040816] border border-cyan-500/15">
                    <span className="text-[10px] text-slate-400 uppercase block">COMMAND EXECUTIONS</span>
                    <span className={cn('text-base font-bold mt-0.5 block', effectiveTotalCommands > 0 ? 'text-emerald-400' : 'text-slate-500')}>
                      {effectiveTotalCommands.toLocaleString()}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#040816] border border-cyan-500/15">
                    <span className="text-[10px] text-slate-400 uppercase block">AUTH ATTEMPTS</span>
                    <span className="text-base font-bold text-amber-300 mt-0.5 block">
                      {(attackerDetail?.total_auth_attempts ?? 0).toLocaleString()}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#040816] border border-cyan-500/15">
                    <span className="text-[10px] text-slate-400 uppercase block">THREAT TIER</span>
                    <span className={cn('text-xs font-bold mt-1 inline-block px-1.5 py-0.5 rounded border', threat.badgeClass)}>
                      {threat.label.toUpperCase()} ({effectiveSkillLevel == null ? "skill not scored" : `${effectiveSkillLevel}/10`})
                    </span>
                  </div>
                </div>
              </div>

              {/* Actor Commands Section */}
              <div className="rounded-xl border border-cyan-500/20 bg-[#070e22] overflow-hidden">
                <div className="p-3 bg-[#040816] border-b border-cyan-500/15 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-emerald-400" />
                    <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                      COMMANDS EXECUTED BY THIS ACTOR
                    </h3>
                  </div>
                  <Link
                    href={`/commands?attacker_ip=${encodeURIComponent(selectedAttacker.attacker_ip)}`}
                    className="text-[10px] text-cyan-400 hover:underline flex items-center gap-1 font-bold"
                  >
                    <span>View in Command Explorer</span>
                    <ChevronRight className="w-3 h-3" />
                  </Link>
                </div>

                <div className="divide-y divide-cyan-500/10">
                  {attackerDetailLoading ? (
                    <div className="p-6 text-center text-xs text-cyan-400 animate-pulse">
                      Loading command execution telemetry from ClickHouse...
                    </div>
                  ) : !attackerDetail?.top_commands || attackerDetail.top_commands.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-400 space-y-1">
                      {attackerDetail?.metric_errors?.includes('top_commands') ? (
                        <p className="text-rose-300">The command list could not be loaded for this source.</p>
                      ) : (
                        <p className="font-semibold text-slate-300">No command events are recorded for this source.</p>
                      )}
                    </div>
                  ) : (
                    attackerDetail.top_commands.map((cmd) => (
                      <div
                        key={cmd.command}
                        className="p-3 flex items-center justify-between hover:bg-cyan-950/20 transition-all text-xs"
                      >
                        <div className="flex items-center gap-2 truncate max-w-md">
                          <span className="text-emerald-400 font-bold">$</span>
                          <span className="font-bold text-white font-mono truncate">{cmd.command}</span>
                        </div>

                        <div className="flex items-center gap-3 flex-shrink-0">
                          <span className="text-emerald-400 font-bold">
                            {cmd.executions} Executions
                          </span>
                          <span className="text-slate-500">•</span>
                          <span className="text-slate-400">
                            {cmd.sessions} Sessions
                          </span>
                          <Link
                            href={`/commands?command=${encodeURIComponent(cmd.command)}&exact=true`}
                            className="p-1 rounded bg-cyan-500/15 text-cyan-300 hover:bg-cyan-500/30"
                            title="Command Dossier"
                          >
                            <ChevronRight className="w-3.5 h-3.5" />
                          </Link>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Sessions from this source: most recent, exact total, link to the full list */}
              <div className="rounded-xl border border-cyan-500/20 bg-[#070e22] overflow-hidden">
                <div className="p-3 bg-[#040816] border-b border-cyan-500/15 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Activity className="w-4 h-4 text-cyan-400" />
                    <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                      SESSIONS FROM THIS SOURCE
                    </h3>
                  </div>
                  <span className="text-[10px] text-slate-400">all recorded, newest first</span>
                </div>
                <div className="p-3">
                  <SourceSessionsPreview ip={selectedAttacker.attacker_ip} limit={10} />
                </div>
              </div>
            </div>
          ) : (
            <div className="p-12 text-center rounded-xl bg-[#070e22] border border-cyan-500/15 text-slate-400 text-xs">
              Select an attacker IP on the left to review their complete threat profile and recorded attack sessions.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default function AttackersPage() {
  return (
    <Suspense fallback={<div className="p-12 text-center font-mono text-xs text-slate-400">Loading threat actor dossier...</div>}>
      <AttackersPageContent />
    </Suspense>
  );
}
