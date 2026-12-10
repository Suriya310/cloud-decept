'use client';

import { useEffect, useState, useMemo, useCallback } from 'react';
import Link from 'next/link';
import {
  Zap,
  Search,
  Filter,
  Shield,
  KeyRound,
  Database,
  Cpu,
  Clock,
  Flame,
  Terminal,
  RefreshCw,
  ExternalLink,
  ChevronRight,
  CheckCircle2,
  AlertTriangle,
  Info,
  Copy,
  Check,
} from 'lucide-react';
import { cn, formatTimestamp } from '@/lib/utils';
import { useDashboardStore } from '@/lib/store';
import { api } from '@/lib/api';
import { getCountryName } from '@/lib/countries';
import { normalizeIntent } from '@/lib/intents';
import { evaluateThreat } from '@/lib/threatScore';
import { safeCopyToClipboard } from '@/lib/clipboard';
import RecordedDeceptionActions from '@/components/RecordedDeceptionActions';

interface StrategyCatalogItem {
  id: string;
  name: string;
  description: string;
  action: string;
  triggerCondition: string;
  badgeLabel: string;
  badgeColor: string;
}

const STRATEGY_CATALOG: Record<string, StrategyCatalogItem> = {
  credential_decoy: {
    id: 'credential_decoy',
    name: 'Synthetic Credential Decoy',
    description: 'Generates synthetic AWS IAM keys, service account credentials, and database passwords when credential probing or harvesting is detected.',
    action: 'Synthetic credentials presented in output / canary cloud key generated',
    triggerCondition: 'Adversary accesses config files or runs credential hunting commands',
    badgeLabel: 'AVAILABLE STRATEGY',
    badgeColor: 'border-amber-500/40 text-amber-300 bg-amber-950/40',
  },
  system_emulation: {
    id: 'system_emulation',
    name: 'Synthetic Host Architecture',
    description: 'Presents simulated kernel versions, hardware topology, and enterprise hostnames within honeypot shell.',
    action: 'Emulated uname/hostname/os-release responses tailored to Linux enterprise targets',
    triggerCondition: 'Adversary executes system/OS discovery commands',
    badgeLabel: 'HOST EMULATION',
    badgeColor: 'border-cyan-500/40 text-cyan-300 bg-cyan-950/40',
  },
  delay_injection: {
    id: 'delay_injection',
    name: 'Latency & Throttle Injection',
    description: 'Execution pacing policy configured to disrupt automated botnet scripts and rate-limit credential sprayers.',
    action: 'Simulated execution latency injected per automated probe',
    triggerCondition: 'High-frequency automated probing detected',
    badgeLabel: 'CONFIGURED POLICY',
    badgeColor: 'border-blue-500/40 text-blue-300 bg-blue-950/40',
  },
  decoy_storage: {
    id: 'decoy_storage',
    name: 'Decoy Cloud Asset & Honey-Bucket',
    description: 'Simulates accessible S3 buckets and internal repositories containing watermarked canary files in adaptive engine.',
    action: 'Synthetic storage manifests generated with tracking beacons',
    triggerCondition: 'Adversary executes cloud CLI or data exfiltration commands',
    badgeLabel: 'AVAILABLE STRATEGY',
    badgeColor: 'border-purple-500/40 text-purple-300 bg-purple-950/40',
  },
  containment_isolation: {
    id: 'containment_isolation',
    name: 'Containment & Session Sandboxing',
    description: 'Restricts adversary command execution to an isolated in-memory honeypot container boundary.',
    action: 'Container-level isolation enclosing all socket and process interactions',
    triggerCondition: 'Privilege escalation attempt or exploit syntax detected',
    badgeLabel: 'ACTIVE ISOLATION',
    badgeColor: 'border-rose-500/40 text-rose-300 bg-rose-950/40',
  },
  passive_monitoring: {
    id: 'passive_monitoring',
    name: 'Passive Telemetry & Profiling (Baseline)',
    description: 'Default baseline policy recording all raw keystrokes, timing, and network sockets without active decoy response.',
    action: 'Session logged to ClickHouse, mapped to MITRE ATT&CK',
    triggerCondition: 'General baseline connection / unclassified intent',
    badgeLabel: 'ACTIVE BASELINE',
    badgeColor: 'border-slate-500/40 text-slate-300 bg-slate-900',
  },
};

const BASELINE_CAPABILITIES: StrategyCatalogItem[] = [
  STRATEGY_CATALOG.system_emulation,
  STRATEGY_CATALOG.containment_isolation,
  STRATEGY_CATALOG.passive_monitoring,
];

const DYNAMIC_STRATEGIES: StrategyCatalogItem[] = [
  STRATEGY_CATALOG.credential_decoy,
  STRATEGY_CATALOG.decoy_storage,
  STRATEGY_CATALOG.delay_injection,
];

function determineDeceptionDecision(intent: string, skillLevel: number, commandCount: number) {
  const norm = intent.toLowerCase();
  if (norm.includes('credential') || norm.includes('steal') || norm.includes('dump')) {
    return {
      strategy: STRATEGY_CATALOG.credential_decoy,
      trigger: 'Repeated credential probing / password file access',
      action: 'Presented synthetic AWS/SSH credential decoys with canary token',
      result: 'Decoy Canary Delivered',
      rationale: 'Attacker demonstrated credential-hunting behavior; deploying decoys monitors exfiltration destinations.',
      isFallback: false,
    };
  }
  if (norm.includes('discovery') || norm.includes('system') || norm.includes('enum') || norm.includes('recon')) {
    return {
      strategy: STRATEGY_CATALOG.system_emulation,
      trigger: 'OS & environment enumeration commands executed',
      action: 'Rendered emulated enterprise Linux system responses',
      result: 'Host Emulation Delivered',
      rationale: 'Attacker probing system capabilities; emulating a high-value host keeps the adversary engaged.',
      isFallback: false,
    };
  }
  if (norm.includes('lateral') || norm.includes('exfiltration') || norm.includes('data')) {
    return {
      strategy: STRATEGY_CATALOG.decoy_storage,
      trigger: 'Storage access or data staged for exfiltration',
      action: 'Exposed synthetic cloud storage honey-file with tracking beacon',
      result: 'Canary Storage Exposed',
      rationale: 'Data exfiltration intent identified; canary files allow tracking adversary infrastructure.',
      isFallback: false,
    };
  }
  if (norm.includes('privilege') || norm.includes('damage') || norm.includes('destroy') || skillLevel >= 7) {
    return {
      strategy: STRATEGY_CATALOG.containment_isolation,
      trigger: 'High-risk privilege escalation attempt or exploit syntax',
      action: 'Contained session to sandboxed in-memory dummy container',
      result: 'Isolation Enforced',
      rationale: 'High threat adversary detected; sandboxing protects host while capturing zero-day payloads.',
      isFallback: false,
    };
  }

  // Fallback / Baseline
  return {
    strategy: STRATEGY_CATALOG.passive_monitoring,
    trigger: commandCount > 0 ? 'General shell command sequence' : 'Connection handshake without interactive shell',
    action: 'Telemetry bus streaming & MITRE ATT&CK extraction',
    result: 'Honeypot Isolation Maintained',
    rationale: 'Insufficient specialized intent signatures matched; fallback passive profiling engaged.',
    isFallback: true,
  };
}

export default function AdaptationsPage() {
  const { sessions, fetchSessions, stats, fetchStats, timeWindowHours } = useDashboardStore();
  const [searchQuery, setSearchQuery] = useState('');
  const [filterStrategy, setFilterStrategy] = useState<string>('all');
  const [activeTab, setActiveTab] = useState<'all' | 'active' | 'fallback' | 'passive'>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    fetchSessions({ hours: timeWindowHours, limit: 300 });
    fetchStats(timeWindowHours);
  }, [fetchSessions, fetchStats, timeWindowHours]);

  const copyToClipboard = useCallback(async (text: string, key: string) => {
    const ok = await safeCopyToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    }
  }, []);

  const decisionsList = useMemo(() => {
    const list = sessions || [];
    return list.map((s) => {
      const decision = determineDeceptionDecision(
        s.intent || '',
        s.skill_level ?? 0,
        s.command_count || s.commands_executed || 0
      );
      const threat = evaluateThreat(s.skill_level ?? null);
      const intentInfo = normalizeIntent(s.intent, s.command_count || s.commands_executed || 0);

      // Consistent threat tier label and rationale
      const isUnassessed = s.skill_level == null || s.skill_level === 0;
      const threatLabel = isUnassessed ? 'UNCLASSIFIED' : threat.label.toUpperCase();
      const threatTierText = isUnassessed
        ? 'UNCLASSIFIED (not scored)'
        : `${threatLabel} (${s.skill_level}/10)`;

      return {
        session_id: s.session_id,
        attacker_ip: s.src_ip || s.attacker_ip || 'unknown',
        country: getCountryName(s.src_country || s.country),
        timestamp: s.start_time,
        command_count: s.command_count || s.commands_executed || 0,
        intent: intentInfo.label,
        threat_level: threatLabel,
        threat_badge: threat.badgeClass,
        threat_tier_text: threatTierText,
        skill_level: s.skill_level ?? 0,
        ...decision,
      };
    });
  }, [sessions]);

  // Counts for quick filter pills:
  // Active Deception strictly counts only sessions where a dynamic strategy was triggered (excludes baseline platform telemetry)
  const counts = useMemo(() => {
    const active = decisionsList.filter((d) => !d.isFallback && d.strategy.id !== 'passive_monitoring').length;
    const fallback = decisionsList.filter((d) => d.isFallback).length;
    const passive = decisionsList.filter((d) => d.strategy.id === 'passive_monitoring').length;
    return { all: decisionsList.length, active, fallback, passive };
  }, [decisionsList]);

  const filteredDecisions = useMemo(() => {
    return decisionsList.filter((d) => {
      const q = searchQuery.toLowerCase();
      const matchesSearch =
        !q ||
        d.attacker_ip.toLowerCase().includes(q) ||
        d.session_id.toLowerCase().includes(q) ||
        d.intent.toLowerCase().includes(q);

      // Quick tab filter: ACTIVE DECEPTION strictly isolates dynamic adaptations
      if (activeTab === 'active' && (d.isFallback || d.strategy.id === 'passive_monitoring')) return false;
      if (activeTab === 'fallback' && !d.isFallback) return false;
      if (activeTab === 'passive' && d.strategy.id !== 'passive_monitoring') return false;

      // Strategy dropdown filter
      const matchesStrategy =
        filterStrategy === 'all' ||
        (filterStrategy === 'active' && !d.isFallback && d.strategy.id !== 'passive_monitoring') ||
        (filterStrategy === 'fallback' && d.isFallback) ||
        d.strategy.id === filterStrategy;

      return matchesSearch && matchesStrategy;
    });
  }, [decisionsList, searchQuery, activeTab, filterStrategy]);

  const totalSessionsCount = stats?.total_sessions ?? decisionsList.length;

  return (
    <div className="space-y-6 pb-12">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-3 border-b border-cyan-500/15">
        <div>
          <h1 className="text-lg sm:text-xl font-semibold text-white flex items-center gap-2.5">
            <Zap className="w-5 h-5 text-slate-400" />
            <span>Deception policy preview</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            What the dashboard&apos;s policy table would select for each recent session ({timeWindowHours >= 87600 ? 'All-Time Scope' : `Last ${timeWindowHours}h Scope`})
          </p>
          <p className="text-[11px] text-amber-300 mt-1.5 max-w-3xl">
            PREVIEW ONLY &mdash; NOT A RECORD OF APPLIED ACTIONS. Every entry below is computed in the browser from the
            session&apos;s stored intent and skill level, so nothing in the preview shows that a decoy, delay or containment
            was applied. Decisions actually made by the backend engine, and decoy credentials the SSH honeypot actually
            served, are listed under &ldquo;Recorded decisions&rdquo;.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => {
              fetchSessions({ hours: timeWindowHours, limit: 300 });
              fetchStats(timeWindowHours);
            }}
            className="p-2 rounded-lg bg-[#0e1422] border border-cyan-500/25 text-slate-300 hover:text-cyan-300"
            title="Refresh adaptation decisions"
          >
            <RefreshCw className="w-4 h-4 text-cyan-400" />
          </button>
        </div>
      </div>

      <RecordedDeceptionActions />

      {/* Platform Baseline Capabilities */}
      <div className="space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-1">
          <h2 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>PLATFORM BASELINE CAPABILITIES (CONTINUOUS DECEPTION RUNTIME)</span>
          </h2>
          <span className="text-[10px] text-slate-400">
            Active across all sessions by honeypot sandbox &amp; telemetry architecture
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {BASELINE_CAPABILITIES.map((strat) => (
            <div
              key={strat.id}
              className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20 space-y-2 hover:border-cyan-400/40 transition-all"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold text-white">{strat.name}</span>
                <span className={cn('px-2 py-0.5 rounded text-[9px] font-bold border whitespace-nowrap', strat.badgeColor)}>
                  {strat.badgeLabel}
                </span>
              </div>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                {strat.description}
              </p>
              <div className="text-[10px] text-slate-500 pt-1 border-t border-cyan-500/10">
                <span className="text-slate-400 font-semibold">Scope:</span> {strat.triggerCondition}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Dynamic Adaptive Deception Strategies */}
      <div className="space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-1">
          <h2 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Zap className="w-4 h-4 text-purple-400" />
            <span>DYNAMIC ADAPTIVE DECEPTION STRATEGIES (CONDITIONAL POLICIES)</span>
          </h2>
          <span className="text-[10px] text-slate-400">
            Invoked dynamically when adversary intent signatures are classified
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {DYNAMIC_STRATEGIES.map((strat) => (
            <div
              key={strat.id}
              className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20 space-y-2 hover:border-cyan-400/40 transition-all"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold text-white">{strat.name}</span>
                <span className={cn('px-2 py-0.5 rounded text-[9px] font-bold border whitespace-nowrap', strat.badgeColor)}>
                  {strat.badgeLabel}
                </span>
              </div>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                {strat.description}
              </p>
              <div className="text-[10px] text-slate-500 pt-1 border-t border-cyan-500/10">
                <span className="text-slate-400 font-semibold">Trigger:</span> {strat.triggerCondition}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Deception Decision Records */}
      <div className="space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-1 pb-1">
          <h2 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <span>PER-SESSION POLICY PREVIEW (COMPUTED, NOT APPLIED)</span>
          </h2>
          <span className="text-[10px] text-slate-400">
            Strategy the policy table would select; not evidence of an applied action
          </span>
        </div>
        {/* Quick Filter Tabs */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setActiveTab('all')}
            className={cn(
              'px-3 py-1.5 rounded-lg border text-xs font-bold transition-all',
              activeTab === 'all'
                ? 'bg-cyan-950/60 border-cyan-400 text-cyan-200 shadow-sm'
                : 'bg-[#0e1422] border-cyan-500/20 text-slate-400 hover:text-slate-200'
            )}
          >
            ALL PREVIEWED ({counts.all})
          </button>
          <button
            onClick={() => setActiveTab('active')}
            className={cn(
              'px-3 py-1.5 rounded-lg border text-xs font-bold transition-all',
              activeTab === 'active'
                ? 'bg-purple-950/60 border-purple-400 text-purple-200 shadow-sm'
                : 'bg-[#0e1422] border-cyan-500/20 text-slate-400 hover:text-slate-200'
            )}
          >
            WOULD SELECT DYNAMIC ({counts.active})
          </button>
          <button
            onClick={() => setActiveTab('fallback')}
            className={cn(
              'px-3 py-1.5 rounded-lg border text-xs font-bold transition-all',
              activeTab === 'fallback'
                ? 'bg-slate-800 border-slate-600 text-white'
                : 'bg-[#0e1422] border-cyan-500/20 text-slate-400 hover:text-slate-200'
            )}
          >
            FALLBACK POLICY ({counts.fallback})
          </button>
          <button
            onClick={() => setActiveTab('passive')}
            className={cn(
              'px-3 py-1.5 rounded-lg border text-xs font-bold transition-all',
              activeTab === 'passive'
                ? 'bg-blue-950/60 border-blue-400 text-blue-200'
                : 'bg-[#0e1422] border-cyan-500/20 text-slate-400 hover:text-slate-200'
            )}
          >
            PASSIVE TELEMETRY ({counts.passive})
          </button>
        </div>

        {/* Toolbar */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-[#0e1422] p-3.5 rounded-xl border border-cyan-500/20">
          <div className="relative flex-1 max-w-md">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-cyan-400/60" />
            <input
              type="search"
              placeholder="Search IP, session, intent..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg bg-[#0b1019] border border-cyan-500/25 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div className="flex items-center gap-2.5">
            <select
              value={filterStrategy}
              onChange={(e) => setFilterStrategy(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-[#0b1019] border border-cyan-500/25 text-xs text-cyan-300 focus:outline-none focus:border-cyan-400"
            >
              <option value="all">All Strategies</option>
              <option value="active">Would select a dynamic strategy</option>
              <option value="fallback">Fallback Baseline Policies</option>
              <option value="credential_decoy">Credential Decoy Strategy</option>
              <option value="system_emulation">System Emulation Strategy</option>
              <option value="containment_isolation">Containment Isolation</option>
            </select>
            <div className="text-xs text-slate-400" data-testid="preview-scope">
              Showing <span className="text-cyan-300 font-bold">{filteredDecisions.length.toLocaleString()}</span> previews for the{' '}
              {decisionsList.length.toLocaleString()} most recent sessions loaded (a sample of{' '}
              {Number(totalSessionsCount).toLocaleString()} in this window, not all of them)
            </div>
          </div>
        </div>

        {/* Decisions List */}
        <div className="space-y-3">
          {filteredDecisions.length === 0 ? (
            <div className="p-8 text-center rounded-xl bg-[#0e1422] border border-cyan-500/15 text-slate-400 text-xs">
              No deception decisions matched your filters.
            </div>
          ) : (
            filteredDecisions.slice(0, 30).map((d) => (
              <div
                key={d.session_id}
                className={cn(
                  'p-4 rounded-xl border space-y-3 transition-all',
                  d.isFallback
                    ? 'bg-[#060b18] border-cyan-500/15 hover:border-cyan-500/30'
                    : 'bg-[#0e1422] border-purple-500/30 hover:border-purple-500/50 shadow-sm'
                )}
              >
                {/* Header */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-cyan-500/15">
                  <div className="flex items-center gap-2.5">
                    <span className="text-xs font-bold text-white font-mono">{d.attacker_ip}</span>
                    <span className="text-slate-600">•</span>
                    <span className="text-[11px] text-slate-400">{d.country}</span>
                    <span className="text-slate-600">•</span>
                    <Link
                      href={`/sessions/${d.session_id}`}
                      className="text-[11px] text-cyan-400 hover:underline flex items-center gap-1"
                    >
                      <span>CASE {d.session_id.slice(0, 8)}</span>
                      <ExternalLink className="w-2.5 h-2.5" />
                    </Link>
                  </div>

                  <div className="flex items-center gap-2">
                    <span className="text-[10px] text-slate-500">{formatTimestamp(d.timestamp)}</span>
                    {d.isFallback ? (
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-400 border border-slate-700">
                        FALLBACK POLICY
                      </span>
                    ) : (
                      <span className={cn('px-2 py-0.5 rounded text-[10px] font-bold border', d.strategy.badgeColor)}>
                        {d.strategy.name.toUpperCase()}
                      </span>
                    )}
                  </div>
                </div>

                {/* Deception Decision Flow: OBSERVED -> CLASSIFIED -> THREAT -> TRIGGER -> ACTION -> RESULT */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2 text-xs">
                  <div className="p-2.5 rounded bg-[#0b1019] border border-cyan-500/10 flex flex-col justify-between">
                    <span className="text-[9px] text-slate-500 uppercase block">1. OBSERVED</span>
                    <span className="font-bold text-slate-200 mt-1 block break-words">
                      {d.command_count > 0 ? `${d.command_count} Commands` : 'Auth Connection'}
                    </span>
                  </div>

                  <div className="p-2.5 rounded bg-[#0b1019] border border-cyan-500/10 flex flex-col justify-between">
                    <span className="text-[9px] text-slate-500 uppercase block">2. CLASSIFIED</span>
                    <span className="font-bold text-cyan-300 mt-1 block break-words">{d.intent}</span>
                  </div>

                  <div className="p-2.5 rounded bg-[#0b1019] border border-cyan-500/10 flex flex-col justify-between" title={d.threat_tier_text}>
                    <span className="text-[9px] text-slate-500 uppercase block">3. THREAT TIER</span>
                    <span className={cn('font-bold mt-1 block text-[11px] break-words', d.threat_badge)}>
                      {d.threat_tier_text}
                    </span>
                  </div>

                  <div className="p-2.5 rounded bg-[#0b1019] border border-cyan-500/10 flex flex-col justify-between" title={d.trigger}>
                    <span className="text-[9px] text-slate-500 uppercase block">4. TRIGGER</span>
                    <span className="font-bold text-amber-300 mt-1 block text-[11px] leading-snug break-words">
                      {d.trigger}
                    </span>
                  </div>

                  <div className="p-2.5 rounded bg-[#0b1019] border border-cyan-500/10 flex flex-col justify-between" title={d.action}>
                    <span className="text-[9px] text-slate-500 uppercase block">5. ACTION THE POLICY WOULD TAKE</span>
                    <span className="font-bold text-purple-300 mt-1 block text-[11px] leading-snug break-words">
                      {d.action}
                    </span>
                  </div>

                  <div className="p-2.5 rounded bg-[#0b1019] border border-cyan-500/10 flex flex-col justify-between">
                    <span className="text-[9px] text-slate-500 uppercase block">6. APPLIED?</span>
                    <span className="font-bold text-slate-400 mt-1 block text-[11px] leading-snug break-words">
                      No applied-action record
                    </span>
                  </div>
                </div>

                {/* Rationale explanation */}
                <div className="text-[11px] text-slate-300 bg-[#0b1019]/70 p-2.5 rounded-lg border border-cyan-500/10">
                  <span className="text-cyan-400 font-bold">RATIONALE: </span>
                  <span>{d.rationale}</span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}