'use client';

import { useEffect, useState, useMemo, useCallback } from 'react';
import { useParams, useRouter, useSearchParams } from 'next/navigation';
import Link from 'next/link';
import {
  ArrowLeft,
  Terminal,
  Shield,
  Copy,
  Check,
  KeyRound,
  ChevronDown,
  ChevronUp,
  Activity,
  Zap,
  Globe,
  Clock,
  AlertOctagon,
  FileCode,
  Download,
  CheckCircle2,
  XCircle,
  Cpu,
  CornerDownRight,
  ExternalLink,
  Search,
  Eye,
  EyeOff,
  Sparkles,
  AlertCircle,
  RefreshCw,
  Bot,
} from 'lucide-react';
import { cn, formatTimestamp, formatDuration } from '@/lib/utils';
import { useDashboardStore } from '@/lib/store';
import { getCountryName } from '@/lib/countries';
import { normalizeIntent } from '@/lib/intents';
import { evaluateThreat } from '@/lib/threatScore';
import { safeCopyToClipboard } from '@/lib/clipboard';
import { api } from '@/lib/api';
import { FinalAssessment, AIForensicAnalysis, AnalysisRoutingRecord } from '@/lib/types';

import { getTechniqueInfo, normalizeMitreId } from '@/lib/mitre';
import { isSyntheticSession } from '@/lib/sourceClass';
import { CaseProvenance } from '@/components/CaseProvenance';
import { useAuth } from '@/lib/AuthContext';

// Timeline event union type
interface TimelineEvent {
  id: string;
  timestamp: string;
  type: 'connection' | 'auth' | 'command' | 'adaptation' | 'threat_assessment' | 'termination';
  title: string;
  status?: 'success' | 'failed' | 'info' | 'warning';
  badge?: string;
  summary: string;
  details?: Record<string, any>;
  data?: any;
}

export default function SessionInvestigationPage() {
  const params = useParams();
  const router = useRouter();
  const sessionId = params.sessionId as string;
  // Return to the exact explorer / attacker view (filters, sort, page) the case was opened from.
  // Only same-site paths under /sessions or /attackers are accepted (no open redirect).
  const fromParam = useSearchParams().get('from') || '';
  const backHref = /^\/(sessions|attackers)(\/|\?|$)/.test(fromParam) && !fromParam.startsWith('//') ? fromParam : '/sessions';
  const backLabel = backHref.startsWith('/attackers') ? 'Back to source profile' : 'Back to sessions';

  const {
    selectedSession,
    commands,
    sessionAuth,
    threatIntel,
    fetchSession,
    fetchSessionCommands,
    fetchSessionAuth,
    fetchSessionThreatIntel,
    sessionError,
    commandsLoaded,
    commandsError,
    commandsRequestedLimit,
    authError,
    threatIntelError,
  } = useDashboardStore();

  const [activeTab, setActiveTab] = useState<'timeline' | 'commands' | 'auth' | 'intelligence' | 'raw'>('timeline');
  const [expandedEvents, setExpandedEvents] = useState<Set<string>>(new Set());
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [adaptiveSession, setAdaptiveSession] = useState<any>(null);
  const [adaptiveError, setAdaptiveError] = useState<string | null>(null);
  const [loadingAdaptive, setLoadingAdaptive] = useState(false);
  const [analysisRouting, setAnalysisRouting] = useState<AnalysisRoutingRecord | null>(null);
  const [commandFilter, setCommandFilter] = useState('');
  // G9a: raw captured passwords come only from the audited, admin-only reveal endpoint.
  const { user: currentUser } = useAuth();
  const isAdmin = currentUser?.role === 'admin';
  const [rawPasswords, setRawPasswords] = useState<Record<string, string> | null>(null);
  const [revealing, setRevealing] = useState(false);
  const [revealError, setRevealError] = useState<string | null>(null);
  const showRawPasswords = rawPasswords !== null;
  const toggleRawPasswords = useCallback(async () => {
    if (rawPasswords) {
      setRawPasswords(null);
      return;
    }
    setRevealing(true);
    setRevealError(null);
    try {
      const res = await api.revealSessionCredentials(sessionId);
      const map: Record<string, string> = {};
      for (const a of res.auth_attempts || []) if (a.event_id) map[a.event_id] = a.password ?? '';
      setRawPasswords(map);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setRevealError(/API Error: 403/.test(msg) ? 'Only administrators can reveal captured passwords.' : `Could not reveal passwords: ${msg}`);
    } finally {
      setRevealing(false);
    }
  }, [rawPasswords, sessionId]);
  const [exportError, setExportError] = useState<string | null>(null);

  // AI Forensic Analysis State (Gemini Integration)
  const [aiAnalysis, setAiAnalysis] = useState<AIForensicAnalysis | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiCached, setAiCached] = useState(false);
  // Bumped after each analysis request so the recorded-run history reloads.
  const [provenanceKey, setProvenanceKey] = useState(0);

  const handleAnalyzeWithAI = useCallback(async () => {
    if (!sessionId || aiLoading) return;
    setAiLoading(true);
    setAiError(null);
    try {
      const resp = await api.analyzeSessionWithAI(sessionId);
      if (resp && resp.analysis) {
        setAiAnalysis(resp.analysis);
        setAiCached(Boolean(resp.cached));
      } else {
        throw new Error('Received empty analysis from server');
      }
    } catch (err: any) {
      const msg = err?.message || 'Failed to connect to AI analysis service';
      setAiError(msg);
      setAiAnalysis(null);
    } finally {
      setAiLoading(false);
      setProvenanceKey((k) => k + 1);
    }
  }, [sessionId, aiLoading]);


  const handleCopy = useCallback(async (text: string | null | undefined, key: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    if (!text) return;
    const ok = await safeCopyToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    }
  }, []);

  useEffect(() => {
    if (sessionId) {
      fetchSession(sessionId);
      fetchSessionCommands(sessionId);
      fetchSessionAuth(sessionId);
      fetchSessionThreatIntel(sessionId);

      // Attempt to load adaptive session context
      setLoadingAdaptive(true);
      setAdaptiveError(null);
      api.getAdaptiveSession(sessionId)
        .then((data) => setAdaptiveSession(data))
        .catch((err) => { setAdaptiveSession(null); setAdaptiveError(err instanceof Error ? err.message : 'request failed'); })
        .finally(() => setLoadingAdaptive(false));

      // Attempt to load Hierarchical Analysis Routing (HAR v1)
      api.getAnalysisRoute(sessionId)
        .then((data) => setAnalysisRouting(data))
        .catch(() => setAnalysisRouting(null));
    }
  }, [sessionId, fetchSession, fetchSessionCommands, fetchSessionAuth, fetchSessionThreatIntel]);

  const toggleEvent = (id: string) => {
    setExpandedEvents((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const expandAll = () => {
    const allIds = unifiedTimeline.map((e) => e.id);
    setExpandedEvents(new Set(allIds));
  };

  const collapseAll = () => {
    setExpandedEvents(new Set());
  };

  const session = selectedSession;
  const authEvents = sessionAuth ?? [];
  const commandsList = commands ?? [];
  const ip = session?.src_ip ?? session?.attacker_ip ?? 'unknown';
  const countryName = getCountryName(session?.src_country || session?.country);

  // Canonical assessment reconciliation:
  // Prefer reconciled session.assessment or threatIntel.summary to ensure one unified truth
  const canonicalAssessment = useMemo((): FinalAssessment | null => {
    if (session?.assessment) return session.assessment;
    if (threatIntel?.summary) {
      // Only stored values: anything missing stays null / empty, never guessed.
      const s = threatIntel.summary;
      const skill = s.skill_level ?? session?.skill_level ?? null;
      const score = session?.threat_score ?? (skill == null ? null : (skill <= 10 ? skill * 10 : skill));
      const rawRisk = s.risk_level?.toLowerCase();
      const threatLevel: FinalAssessment['threat_level'] =
        rawRisk === 'critical' || rawRisk === 'high' || rawRisk === 'medium' || rawRisk === 'low'
          ? rawRisk
          : score == null ? 'unclassified'
          : (score <= 25 ? 'low' : score <= 55 ? 'medium' : score <= 75 ? 'high' : 'critical');
      const intentStr = s.intent || s.primary_objective || session?.intent || '';
      return {
        status: intentStr ? 'classified' : 'unknown',
        threat_level: threatLevel,
        threat_score: score,
        intent: intentStr,
        skill_level: skill,
        mitre_techniques: s.mitre_techniques || [],
        tactics: session?.tactics || [],
        confidence: null,
        evidence_count: commandsList.length + authEvents.length,
        analysis_status: 'completed',
        analyzed_at: s.created_at || threatIntel.timestamp || null,
        source: 'threat-intel-service',
        provenance: 'postgresql:session_summaries',
      };
    }
    return null;
  }, [session, threatIntel, commandsList.length, authEvents.length]);

  // null = no stored skill level / score. evaluateThreat takes a 0-10 SKILL level
  // (passing the 0-100 score here previously inflated every badge to Critical).
  const effectiveSkillLevel: number | null = canonicalAssessment?.skill_level ?? session?.skill_level ?? null;
  const effectiveThreatScore: number | null = canonicalAssessment?.threat_score ?? session?.threat_score ?? null;
  const storedThreatLevel = canonicalAssessment?.threat_level && canonicalAssessment.threat_level !== 'unclassified'
    ? canonicalAssessment.threat_level : null;
  const threat = evaluateThreat(effectiveSkillLevel, storedThreatLevel);
  const skillText = effectiveSkillLevel == null ? 'not scored' : `${effectiveSkillLevel}/10`;
  const scoreText = effectiveThreatScore == null ? 'not scored' : `${effectiveThreatScore} / 100`;
  const primaryIntent = normalizeIntent(canonicalAssessment?.intent || session?.intent || (session?.intent_history && session.intent_history[0]));

  // Analysis Routing Determination (Hierarchical Analysis Router - HAR v1)
  const analysisProvenance = useMemo(() => {
    const tier = analysisRouting?.analysis_tier;
    if (tier === 'CLOUD_LLM') {
      return {
        label: 'CLOUD AI ROUTE',
        badgeClass: 'bg-purple-500/20 text-purple-300 border-purple-500/40',
        detail: `Cloud Model Route (${analysisRouting?.provider || 'gemini'}) · BCS ${analysisRouting?.behavioral_complexity_score?.toFixed(2) || '0.00'}`,
      };
    }
    if (tier === 'LOCAL_LLM') {
      return {
        label: 'LOCAL AI ROUTE',
        badgeClass: 'bg-indigo-500/20 text-indigo-300 border-indigo-500/40',
        detail: `Local Model Route (${analysisRouting?.provider || 'ollama'}) · BCS ${analysisRouting?.behavioral_complexity_score?.toFixed(2) || '0.00'}`,
      };
    }
    if (tier === 'RULE_BASED') {
      return {
        label: 'RULE ANALYSIS',
        badgeClass: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40',
        detail: `Rule Engine Route · BCS ${analysisRouting?.behavioral_complexity_score?.toFixed(2) || '0.00'}`,
      };
    }

    // No routing record stored: say so instead of guessing a route from the skill level
    return {
      label: 'NO ROUTING RECORD',
      badgeClass: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
      detail: 'No analysis routing record is stored for this session',
    };
  }, [analysisRouting]);

  // Executive Attack Narrative (evidence-derived, concise analyst-first sentence)
  const executiveNarrative = useMemo(() => {
    if (!session) return '';
    const authSuccess = authEvents.some(a => a.success);
    const authUser = authEvents.find(a => a.success)?.username || (authEvents[0]?.username ? authEvents[0].username : 'unknown');
    const authTotal = authEvents.length;
    const cmdCount = commandsList.length;
    const durSec = session.duration_seconds || 0;

    const sourceLabel = isSyntheticSession(session.session_id, session.attacker_ip)
      ? `Synthetic/test session from ${ip}`
      : (session.attacker_ip === '172.18.0.1' || session.attacker_ip === '129.146.167.2')
      ? `Internal/test infrastructure source ${ip}`
      : `External source ${ip} (${countryName})`;

    const successMethod = authEvents.find(a => a.success)?.auth_method;
    const authText = authSuccess
      ? `has a recorded successful authentication as '${authUser}'${successMethod ? ` (${successMethod})` : ''}`
      : authTotal > 0
      ? `has ${authTotal} recorded authentication attempt${authTotal > 1 ? 's' : ''}, none successful`
      : `has no authentication events recorded`;

    let behaviorText = '';
    if (cmdCount > 0) {
      const hasAws = commandsList.some(c => c.command.includes('aws ') || c.command.includes('s3 ') || c.command.includes('ec2 '));
      const hasDropper = commandsList.some(c => c.command.includes('update.sh') || c.command.includes('217.60.195.113') || c.command.includes('| bash') || c.command.includes('| sh'));
      const hasRecon = commandsList.some(c => c.command.includes('uname') || c.command.includes('whoami') || c.command.includes('id') || c.command.includes('/proc/'));

      const traits: string[] = [];
      if (hasRecon) traits.push('host and user reconnaissance');
      if (hasAws) traits.push('AWS cloud infrastructure enumeration');
      if (hasDropper) traits.push('payload dropper download attempt');

      const traitStr = traits.length > 0 ? ` (keyword matches: ${traits.join(', ')})` : '';
      behaviorText = `${cmdCount} command event${cmdCount > 1 ? 's were' : ' was'} recorded${traitStr}`;
    } else {
      behaviorText = `no command events were recorded (recorded duration ${durSec}s)`;
    }

    return `${sourceLabel} ${authText} and ${behaviorText}.`;
  }, [session, authEvents, commandsList, ip, countryName]);

  // Build the Unified Chronological Attack Timeline
  const unifiedTimeline = useMemo(() => {
    if (!session) return [];
    const events: TimelineEvent[] = [];

    // 1. Connection Event
    if (session.start_time) {
      events.push({
        id: `conn-${session.session_id}`,
        timestamp: session.start_time,
        type: 'connection',
        title: 'CONNECTION ESTABLISHED',
        status: 'info',
        badge: session.protocol ? session.protocol.toUpperCase() : 'SSH',
        summary: `${session.protocol?.toUpperCase() || 'SSH'} connection initiated from ${ip} (${countryName})`,
        details: {
          'Attacker IP': ip,
          'Country': countryName,
          'ASN / Org': session.asn || 'Unknown ASN',
          'Protocol': session.protocol || 'SSH-2.0',
          'Initial Intent Guess': primaryIntent.label,
        },
      });
    }

    // 2. Auth Attempts (Masked credentials in timeline)
    authEvents.forEach((auth, idx) => {
      const isSuccess = Boolean(auth.success);
      events.push({
        id: auth.event_id || `auth-${idx}`,
        timestamp: auth.timestamp,
        type: 'auth',
        title: isSuccess ? 'AUTHENTICATION SUCCESS RECORDED' : 'AUTHENTICATION ATTEMPT',
        status: isSuccess ? 'success' : 'failed',
        badge: isSuccess ? 'ACCEPTED' : 'REJECTED',
        summary: `Authentication attempt: username="${auth.username}"${auth.auth_method ? ` via ${auth.auth_method}` : ''}`,
        details: {
          'Username': auth.username,
          'Password': auth.password ? '••••••••' : '(none recorded)',
          'Auth Method': auth.auth_method || 'not recorded',
          'Result': isSuccess ? 'Accepted (auth success event recorded)' : 'Rejected (auth failure event recorded)',
        },
        data: auth,
      });
    });

    // 3. Command Executions (each command rendered as an individual chronologically numbered step)
    commandsList.forEach((cmd, cmdIdx) => {
      // Only a recorded success flag counts; exit codes are not captured reliably by the honeypot
      const cmdSuccess = cmd.success === true;
      const cmdIntent = cmd.intent ? normalizeIntent(cmd.intent) : null;
      const cmdNum = cmdIdx + 1;
      const totalCmds = commandsList.length;

      events.push({
        id: cmd.event_id || cmd.id || `cmd-${cmd.timestamp}-${cmdIdx}`,
        timestamp: cmd.timestamp,
        type: 'command',
        title: `COMMAND RECORDED [${cmdNum}/${totalCmds}]: $ ${cmd.command}`,
        status: cmdSuccess ? 'success' : 'info',
        badge: cmdIntent ? cmdIntent.label : 'COMMAND',
        summary: cmd.output ? `Output: ${cmd.output.slice(0, 100).replace(/\n/g, ' ')}...` : 'No output recorded',
        details: {
          'Command Index': `#${cmdNum} of ${totalCmds}`,
          'Command': cmd.command,
          'Arguments': (cmd.arguments && cmd.arguments.length > 0) ? cmd.arguments.join(' ') : 'none',
          'Exit Code': cmd.exit_code !== undefined && cmd.exit_code !== null ? String(cmd.exit_code) : 'not recorded',
          'Execution Duration': cmd.duration_ms !== undefined && cmd.duration_ms !== null ? `${cmd.duration_ms} ms` : 'not recorded',
          'Intent Classification': cmdIntent ? cmdIntent.label : 'not classified per command',
          'MITRE Techniques': (cmd.mitre_techniques && cmd.mitre_techniques.length > 0) ? cmd.mitre_techniques.map(t => normalizeMitreId(t)).join(', ') : 'Unmapped',
          'Output Content': cmd.output || '(no output recorded)',
        },
        data: { isBurst: false, command: cmd, index: cmdNum },
      });
    });

    // 4. Adaptive engine counters carry no timestamp and no applied-action record, so they are
    // NOT placed on the timeline (they are shown, as counters, in the Intelligence tab).

    // 5. Session close: only when a close time was actually recorded
    if (session.end_time && session.lifecycle_status === 'closed') {
      const disconnectReason = session.disconnection_reason || 'Close recorded; no reason recorded';

      events.push({
        id: `term-${session.session_id}`,
        timestamp: session.end_time,
        type: 'termination',
        title: 'SESSION CLOSE RECORDED',
        status: 'info',
        badge: `${formatDuration(session.duration_seconds || 0)} DURATION`,
        summary: disconnectReason,
        details: {
          'Close Timestamp': session.end_time,
          'Total Active Duration': `${session.duration_seconds || 0} seconds`,
          'Disconnection Reason': disconnectReason,
          'Total Commands Run': commandsList.length,
          'Total Credentials Probed': authEvents.length,
        },
      });
    }

    // 6. Threat Assessment Event (Placed chronologically at time of analysis, AFTER evidence commands and termination)
    // Only placed on the timeline when the analysis has a stored timestamp
    const ti = threatIntel?.summary;
    const analysisTime = threatIntel?.timestamp || ti?.created_at || canonicalAssessment?.analyzed_at || null;
    if ((ti || canonicalAssessment) && analysisTime) {
      events.push({
        id: `ti-${session.session_id}`,
        timestamp: analysisTime,
        type: 'threat_assessment',
        title: 'STORED THREAT ASSESSMENT',
        status: 'info',
        badge: `${threat.label.toUpperCase()} (skill ${skillText})`,
        summary: ti?.narrative || ti?.summary || `Stored assessment: ${primaryIntent.label}, skill ${skillText}.`,
        details: {
          'Assessment Status': canonicalAssessment?.status || 'not recorded',
          'Skill Level': skillText,
          'Threat Score (skill x 10)': scoreText,
          'Primary Objective': primaryIntent.label,
          'MITRE Techniques Identified': (ti?.mitre_techniques || canonicalAssessment?.mitre_techniques || []).join(', ') || 'None',
          'Analysis Source': canonicalAssessment?.source || 'not recorded',
          'Analysis Timestamp': analysisTime,
        },
      });
    }

    // Chronological ordering with logical type ordering fallback for identical timestamps
    const typeOrder: Record<string, number> = {
      connection: 1,
      auth: 2,
      command: 3,
      adaptation: 4,
      termination: 5,
      threat_assessment: 6,
    };

    return events.sort((a, b) => {
      const diff = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
      if (diff !== 0) return diff;
      return (typeOrder[a.type] || 0) - (typeOrder[b.type] || 0);
    });
  }, [session, authEvents, commandsList, threatIntel, canonicalAssessment, ip, countryName, primaryIntent, threat, skillText, scoreText]);

  // Filtered commands list
  const filteredCommands = useMemo(() => {
    if (!commandFilter) return commandsList;
    const q = commandFilter.toLowerCase();
    return commandsList.filter((c) =>
      c.command.toLowerCase().includes(q) ||
      (c.output?.toLowerCase() ?? '').includes(q) ||
      (c.intent?.toLowerCase() ?? '').includes(q)
    );
  }, [commandsList, commandFilter]);

  // Export Case File JSON
  const exportCaseFile = async () => {
    if (!session) return;
    setExportError(null);
    try {
      // The export is the backend case file only. If it is unavailable the export fails
      // visibly; it is never rebuilt client-side with guessed assessment values.
      const canonicalCase = await api.getCaseFile(session.session_id);
      if (!canonicalCase || !canonicalCase.case_id) throw new Error('Case file endpoint returned no case');
      // Recorded analysis executions are attached as-is; a failed lookup is recorded, never shown as "no runs".
      let analysisRuns: any;
      try {
        analysisRuns = await api.getAnalysisRuns(session.session_id);
      } catch (e: any) {
        analysisRuns = { error: `analysis run history unavailable: ${e?.message || 'request failed'}` };
      }
      const exportDoc = { ...canonicalCase, analysis_runs: analysisRuns };
      const blob = new Blob([JSON.stringify(exportDoc, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `clouddecept-case-${session.session_id.slice(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err: any) {
      setExportError(`Export failed: ${err?.message || 'case file endpoint unavailable'}. Nothing was exported.`);
    }
  };

  if (sessionError) {
    let displayId = sessionId;
    try { displayId = decodeURIComponent(sessionId); } catch { /* keep raw */ }
    // Same pattern the API enforces (source_classification._SESSION_ID_RE).
    const invalidId = !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(displayId) || /400|invalid session_id/i.test(sessionError);
    const notFound = !invalidId && /404|not found/i.test(sessionError);
    return (
      <div className="p-12 min-h-[60vh] flex items-center justify-center font-mono">
        <div className="p-8 rounded-2xl text-center border border-rose-500/30 bg-[#0e1422] max-w-md">
          <AlertCircle className="w-8 h-8 text-rose-400 mx-auto mb-3" />
          <h2 className="text-sm font-bold text-white uppercase tracking-wider">
            {invalidId ? 'INVALID SESSION ID' : notFound ? 'SESSION NOT FOUND' : 'CASE FILE COULD NOT BE LOADED'}
          </h2>
          <p className="text-xs text-slate-400 mt-1 break-all">
            {invalidId
              ? `"${displayId}" is not a valid session ID. IDs use letters, digits and . _ : - only.`
              : notFound ? `No session with id ${displayId} exists in ClickHouse.` : sessionError}
          </p>
          <div className="mt-4 flex justify-center gap-2">
            {!notFound && !invalidId && (
              <button onClick={() => fetchSession(sessionId)} className="px-3 py-1.5 rounded border border-cyan-500/30 text-cyan-300 text-xs">
                Retry
              </button>
            )}
            <Link href={backHref} className="px-3 py-1.5 rounded border border-slate-600 text-slate-300 text-xs">{backLabel}</Link>
          </div>
        </div>
      </div>
    );
  }

  if (!session || session.session_id !== sessionId) {
    return (
      <div className="p-12 min-h-[60vh] flex items-center justify-center font-mono">
        <div className="p-8 rounded-2xl text-center border border-cyan-500/30 bg-[#0e1422] max-w-md">
          <Activity className="w-8 h-8 text-cyan-400 animate-spin mx-auto mb-3" />
          <h2 className="text-sm font-bold text-white uppercase tracking-wider">LOADING CASE FILE...</h2>
          <p className="text-xs text-slate-400 mt-1">Fetching session, command, authentication and assessment records for {sessionId}</p>
        </div>
      </div>
    );
  }

  const isSynthetic = isSyntheticSession(session.session_id, session.attacker_ip);
  const isAuthAccepted = session.auth_outcome === 'accepted' || session.auth_success === true || authEvents.some(a => a.success);
  const hasCommandEvidence = session.shell_status === 'commands_observed' || commandsList.length > 0;
  const expectedCommands = session.commands_executed ?? 0;
  const commandsTruncated = commandsLoaded && !commandsError && expectedCommands > commandsList.length;

  const statusLabel =
    isAuthAccepted ? 'AUTH ACCEPTED' :
    session.status === 'failed' ? 'AUTH REJECTED' :
    session.lifecycle_status === 'no_close_recorded' ? 'NO CLOSE RECORDED' : 'CLOSED';

  const statusBadgeColor =
    statusLabel === 'AUTH ACCEPTED' ? 'bg-amber-500/20 text-amber-300 border-amber-500/40' :
    statusLabel === 'AUTH REJECTED' ? 'bg-rose-500/20 text-rose-300 border-rose-500/40' :
    statusLabel === 'NO CLOSE RECORDED' ? 'bg-amber-500/20 text-amber-300 border-amber-500/40' :
    'bg-slate-800 text-slate-400 border-slate-700';

  return (
    <div className="space-y-6 pb-12">
      {/* Navigation & Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-3 border-b border-cyan-500/15">
        <div className="flex items-center gap-3">
          <Link
            href={backHref}
            className="p-2 rounded-lg bg-[#0e1422] border border-cyan-500/20 text-slate-400 hover:text-cyan-300 hover:border-cyan-400 transition-all"
            title={backLabel}
          >
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-xs text-slate-400">Case file</span>
              <span className="text-xs text-slate-500">•</span>
              <span className="text-xs font-mono text-slate-200 break-all">{session.session_id}</span>
              <button
                onClick={(e) => handleCopy(session.session_id, 'sid', e)}
                className="text-slate-500 hover:text-cyan-300 p-1"
                title="Copy Session ID"
              >
                {copiedKey === 'sid' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>
            <h1 className="text-lg sm:text-xl font-semibold text-white mt-0.5">
              Session case file
            </h1>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={handleAnalyzeWithAI}
            disabled={aiLoading}
            className={cn(
              "flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-bold tracking-wider transition-all",
              aiLoading
                ? "bg-purple-950/40 border-purple-500/40 text-purple-300 cursor-wait"
                : "bg-slate-900 border-slate-700 text-slate-200 hover:bg-slate-800 hover:text-white"
            )}
            title="Request a server-side AI interpretation of this session's recorded telemetry (each request is recorded in the analysis history)"
          >
            <Sparkles className={cn("w-3.5 h-3.5 text-purple-400", aiLoading && "animate-spin")} />
            <span>{aiLoading ? "Analysing recorded evidence…" : "Analyse with AI"}</span>
          </button>
          <button
            onClick={exportCaseFile}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0e1422] border border-cyan-500/25 text-xs text-cyan-300 hover:border-cyan-400 hover:bg-cyan-950/30 transition-all"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export case file</span>
          </button>
        </div>
      </div>


      {/* Case Dossier Summary Header */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {/* Attacker IP */}
        <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <Globe className="w-3 h-3 text-cyan-400" />
            <span>ATTACKER</span>
          </div>
          <div className="text-sm font-bold text-white mt-1 truncate">
            <Link
              href={`/attackers/${encodeURIComponent(ip)}`}
              className="hover:text-cyan-300 hover:underline flex items-center gap-1"
            >
              <span>{ip}</span>
              <ExternalLink className="w-3 h-3 text-cyan-500/60" />
            </Link>
          </div>
          <div className="text-[10px] text-slate-400 mt-0.5 truncate">{countryName}</div>
        </div>

        {/* Status */}
        <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <Activity className="w-3 h-3 text-cyan-400" />
            <span>STATUS</span>
          </div>
          <div className="mt-1">
            <span className={cn('px-2 py-0.5 rounded text-[10px] font-bold border', statusBadgeColor)}>
              {statusLabel}
            </span>
          </div>
          <div className="text-[10px] text-slate-400 mt-1">
            {formatDuration(session.duration_seconds || 0)}
          </div>
        </div>

        {/* Threat Assessment */}
        <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <AlertOctagon className="w-3 h-3 text-cyan-400" />
            <span>THREAT LEVEL</span>
          </div>
          <div className="text-sm font-bold text-white mt-1">
            <span className={cn('px-2 py-0.5 rounded text-[10px] font-bold border', threat.badgeClass)}>
              {threat.label.toUpperCase()} (skill {skillText})
            </span>
          </div>
          <div className="mt-1">
            <span
              className={cn(
                'px-1.5 py-0.5 rounded text-[9px] font-bold border',
                analysisProvenance.badgeClass
              )}
            >
              {analysisProvenance.label}
            </span>
          </div>
        </div>

        {/* Primary Intent */}
        <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <Shield className="w-3 h-3 text-cyan-400" />
            <span>PRIMARY INTENT</span>
          </div>
          <div className="text-xs font-bold text-cyan-300 mt-1 truncate">
            {primaryIntent.label}
          </div>
          <div className="text-[10px] text-slate-400 mt-0.5 truncate">
            {primaryIntent.description}
          </div>
        </div>

        {/* Credentials Probed */}
        <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <KeyRound className="w-3 h-3 text-cyan-400" />
            <span>AUTH EVENTS</span>
          </div>
          <div className="text-sm font-bold text-white mt-1">
            {authError ? 'Unavailable' : `${authEvents.length} Attempts`}
          </div>
          <div className="text-[10px] text-slate-400 mt-0.5">
            {authError ? (
              <span className="text-rose-400">Load failed</span>
            ) : isAuthAccepted ? (
              <span className="text-amber-400 font-bold">AUTH ACCEPTED</span>
            ) : authEvents.length > 0 ? (
              <span className="text-rose-400">All Rejected</span>
            ) : (
              'No auth events recorded'
            )}
          </div>
        </div>

        {/* Command events */}
        <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <Terminal className="w-3 h-3 text-cyan-400" />
            <span>COMMANDS</span>
          </div>
          <div className="text-sm font-bold text-white mt-1">
            {commandsError ? 'Unavailable' : `${commandsList.length} Recorded`}
          </div>
          <div className="text-[10px] text-slate-400 mt-0.5">
            {commandsError ? (
              <span className="text-rose-400">Load failed</span>
            ) : commandsTruncated ? (
              <span className="text-amber-400 font-bold">of {expectedCommands} (truncated)</span>
            ) : hasCommandEvidence ? (
              <span className="text-cyan-400 font-bold">COMMAND EVENTS SEEN</span>
            ) : (
              'No command events'
            )}
          </div>
        </div>
      </div>

      {/* Synthetic / test session banner */}
      {isSynthetic && (
        <div className="p-3 rounded-xl border border-amber-500/40 bg-amber-950/30 text-xs text-amber-200">
          <strong>SYNTHETIC / TEST SESSION — NOT ATTACKER EVIDENCE.</strong>{' '}
          This session was generated by internal testing or a labelled demo (session id prefix or documentation-range
          IP). It is excluded from all external threat metrics and must not be cited as real adversary activity.
        </div>
      )}

      {/* Data load problems: shown, never silently replaced with empty or guessed data */}
      {(commandsError || authError || threatIntelError || exportError) && (
        <div className="p-3 rounded-xl border border-rose-500/40 bg-rose-950/30 text-xs text-rose-200 space-y-1">
          {commandsError && <div>Command events could not be loaded: {commandsError}</div>}
          {authError && <div>Authentication events could not be loaded: {authError}</div>}
          {threatIntelError && <div>Stored threat assessment could not be loaded: {threatIntelError}</div>}
          {exportError && <div>{exportError}</div>}
        </div>
      )}

      {commandsTruncated && (
        <div className="p-3 rounded-xl border border-amber-500/40 bg-amber-950/30 text-xs text-amber-200">
          Showing {commandsList.length} of {expectedCommands} recorded command events (per-request cap {commandsRequestedLimit || 'unknown'}).
          The timeline and command tab are incomplete for this session.
        </div>
      )}

      {/* AI ANALYSIS UNAVAILABLE ERROR PANEL */}
      {aiError && (
        <div className="p-4 rounded-xl bg-[#141221]/80 border border-purple-500/40 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <AlertCircle className="w-4 h-4 text-purple-400" />
              <h2 className="text-xs font-bold text-purple-200 uppercase tracking-wider">
                AI FORENSIC ANALYSIS UNAVAILABLE
              </h2>
            </div>
            <button
              onClick={handleAnalyzeWithAI}
              disabled={aiLoading}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-purple-950/60 border border-purple-500/40 text-[11px] text-purple-300 hover:text-white hover:border-purple-400 transition-all"
            >
              <RefreshCw className={cn("w-3 h-3", aiLoading && "animate-spin")} />
              <span>Retry Analysis</span>
            </button>
          </div>
          <p className="text-xs text-slate-300">
            Gemini could not analyze this session ({aiError}).
          </p>
          <div className="text-[11px] text-slate-400 flex items-center gap-2 pt-1 border-t border-purple-500/20">
            <Shield className="w-3.5 h-3.5 text-cyan-400" />
            <span>The recorded telemetry and deterministic timeline below do not depend on AI and remain available.</span>
          </div>
        </div>
      )}

      {/* AI FORENSIC ANALYSIS PANEL (GEMINI INTERPRETATION) */}
      {aiAnalysis && (
        <div className="p-4.5 rounded-xl bg-gradient-to-b from-[#130826] to-[#0a0718] border border-purple-500/35 space-y-4 shadow-lg">
          {/* Header */}
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5 pb-3 border-b border-purple-500/20">
            <div className="flex items-center gap-2.5">
              <div className="p-1.5 rounded-lg bg-purple-950/80 border border-purple-500/40 text-purple-300">
                <Sparkles className="w-4 h-4 text-purple-400" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-xs font-bold text-white uppercase tracking-wider">
                    AI FORENSIC ANALYSIS
                  </h2>
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-purple-950 border border-purple-500/40 text-purple-300">
                    GEMINI INTERPRETATION
                  </span>
                  {aiCached && (
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-900 border border-slate-700 text-slate-400">
                      CACHED EVIDENCE
                    </span>
                  )}
                </div>
                <p className="text-[10px] text-purple-300/80 mt-0.5">
                  Model-generated interpretation of the recorded CloudDecept telemetry. It can be wrong or incomplete; the recorded events below are the evidence.
                  {aiAnalysis.model_used && (
                    <span className="ml-1.5 text-[9px] text-purple-400 font-mono">[{aiAnalysis.model_used}]</span>
                  )}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 self-start sm:self-center">
              <span className={cn(
                "px-2.5 py-1 rounded text-[10px] font-bold border",
                aiAnalysis.confidence?.toLowerCase() === "high"
                  ? "bg-slate-500/20 text-slate-300 border-slate-500/40"
                  : aiAnalysis.confidence?.toLowerCase() === "medium"
                  ? "bg-cyan-500/20 text-cyan-300 border-cyan-500/40"
                  : "bg-amber-500/20 text-amber-300 border-amber-500/40"
              )}>
                CONFIDENCE: {(aiAnalysis.confidence || "NOT STATED").toUpperCase()}
              </span>
              <button
                onClick={handleAnalyzeWithAI}
                disabled={aiLoading}
                className="p-1.5 rounded bg-purple-950/60 border border-purple-500/30 text-purple-300 hover:text-white hover:border-purple-400 transition-all"
                title="Re-run analysis"
              >
                <RefreshCw className={cn("w-3 h-3", aiLoading && "animate-spin")} />
              </button>
            </div>
          </div>

          {/* Incident Summary & Likely Intent */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="p-3.5 rounded-lg bg-[#0e0f1a] border border-purple-500/20 space-y-1.5">
              <div className="text-[10px] font-bold text-purple-300 uppercase tracking-wider flex items-center gap-1.5">
                <Bot className="w-3.5 h-3.5 text-purple-400" />
                <span>INCIDENT SUMMARY</span>
              </div>
              <p className="text-xs text-slate-200 leading-relaxed">
                {aiAnalysis.incident_summary}
              </p>
            </div>

            <div className="p-3.5 rounded-lg bg-[#0e0f1a] border border-purple-500/20 space-y-1.5">
              <div className="text-[10px] font-bold text-cyan-300 uppercase tracking-wider flex items-center gap-1.5">
                <Shield className="w-3.5 h-3.5 text-cyan-400" />
                <span>LIKELY ATTACKER INTENT</span>
              </div>
              <p className="text-xs text-slate-200 leading-relaxed">
                {aiAnalysis.likely_intent}
              </p>
            </div>
          </div>

          {/* Key Evidence & Attack Progression */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {/* Key Evidence */}
            <div className="p-3.5 rounded-lg bg-[#0e0f1a] border border-purple-500/20 space-y-2">
              <div className="text-[10px] font-bold text-slate-300 uppercase tracking-wider">
                KEY FORENSIC EVIDENCE
              </div>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {aiAnalysis.key_evidence?.map((item, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="text-purple-400 mt-0.5">•</span>
                    <span className="leading-snug">{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* Attack Progression */}
            <div className="p-3.5 rounded-lg bg-[#0e0f1a] border border-purple-500/20 space-y-2">
              <div className="text-[10px] font-bold text-slate-300 uppercase tracking-wider">
                ATTACK PROGRESSION PHASES
              </div>
              <div className="space-y-1.5">
                {aiAnalysis.attack_progression?.map((step, idx) => (
                  <div key={idx} className="flex items-start gap-2.5 text-xs">
                    <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-purple-950/70 border border-purple-500/30 text-purple-300 shrink-0">
                      PHASE {idx + 1}
                    </span>
                    <span className="text-slate-300 leading-snug">{step}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* MITRE ATT&CK Interpretation */}
          {aiAnalysis.mitre_interpretation && aiAnalysis.mitre_interpretation.length > 0 && (
            <div className="p-3.5 rounded-lg bg-[#0e0f1a] border border-purple-500/20 space-y-2.5">
              <div className="text-[10px] font-bold text-purple-300 uppercase tracking-wider flex items-center justify-between">
                <span>MITRE ATT&CK TECHNIQUES — MODEL INTERPRETATION</span>
                <span className="text-[10px] text-slate-500 font-normal">Model commentary on CloudDecept's rule-based technique mappings</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {aiAnalysis.mitre_interpretation.map((mitre, idx) => (
                  <div key={idx} className="p-2.5 rounded bg-[#0d071d] border border-purple-500/15 space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-cyan-950 border border-cyan-500/30 text-cyan-300">
                        {mitre.technique_id}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-300 leading-snug">
                      {mitre.interpretation}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Risk Assessment & Recommended Actions */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="p-3.5 rounded-lg bg-[#0e0f1a] border border-purple-500/20 space-y-1.5">
              <div className="text-[10px] font-bold text-amber-400 uppercase tracking-wider flex items-center justify-between">
                <span>OPERATIONAL RISK ASSESSMENT</span>
                {typeof aiAnalysis.risk_assessment === 'object' && aiAnalysis.risk_assessment?.verified_severity && (
                  <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-amber-950 border border-amber-500/40 text-amber-300">
                    CLOUDDECEPT RULE SEVERITY: {aiAnalysis.risk_assessment.verified_severity.toUpperCase()}
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                {typeof aiAnalysis.risk_assessment === 'object'
                  ? aiAnalysis.risk_assessment.contextual_impact
                  : aiAnalysis.risk_assessment}
              </p>
            </div>

            <div className="p-3.5 rounded-lg bg-[#0e0f1a] border border-purple-500/20 space-y-1.5">
              <div className="text-[10px] font-bold text-slate-300 uppercase tracking-wider">
                RECOMMENDED DEFENSIVE ACTIONS
              </div>
              <ul className="space-y-1 text-xs text-slate-300">
                {aiAnalysis.recommended_actions?.map((action, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="text-cyan-400 mt-0.5">→</span>
                    <span className="leading-snug">{action}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Limitations & Forensic Boundaries */}
          {aiAnalysis.limitations && aiAnalysis.limitations.length > 0 && (
            <div className="p-2.5 rounded bg-[#0e0f1a]/70 border border-purple-500/15 text-[11px] text-slate-400 flex items-start gap-2">
              <span className="text-purple-400 font-bold uppercase text-[10px] tracking-wider shrink-0 mt-0.5">
                VISIBILITY BOUNDARIES:
              </span>
              <span className="leading-snug">
                {aiAnalysis.limitations.join(" • ")}
              </span>
            </div>
          )}
        </div>
      )}

      {/* EXECUTIVE ATTACK SUMMARY (ANALYST NARRATIVE & PROVENANCE) */}
      <div className="p-4 rounded-xl bg-[#0e1422] border border-cyan-500/25 space-y-2.5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 border-b border-cyan-500/15 pb-2">

          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-cyan-400" />
            <h2 className="text-xs font-bold text-white uppercase tracking-wider">
              EXECUTIVE FORENSIC SUMMARY & ATTACK NARRATIVE
            </h2>
          </div>
          <div className="flex items-center gap-2">
            <span className={cn('px-2 py-0.5 rounded text-[10px] font-bold border', analysisProvenance.badgeClass)}>
              {analysisProvenance.label}
            </span>
            <span className="text-[10px] text-slate-500">
              {analysisProvenance.detail}
            </span>
          </div>
        </div>

        <p className="text-xs text-slate-200 leading-relaxed font-sans sm:text-sm">
          {threatIntel?.summary?.narrative || executiveNarrative}
        </p>
        <p className="text-[10px] text-slate-500">
          {threatIntel?.summary?.narrative
            ? 'Narrative: stored threat-intelligence summary.'
            : 'Narrative: generated in the browser from the recorded events above (no stored narrative).'}
        </p>

        {threatIntel?.summary?.defensive_recommendations && threatIntel.summary.defensive_recommendations.length > 0 && (
          <div className="pt-2 border-t border-cyan-500/10 text-xs space-y-1">
            <span className="text-[10px] font-bold text-amber-400 uppercase tracking-wider block">
              DEFENSIVE ACTIONS / RECOMMENDED REMEDIATION:
            </span>
            <ul className="list-disc list-inside text-slate-300 space-y-0.5 text-[11px]">
              {threatIntel.summary.defensive_recommendations.slice(0, 2).map((rec: string, i: number) => (
                <li key={i}>{rec}</li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {/* Analysis history, evidence fingerprint, related sessions */}
      <CaseProvenance sessionId={session.session_id} ip={ip === 'unknown' ? null : ip} reloadKey={provenanceKey} />

      {/* Forensic Tabs */}
      <div className="flex items-center justify-between border-b border-slate-800 pb-2 overflow-x-auto scrollbar-thin">
        <div className="flex items-center gap-2 flex-nowrap">
          <button
            onClick={() => setActiveTab('timeline')}
            className={cn(
              'px-3.5 py-1.5 rounded-lg text-xs font-bold tracking-wider transition-all flex items-center gap-2',
              activeTab === 'timeline'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-400/40 shadow-sm'
                : 'text-slate-400 hover:text-white hover:bg-slate-900'
            )}
          >
            <Clock className="w-3.5 h-3.5" />
            <span>UNIFIED ATTACK TIMELINE</span>
            <span className="px-1.5 py-0.2 rounded bg-cyan-900/60 text-[10px] text-cyan-300">
              {unifiedTimeline.length}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('commands')}
            className={cn(
              'px-3.5 py-1.5 rounded-lg text-xs font-bold tracking-wider transition-all flex items-center gap-2',
              activeTab === 'commands'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-400/40'
                : 'text-slate-400 hover:text-white hover:bg-slate-900'
            )}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>COMMAND FORENSICS</span>
            <span className="px-1.5 py-0.2 rounded bg-slate-800 text-[10px] text-slate-400">
              {commandsList.length}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('auth')}
            className={cn(
              'px-3.5 py-1.5 rounded-lg text-xs font-bold tracking-wider transition-all flex items-center gap-2',
              activeTab === 'auth'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-400/40'
                : 'text-slate-400 hover:text-white hover:bg-slate-900'
            )}
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span>AUTHENTICATION</span>
            <span className="px-1.5 py-0.2 rounded bg-slate-800 text-[10px] text-slate-400">
              {authEvents.length}
            </span>
          </button>

          <button
            onClick={() => setActiveTab('intelligence')}
            className={cn(
              'px-3.5 py-1.5 rounded-lg text-xs font-bold tracking-wider transition-all flex items-center gap-2',
              activeTab === 'intelligence'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-400/40'
                : 'text-slate-400 hover:text-white hover:bg-slate-900'
            )}
          >
            <Shield className="w-3.5 h-3.5" />
            <span>THREAT INTEL & DECEPTION</span>
          </button>

          <button
            onClick={() => setActiveTab('raw')}
            className={cn(
              'px-3.5 py-1.5 rounded-lg text-xs font-bold tracking-wider transition-all flex items-center gap-2',
              activeTab === 'raw'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-400/40'
                : 'text-slate-400 hover:text-white hover:bg-slate-900'
            )}
          >
            <FileCode className="w-3.5 h-3.5" />
            <span>RAW DOSSIER</span>
          </button>
        </div>

        {activeTab === 'timeline' && (
          <div className="flex items-center gap-2 text-xs">
            <button
              onClick={expandAll}
              className="text-cyan-400 hover:underline px-2 py-1 text-[11px]"
            >
              Expand All
            </button>
            <span className="text-slate-700">|</span>
            <button
              onClick={collapseAll}
              className="text-slate-400 hover:underline px-2 py-1 text-[11px]"
            >
              Collapse All
            </button>
          </div>
        )}
      </div>

      {/* TAB 1: UNIFIED CHRONOLOGICAL ATTACK TIMELINE */}
      {activeTab === 'timeline' && (
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 bg-[#0e1422] px-4 py-2.5 rounded-lg border border-slate-800 text-xs text-slate-400">
            <span>
              Recorded connection, authentication, command, deception and close events, ordered by UTC timestamp.
            </span>
            <span className="text-slate-200 font-medium shrink-0 tabular-nums">{unifiedTimeline.length} events</span>
          </div>

          {unifiedTimeline.length === 0 ? (
            <div className="p-8 text-center rounded-xl bg-[#0e1422] border border-cyan-500/15 text-slate-400 text-xs">
              No timeline events recorded for this session.
            </div>
          ) : (
            <div className="relative pl-6 space-y-3 before:absolute before:left-2.5 before:top-3 before:bottom-3 before:w-0.5 before:bg-cyan-500/20">
              {unifiedTimeline.map((item, index) => {
                const isExpanded = expandedEvents.has(item.id);
                const nodeColor =
                  item.type === 'connection' ? 'border-cyan-400 bg-cyan-950 text-cyan-400' :
                  item.type === 'auth' ? (item.status === 'success' ? 'border-amber-400 bg-amber-950 text-amber-400' : 'border-rose-400 bg-rose-950 text-rose-400') :
                  item.type === 'command' ? 'border-amber-400 bg-amber-950 text-amber-400' :
                  item.type === 'adaptation' ? 'border-purple-400 bg-purple-950 text-purple-400' :
                  item.type === 'threat_assessment' ? 'border-teal-400 bg-teal-950 text-teal-400' :
                  'border-slate-500 bg-slate-900 text-slate-400';

                return (
                  <div
                    key={item.id}
                    className="relative group transition-all"
                  >
                    {/* Node Dot */}
                    <div
                      className={cn(
                        'absolute -left-6 top-3 w-5 h-5 rounded-full border-2 flex items-center justify-center text-[9px] font-bold z-10 transition-all',
                        nodeColor
                      )}
                    >
                      {index + 1}
                    </div>

                    {/* Event Card */}
                    <div
                      className={cn(
                        'rounded-xl border transition-all cursor-pointer bg-[#0e1422]/90 hover:bg-[#09132e]',
                        isExpanded ? 'border-cyan-500/40 shadow-lg' : 'border-cyan-500/15'
                      )}
                      onClick={() => toggleEvent(item.id)}
                      role="button"
                      tabIndex={0}
                      aria-expanded={isExpanded}
                      onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleEvent(item.id); } }}
                    >
                      <div className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 min-w-0">
                        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0">
                          <span className="text-[11px] font-medium text-slate-300 tabular-nums">
                            {formatTimestamp(item.timestamp)}
                          </span>
                          <span className="text-slate-600">•</span>
                          <span className="text-xs font-semibold text-white break-words">
                            {item.title}
                          </span>
                          {item.badge && (
                            <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 border border-slate-700 text-slate-300">
                              {item.badge}
                            </span>
                          )}
                        </div>

                        <div className="flex items-center gap-3 min-w-0">
                          <span className="text-xs text-slate-400 truncate sm:max-w-md min-w-0">
                            {item.summary}
                          </span>
                          {isExpanded ? (
                            <ChevronUp className="w-4 h-4 text-cyan-400 flex-shrink-0" />
                          ) : (
                            <ChevronDown className="w-4 h-4 text-slate-500 flex-shrink-0 group-hover:text-cyan-400" />
                          )}
                        </div>
                      </div>

                      {/* Expandable Forensic Case Details */}
                      {isExpanded && item.details && (
                        <div className="px-4 pb-4 pt-2 border-t border-cyan-500/15 space-y-3 bg-[#0b101b] rounded-b-xl">
                          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 pt-1">
                            {Object.entries(item.details).map(([key, val]) => {
                              if (key === 'Output Content') return null;
                              return (
                                <div key={key} className="p-2 rounded bg-[#0e1422] border border-cyan-500/10">
                                  <span className="text-[10px] text-slate-400 block uppercase">{key}</span>
                                  <span className="text-xs font-bold text-slate-200 block break-words mt-0.5">
                                    {String(val)}
                                  </span>
                                </div>
                              );
                            })}
                          </div>

                          {/* If command output exists */}
                          {item.details['Output Content'] && item.details['Output Content'] !== '(empty output)' && (
                            <div className="space-y-1">
                              <div className="flex items-center justify-between text-[10px] text-slate-400 uppercase">
                                <span>TERMINAL STDOUT / STDERR</span>
                                <button
                                  onClick={(e) => handleCopy(item.details!['Output Content'], `out-${item.id}`, e)}
                                  className="text-cyan-400 hover:underline flex items-center gap-1"
                                >
                                  <Copy className="w-3 h-3" />
                                  <span>{copiedKey === `out-${item.id}` ? 'Copied' : 'Copy Output'}</span>
                                </button>
                              </div>
                              <pre className="p-3 rounded-lg bg-[#080c14] border border-cyan-500/20 text-xs font-mono text-cyan-300/90 overflow-x-auto whitespace-pre-wrap max-h-60 scrollbar-thin">
                                {item.details['Output Content']}
                              </pre>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: COMMAND FORENSICS TERMINAL */}
      {activeTab === 'commands' && (
        <div className="space-y-4">
          <div className="p-3 bg-[#0e1422] rounded-xl border border-cyan-500/15 text-xs text-slate-400">
            <span>Telemetry Notice: Commands are ingested as raw execution telemetry. Intent classification is evaluated at session level by Threat Intelligence and mapped to MITRE ATT&CK techniques below.</span>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-[#0e1422] p-3 rounded-xl border border-cyan-500/20">
            <div className="relative flex-1 max-w-md">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-cyan-400/60" />
              <input
                type="search"
                placeholder="Filter commands or outputs..."
                value={commandFilter}
                onChange={(e) => setCommandFilter(e.target.value)}
                className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg bg-[#0b1019] border border-cyan-500/25 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div className="text-xs text-slate-400">
              Showing <span className="text-cyan-300 font-bold">{filteredCommands.length}</span> of {commandsList.length} commands
            </div>
          </div>

          {filteredCommands.length === 0 ? (
            <div className="p-8 text-center rounded-xl bg-[#0e1422] border border-cyan-500/15">
              <Terminal className="w-8 h-8 text-slate-500 mx-auto mb-2" />
              <h3 className="text-sm font-bold text-white uppercase">NO COMMANDS OBSERVED IN THIS SESSION</h3>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
                The attacker authenticated or attempted connection but did not execute interactive shell commands before the session terminated.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {filteredCommands.map((cmd, idx) => {
                const intentInfo = normalizeIntent(cmd.intent);
                const isExit = cmd.command.trim() === 'exit' || cmd.command.trim() === 'logout';
                return (
                  <div
                    key={cmd.event_id || idx}
                    className="rounded-xl border border-cyan-500/20 bg-[#0e1422] overflow-hidden"
                  >
                    {/* Command bar */}
                    <div className="p-3 bg-[#0b1019] border-b border-cyan-500/15 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-cyan-400 font-bold text-xs">$</span>
                        <span className="text-xs font-bold text-white font-mono">{cmd.command}</span>
                        {cmd.arguments && cmd.arguments.length > 0 && (
                          <span className="text-xs text-slate-400">{cmd.arguments.join(' ')}</span>
                        )}
                      </div>

                      <div className="flex items-center gap-2">
                        <span className="text-[10px] text-slate-400">{formatTimestamp(cmd.timestamp)}</span>
                        {cmd.intent ? (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-500/30">
                            {intentInfo.label}
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono text-slate-400 bg-slate-900 border border-slate-800">
                            RAW TELEMETRY
                          </span>
                        )}
                        {cmd.exit_code === undefined || cmd.exit_code === null ? (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono text-slate-400 bg-slate-900 border border-slate-800">
                            EXIT n/r
                          </span>
                        ) : (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono text-slate-300 bg-slate-900 border border-slate-700">
                            EXIT {cmd.exit_code}
                          </span>
                        )}
                      </div>
                    </div>

                    {/* Output terminal */}
                    <div className="p-3.5 bg-[#080c14]">
                      <div className="flex items-center justify-between text-[10px] text-slate-400 mb-1.5 uppercase">
                        <span>STDOUT / STDERR RECORD</span>
                        <button
                          onClick={(e) => handleCopy(cmd.output, `cmd-out-${idx}`, e)}
                          className="text-cyan-400 hover:underline flex items-center gap-1"
                        >
                          <Copy className="w-3 h-3" />
                          <span>{copiedKey === `cmd-out-${idx}` ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <pre className="text-xs text-cyan-300 font-mono whitespace-pre-wrap max-h-48 overflow-y-auto scrollbar-thin">
                        {cmd.output ? cmd.output : <span className="text-slate-600 italic">(No standard output returned)</span>}
                      </pre>
                    </div>

                    {/* MITRE Mapping */}
                    {cmd.mitre_techniques && cmd.mitre_techniques.length > 0 && (
                      <div className="px-3.5 py-2 bg-[#0b101b] border-t border-cyan-500/10 flex flex-wrap items-center gap-2 text-xs">
                        <span className="text-[10px] text-slate-400 uppercase">TECHNIQUES:</span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {cmd.mitre_techniques.map((t) => {
                            const info = getTechniqueInfo(t);
                            return (
                              <div key={t} className="inline-flex items-center gap-1">
                                <Link
                                  href={`/mitre?technique=${encodeURIComponent(t)}`}
                                  className={cn(
                                    'px-2 py-0.5 rounded text-[10px] font-bold border transition-all',
                                    info.isCustom
                                      ? 'bg-amber-950/70 text-amber-300 border-amber-500/40 hover:border-amber-400'
                                      : 'bg-cyan-900/40 text-cyan-300 border border-cyan-500/30 hover:border-cyan-400'
                                  )}
                                  title={info.name}
                                >
                                  {t}
                                </Link>
                                {info.isCustom && (
                                  <span
                                    className="px-1.5 py-0.2 rounded text-[8px] font-bold bg-amber-900/50 text-amber-300 border border-amber-500/30 cursor-help"
                                    title={`Custom Taxonomy (CloudDecept research extension). Closest official: ${info.closestOfficial || 'N/A'}`}
                                  >
                                    CUSTOM TAXONOMY
                                  </span>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: AUTHENTICATION ATTEMPTS */}
      {activeTab === 'auth' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20">
              <span className="text-[10px] text-slate-400 uppercase">TOTAL PROBES</span>
              <div className="text-xl font-bold text-white mt-1">{authEvents.length}</div>
            </div>
            <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20">
              <span className="text-[10px] text-slate-400 uppercase">SUCCESSFUL LOGINS</span>
              <div className="text-xl font-bold text-amber-400 mt-1">
                {authEvents.filter(a => a.success).length}
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/20">
              <span className="text-[10px] text-slate-400 uppercase">REJECTED PROBES</span>
              <div className="text-xl font-bold text-rose-400 mt-1">
                {authEvents.filter(a => !a.success).length}
              </div>
            </div>
          </div>

          <div className="flex items-center justify-between px-1">
            <span className="text-xs text-slate-400">
              Credential records captured by honeypot authentication layer.
            </span>
            {isAdmin ? (
              <button
                onClick={toggleRawPasswords}
                disabled={revealing}
                data-testid="reveal-passwords"
                title="Administrators only. Every reveal is recorded in the audit log."
                className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#0e1422] border border-cyan-500/25 text-xs text-slate-300 hover:text-cyan-300 hover:border-cyan-400 transition-all disabled:opacity-50"
              >
                {showRawPasswords ? <EyeOff className="w-3.5 h-3.5 text-cyan-400" /> : <Eye className="w-3.5 h-3.5 text-slate-400" />}
                <span>{revealing ? 'Revealing…' : showRawPasswords ? 'Mask passwords' : 'Reveal passwords (audited)'}</span>
              </button>
            ) : (
              <span className="text-[11px] text-slate-500" data-testid="reveal-admin-only">Passwords are masked. Only administrators can reveal them.</span>
            )}
          </div>
          {revealError && (
            <p className="text-xs text-red-300 px-1" role="alert" data-testid="reveal-error">{revealError}</p>
          )}

          <div className="rounded-xl border border-cyan-500/20 bg-[#0e1422] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0b1019] text-[10px] text-slate-400 uppercase border-b border-cyan-500/15">
                  <tr>
                    <th className="py-3 px-4">TIMESTAMP</th>
                    <th className="py-3 px-4">USERNAME</th>
                    <th className="py-3 px-4">PASSWORD</th>
                    <th className="py-3 px-4">METHOD</th>
                    <th className="py-3 px-4">RESULT</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyan-500/10 font-mono">
                  {authEvents.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-slate-500">
                        No authentication attempts recorded for this session.
                      </td>
                    </tr>
                  ) : (
                    authEvents.map((a, idx) => (
                      <tr key={a.event_id || idx} className="hover:bg-cyan-950/20">
                        <td className="py-2.5 px-4 text-slate-400">{formatTimestamp(a.timestamp)}</td>
                        <td className="py-2.5 px-4 font-bold text-white">{a.username}</td>
                        <td className="py-2.5 px-4 text-slate-300">
                          {a.password ? (
                            <span className="bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                              {showRawPasswords && a.event_id && rawPasswords?.[a.event_id] !== undefined ? rawPasswords[a.event_id] : a.password}
                            </span>
                          ) : (
                            <span className="text-slate-600 italic">(none / key)</span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 text-slate-400">{a.auth_method || 'password'}</td>
                        <td className="py-2.5 px-4">
                          {a.success ? (
                            <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/30 flex items-center gap-1 w-fit">
                              <CheckCircle2 className="w-3 h-3 text-amber-400" />
                              SUCCESS
                            </span>
                          ) : (
                            <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/30 flex items-center gap-1 w-fit">
                              <XCircle className="w-3 h-3 text-rose-400" />
                              FAILED
                            </span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: THREAT INTEL & DECEPTION REASONING */}
      {activeTab === 'intelligence' && (
        <div className="space-y-4">
          {/* Deception Reasoning Flow / Active vs Passive Telemetry */}
          <div className="p-4 rounded-xl bg-[#0e1422] border border-cyan-500/20 space-y-3">
            <h3 className="text-xs font-bold text-white uppercase flex items-center gap-2">
              <Zap className="w-4 h-4 text-cyan-400" />
              <span>ADAPTIVE ENGINE STATE</span>
            </h3>
            {loadingAdaptive ? (
              <p className="text-xs text-slate-400">Loading adaptive engine state…</p>
            ) : adaptiveError ? (
              <p className="text-xs text-amber-300">
                The adaptive engine could not be reached ({adaptiveError}). Its state for this session is unknown.
              </p>
            ) : adaptiveSession ? (
              <div className="p-4 rounded-lg bg-[#0b1019] border border-cyan-500/15 space-y-2 text-xs">
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <span className="text-[10px] text-slate-400 block uppercase">Credential attempts counted</span>
                    <span className="font-bold text-white">{adaptiveSession.credential_attempts ?? 'not recorded'}</span>
                  </div>
                  <div>
                    <span className="text-[10px] text-slate-400 block uppercase">Privilege-escalation attempts counted</span>
                    <span className="font-bold text-white">{adaptiveSession.privilege_escalation_attempts ?? 'not recorded'}</span>
                  </div>
                </div>
                <p className="text-[11px] text-slate-500 border-t border-cyan-500/10 pt-2">
                  These are the adaptive engine&apos;s in-memory counters for this session. They are not persisted and do not
                  record whether any deception action was applied; no decision or action is inferred from them here.
                </p>
              </div>
            ) : (
              <p className="text-xs text-slate-400">
                No adaptive engine state is held for this session. The engine keeps state in memory only, so this is
                expected for sessions it never evaluated or from before its last restart. It does not show whether
                deception was or was not applied.
              </p>
            )}
          </div>

          {/* AI Narrative & Heuristics */}
          <div className="p-4 rounded-xl bg-[#0e1422] border border-cyan-500/20 space-y-2">
            <div className="text-xs font-bold text-cyan-300 uppercase">
              {threatIntel?.summary?.narrative || threatIntel?.summary?.summary ? 'STORED NARRATIVE' : 'EVENT SUMMARY (NO STORED NARRATIVE)'}
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              {threatIntel?.summary?.narrative || threatIntel?.summary?.summary || (
                `Source ${ip} (${countryName}), ${session.protocol || 'protocol not recorded'}, recorded duration ${formatDuration(session.duration_seconds || 0)}: ${authEvents.length} authentication events and ${commandsList.length} command events recorded. Stored intent: ${primaryIntent.label}; skill ${skillText}.`
              )}
            </p>
          </div>

          {/* Adversary Techniques & Taxonomy Classification */}
          {(() => {
            const allTechniques = Array.from(new Set([
              ...commandsList.flatMap(c => (c.mitre_techniques || []).map(t => normalizeMitreId(t))),
              ...(threatIntel?.summary?.mitre_techniques || []).map(t => normalizeMitreId(t)),
              ...(canonicalAssessment?.mitre_techniques || []).map(t => normalizeMitreId(t)),
            ])).filter(Boolean);

            if (allTechniques.length === 0) return null;

            const officialTechniques = allTechniques.filter(t => !getTechniqueInfo(t).isCustom);
            const customTechniques = allTechniques.filter(t => getTechniqueInfo(t).isCustom);

            return (
              <div className="p-4 rounded-xl bg-[#0e1422] border border-cyan-500/20 space-y-3">
                <div className="text-xs font-bold text-white uppercase flex items-center justify-between">
                  <span>IDENTIFIED ADVERSARY TECHNIQUES & TAXONOMY</span>
                  <span className="text-[10px] text-slate-400">{allTechniques.length} Total Classified</span>
                </div>

                {officialTechniques.length > 0 && (
                  <div className="space-y-1.5">
                    <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider block">
                      OFFICIAL MITRE ATT&CK ENTERPRISE TECHNIQUES
                    </span>
                    <div className="flex flex-wrap gap-2">
                      {officialTechniques.map(t => {
                        const info = getTechniqueInfo(t);
                        return (
                          <Link
                            key={t}
                            href={`/mitre?technique=${encodeURIComponent(t)}`}
                            className="px-2.5 py-1 rounded-lg bg-[#0b1019] border border-cyan-500/30 text-xs text-cyan-300 hover:border-cyan-400 flex items-center gap-1.5"
                          >
                            <span className="font-bold">{t}</span>
                            <span className="text-[10px] text-slate-400">• {info.name}</span>
                          </Link>
                        );
                      })}
                    </div>
                  </div>
                )}

                {customTechniques.length > 0 && (
                  <div className="space-y-1.5 pt-2 border-t border-cyan-500/10">
                    <span className="text-[10px] text-amber-400 uppercase font-bold tracking-wider block">
                      CLOUDDECEPT RESEARCH TAXONOMY EXTENSIONS
                    </span>
                    <div className="space-y-2">
                      {customTechniques.map(t => {
                        const info = getTechniqueInfo(t);
                        return (
                          <div
                            key={t}
                            className="p-2.5 rounded-lg bg-amber-950/20 border border-amber-500/30 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                          >
                            <div className="flex items-center gap-2">
                              <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-900 text-amber-200 border border-amber-500/40">
                                {t}
                              </span>
                              <span className="font-bold text-white">{info.name}</span>
                            </div>
                            {info.closestOfficial && (
                              <div className="text-[11px] text-slate-300">
                                <span className="text-slate-400">Closest Official ATT&CK: </span>
                                <span className="font-mono font-bold text-cyan-300 bg-black/40 px-1.5 py-0.5 rounded border border-cyan-500/30">
                                  {info.closestOfficial}
                                </span>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            );
          })()}
        </div>
      )}

      {/* TAB 5: RAW CASE DOSSIER */}
      {activeTab === 'raw' && (
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Raw Forensic Data Payload</span>
            <button
              onClick={() => handleCopy(JSON.stringify(session, null, 2), 'raw-json')}
              className="text-cyan-400 hover:underline flex items-center gap-1"
            >
              <Copy className="w-3.5 h-3.5" />
              <span>{copiedKey === 'raw-json' ? 'Copied' : 'Copy JSON'}</span>
            </button>
          </div>
          <pre className="p-4 rounded-xl bg-[#080c14] border border-cyan-500/20 text-xs font-mono text-cyan-300/80 overflow-x-auto max-h-[600px] scrollbar-thin">
            {JSON.stringify({ session, auth_events: authEvents, commands: commandsList, threat_intel: threatIntel }, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}