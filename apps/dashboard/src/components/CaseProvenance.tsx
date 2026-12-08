'use client';

/**
 * Case-page provenance panels:
 *  - AnalysisHistory: recorded analysis executions (clouddecept.analysis_runs), with provider,
 *    model, tier, status, fallback reason, validation version, attempts and latency.
 *  - EvidenceIntegrity: the current SHA-256 evidence fingerprints and what they do / do not prove,
 *    compared against the fingerprint each recorded run used.
 *  - RelatedSessions: other sessions from the same source IP (exact total from the explorer).
 *
 * Failures are shown as failures; an unavailable lookup is never rendered as "none".
 */

import { Fragment, useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { Fingerprint, History, Network, Copy, Check } from 'lucide-react';
import { api } from '@/lib/api';
import { cn, formatTimestamp } from '@/lib/utils';
import { safeCopyToClipboard } from '@/lib/clipboard';
import type { AnalysisRunsResponse, EvidenceIntegrity, ExplorerResponse } from '@/lib/types';

const panel = 'p-4 rounded-xl bg-[#070e22] border border-cyan-500/20 space-y-3';
const heading = 'text-xs font-bold text-white uppercase tracking-wider';

function shortHash(h: string | null | undefined) {
  return h ? `${h.slice(0, 12)}…${h.slice(-6)}` : '—';
}

function CopyHash({ value }: { value: string | null | undefined }) {
  const [done, setDone] = useState(false);
  if (!value) return <span className="text-slate-500">not recorded</span>;
  return (
    <button
      type="button"
      onClick={async () => {
        if (await safeCopyToClipboard(value)) {
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        }
      }}
      className="inline-flex items-center gap-1 font-mono text-cyan-200 hover:text-white break-all text-left"
      title={value}
    >
      <span>{shortHash(value)}</span>
      {done ? <Check className="w-3 h-3 text-emerald-400 shrink-0" /> : <Copy className="w-3 h-3 text-slate-500 shrink-0" />}
    </button>
  );
}

function statusClass(status: string | null) {
  const s = (status || '').toUpperCase();
  if (s.startsWith('FALLBACK')) return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
  if (s.includes('FAIL') || s.includes('ERROR') || s.includes('REJECT')) return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
  if (s) return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
  return 'bg-slate-800 text-slate-400 border-slate-700';
}

export function CaseProvenance({
  sessionId,
  ip,
  reloadKey = 0,
}: {
  sessionId: string;
  ip: string | null;
  reloadKey?: number;
}) {
  const [runs, setRuns] = useState<AnalysisRunsResponse | null>(null);
  const [runsError, setRunsError] = useState<string | null>(null);
  const [integrity, setIntegrity] = useState<EvidenceIntegrity | null>(null);
  const [integrityError, setIntegrityError] = useState<string | null>(null);
  const [related, setRelated] = useState<ExplorerResponse | null>(null);
  const [relatedError, setRelatedError] = useState<string | null>(null);
  const [expandedRun, setExpandedRun] = useState<string | null>(null);

  const load = useCallback(() => {
    setRunsError(null);
    setIntegrityError(null);
    api.getAnalysisRuns(sessionId)
      .then(setRuns)
      .catch((e) => { setRuns(null); setRunsError(e?.message || 'request failed'); });
    api.getEvidenceIntegrity(sessionId)
      .then(setIntegrity)
      .catch((e) => { setIntegrity(null); setIntegrityError(e?.message || 'request failed'); });
  }, [sessionId]);

  useEffect(() => { load(); }, [load, reloadKey]);

  useEffect(() => {
    if (!ip || ip === 'unknown') return;
    const ctrl = new AbortController();
    setRelatedError(null);
    api.explorerSessions(
      { attacker_ip: ip, source: 'all', sort: 'start_time', order: 'desc', limit: '7', offset: '0' },
      ctrl.signal,
    )
      .then(setRelated)
      .catch((e) => { if (e?.name !== 'AbortError') { setRelated(null); setRelatedError(e?.message || 'request failed'); } });
    return () => ctrl.abort();
  }, [ip]);

  const currentHash = integrity?.forensic_evidence_hash ?? null;
  const others = (related?.items || []).filter((s) => s.session_id !== sessionId).slice(0, 6);
  const otherTotal = related ? Math.max(related.total - 1, 0) : null;

  return (
    <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
      {/* AI ANALYSIS HISTORY */}
      <section className={cn(panel, 'xl:col-span-2')}>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-cyan-500/15 pb-2">
          <div className="flex items-center gap-2">
            <History className="w-4 h-4 text-purple-400" />
            <h2 className={heading}>AI analysis history</h2>
          </div>
          <span className="text-[10px] text-slate-500">
            {runs ? `${runs.total_runs} recorded run${runs.total_runs === 1 ? '' : 's'}${runs.truncated ? ` (newest ${runs.returned} shown)` : ''}` : ''}
          </span>
        </div>

        {runsError ? (
          <p className="text-xs text-rose-300">Analysis history could not be loaded ({runsError}). This does not mean no analysis was run.</p>
        ) : !runs ? (
          <p className="text-xs text-slate-500">Loading recorded analysis runs…</p>
        ) : runs.runs.length === 0 ? (
          <p className="text-xs text-slate-400">
            No analysis run has been recorded for this session since {runs.recorded_since}. Any earlier analysis exists only
            as a stored summary without provider, model or validation details.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-[11px] text-left">
              <thead className="text-[10px] text-slate-500 uppercase tracking-wider">
                <tr>
                  <th className="py-1 pr-3">Executed (UTC)</th>
                  <th className="py-1 pr-3">Status</th>
                  <th className="py-1 pr-3">Tier</th>
                  <th className="py-1 pr-3">Provider / model</th>
                  <th className="py-1 pr-3">Attempts</th>
                  <th className="py-1 pr-3">Latency</th>
                  <th className="py-1 pr-3">Evidence vs now</th>
                </tr>
              </thead>
              <tbody className="text-slate-300">
                {runs.runs.map((r) => {
                  const same = currentHash && r.forensic_evidence_hash ? currentHash === r.forensic_evidence_hash : null;
                  const open = expandedRun === r.run_id;
                  return (
                    <Fragment key={r.run_id}>
                      <tr
                        key={`${r.run_id}-row`}
                        className="border-t border-cyan-500/10 hover:bg-cyan-950/20 cursor-pointer"
                        onClick={() => setExpandedRun(open ? null : r.run_id)}
                      >
                        <td className="py-1.5 pr-3 font-mono whitespace-nowrap">{formatTimestamp(r.executed_at)}</td>
                        <td className="py-1.5 pr-3">
                          <span className={cn('px-1.5 py-0.5 rounded border text-[10px] font-bold', statusClass(r.final_status))}>
                            {r.final_status || 'not recorded'}
                          </span>
                        </td>
                        <td className="py-1.5 pr-3 whitespace-nowrap">
                          {r.initial_tier && r.final_tier && r.initial_tier !== r.final_tier
                            ? `${r.initial_tier} → ${r.final_tier}`
                            : r.final_tier || r.initial_tier || '—'}
                        </td>
                        <td className="py-1.5 pr-3">
                          {r.provider || '—'}{r.model ? <span className="text-slate-500"> / {r.model}</span> : null}
                        </td>
                        <td className="py-1.5 pr-3">{r.attempt_count}</td>
                        <td className="py-1.5 pr-3 whitespace-nowrap">{r.latency_ms != null ? `${Math.round(r.latency_ms)} ms` : '—'}</td>
                        <td className="py-1.5 pr-3 whitespace-nowrap">
                          {same === null ? (
                            <span className="text-slate-500">cannot compare</span>
                          ) : same ? (
                            <span className="text-emerald-300">unchanged</span>
                          ) : (
                            <span className="text-amber-300">changed since run</span>
                          )}
                        </td>
                      </tr>
                      {open && (
                        <tr key={`${r.run_id}-detail`} className="bg-[#050b1a]">
                          <td colSpan={7} className="p-3 space-y-1.5 text-[11px]">
                            <div><span className="text-slate-500">Run ID:</span> <span className="font-mono">{r.run_id}</span></div>
                            <div><span className="text-slate-500">Endpoint:</span> {r.endpoint || '—'}</div>
                            <div><span className="text-slate-500">Routing reason:</span> {r.orchestration_reason || 'not recorded'}</div>
                            {r.fallback_reason && (
                              <div className="text-amber-200"><span className="text-slate-500">Fallback reason:</span> {r.fallback_reason}</div>
                            )}
                            <div><span className="text-slate-500">Validation version:</span> {r.validation_version || 'not recorded'}</div>
                            <div><span className="text-slate-500">Evidence hash used:</span> <CopyHash value={r.forensic_evidence_hash} /></div>
                            <div><span className="text-slate-500">Analysis context hash:</span> <CopyHash value={r.analysis_context_hash} /></div>
                            <div>
                              <span className="text-slate-500">Raw model output:</span>{' '}
                              {r.raw_model_output_bytes > 0 ? `${r.raw_model_output_bytes.toLocaleString()} bytes stored (not shown)` : 'none stored'}
                            </div>
                            {Array.isArray(r.attempts) && r.attempts.length > 0 && (
                              <details>
                                <summary className="cursor-pointer text-slate-400">Attempt log ({r.attempts.length})</summary>
                                <pre className="mt-1 p-2 rounded bg-black/40 text-[10px] text-slate-300 overflow-x-auto max-h-64">
                                  {JSON.stringify(r.attempts, null, 2)}
                                </pre>
                              </details>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {runs && <p className="text-[10px] text-slate-500 leading-snug">{runs.note}</p>}
      </section>

      {/* EVIDENCE INTEGRITY */}
      <section className={panel}>
        <div className="flex items-center gap-2 border-b border-cyan-500/15 pb-2">
          <Fingerprint className="w-4 h-4 text-cyan-400" />
          <h2 className={heading}>Evidence fingerprint</h2>
        </div>
        {integrityError ? (
          <p className="text-xs text-rose-300">Evidence fingerprint could not be computed ({integrityError}).</p>
        ) : !integrity ? (
          <p className="text-xs text-slate-500">Computing current fingerprint…</p>
        ) : (
          <div className="space-y-1.5 text-[11px] text-slate-300">
            <div><span className="text-slate-500">Algorithm:</span> {integrity.hash_algorithm}</div>
            <div><span className="text-slate-500">Evidence ({integrity.evidence_schema_version}):</span> <CopyHash value={integrity.forensic_evidence_hash} /></div>
            <div><span className="text-slate-500">Analysis context ({integrity.analysis_context_version}):</span> <CopyHash value={integrity.analysis_context_hash} /></div>
            <div><span className="text-slate-500">Commands included:</span> {integrity.command_count.toLocaleString()}</div>
            <p className="text-[10px] text-slate-500 leading-snug pt-1 border-t border-cyan-500/10">{integrity.interpretation}</p>
          </div>
        )}
      </section>

      {/* RELATED SESSIONS */}
      <section className={cn(panel, 'xl:col-span-3')}>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-cyan-500/15 pb-2">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            <h2 className={heading}>Other sessions from this source</h2>
          </div>
          {ip && ip !== 'unknown' && (
            <Link href={`/attackers/${encodeURIComponent(ip)}`} className="text-[11px] text-cyan-300 hover:text-white hover:underline">
              {otherTotal != null ? `View all ${otherTotal.toLocaleString()} in source profile →` : 'Open source profile →'}
            </Link>
          )}
        </div>
        {!ip || ip === 'unknown' ? (
          <p className="text-xs text-slate-500">No source IP recorded for this session.</p>
        ) : relatedError ? (
          <p className="text-xs text-rose-300">Related sessions could not be loaded ({relatedError}).</p>
        ) : !related ? (
          <p className="text-xs text-slate-500">Loading…</p>
        ) : others.length === 0 ? (
          <p className="text-xs text-slate-400">No other session is recorded from {ip}.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-[11px] text-left">
              <thead className="text-[10px] text-slate-500 uppercase tracking-wider">
                <tr>
                  <th className="py-1 pr-3">Started (UTC)</th>
                  <th className="py-1 pr-3">Session</th>
                  <th className="py-1 pr-3">Commands</th>
                  <th className="py-1 pr-3">Auth</th>
                  <th className="py-1 pr-3">Intent</th>
                </tr>
              </thead>
              <tbody className="text-slate-300">
                {others.map((s) => (
                  <tr key={s.session_id} className="border-t border-cyan-500/10">
                    <td className="py-1.5 pr-3 font-mono whitespace-nowrap">{formatTimestamp(s.start_time)}</td>
                    <td className="py-1.5 pr-3 font-mono">
                      <Link
                        href={`/sessions/${encodeURIComponent(s.session_id)}?from=${encodeURIComponent(`/attackers/${ip}`)}`}
                        className="text-cyan-300 hover:text-white hover:underline"
                      >
                        {s.session_id}
                      </Link>
                    </td>
                    <td className="py-1.5 pr-3">{s.command_count.toLocaleString()}</td>
                    <td className="py-1.5 pr-3">{s.auth_outcome.replace(/_/g, ' ')}</td>
                    <td className="py-1.5 pr-3">{s.intent || 'unclassified'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {otherTotal != null && otherTotal > others.length && (
              <p className="text-[10px] text-slate-500 mt-1">
                Showing the {others.length} most recent of {otherTotal.toLocaleString()} other sessions.
              </p>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
