'use client';

// G9: decisions and apply outcomes actually recorded by the backend deception engine
// (ClickHouse deception_actions). Unlike the preview below it, these are records.
import { useEffect, useState } from 'react';
import Link from 'next/link';
import { ClipboardList } from 'lucide-react';
import { api } from '@/lib/api';

type Action = {
  event_id: string;
  recorded_at: string;
  session_id: string;
  endpoint: 'decide' | 'apply';
  decision_status: string | null;
  selected_capability: string | null;
  application_status: string | null;
  dry_run: boolean;
  environment_changed: boolean;
};

const OUTCOME_TEXT: Record<string, string> = {
  NOT_APPLIED: 'Decision only (not applied)',
  DRY_RUN: 'Dry run (nothing changed)',
  CAPABILITY_NOT_EXECUTABLE: 'Not executable (nothing changed)',
  BLOCKED: 'Blocked (nothing changed)',
  ALREADY_APPLIED: 'Duplicate (nothing changed)',
  EVIDENCE_STALE: 'Evidence changed (nothing changed)',
  CONTEXT_STALE: 'Context changed (nothing changed)',
};

export default function RecordedDeceptionActions() {
  const [data, setData] = useState<{ items: Action[]; total: number; truncated: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    api.deceptionActions({ limit: 50 }, ctrl.signal)
      .then(setData)
      .catch((e) => { if (e?.name !== 'AbortError') setError(e?.message || 'request failed'); });
    return () => ctrl.abort();
  }, []);

  return (
    <section className="rounded-xl border border-cyan-500/20 bg-[#0b1019] p-4 space-y-3" data-testid="recorded-deception">
      <div className="flex flex-col sm:flex-row sm:items-baseline sm:justify-between gap-1">
        <h2 className="text-sm font-semibold text-white flex items-center gap-2">
          <ClipboardList className="w-4 h-4 text-cyan-400" />
          Recorded decisions
        </h2>
        <span className="text-[11px] text-slate-400">
          Backend deception-engine calls, recorded since the G9 deployment (9 Dec 2026). Earlier calls were not recorded.
        </span>
      </div>

      {error ? (
        <p className="text-xs text-rose-300" data-testid="recorded-deception-error">Could not load recorded decisions: {error}</p>
      ) : !data ? (
        <p className="text-xs text-slate-500">Loading…</p>
      ) : data.items.length === 0 ? (
        <p className="text-xs text-slate-400" data-testid="recorded-deception-empty">
          No backend deception-engine decisions have been recorded since recording began.
        </p>
      ) : (
        <>
          <p className="text-xs text-slate-300">
            {data.total} recorded call{data.total === 1 ? '' : 's'}
            {data.truncated ? ` (newest ${data.items.length} shown)` : ''}.{' '}
            {data.items.some((a) => a.environment_changed)
              ? 'Some report a verified environment change.'
              : 'None changed the environment: no adapter in this deployment performs a change.'}
          </p>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[10px] text-slate-400 border-b border-cyan-500/10">
                <tr>
                  <th className="py-2 pr-3">Recorded (UTC)</th>
                  <th className="py-2 pr-3">Session</th>
                  <th className="py-2 pr-3">Call</th>
                  <th className="py-2 pr-3">Capability</th>
                  <th className="py-2 pr-3">Outcome</th>
                  <th className="py-2 pr-3">Environment changed</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((a) => (
                  <tr key={a.event_id} className="border-b border-slate-800/60">
                    <td className="py-2 pr-3 font-mono text-slate-300 whitespace-nowrap">{a.recorded_at.slice(0, 19)}</td>
                    <td className="py-2 pr-3 font-mono">
                      <Link href={`/sessions/${a.session_id}?from=%2Fadaptations`} className="text-cyan-300 hover:underline">{a.session_id}</Link>
                    </td>
                    <td className="py-2 pr-3 text-slate-300">{a.endpoint}</td>
                    <td className="py-2 pr-3 text-slate-300">{a.selected_capability || '—'}</td>
                    <td className="py-2 pr-3 text-slate-300">
                      {(a.application_status && OUTCOME_TEXT[a.application_status]) || a.application_status || '—'}
                    </td>
                    <td className={a.environment_changed ? 'py-2 pr-3 text-amber-300' : 'py-2 pr-3 text-slate-400'}>
                      {a.environment_changed ? 'Yes' : 'No'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
