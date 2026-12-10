'use client';

// G9: decisions and apply outcomes actually recorded by the backend deception engine
// (ClickHouse deception_actions). Unlike the preview below it, these are records.
// G10: also live credential honeytokens the SSH honeypot actually served ("live:cowrie"),
// with any later appearance of the decoy key ID in typed commands.
import { useEffect, useState } from 'react';
import Link from 'next/link';
import { ClipboardList } from 'lucide-react';
import { api } from '@/lib/api';

type Reuse = { sessions: { session_id: string; first_seen: string; commands: number }[]; other_sessions: number } | null;

type Action = {
  event_id: string;
  recorded_at: string;
  session_id: string;
  endpoint: 'decide' | 'apply' | 'live:cowrie';
  decision_status: string | null;
  selected_capability: string | null;
  application_status: string | null;
  dry_run: boolean;
  environment_changed: boolean;
  action_parameters?: { path?: string; access_key_id?: string } | null;
  reuse?: Reuse;
};

const LIVE = 'live:cowrie';

const OUTCOME_TEXT: Record<string, string> = {
  NOT_APPLIED: 'Decision only (not applied)',
  DRY_RUN: 'Dry run (nothing changed)',
  CAPABILITY_NOT_EXECUTABLE: 'Not executable (nothing changed)',
  BLOCKED: 'Blocked (nothing changed)',
  ALREADY_APPLIED: 'Duplicate (nothing changed)',
  EVIDENCE_STALE: 'Evidence changed (nothing changed)',
  CONTEXT_STALE: 'Context changed (nothing changed)',
  DELIVERED: 'Decoy credentials served',
};

function reuseText(a: Action): string {
  if (a.endpoint !== LIVE) return '—';
  if (!a.reuse) return 'Unavailable';
  const own = a.reuse.sessions.some((s) => s.session_id === a.session_id);
  if (a.reuse.other_sessions > 0) {
    return `Seen in ${a.reuse.other_sessions} other session${a.reuse.other_sessions === 1 ? '' : 's'}${own ? ' and its own' : ''}`;
  }
  return own ? 'Typed in its own session' : 'Not seen again';
}

export default function RecordedDeceptionActions() {
  const [data, setData] = useState<{ items: Action[]; total: number; truncated: boolean; reuse_unavailable?: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    api.deceptionActions({ limit: 50 }, ctrl.signal)
      .then(setData)
      .catch((e) => { if (e?.name !== 'AbortError') setError(e?.message || 'request failed'); });
    return () => ctrl.abort();
  }, []);

  const liveCount = data ? data.items.filter((a) => a.endpoint === LIVE).length : 0;

  return (
    <section className="rounded-xl border border-cyan-500/20 bg-[#0b1019] p-4 space-y-3" data-testid="recorded-deception">
      <div className="flex flex-col sm:flex-row sm:items-baseline sm:justify-between gap-1">
        <h2 className="text-sm font-semibold text-white flex items-center gap-2">
          <ClipboardList className="w-4 h-4 text-cyan-400" />
          Recorded decisions
        </h2>
        <span className="text-[11px] text-slate-400">
          Deception-engine calls since the G9 deployment (9 Dec 2026), and decoy credentials the SSH honeypot served
          since that switch was turned on. Nothing earlier was recorded.
        </span>
      </div>

      {error ? (
        <p className="text-xs text-rose-300" data-testid="recorded-deception-error">Could not load recorded decisions: {error}</p>
      ) : !data ? (
        <p className="text-xs text-slate-500">Loading…</p>
      ) : data.items.length === 0 ? (
        <p className="text-xs text-slate-400" data-testid="recorded-deception-empty">
          No backend deception-engine decisions have been recorded since recording began. No decoy credentials have been served.
        </p>
      ) : (
        <>
          <p className="text-xs text-slate-300">
            {data.total} record{data.total === 1 ? '' : 's'}
            {data.truncated ? ` (newest ${data.items.length} shown)` : ''}.{' '}
            {liveCount > 0
              ? `${liveCount} shown ${liveCount === 1 ? 'is a decoy credential file' : 'are decoy credential files'} actually served to an attacker; the keys are synthetic and valid nowhere.`
              : 'None changed the environment: no decide/apply adapter in this deployment performs a change.'}
            {data.reuse_unavailable ? ' Reuse could not be checked (query failed).' : ''}
          </p>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[10px] text-slate-400 border-b border-cyan-500/10">
                <tr>
                  <th className="py-2 pr-3">Recorded (UTC)</th>
                  <th className="py-2 pr-3">Session</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2 pr-3">Capability</th>
                  <th className="py-2 pr-3">Outcome</th>
                  <th className="py-2 pr-3">Environment changed</th>
                  <th className="py-2 pr-3">Decoy key reused</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((a) => (
                  <tr key={a.event_id} className="border-b border-slate-800/60" data-testid={a.endpoint === LIVE ? 'recorded-live-delivery' : undefined}>
                    <td className="py-2 pr-3 font-mono text-slate-300 whitespace-nowrap">{a.recorded_at.slice(0, 19)}</td>
                    <td className="py-2 pr-3 font-mono">
                      {a.session_id === 'unattributed' ? (
                        <span className="text-slate-400">unattributed</span>
                      ) : (
                        <Link href={`/sessions/${a.session_id}?from=%2Fadaptations`} className="text-cyan-300 hover:underline">{a.session_id}</Link>
                      )}
                    </td>
                    <td className="py-2 pr-3 text-slate-300">
                      {a.endpoint === LIVE ? `SSH honeypot (${a.action_parameters?.path || 'file read'})` : `engine ${a.endpoint}`}
                    </td>
                    <td className="py-2 pr-3 text-slate-300">{a.selected_capability || '—'}</td>
                    <td className="py-2 pr-3 text-slate-300">
                      {(a.application_status && OUTCOME_TEXT[a.application_status]) || a.application_status || '—'}
                    </td>
                    <td className={a.environment_changed ? 'py-2 pr-3 text-amber-300' : 'py-2 pr-3 text-slate-400'}>
                      {a.environment_changed ? 'Yes' : 'No'}
                    </td>
                    <td className="py-2 pr-3 text-slate-300">{reuseText(a)}</td>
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
