'use client';

/**
 * Most recent sessions from one source IP, with the exact total from the session explorer and
 * a link to the full list in the source profile. Used by the case page and the /attackers panel.
 * A failed lookup is shown as a failure, never as "no sessions".
 */

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { api } from '@/lib/api';
import { formatTimestamp } from '@/lib/utils';
import type { ExplorerResponse } from '@/lib/types';

export function SourceSessionsPreview({
  ip,
  excludeSessionId,
  limit = 6,
  fromHref,
}: {
  ip: string;
  excludeSessionId?: string;
  limit?: number;
  /** Where case links should return to (defaults to the source profile). */
  fromHref?: string;
}) {
  const [data, setData] = useState<ExplorerResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    setData(null);
    setError(null);
    api.explorerSessions(
      {
        attacker_ip: ip, source: 'all', sort: 'start_time', order: 'desc',
        limit: String(limit + (excludeSessionId ? 1 : 0)), offset: '0',
      },
      ctrl.signal,
    )
      .then(setData)
      .catch((e) => { if (e?.name !== 'AbortError') setError(e?.message || 'request failed'); });
    return () => ctrl.abort();
  }, [ip, limit, excludeSessionId]);

  const profileHref = `/attackers/${encodeURIComponent(ip)}`;
  const back = fromHref || profileHref;

  if (error) return <p className="text-xs text-rose-300">Sessions could not be loaded ({error}).</p>;
  if (!data) return <p className="text-xs text-slate-500">Loading…</p>;

  // The current session is from this IP, so it is part of the total even when not in this page.
  const total = Math.max(data.total - (excludeSessionId ? 1 : 0), 0);
  const rows = data.items.filter((s) => s.session_id !== excludeSessionId).slice(0, limit);

  if (rows.length === 0) {
    return <p className="text-xs text-slate-400">No {excludeSessionId ? 'other ' : ''}session is recorded from {ip}.</p>;
  }

  return (
    <div className="space-y-1.5">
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
            {rows.map((s) => (
              <tr key={s.session_id} className="border-t border-cyan-500/10">
                <td className="py-1.5 pr-3 font-mono whitespace-nowrap">{formatTimestamp(s.start_time)}</td>
                <td className="py-1.5 pr-3 font-mono">
                  <Link
                    href={`/sessions/${encodeURIComponent(s.session_id)}?from=${encodeURIComponent(back)}`}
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
      </div>
      <p className="text-[10px] text-slate-500">
        Showing the {rows.length} most recent of {total.toLocaleString()} {excludeSessionId ? 'other ' : ''}session{total === 1 ? '' : 's'}.{' '}
        {total > rows.length && (
          <Link href={profileHref} className="text-cyan-400 hover:underline">
            View all {total.toLocaleString()} in the source profile →
          </Link>
        )}
      </p>
    </div>
  );
}
