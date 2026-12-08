'use client';

import { Suspense } from 'react';
import { Activity } from 'lucide-react';
import SessionExplorer from '@/components/SessionExplorer';

export default function SessionsPage() {
  return (
    <div className="space-y-4 font-mono pb-12">
      <div className="pb-3 border-b border-cyan-500/15">
        <h1 className="text-xl sm:text-2xl font-bold tracking-wider text-white uppercase flex items-center gap-2.5">
          <Activity className="w-5 h-5 text-cyan-400" />
          <span>Session Explorer</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1 max-w-3xl">
          Every recorded session, filtered, sorted and paged on the server with an exact total. Command and
          authentication columns come from recorded command and auth events, not from session counters.
          Synthetic and internal test sessions are excluded unless you change the Source filter.
        </p>
      </div>
      <Suspense fallback={<div className="p-12 text-center text-xs text-slate-400">Loading session explorer…</div>}>
        <SessionExplorer />
      </Suspense>
    </div>
  );
}
