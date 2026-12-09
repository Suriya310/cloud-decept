'use client';

/**
 * Server-paged session explorer (dashboard overhaul G4).
 *
 * - Every filter, sort and page is evaluated by GET /explorer/sessions over DISTINCT sessions,
 *   and "total" is the exact number of matching sessions: nothing is silently capped.
 * - Filters live in the URL, so back-navigation from a case file restores the view.
 * - Text inputs are debounced and every request cancels the previous one (AbortController),
 *   so a slow earlier response can never overwrite a newer one.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import {
  AlertTriangle, ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Download, RefreshCw, RotateCcw, Search, X,
} from 'lucide-react';
import { api } from '@/lib/api';
import { cn, formatDuration, formatTimestamp } from '@/lib/utils';
import { getCountryName } from '@/lib/countries';
import { normalizeIntent } from '@/lib/intents';
import type { ExplorerItem, ExplorerResponse } from '@/lib/types';

// Filter keys accepted by the backend (anything else in the URL is ignored)
const FILTER_KEYS = [
  'session_id', 'attacker_ip', 'country', 'start_from', 'start_to', 'min_duration', 'max_duration',
  'min_commands', 'max_commands', 'has_commands', 'min_skill', 'auth', 'command', 'source', 'severity', 'tier', 'ai_status',
] as const;
const VIEW_KEYS = ['sort', 'order', 'limit', 'offset'] as const;
type Params = Record<string, string>;

const DEFAULTS: Params = { source: 'external', sort: 'start_time', order: 'desc', limit: '50', offset: '0' };
const DEBOUNCED = new Set(['session_id', 'attacker_ip', 'command', 'country', 'min_duration', 'min_commands']);
const PAGE_SIZES = ['25', '50', '100', '200'];

const LABELS: Record<string, string> = {
  session_id: 'Session ID starts with', attacker_ip: 'Source IP', country: 'Country', start_from: 'From (UTC)',
  start_to: 'To (UTC)', min_duration: 'Min duration (s)', max_duration: 'Max duration (s)',
  min_commands: 'Min commands', max_commands: 'Max commands', has_commands: 'Command events',
  auth: 'Auth outcome', command: 'Command contains', source: 'Source', severity: 'Severity', tier: 'Analysis tier',
  ai_status: 'AI analysis', min_skill: 'Stored skill ≥',
};
const VALUE_LABELS: Record<string, Record<string, string>> = {
  has_commands: { true: 'recorded', false: 'none recorded' },
  auth: { accepted: 'accepted', rejected: 'rejected', no_auth_events: 'no auth events' },
  source: { all: 'all sources', external: 'external', internal: 'internal', synthetic: 'synthetic / test', orphan: 'orphan' },
  ai_status: { recorded_run: 'recorded run', summary_only: 'summary only', not_analyzed: 'not analysed' },
};

/** Map links that predate the explorer (?filter=commands, ?ip=, ?search=) onto explorer filters. */
function fromLegacy(sp: URLSearchParams): Params {
  const out: Params = {};
  const filter = sp.get('filter');
  if (filter === 'commands' || sp.get('has_commands') === 'true') out.has_commands = 'true';
  if (filter === 'auth_success') out.auth = 'accepted';
  const ip = sp.get('ip');
  if (ip) out.attacker_ip = ip;
  const search = (sp.get('search') || '').trim();
  if (search) {
    if (/^[0-9.:a-fA-F]+$/.test(search) && (search.includes('.') || search.includes(':'))) out.attacker_ip = search;
    else out.session_id = search;
  }
  return out;
}

function readParams(sp: URLSearchParams, fixed: Params): Params {
  const p: Params = { ...DEFAULTS, ...fromLegacy(sp) };
  for (const k of [...FILTER_KEYS, ...VIEW_KEYS]) {
    const v = sp.get(k);
    if (v !== null && v !== '') p[k] = v;
  }
  return { ...p, ...fixed };
}

function authBadge(it: ExplorerItem) {
  if (it.auth_outcome === 'accepted')
    return <span className="text-amber-300">accepted ({it.auth_success_events}/{it.auth_attempts})</span>;
  if (it.auth_outcome === 'rejected') return <span className="text-rose-300">rejected ({it.auth_attempts})</span>;
  return <span className="text-slate-500">none recorded</span>;
}

const SEVERITY_CLASS: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
};

export interface SessionExplorerProps {
  /** Filters pinned by the page (e.g. attacker_ip on an attacker profile); not editable or removable. */
  fixed?: Params;
  /** Hide the source IP column (redundant when attacker_ip is fixed). */
  hideIpColumn?: boolean;
}

export default function SessionExplorer({ fixed = {}, hideIpColumn = false }: SessionExplorerProps) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const fixedKey = JSON.stringify(fixed);

  const params = useMemo(
    () => readParams(new URLSearchParams(searchParams.toString()), JSON.parse(fixedKey)),
    [searchParams, fixedKey],
  );

  // Drafts for debounced text inputs
  const [drafts, setDrafts] = useState<Params>(params);
  useEffect(() => { setDrafts(params); }, [params]);

  const [data, setData] = useState<ExplorerResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  // Write the canonical parameter set into the URL (drops defaults and pinned filters)
  const commit = useCallback((next: Params) => {
    const q = new URLSearchParams();
    for (const k of [...FILTER_KEYS, ...VIEW_KEYS]) {
      const v = next[k];
      if (v === undefined || v === '' || k in JSON.parse(fixedKey)) continue;
      if (DEFAULTS[k] === v && k !== 'source') continue;
      q.set(k, v);
    }
    // keep 'source' explicit only when it differs from the default
    if (next.source === DEFAULTS.source) q.delete('source');
    const qs = q.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  }, [router, pathname, fixedKey]);

  const setFilter = useCallback((key: string, value: string) => {
    const next = { ...params, [key]: value, offset: '0' };
    if (value === '') delete next[key];
    commit(next);
  }, [params, commit]);

  // Debounce text drafts into the URL
  useEffect(() => {
    const changed = Array.from(DEBOUNCED).filter((k) => (drafts[k] || '') !== (params[k] || ''));
    if (changed.length === 0) return;
    const t = setTimeout(() => {
      const next: Params = { ...params, offset: '0' };
      for (const k of changed) {
        const v = (drafts[k] || '').trim();
        if (k === 'country' && v.length === 1) continue; // wait for a full ISO code
        if (v) next[k] = k === 'country' ? v.toUpperCase() : v;
        else delete next[k];
      }
      commit(next);
    }, 450);
    return () => clearTimeout(t);
  }, [drafts, params, commit]);

  // Fetch: one in-flight request at a time; newer requests abort older ones
  const apiParams = useMemo(() => {
    const out: Params = {};
    for (const k of [...FILTER_KEYS, ...VIEW_KEYS]) if (params[k] !== undefined && params[k] !== '') out[k] = params[k];
    return out;
  }, [params]);
  const apiKey = JSON.stringify(apiParams);

  useEffect(() => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true);
    setError(null);
    api.explorerSessions(JSON.parse(apiKey), ctrl.signal)
      .then((res) => { if (!ctrl.signal.aborted) setData(res); })
      .catch((err: any) => {
        if (ctrl.signal.aborted || err?.name === 'AbortError') return;
        const msg = String(err?.message || 'Request failed');
        const detail = /"detail":"([^"]+)"/.exec(msg)?.[1];
        setError(detail ? `Invalid filter: ${detail}` : msg);
        setData(null);
      })
      .finally(() => { if (!ctrl.signal.aborted) setLoading(false); });
    return () => ctrl.abort();
  }, [apiKey, reloadTick]);

  const limit = Number(params.limit) || 50;
  const offset = Number(params.offset) || 0;
  const total = data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / limit));
  const page = Math.floor(offset / limit) + 1;
  const goTo = (p: number) => commit({ ...params, offset: String(Math.max(0, (p - 1) * limit)) });

  const toggleSort = (key: string) => {
    const order = params.sort === key && params.order === 'desc' ? 'asc' : 'desc';
    commit({ ...params, sort: key, order, offset: '0' });
  };

  const fixedObj: Params = JSON.parse(fixedKey);
  const chips = FILTER_KEYS.filter((k) => params[k] !== undefined && params[k] !== '' && !(k in fixedObj));
  const currentUrl = `${pathname}${searchParams.toString() ? `?${searchParams.toString()}` : ''}`;
  const resetAll = () => commit({ ...DEFAULTS });

  const sortHeader = (key: string, label: string, className = '') => (
    <th className={cn('py-2.5 px-3 text-left font-semibold cursor-pointer select-none hover:text-cyan-300', className)}
        onClick={() => toggleSort(key)} aria-sort={params.sort === key ? (params.order === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <span className="inline-flex items-center gap-1">
        {label}
        {params.sort === key && (params.order === 'asc' ? <ArrowUp className="w-3 h-3" /> : <ArrowDown className="w-3 h-3" />)}
      </span>
    </th>
  );

  const input = (key: string, placeholder: string, className = 'w-44') => (
    <input
      value={drafts[key] || ''}
      onChange={(e) => setDrafts((d) => ({ ...d, [key]: e.target.value }))}
      placeholder={placeholder}
      aria-label={LABELS[key]}
      className={cn('px-2.5 py-1.5 rounded-lg bg-[#0b1019] border border-cyan-500/25 text-xs text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-400', className)}
    />
  );

  const select = (key: string, options: [string, string][]) => (key in JSON.parse(fixedKey) ? null :
    <select
      value={params[key] || ''}
      onChange={(e) => setFilter(key, e.target.value)}
      aria-label={LABELS[key]}
      className="px-2.5 py-1.5 rounded-lg bg-[#0b1019] border border-cyan-500/25 text-xs text-cyan-300 focus:outline-none focus:border-cyan-400"
    >
      {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  );

  return (
    <div className="space-y-3 font-mono">
      {/* Filters */}
      <div className="p-3 rounded-xl bg-[#0e1422] border border-cyan-500/20 space-y-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={drafts.session_id || ''}
              onChange={(e) => setDrafts((d) => ({ ...d, session_id: e.target.value }))}
              placeholder="Session ID prefix"
              aria-label={LABELS.session_id}
              className="pl-8 pr-2.5 py-1.5 w-48 rounded-lg bg-[#0b1019] border border-cyan-500/25 text-xs text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-400"
            />
          </div>
          {!('attacker_ip' in fixedObj) && input('attacker_ip', 'Source IP (exact)', 'w-40')}
          {input('command', 'Command contains…', 'w-44')}
          {input('country', 'Country (ISO, e.g. CN)', 'w-36')}
          {select('source', [['external', 'External sources'], ['all', 'All sources'], ['internal', 'Internal'], ['synthetic', 'Synthetic / test'], ['orphan', 'Orphan (no IP)']])}
          {select('auth', [['', 'Any auth outcome'], ['accepted', 'Auth accepted'], ['rejected', 'Auth rejected'], ['no_auth_events', 'No auth events']])}
          {select('has_commands', [['', 'Any command evidence'], ['true', 'Command events recorded'], ['false', 'No command events']])}
          {select('severity', [['', 'Any severity'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['unassessed', 'Not assessed']])}
          {select('ai_status', [['', 'Any AI status'], ['recorded_run', 'Recorded analysis run'], ['summary_only', 'Summary only'], ['not_analyzed', 'Not analysed']])}
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
          <label className="flex items-center gap-1.5">From
            <input type="date" value={(params.start_from || '').slice(0, 10)} onChange={(e) => setFilter('start_from', e.target.value)}
              className="px-2 py-1 rounded bg-[#0b1019] border border-cyan-500/25 text-slate-200" />
          </label>
          <label className="flex items-center gap-1.5">To
            <input type="date" value={(params.start_to || '').slice(0, 10)} onChange={(e) => setFilter('start_to', e.target.value ? `${e.target.value}T23:59:59` : '')}
              className="px-2 py-1 rounded bg-[#0b1019] border border-cyan-500/25 text-slate-200" />
          </label>
          {input('min_duration', 'Min duration (s)', 'w-32')}
          {input('min_commands', 'Min commands', 'w-28')}
          <span className="text-slate-600">Dates are UTC session start times. The header time window does not apply here.</span>
        </div>

        {/* Active filter chips */}
        <div className="flex flex-wrap items-center gap-1.5 pt-1 border-t border-cyan-500/10">
          {Object.entries(fixedObj).map(([k, v]) => (
            <span key={k} className="px-2 py-0.5 rounded-full text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
              {LABELS[k] || k}: <strong>{v}</strong> (pinned)
            </span>
          ))}
          {chips.length === 0 && Object.keys(fixedObj).length === 0 && (
            <span className="text-[10px] text-slate-500">No filters</span>
          )}
          {chips.map((k) => (
            <button key={k} onClick={() => setFilter(k, k === 'source' ? 'all' : '')}
              className={cn('px-2 py-0.5 rounded-full text-[10px] border flex items-center gap-1 hover:border-rose-400',
                k === 'source' && params.source === 'external' ? 'bg-cyan-950/60 text-cyan-300 border-cyan-500/30' : 'bg-cyan-950 text-cyan-200 border-cyan-500/40')}
              title={k === 'source' ? 'Show all sources' : 'Remove filter'}>
              {LABELS[k] || k}: <strong>{VALUE_LABELS[k]?.[params[k]] ?? params[k]}</strong>
              {!(k === 'source' && params.source === 'all') && <X className="w-3 h-3" />}
            </button>
          ))}
          <button onClick={resetAll} className="ml-auto flex items-center gap-1 px-2 py-0.5 rounded text-[10px] text-slate-400 hover:text-white">
            <RotateCcw className="w-3 h-3" /> Reset
          </button>
        </div>
      </div>

      {params.sort === 'triage' && (
        <div className="text-[10px] text-slate-500">
          Sorted by triage order: recorded command events, then stored skill level, then most recent. Click a column to re-sort.
        </div>
      )}

      {/* Result summary */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
        <div aria-live="polite">
          {error ? (
            <span className="text-rose-300">Could not load sessions.</span>
          ) : data ? (
            total === 0 ? 'No sessions match these filters.' :
            <>Showing <strong className="text-white">{(offset + 1).toLocaleString()}–{Math.min(offset + data.returned, total).toLocaleString()}</strong> of{' '}
              <strong className="text-white">{total.toLocaleString()}</strong> matching sessions (exact count)</>
          ) : 'Loading…'}
          {loading && data && <span className="ml-2 text-cyan-400">updating…</span>}
        </div>
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1">Rows
            {select('limit', PAGE_SIZES.map((s) => [s, s]))}
          </label>
          <button onClick={() => setReloadTick((t) => t + 1)} className="p-1.5 rounded border border-cyan-500/25 text-cyan-300 hover:border-cyan-400" title="Reload">
            <RefreshCw className={cn('w-3.5 h-3.5', loading && 'animate-spin')} />
          </button>
          <a href={api.explorerExportUrl(apiParams)}
             data-testid="explorer-export"
             onClick={async (e) => {
               // G9a: download through fetch so a failed export is reported here instead of replacing the page.
               e.preventDefault();
               if (exporting || total <= 0) return;
               setExporting(true);
               setExportError(null);
               try {
                 const res = await fetch(api.explorerExportUrl(apiParams), { cache: 'no-store' });
                 if (res.status === 401) { window.location.assign('/login?reason=expired'); return; }
                 if (!res.ok) {
                   let detail = '';
                   try { const j = await res.json(); detail = typeof j?.detail === 'string' ? j.detail : ''; } catch { /* not JSON */ }
                   throw new Error(`HTTP ${res.status}${detail ? ` - ${detail}` : ''}`);
                 }
                 const blob = await res.blob();
                 const cd = res.headers.get('content-disposition') || '';
                 const name = /filename="?([^";]+)"?/.exec(cd)?.[1] || 'sessions.csv';
                 const url = URL.createObjectURL(blob);
                 const link = document.createElement('a');
                 link.href = url;
                 link.download = name;
                 document.body.appendChild(link);
                 link.click();
                 link.remove();
                 setTimeout(() => URL.revokeObjectURL(url), 10000);
               } catch (err) {
                 setExportError(`Export failed: ${err instanceof Error ? err.message : String(err)}. Nothing was downloaded.`);
               } finally {
                 setExporting(false);
               }
             }}
             aria-busy={exporting}
             className={cn('flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs',
               total > 0 && !exporting ? 'border-cyan-500/30 text-cyan-300 hover:border-cyan-400' : 'pointer-events-none border-slate-700 text-slate-600')}
             title="Exports every matching session (refused, not truncated, above 250,000 rows)">
            <Download className="w-3.5 h-3.5" /> {exporting ? 'Exporting…' : `Export CSV (${total.toLocaleString()})`}
          </a>
        </div>
      </div>
      {exportError && (
        <p className="text-xs text-rose-300" role="alert" data-testid="export-error">{exportError}</p>
      )}

      {error && (
        <div className="p-3 rounded-xl border border-rose-500/40 bg-rose-950/30 text-xs text-rose-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" /> {error}
          <button onClick={() => setReloadTick((t) => t + 1)} className="ml-auto underline">Retry</button>
        </div>
      )}
      {data && data.degraded.length > 0 && (
        <div className="p-2.5 rounded-lg border border-amber-500/40 bg-amber-950/30 text-[11px] text-amber-200">
          Partial data: {data.degraded.join(', ')} unavailable. Severity and AI-status columns may be blank for that reason, not because nothing was recorded.
        </div>
      )}

      {/* Small screens: one card per session (same rows, same order, same links as the table) */}
      <ul className={cn('md:hidden space-y-2', loading && 'opacity-60')} aria-label="Sessions">
        {(data?.items || []).map((it) => {
          const caseHref = `/sessions/${encodeURIComponent(it.session_id)}?from=${encodeURIComponent(currentUrl)}`;
          const intent = it.intent ? normalizeIntent(it.intent).label : '';
          return (
            <li key={it.session_id} className="rounded-lg border border-slate-800 bg-[#0e1422] p-3 text-xs space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <Link href={caseHref} className="font-mono text-cyan-300 hover:underline truncate">{it.session_id}</Link>
                <span className={cn('shrink-0 tabular-nums', it.command_count > 0 ? 'text-amber-300 font-semibold' : 'text-slate-500')}>
                  {it.command_count} cmd{it.command_count === 1 ? '' : 's'}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-400">
                <span className="tabular-nums">{formatTimestamp(it.start_time)} UTC</span>
                {!hideIpColumn && (it.attacker_ip ? (
                  <Link href={`/attackers/${encodeURIComponent(it.attacker_ip)}`} className="font-mono text-slate-200 hover:underline">{it.attacker_ip}</Link>
                ) : <span className="text-slate-500">no IP</span>)}
                <span title="GeoIP attribution, not proof of location">{it.country || 'unknown'}</span>
                <span>{it.source_category}</span>
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                {authBadge(it)}
                <span className="text-slate-300">{formatDuration(it.duration_seconds)}</span>
                {it.lifecycle_status === 'closed' ? <span className="text-slate-400">close recorded</span>
                  : <span className="text-amber-300">close not recorded</span>}
                {intent && <span className="text-slate-300">{intent}</span>}
                {it.severity ? (
                  <span className={cn('px-1.5 py-0.5 rounded text-[10px] font-bold border uppercase', SEVERITY_CLASS[it.severity])}>{it.severity}</span>
                ) : <span className="text-slate-500">not assessed</span>}
              </div>
            </li>
          );
        })}
        {data && data.items.length === 0 && !loading && (
          <li className="py-8 text-center text-slate-500 text-xs">No sessions match these filters.</li>
        )}
        {!data && loading && <li className="py-8 text-center text-slate-500 text-xs">Loading sessions…</li>}
      </ul>

      {/* Table (md and up) */}
      <div className="hidden md:block rounded-xl border border-cyan-500/20 bg-[#0e1422] overflow-x-auto">
        <table className="w-full text-xs min-w-[960px]">
          <thead className="bg-[#0b1019] text-[10px] uppercase tracking-wider text-slate-400 border-b border-cyan-500/15">
            <tr>
              {sortHeader('start_time', 'Start (UTC)')}
              {sortHeader('session_id', 'Session')}
              {!hideIpColumn && sortHeader('attacker_ip', 'Source IP')}
              {sortHeader('country', 'Country')}
              <th className="py-2.5 px-3 text-left font-semibold">Source</th>
              {sortHeader('auth_attempts', 'Auth')}
              {sortHeader('commands', 'Cmds', 'text-right')}
              {sortHeader('duration', 'Duration', 'text-right')}
              <th className="py-2.5 px-3 text-left font-semibold">Close</th>
              <th className="py-2.5 px-3 text-left font-semibold">Intent</th>
              <th className="py-2.5 px-3 text-left font-semibold">Severity</th>
              <th className="py-2.5 px-3 text-left font-semibold">AI</th>
            </tr>
          </thead>
          <tbody className={cn('divide-y divide-cyan-500/10', loading && 'opacity-60')}>
            {(data?.items || []).map((it) => {
              const caseHref = `/sessions/${encodeURIComponent(it.session_id)}?from=${encodeURIComponent(currentUrl)}`;
              const intent = it.intent ? normalizeIntent(it.intent).label : '';
              return (
                <tr key={it.session_id} className="hover:bg-cyan-950/20">
                  <td className="py-2 px-3 text-slate-300 whitespace-nowrap">{formatTimestamp(it.start_time)}</td>
                  <td className="py-2 px-3">
                    <Link href={caseHref} className="font-mono text-cyan-300 hover:underline">{it.session_id}</Link>
                  </td>
                  {!hideIpColumn && (
                    <td className="py-2 px-3 whitespace-nowrap">
                      {it.attacker_ip ? (
                        <Link href={`/attackers/${encodeURIComponent(it.attacker_ip)}`} className="font-mono text-slate-200 hover:text-cyan-300 hover:underline">{it.attacker_ip}</Link>
                      ) : <span className="text-slate-500">none</span>}
                    </td>
                  )}
                  <td className="py-2 px-3 text-slate-300 whitespace-nowrap" title="GeoIP attribution, not proof of location">
                    {it.country ? `${it.country} · ${getCountryName(it.country)}` : <span className="text-slate-500">unknown</span>}
                  </td>
                  <td className="py-2 px-3 text-slate-400">{it.source_category}</td>
                  <td className="py-2 px-3 whitespace-nowrap">{authBadge(it)}</td>
                  <td className={cn('py-2 px-3 text-right', it.command_count > 0 ? 'text-amber-300 font-bold' : 'text-slate-500')}>{it.command_count}</td>
                  <td className="py-2 px-3 text-right text-slate-300 whitespace-nowrap">{formatDuration(it.duration_seconds)}</td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    {it.lifecycle_status === 'closed' ? <span className="text-slate-400">recorded</span>
                      : <span className="text-amber-300" title="Still open, or the close event is missing">not recorded</span>}
                  </td>
                  <td className="py-2 px-3 text-slate-300 max-w-[160px] truncate" title={it.intent || 'No intent recorded'}>
                    {intent || <span className="text-slate-500">none</span>}
                  </td>
                  <td className="py-2 px-3">
                    {it.severity ? (
                      <span className={cn('px-1.5 py-0.5 rounded text-[10px] font-bold border uppercase', SEVERITY_CLASS[it.severity])}>{it.severity}</span>
                    ) : <span className="text-slate-500">not assessed</span>}
                  </td>
                  <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                    {it.ai_status === 'recorded_run' ? `${it.latest_analysis_tier}` : it.ai_status === 'summary_only' ? 'summary' : '—'}
                  </td>
                </tr>
              );
            })}
            {data && data.items.length === 0 && !loading && (
              <tr><td colSpan={12} className="py-10 text-center text-slate-500">No sessions match these filters.</td></tr>
            )}
            {!data && loading && (
              <tr><td colSpan={12} className="py-10 text-center text-slate-500">Loading sessions…</td></tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {data && total > 0 && (
        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span>Page {page.toLocaleString()} of {pageCount.toLocaleString()}</span>
          <div className="flex items-center gap-1">
            <button disabled={page <= 1 || loading} onClick={() => goTo(1)} className="px-2 py-1 rounded border border-cyan-500/25 disabled:opacity-40">First</button>
            <button disabled={page <= 1 || loading} onClick={() => goTo(page - 1)} className="p-1 rounded border border-cyan-500/25 disabled:opacity-40" aria-label="Previous page"><ChevronLeft className="w-4 h-4" /></button>
            <button disabled={!data.has_more || loading} onClick={() => goTo(page + 1)} className="p-1 rounded border border-cyan-500/25 disabled:opacity-40" aria-label="Next page"><ChevronRight className="w-4 h-4" /></button>
            <button disabled={page >= pageCount || loading} onClick={() => goTo(pageCount)} className="px-2 py-1 rounded border border-cyan-500/25 disabled:opacity-40">Last</button>
          </div>
        </div>
      )}
    </div>
  );
}
