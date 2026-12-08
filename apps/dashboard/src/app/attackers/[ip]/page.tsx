'use client';

/**
 * Attacker (source IP) profile: exact per-source metrics from GET /attackers/{ip}
 * plus every session from that source via the server-paged explorer.
 * Attacker -> sessions -> case file, with filters kept in the URL for back-navigation.
 */
import { Suspense, useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { AlertCircle, AlertTriangle, ChevronRight, Globe, KeyRound, Terminal, Activity, Copy, Check } from 'lucide-react';
import { api } from '@/lib/api';
import { formatTimestamp } from '@/lib/utils';
import { getCountryName } from '@/lib/countries';
import { normalizeIntent } from '@/lib/intents';
import { safeCopyToClipboard } from '@/lib/clipboard';
import type { AttackerDetail } from '@/lib/types';
import SessionExplorer from '@/components/SessionExplorer';

function Metric({ label, value, note, warn }: { label: string; value: string; note?: string; warn?: boolean }) {
  return (
    <div className="p-3 rounded-xl bg-[#070e22] border border-cyan-500/20">
      <div className="text-[10px] text-slate-400 uppercase tracking-wider">{label}</div>
      <div className={warn ? 'text-sm font-bold text-amber-300 mt-1' : 'text-lg font-bold text-white mt-1'}>{value}</div>
      {note && <div className="text-[10px] text-slate-500 mt-0.5">{note}</div>}
    </div>
  );
}

export default function AttackerProfilePage() {
  const params = useParams();
  const ip = decodeURIComponent(String(params.ip || ''));
  const [detail, setDetail] = useState<AttackerDetail | null>(null);
  const [error, setError] = useState<{ status: number | null; message: string } | null>(null);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    setDetail(null);
    api.getAttackerDetail(ip)
      .then((d) => { if (!cancelled) setDetail(d); })
      .catch((err: any) => {
        if (cancelled) return;
        const msg = String(err?.message || 'Request failed');
        const status = Number(/API Error: (\d{3})/.exec(msg)?.[1]) || null;
        setError({ status, message: msg });
      })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [ip]);

  const failed = new Set(detail?.metric_errors || []);
  const num = (v: number | undefined, key: string) => (failed.has(key) ? 'unavailable' : (v ?? 0).toLocaleString());

  return (
    <div className="space-y-4 font-mono pb-12">
      {/* Breadcrumb */}
      <nav className="flex items-center gap-1.5 text-[11px] text-slate-400" aria-label="Breadcrumb">
        <Link href="/attackers" className="hover:text-cyan-300">Attackers</Link>
        <ChevronRight className="w-3 h-3" />
        <span className="text-slate-200">{ip}</span>
      </nav>

      <div className="flex flex-wrap items-center gap-3 pb-3 border-b border-cyan-500/15">
        <Globe className="w-5 h-5 text-cyan-400" />
        <h1 className="text-xl sm:text-2xl font-bold tracking-wider text-white">{ip}</h1>
        <button
          onClick={async () => { if (await safeCopyToClipboard(ip)) { setCopied(true); setTimeout(() => setCopied(false), 1500); } }}
          className="p-1 rounded text-slate-400 hover:text-cyan-300" aria-label="Copy IP">
          {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
        </button>
        {detail && (
          <>
            <span className="px-2 py-0.5 rounded text-[10px] font-bold border border-cyan-500/30 text-cyan-300 uppercase">{detail.source_category || 'external'}</span>
            <span className="text-xs text-slate-400" title="GeoIP attribution, not proof of location">
              {detail.country ? `${detail.country} · ${getCountryName(detail.country)}` : 'country unknown'}
            </span>
          </>
        )}
      </div>

      {loading && <div className="p-8 text-center text-xs text-slate-400">Loading source profile…</div>}

      {error && (
        <div className="p-4 rounded-xl border border-rose-500/40 bg-rose-950/30 text-xs text-rose-200 flex items-start gap-2">
          <AlertCircle className="w-4 h-4 mt-0.5" />
          <div>
            {error.status === 404 ? `No sessions are recorded from ${ip}.`
              : error.status === 400 ? `"${ip}" is not a valid IP address.`
              : `The source profile could not be loaded: ${error.message}`}
          </div>
        </div>
      )}

      {detail && (detail.source_category === 'synthetic' || detail.source_category === 'internal') && (
        <div className="p-3 rounded-xl border border-amber-500/40 bg-amber-950/30 text-xs text-amber-200">
          This is a {detail.source_category} source (test or infrastructure traffic). It is excluded from external threat metrics and is not attacker evidence.
        </div>
      )}

      {detail && failed.size > 0 && (
        <div className="p-3 rounded-xl border border-amber-500/40 bg-amber-950/30 text-xs text-amber-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" /> Some metrics could not be computed ({Array.from(failed).join(', ')}); they are shown as unavailable.
        </div>
      )}

      {detail && (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <Metric label="Sessions" value={detail.unique_sessions.toLocaleString()} note="distinct session IDs" />
            <Metric label="Sessions with commands" value={num(detail.sessions_with_commands, 'commands')} note="≥1 recorded command event" />
            <Metric label="Command events" value={num(detail.total_commands, 'commands')} note="distinct event IDs" />
            <Metric label="Auth attempts" value={num(detail.total_auth_attempts, 'auth')} note="distinct auth events" />
            <Metric label="Accepted auth events" value={num(detail.successful_auth_attempts, 'auth')}
              note={failed.has('auth') ? undefined : `in ${detail.sessions_with_successful_auth.toLocaleString()} sessions`} />
            <Metric label="Max skill level" value={detail.max_skill_level ? `${detail.max_skill_level}/10` : 'not scored'} warn={!detail.max_skill_level} />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
            <div className="p-4 rounded-xl bg-[#070e22] border border-cyan-500/20 space-y-2 text-xs">
              <div className="text-[10px] font-bold text-white uppercase tracking-wider flex items-center gap-2"><Activity className="w-3.5 h-3.5 text-cyan-400" /> Activity window</div>
              <div className="text-slate-300">First session: {detail.first_seen ? formatTimestamp(detail.first_seen) : 'unknown'}</div>
              <div className="text-slate-300">Last session: {detail.last_seen ? formatTimestamp(detail.last_seen) : 'unknown'}</div>
            </div>

            <div className="p-4 rounded-xl bg-[#070e22] border border-cyan-500/20 space-y-2 text-xs">
              <div className="text-[10px] font-bold text-white uppercase tracking-wider flex items-center gap-2"><KeyRound className="w-3.5 h-3.5 text-cyan-400" /> Intent classification</div>
              <div className="grid grid-cols-3 gap-2 text-center">
                <div><div className="text-white font-bold">{detail.classified_sessions.toLocaleString()}</div><div className="text-[10px] text-slate-500">classified</div></div>
                <div><div className="text-white font-bold">{detail.unknown_sessions.toLocaleString()}</div><div className="text-[10px] text-slate-500">unknown</div></div>
                <div><div className="text-white font-bold">{detail.unclassified_sessions.toLocaleString()}</div><div className="text-[10px] text-slate-500">no intent</div></div>
              </div>
              {(detail.intent_breakdown || []).length > 0 ? (
                <ul className="space-y-0.5 pt-1 border-t border-cyan-500/10">
                  {detail.intent_breakdown!.map((b) => (
                    <li key={b.intent} className="flex justify-between text-slate-300">
                      <span>{normalizeIntent(b.intent).label}</span><span>{b.sessions.toLocaleString()}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="text-slate-500 pt-1 border-t border-cyan-500/10">
                  {failed.has('intent_breakdown') ? 'Intent breakdown unavailable.' : 'No session from this source has a recorded intent.'}
                </div>
              )}
              {detail.classification_note && <p className="text-[10px] text-slate-500 leading-snug">{detail.classification_note}</p>}
            </div>

            <div className="p-4 rounded-xl bg-[#070e22] border border-cyan-500/20 space-y-2 text-xs">
              <div className="text-[10px] font-bold text-white uppercase tracking-wider flex items-center gap-2"><Terminal className="w-3.5 h-3.5 text-cyan-400" /> Most frequent commands</div>
              {failed.has('top_commands') ? (
                <div className="text-amber-300">Unavailable.</div>
              ) : (detail.top_commands || []).length === 0 ? (
                <div className="text-slate-500">No command events recorded from this source.</div>
              ) : (
                <ul className="space-y-1">
                  {detail.top_commands!.map((c) => (
                    <li key={c.command} className="flex justify-between gap-2">
                      <code className="text-cyan-300 truncate" title={c.command}>{c.command}</code>
                      <span className="text-slate-400 whitespace-nowrap">{c.executions.toLocaleString()} in {c.sessions.toLocaleString()} sess.</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      )}

      {!error && (
        <div className="space-y-2">
          <h2 className="text-xs font-bold text-white uppercase tracking-wider">All sessions from {ip}</h2>
          <Suspense fallback={<div className="p-8 text-center text-xs text-slate-400">Loading sessions…</div>}>
            <SessionExplorer fixed={{ attacker_ip: ip, source: 'all' }} hideIpColumn />
          </Suspense>
        </div>
      )}
    </div>
  );
}
