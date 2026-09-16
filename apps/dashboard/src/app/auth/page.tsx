'use client';

import { useEffect, useState, useMemo, useCallback } from 'react';
import Link from 'next/link';
import {
  KeyRound,
  Search,
  CheckCircle2,
  XCircle,
  ExternalLink,
  Download,
  RefreshCw,
  Copy,
  Check,
  Shield,
  Filter,
  Eye,
  EyeOff,
  Globe,
  UserCheck,
} from 'lucide-react';
import { cn, formatTimestamp } from '@/lib/utils';
import { useDashboardStore } from '@/lib/store';
import { safeCopyToClipboard } from '@/lib/clipboard';
import { getCountryName } from '@/lib/countries';

export default function AuthenticationForensicsPage() {
  const {
    globalAuth,
    globalAuthLoading,
    globalAuthError,
    fetchGlobalAuth,
    authStats,
    authStatsLoading,
    authStatsError,
    fetchAuthStats,
    timeWindowHours,
  } = useDashboardStore();
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'success' | 'failed'>('all');
  const [currentPage, setCurrentPage] = useState(1);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showRawPasswords, setShowRawPasswords] = useState(false);
  const itemsPerPage = 50;

  useEffect(() => {
    fetchGlobalAuth({ hours: timeWindowHours, limit: 300 });
    fetchAuthStats(timeWindowHours);
  }, [fetchGlobalAuth, fetchAuthStats, timeWindowHours]);

  const copyToClipboard = useCallback(async (text: string, key: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    const ok = await safeCopyToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    }
  }, []);

  const filteredAuth = useMemo(() => {
    const list = globalAuth || [];
    return list.filter((a) => {
      const q = searchQuery.toLowerCase();
      const ip = a.attacker_ip || a.src_ip || '';
      const matchesSearch =
        !q ||
        a.username.toLowerCase().includes(q) ||
        (a.password?.toLowerCase() ?? '').includes(q) ||
        a.session_id.toLowerCase().includes(q) ||
        ip.toLowerCase().includes(q) ||
        (a.country && a.country.toLowerCase().includes(q));

      const isSuccess = Boolean(a.success);
      const matchesStatus =
        statusFilter === 'all' ||
        (statusFilter === 'success' && isSuccess) ||
        (statusFilter === 'failed' && !isSuccess);

      return matchesSearch && matchesStatus;
    });
  }, [globalAuth, searchQuery, statusFilter]);

  // Determine explicit telemetry states
  const isFiltered = Boolean(searchQuery || statusFilter !== 'all');
  const isApiError = Boolean((authStatsError || globalAuthError) && !authStats && (!globalAuth || globalAuth.length === 0));
  const isLoading = (authStatsLoading || globalAuthLoading) && !authStats && (!globalAuth || globalAuth.length === 0);

  // Authoritative metrics vs filtered subsets
  const totalEventsVal: number | null = isFiltered
    ? filteredAuth.length
    : authStats
    ? authStats.total_probes
    : globalAuth && globalAuth.length > 0
    ? globalAuth.length
    : isApiError
    ? null
    : 0;

  const authSessionsVal: number | null = isFiltered
    ? filteredAuth.filter((a) => a.success).length
    : authStats
    ? authStats.authenticated_sessions
    : globalAuth && globalAuth.length > 0
    ? filteredAuth.filter((a) => a.success).length
    : isApiError
    ? null
    : 0;

  const uniqueSourcesVal: number | null = isFiltered
    ? new Set(filteredAuth.map((a) => a.attacker_ip || a.src_ip || 'unknown')).size
    : authStats
    ? authStats.unique_sources
    : globalAuth && globalAuth.length > 0
    ? new Set(filteredAuth.map((a) => a.attacker_ip || a.src_ip || 'unknown')).size
    : isApiError
    ? null
    : 0;

  const uniqueUsernamesVal: number | null = isFiltered
    ? new Set(filteredAuth.map((a) => a.username?.trim()).filter(Boolean)).size
    : authStats
    ? authStats.unique_usernames
    : globalAuth && globalAuth.length > 0
    ? new Set(filteredAuth.map((a) => a.username?.trim()).filter(Boolean)).size
    : isApiError
    ? null
    : 0;

  const uniquePasswordsVal: number | null = isFiltered
    ? new Set(filteredAuth.map((a) => a.password?.trim()).filter(Boolean)).size
    : authStats
    ? authStats.unique_passwords
    : globalAuth && globalAuth.length > 0
    ? new Set(filteredAuth.map((a) => a.password?.trim()).filter(Boolean)).size
    : isApiError
    ? null
    : 0;

  // Top Targeted Usernames (filtered blanks/placeholders)
  const topUsernames = useMemo(() => {
    if (!isFiltered && authStats?.top_usernames && authStats.top_usernames.length > 0) {
      return authStats.top_usernames
        .filter((u) => u.username && u.username.trim() !== '')
        .map((u) => [u.username, u.count] as [string, number]);
    }
    const counts: Record<string, number> = {};
    filteredAuth.forEach((a) => {
      const u = (a.username || '').trim();
      if (u) {
        counts[u] = (counts[u] || 0) + 1;
      }
    });
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);
  }, [filteredAuth, isFiltered, authStats]);

  // Top Targeted Passwords (filtered blanks/placeholders)
  const topPasswords = useMemo(() => {
    if (!isFiltered && authStats?.top_passwords && authStats.top_passwords.length > 0) {
      return authStats.top_passwords
        .filter((p) => p.password && p.password.trim() !== '')
        .map((p) => [p.password, p.count] as [string, number]);
    }
    const counts: Record<string, number> = {};
    filteredAuth.forEach((a) => {
      const p = (a.password || '').trim();
      if (p) {
        counts[p] = (counts[p] || 0) + 1;
      }
    });
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);
  }, [filteredAuth, isFiltered, authStats]);

  const totalPages = Math.max(1, Math.ceil(filteredAuth.length / itemsPerPage));
  const paginatedAuth = useMemo(() => {
    return filteredAuth.slice((currentPage - 1) * itemsPerPage, currentPage * itemsPerPage);
  }, [filteredAuth, currentPage, itemsPerPage]);

  const exportToCSV = () => {
    if (filteredAuth.length === 0) return;
    const headers = ['Timestamp', 'Attacker IP', 'Country', 'Session ID', 'Username', 'Password', 'Result', 'Auth Method'];
    const rows = filteredAuth.map((a) => [
      a.timestamp ?? '',
      a.attacker_ip || a.src_ip || '',
      a.country || '',
      a.session_id ?? '',
      a.username ?? '',
      showRawPasswords ? (a.password ?? '').replace(/"/g, '""') : '••••••••',
      a.success ? 'SUCCESS' : 'FAILED',
      a.auth_method ?? 'password',
    ]);

    const csvContent = [
      headers.join(','),
      ...rows.map((r) => r.map((cell) => `"${cell}"`).join(',')),
    ].join('\n');

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `clouddecept-auth-forensics-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const formatKpi = (val: number | null) => {
    if (isLoading) return '...';
    if (val === null) return '—';
    return val.toLocaleString();
  };

  return (
    <div className="space-y-5 font-mono pb-12">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-3 border-b border-cyan-500/20">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold tracking-wider text-white uppercase flex items-center gap-2.5">
            <KeyRound className="w-5 h-5 text-cyan-400" />
            <span>AUTHENTICATION & CREDENTIAL FORENSICS</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Analyzing authentication activity, credential attempts, and session logins ({timeWindowHours >= 87600 ? 'All-Time' : `Last ${timeWindowHours}h`})
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => {
              fetchGlobalAuth({ hours: timeWindowHours, limit: 300 });
              fetchAuthStats(timeWindowHours);
            }}
            className="p-2 rounded-lg bg-[#070e22] border border-cyan-500/25 text-slate-300 hover:text-cyan-300 transition-all"
            title="Refresh authentication events"
          >
            <RefreshCw className={cn('w-4 h-4 text-cyan-400', (globalAuthLoading || authStatsLoading) && 'animate-spin')} />
          </button>
          <button
            onClick={exportToCSV}
            disabled={filteredAuth.length === 0}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#070e22] border border-cyan-500/25 text-xs text-cyan-300 hover:border-cyan-400 transition-all disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            <span>EXPORT CSV</span>
          </button>
        </div>
      </div>

      {/* Local API Error / Data Unavailable Notice */}
      {isApiError && (
        <div className="p-3.5 rounded-xl bg-amber-950/40 border border-amber-500/40 text-xs text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
            <span>
              <strong>AUTH DATA UNAVAILABLE:</strong> Authentication telemetry could not be loaded from ClickHouse. Displaying unavailable status.
            </span>
          </div>
          <button
            onClick={() => {
              fetchGlobalAuth({ hours: timeWindowHours, limit: 300 });
              fetchAuthStats(timeWindowHours);
            }}
            className="px-2.5 py-1 rounded bg-amber-900/60 border border-amber-500/50 text-[11px] font-bold text-amber-200 hover:bg-amber-800 transition-all w-fit"
          >
            Retry Telemetry Fetch
          </button>
        </div>
      )}

      {/* Policy Notice Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-xl bg-[#070e22] border border-cyan-500/20 text-xs">
        <span className="flex items-center gap-2 text-slate-300">
          <Shield className="w-4 h-4 text-cyan-400" />
          <span>Honeypot Policy: <strong className="text-cyan-300">Password-Only Authentication</strong> (SSH publickey disabled; userdb-restricted)</span>
        </span>
        <span className="text-[10px] text-slate-400">
          Telemetry Source: <strong className="text-cyan-300">ClickHouse auth_attempts</strong>
        </span>
      </div>

      {/* Metric Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5">
        <div className="p-3 rounded-xl bg-[#070e22] border border-cyan-500/20">
          <span className="text-[10px] text-slate-400 uppercase">AUTHENTICATION EVENTS</span>
          <div className="text-xl font-bold text-white mt-1">{formatKpi(totalEventsVal)}</div>
          <span className="text-[9px] text-slate-500">
            {isFiltered ? 'Matching Filter Query' : isApiError ? 'Telemetry Unavailable' : 'Total Ingested Events'}
          </span>
        </div>
        <div className="p-3 rounded-xl bg-[#070e22] border border-emerald-500/30">
          <span className="text-[10px] text-emerald-400 uppercase font-bold">AUTHENTICATED SESSIONS</span>
          <div className="text-xl font-bold text-emerald-400 mt-1">{formatKpi(authSessionsVal)}</div>
          <span className="text-[9px] text-emerald-500/80">
            {isApiError ? 'Telemetry Unavailable' : 'Session-Level Verified Access'}
          </span>
        </div>
        <div className="p-3 rounded-xl bg-[#070e22] border border-cyan-500/20">
          <span className="text-[10px] text-slate-400 uppercase">UNIQUE AUTH SOURCES</span>
          <div className="text-xl font-bold text-cyan-300 mt-1">{formatKpi(uniqueSourcesVal)}</div>
          <span className="text-[9px] text-slate-500">
            {isApiError ? 'Telemetry Unavailable' : 'Distinct Originating IPs'}
          </span>
        </div>
        <div className="p-3 rounded-xl bg-[#070e22] border border-cyan-500/20">
          <span className="text-[10px] text-slate-400 uppercase">UNIQUE USERNAMES</span>
          <div className="text-xl font-bold text-white mt-1">{formatKpi(uniqueUsernamesVal)}</div>
          <span className="text-[9px] text-slate-500">
            {isApiError ? 'Telemetry Unavailable' : 'Targeted Account Identifiers'}
          </span>
        </div>
        <div className="p-3 rounded-xl bg-[#070e22] border border-cyan-500/20">
          <span className="text-[10px] text-slate-400 uppercase">UNIQUE PASSWORDS</span>
          <div className="text-xl font-bold text-amber-300 mt-1">{formatKpi(uniquePasswordsVal)}</div>
          <span className="text-[9px] text-slate-500">
            {isApiError ? 'Telemetry Unavailable' : 'Observed Password Values'}
          </span>
        </div>
      </div>

      {/* Top Dictionaries Breakdown */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Top Usernames */}
        <div className="p-4 rounded-xl bg-[#070e22] border border-cyan-500/20 space-y-2.5">
          <h3 className="text-xs font-bold text-white uppercase flex items-center justify-between">
            <span>MOST TARGETED USERNAMES</span>
            <span className="text-[10px] text-cyan-400 font-normal">Account Frequency Ranking</span>
          </h3>
          <div className="space-y-1.5">
            {topUsernames.length === 0 ? (
              <div className="text-xs text-slate-500 py-3">No username data available.</div>
            ) : (
              topUsernames.map(([uname, count]) => (
                <div key={uname} className="flex items-center justify-between text-xs p-2 rounded bg-[#040816] border border-cyan-500/10">
                  <span className="font-bold text-cyan-300 font-mono">{uname}</span>
                  <span className="text-slate-400">{count.toLocaleString()} attempts</span>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Top Passwords */}
        <div className="p-4 rounded-xl bg-[#070e22] border border-cyan-500/20 space-y-2.5">
          <h3 className="text-xs font-bold text-white uppercase flex items-center justify-between">
            <span>MOST FREQUENT PASSWORDS</span>
            <span className="text-[10px] text-amber-400 font-normal">Observed Credential Values</span>
          </h3>
          <div className="space-y-1.5">
            {topPasswords.length === 0 ? (
              <div className="text-xs text-slate-500 py-3">No password data available.</div>
            ) : (
              topPasswords.map(([pw, count]) => (
                <div key={pw} className="flex items-center justify-between text-xs p-2 rounded bg-[#040816] border border-cyan-500/10">
                  <span className="font-bold text-amber-300 font-mono">
                    {showRawPasswords ? pw : '••••••••'}
                  </span>
                  <span className="text-slate-400">{count.toLocaleString()} attempts</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-[#070e22] p-3 rounded-xl border border-cyan-500/20">
        <div className="relative flex-1 max-w-md">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-cyan-400/60" />
          <input
            type="search"
            placeholder="Search IP, username, password, session ID..."
            value={searchQuery}
            onChange={(e) => {
              setSearchQuery(e.target.value);
              setCurrentPage(1);
            }}
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg bg-[#040816] border border-cyan-500/25 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />
        </div>

        <div className="flex items-center gap-2.5">
          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as any);
              setCurrentPage(1);
            }}
            className="px-3 py-1.5 rounded-lg bg-[#040816] border border-cyan-500/25 text-xs text-cyan-300 focus:outline-none focus:border-cyan-400"
          >
            <option value="all">All Authentication Results</option>
            <option value="success">Successful Logins Only</option>
            <option value="failed">Failed Probes Only</option>
          </select>

          <button
            onClick={() => setShowRawPasswords(!showRawPasswords)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#040816] border border-cyan-500/25 text-xs text-slate-300 hover:text-cyan-300 transition-all"
          >
            {showRawPasswords ? <EyeOff className="w-3.5 h-3.5 text-cyan-400" /> : <Eye className="w-3.5 h-3.5 text-slate-400" />}
            <span>{showRawPasswords ? 'Mask Passwords' : 'Show Passwords'}</span>
          </button>
        </div>
      </div>

      {/* Table */}
      <div className="rounded-xl border border-cyan-500/20 bg-[#070e22] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#040816] text-[10px] text-slate-400 uppercase border-b border-cyan-500/15">
              <tr>
                <th className="py-2.5 px-4">TIMESTAMP</th>
                <th className="py-2.5 px-4">ATTACKER IP</th>
                <th className="py-2.5 px-4">ORIGIN</th>
                <th className="py-2.5 px-4">SESSION ID</th>
                <th className="py-2.5 px-4">USERNAME</th>
                <th className="py-2.5 px-4">PASSWORD</th>
                <th className="py-2.5 px-4">METHOD</th>
                <th className="py-2.5 px-4">RESULT</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyan-500/10 font-mono">
              {globalAuthLoading && filteredAuth.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-400">
                    <RefreshCw className="w-6 h-6 text-cyan-400 animate-spin mx-auto mb-2" />
                    Querying ClickHouse auth attempts...
                  </td>
                </tr>
              ) : isApiError ? (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-slate-400">
                    <div className="max-w-md mx-auto space-y-2">
                      <div className="text-amber-400 font-bold text-sm">Authentication telemetry could not be loaded.</div>
                      <p className="text-xs text-slate-500">The telemetry endpoint encountered an error while communicating with the backend datastore.</p>
                      <button
                        onClick={() => {
                          fetchGlobalAuth({ hours: timeWindowHours, limit: 300 });
                          fetchAuthStats(timeWindowHours);
                        }}
                        className="px-3 py-1.5 rounded-lg bg-[#070e22] border border-cyan-500/30 text-cyan-300 hover:border-cyan-400 text-xs font-mono mt-2"
                      >
                        Retry Loading
                      </button>
                    </div>
                  </td>
                </tr>
              ) : isFiltered ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500">
                    <div className="text-slate-400">No authentication activity matched the selected filters.</div>
                    <button
                      onClick={() => { setSearchQuery(''); setStatusFilter('all'); }}
                      className="text-xs text-cyan-400 underline mt-1"
                    >
                      Clear search and filter criteria
                    </button>
                  </td>
                </tr>
              ) : filteredAuth.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500">
                    No authentication events match this scope. External connection probes did not issue credentials in this scope.
                  </td>
                </tr>
              ) : (
                paginatedAuth.map((a, idx) => {
                  const ip = a.attacker_ip || a.src_ip || 'unknown';
                  const country = getCountryName(a.country);
                  return (
                    <tr key={a.event_id || idx} className="hover:bg-cyan-950/20 transition-all">
                      <td className="py-2.5 px-4 text-slate-400">{formatTimestamp(a.timestamp)}</td>
                      <td className="py-2.5 px-4 font-bold text-white">
                        {ip !== 'unknown' ? (
                          <Link
                            href={`/attackers?ip=${encodeURIComponent(ip)}`}
                            className="text-cyan-300 hover:underline flex items-center gap-1"
                          >
                            <span>{ip}</span>
                            <ExternalLink className="w-2.5 h-2.5 text-cyan-400 opacity-60" />
                          </Link>
                        ) : (
                          <span className="text-slate-500">unknown</span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-slate-400">{country}</td>
                      <td className="py-2.5 px-4">
                        <Link
                          href={`/sessions/${a.session_id}`}
                          className="text-cyan-400 hover:underline flex items-center gap-1 font-bold"
                        >
                          <span>CASE-{a.session_id.slice(0, 8).toUpperCase()}</span>
                          <ExternalLink className="w-2.5 h-2.5" />
                        </Link>
                      </td>
                      <td className="py-2.5 px-4 font-bold text-white">{a.username}</td>
                      <td className="py-2.5 px-4 text-slate-300">
                        {a.password ? (
                          <span className="bg-slate-900 px-2 py-0.5 rounded border border-slate-800 font-mono">
                            {showRawPasswords ? a.password : '••••••••'}
                          </span>
                        ) : (
                          <span className="text-slate-600 italic">(none / key)</span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-slate-400">{a.auth_method || 'password'}</td>
                      <td className="py-2.5 px-4">
                        {a.success ? (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 flex items-center gap-1 w-fit">
                            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                            SUCCESSFUL LOGIN
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/30 flex items-center gap-1 w-fit">
                            <XCircle className="w-3 h-3 text-rose-400" />
                            REJECTED
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {totalPages > 1 && (
          <div className="p-3 bg-[#040816] border-t border-cyan-500/15 flex items-center justify-between text-xs text-slate-400">
            <span>
              Showing {(currentPage - 1) * itemsPerPage + 1} to{' '}
              {Math.min(currentPage * itemsPerPage, filteredAuth.length)} of {filteredAuth.length} attempts
            </span>
            <div className="flex items-center gap-2">
              <button
                disabled={currentPage <= 1}
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 rounded bg-[#070e22] border border-cyan-500/20 disabled:opacity-40 hover:border-cyan-400 text-cyan-300"
              >
                Previous
              </button>
              <span className="text-white font-bold">
                {currentPage} / {totalPages}
              </span>
              <button
                disabled={currentPage >= totalPages}
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                className="px-2.5 py-1 rounded bg-[#070e22] border border-cyan-500/20 disabled:opacity-40 hover:border-cyan-400 text-cyan-300"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
