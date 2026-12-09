'use client';

import { useState, useEffect } from 'react';
import { cn } from '@/lib/utils';
import {
  Search,
  RefreshCw,
  Clock,
  Menu,
  LogOut,
  UserCircle2,
} from 'lucide-react';
import { useAuth } from '@/lib/AuthContext';
import { useDashboardStore } from '@/lib/store';
import { useSidebar } from '@/lib/SidebarContext';
import { useRouter } from 'next/navigation';
import { getRefreshSeconds, SETTINGS_EVENT } from '@/lib/settings';
import { formatTimestamp } from '@/lib/utils';

export function Header() {
  const router = useRouter();
  const connectionStatus = useDashboardStore((s) => s.connectionStatus);
  const isLiveConnected = useDashboardStore((s) => s.isLiveConnected);
  const liveEventCount = useDashboardStore((s) => s.liveEventCount);
  const lastLiveEventAt = useDashboardStore((s) => s.lastLiveEventAt);
  const liveConnectedAt = useDashboardStore((s) => s.liveConnectedAt);
  const subscribeToEvents = useDashboardStore((s) => s.subscribeToEvents);
  const fetchConnectionStatus = useDashboardStore((s) => s.fetchConnectionStatus);
  const fetchStats = useDashboardStore((s) => s.fetchStats);
  const timeWindowHours = useDashboardStore((s) => s.timeWindowHours);
  const setTimeWindowHours = useDashboardStore((s) => s.setTimeWindowHours);
  const { collapsed, setMobileOpen } = useSidebar();
  const { user, signOut } = useAuth();
  const [currentTime, setCurrentTime] = useState<string>('');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [autoSync, setAutoSync] = useState(true);
  const [refreshSeconds, setRefreshSeconds] = useState(30);

  // Polling interval comes from Settings (re-read when Settings are saved).
  useEffect(() => {
    const read = () => setRefreshSeconds(getRefreshSeconds());
    read();
    window.addEventListener(SETTINGS_EVENT, read);
    window.addEventListener('storage', read);
    return () => {
      window.removeEventListener(SETTINGS_EVENT, read);
      window.removeEventListener('storage', read);
    };
  }, []);

  // The one live-stream connection for every page; its state is what the status shows.
  useEffect(() => subscribeToEvents(), [subscribeToEvents]);

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setCurrentTime(now.toUTCString().replace('GMT', 'UTC'));
    };
    updateTime();
    const timer = setInterval(updateTime, 1000);
    return () => clearInterval(timer);
  }, []);

  // Initialize connection health on initial mount
  useEffect(() => {
    fetchConnectionStatus();
    const healthInterval = setInterval(() => {
      fetchConnectionStatus();
    }, 30000);
    return () => clearInterval(healthInterval);
  }, [fetchConnectionStatus]);

  // Auto-sync polling at the Settings interval if enabled
  useEffect(() => {
    if (!autoSync) return;
    const interval = setInterval(() => {
      fetchStats(timeWindowHours);
    }, refreshSeconds * 1000);
    return () => clearInterval(interval);
  }, [autoSync, fetchStats, timeWindowHours, refreshSeconds]);

  const handleRefresh = async () => {
    setIsRefreshing(true);
    try {
      await Promise.allSettled([
        fetchConnectionStatus(),
        fetchStats(timeWindowHours),
      ]);
    } finally {
      setTimeout(() => setIsRefreshing(false), 500);
    }
  };

  const healthStatus = connectionStatus?.status;
  const unhealthyStores = connectionStatus
    ? (['clickhouse', 'postgres', 'redis'] as const).filter((k) => connectionStatus[k] !== 'healthy')
    : [];
  const healthTitle = !connectionStatus
    ? 'Health not checked yet'
    : `API /health ${healthStatus}. ClickHouse: ${connectionStatus.clickhouse}, PostgreSQL: ${connectionStatus.postgres}, Redis: ${connectionStatus.redis}. Checked ${connectionStatus.lastChecked ? formatTimestamp(new Date(connectionStatus.lastChecked)) : 'unknown'} UTC (every 30 s).${connectionStatus.error ? ' Error: ' + connectionStatus.error : ''}`;
  const liveTitle = isLiveConnected
    ? `Live event stream connected since ${formatTimestamp(liveConnectedAt)} UTC. ${liveEventCount} events received${lastLiveEventAt ? ', last at ' + formatTimestamp(lastLiveEventAt) + ' UTC' : ''}. Only events after connection are streamed.`
    : 'Live event stream not connected (retrying every 15 s). Figures come from periodic database queries.';

  return (
    <header className={cn('fixed top-0 right-0 z-30 h-16 bg-[#070b14]/95 backdrop-blur border-b border-slate-800 flex items-center px-4 sm:px-6 w-full transition-[width] duration-200', collapsed ? 'lg:w-[calc(100%-4rem)]' : 'lg:w-[calc(100%-16rem)]')}>
      <div className="flex-1 flex items-center justify-between gap-3 max-w-full">
        {/* Left: Mobile hamburger & Global Search */}
        <div className="flex items-center gap-3 flex-1 min-w-0">
          <button
            onClick={() => setMobileOpen(true)}
            className="lg:hidden p-2 rounded-md text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-800"
            aria-label="Open navigation"
          >
            <Menu className="w-5 h-5" />
          </button>

          <div className="relative min-w-0 flex-1 max-w-md hidden sm:block">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
            <input
              type="search"
              placeholder="Find sessions by IP or session ID"
              onKeyDown={(e) => {
                if (e.key === 'Enter' && e.currentTarget.value.trim()) {
                  router.push(`/sessions?search=${encodeURIComponent(e.currentTarget.value.trim())}`);
                }
              }}
              className="w-full pl-9 pr-3 py-1.5 text-[13px] rounded-md bg-slate-900 border border-slate-700 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
              aria-label="Search sessions"
            />
          </div>
        </div>

        {/* Right: SOC Operational HUD */}
        <div className="flex items-center gap-2.5 sm:gap-3.5 flex-shrink-0">
          {/* Live UTC Clock */}
          <div className="hidden xl:flex items-center gap-2 px-2.5 py-1 rounded-md border border-slate-800 text-[12px] tabular-nums text-slate-300">
            <Clock className="w-3.5 h-3.5 text-slate-500" />
            <span>{currentTime || '—'}</span>
          </div>

          {/* Live SSE Overlay Status */}
          <div className="hidden md:flex items-center gap-2 px-2.5 py-1 rounded-md border border-slate-800 text-[12px]" title={liveTitle}>
            <span
              className={cn(
                'w-2 h-2 rounded-full',
                isLiveConnected ? 'bg-cyan-400' : 'bg-slate-500'
              )}
            />
            <span className={cn('font-medium', isLiveConnected ? 'text-slate-200' : 'text-slate-400')}>
              {isLiveConnected ? 'Live stream' : 'Live stream off'}
            </span>
            {isLiveConnected && (
              <span className="text-slate-500 border-l border-slate-800 pl-2 tabular-nums">
                {liveEventCount ? `${liveEventCount} events` : 'no events yet'}
              </span>
            )}
          </div>

          {/* System API Status */}
          <div
            className="flex items-center gap-2 px-2.5 py-1 rounded-md border border-slate-800"
            title={healthTitle}
          >
            <span
              className={cn(
                'w-2 h-2 rounded-full',
                connectionStatus?.status === 'healthy'
                  ? 'bg-emerald-400'
                  : connectionStatus?.status === 'degraded'
                  ? 'bg-amber-400'
                  : 'bg-rose-500'
              )}
            />
            <span className="text-[12px] text-slate-300 hidden lg:block">
              {!connectionStatus
                ? 'Checking…'
                : healthStatus === 'healthy'
                ? 'API and datastores reachable'
                : healthStatus === 'degraded'
                ? `Degraded: ${unhealthyStores.join(', ') || 'see details'}`
                : 'API unreachable'}
            </span>
          </div>

          {/* Auto-Sync Toggle */}
          <button
            onClick={() => setAutoSync(!autoSync)}
            className={cn(
              'hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-800 text-[12px] tabular-nums',
              autoSync ? 'text-slate-300 hover:bg-slate-800' : 'text-slate-500 hover:bg-slate-800'
            )}
            title={autoSync ? `Summary refresh every ${refreshSeconds} s (Settings). Server cache: 60 s.` : 'Summary refresh paused'}
          >
            <span className={cn('w-1.5 h-1.5 rounded-full', autoSync ? 'bg-cyan-400' : 'bg-slate-600')} />
            <span>Refresh {autoSync ? `${refreshSeconds}s` : 'paused'}</span>
          </button>

          {/* Time Window Selector */}
          <select
            className="px-2 py-1.5 rounded-md bg-slate-900 border border-slate-700 text-[12px] text-slate-200 focus:outline-none focus:border-cyan-400 cursor-pointer"
            value={timeWindowHours}
            onChange={(e) => setTimeWindowHours(Number(e.target.value))}
            aria-label="Select global time window"
          >
            <option value={1}>Last hour</option>
            <option value={24}>Last 24 h</option>
            <option value={168}>Last 7 days</option>
            <option value={720}>Last 30 days</option>
            <option value={87600}>All time</option>
          </select>

          {/* Manual Refresh Action */}
          <button
            onClick={handleRefresh}
            disabled={isRefreshing}
            className="p-2 rounded-md border border-slate-800 text-slate-300 hover:text-white hover:bg-slate-800 disabled:opacity-50"
            title="Refresh health and summary now"
            aria-label="Refresh now"
          >
            <RefreshCw className={cn('w-4 h-4', isRefreshing && 'animate-spin')} />
          </button>

          {/* Signed-in account */}
          {user && (
            <span className="hidden md:flex items-center gap-1.5 text-xs text-slate-400" data-testid="current-user" title={`Signed in as ${user.username} (${user.role})`}>
              <UserCircle2 className="w-4 h-4" aria-hidden="true" />
              <span className="text-slate-200">{user.username}</span>
              <span className="text-slate-500">{user.role}</span>
            </span>
          )}
          <button
            onClick={() => signOut()}
            className="p-2 rounded-md border border-slate-800 text-slate-300 hover:text-white hover:bg-slate-800"
            title="Sign out"
            aria-label="Sign out"
            data-testid="sign-out"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </header>
  );
}