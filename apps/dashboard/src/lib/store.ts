import { create } from 'zustand';
import {
  DashboardState,
  Session,
  Command,
  AuthEvent,
  ThreatIntelligenceEvent,
  ThreatIntelItem,
  MitreTechniqueCount,
  TopCommand,
  TopAttacker,
  Stats,
  RealTimeEvent,
} from './types';
import { api } from './api';

interface ConnectionStatus {
  connected: boolean;
  status: string;
  clickhouse: string;
  postgres: string;
  redis: string;
  timestamp: string;
  error?: string;
  lastChecked: number;
}

interface DashboardActions {
  // Global Commands & Auth
  fetchGlobalCommands: (params?: { limit?: number; offset?: number; session_id?: string; command?: string; attacker_ip?: string; intent?: string; hours?: number; include_synthetic?: boolean }) => Promise<void>;
  fetchGlobalAuth: (params?: { limit?: number; offset?: number; session_id?: string; username?: string; success?: boolean; hours?: number }) => Promise<void>;
  fetchAuthStats: (hours?: number) => Promise<void>;

  // Sessions
  fetchSessions: (params?: { status?: string; limit?: number; offset?: number; hours?: number; intent?: string; min_skill_level?: number; attacker_ip?: string; session_id?: string; has_commands?: boolean; auth_success?: boolean }) => Promise<void>;
  fetchSession: (sessionId: string) => Promise<void>;
  fetchSessionCommands: (sessionId: string) => Promise<void>;
  fetchSessionAuth: (sessionId: string) => Promise<void>;
  fetchSessionThreatIntel: (sessionId: string) => Promise<void>;
  searchSessions: (query: string) => Promise<void>;
  setSelectedSession: (session: Session | null) => void;

  // Analytics & Threat Intelligence
  fetchThreatIntelItems: (params?: { limit?: number; severity?: string; ioc_type?: string }) => Promise<void>;
  fetchMitreTechniques: () => Promise<void>;
  fetchTopCommands: (hours?: number, limit?: number) => Promise<void>;
  fetchTopAttackers: (hours?: number, limit?: number, sort_by?: string) => Promise<void>;

  // Stats
  fetchStats: (hours?: number) => Promise<void>;
  fetchAllTimeStats: () => Promise<void>;

  // Connection status
  fetchConnectionStatus: () => Promise<ConnectionStatus>;
  connectionStatus: ConnectionStatus | null;

  // Real-time events
  addRealTimeEvent: (event: RealTimeEvent) => void;
  clearRealTimeEvents: () => void;
  setConnected: (connected: boolean) => void;
  setLiveConnected: (connected: boolean) => void;
  // Browser receive time of the last live-stream event, and when the stream last connected.
  lastLiveEventAt: string | null;
  liveConnectedAt: string | null;

  // Filters
  setFilters: (filters: Partial<DashboardState['filters']>) => void;
  resetFilters: () => void;

  // Subscriptions
  subscribeToEvents: () => () => void;

  // Time Window Control
  timeWindowHours: number;
  setTimeWindowHours: (hours: number) => void;
}

const defaultFilters = {
  status: 'all',
  intent: 'all',
  country: 'all',
  dateRange: [undefined, undefined] as [Date | undefined, Date | undefined],
};

// Transform backend session data to include UI-compatible fields with strictly separated lifecycle, auth outcome, and shell status
export function transformSession(s: any): Session {
  if (!s || typeof s !== 'object') {
    return {
      session_id: '',
      attacker_ip: '',
      start_time: new Date().toISOString(),
      commands_executed: 0,
      lifecycle_status: 'closed',
      auth_outcome: 'unknown',
      shell_status: 'no_commands',
      status: 'closed',
    } as Session;
  }

  const cmdCount = Number(s.commands_executed ?? s.command_count ?? 0);
  const credsCount = Number(s.credentials_tried ?? s.auth_attempts ?? 0);

  // 1. Session lifecycle: evidence only. 'closed' = a close was recorded;
  // 'no_close_recorded' = the session is still open OR its close event is missing.
  // Telemetry cannot tell those apart, so the UI never claims a session is live.
  const backendNoClose = s.lifecycle_status === 'no_close_recorded' || s.lifecycle_status === 'active';
  const hasRecordedEnd = Boolean(s.end_time && !String(s.end_time).startsWith('1970'));
  const lifecycle_status: 'closed' | 'no_close_recorded' =
    s.lifecycle_status === 'closed' ? 'closed' :
    (backendNoClose || !hasRecordedEnd) ? 'no_close_recorded' : 'closed';

  // 2. Command evidence (observed command events; not a claim that a shell was "granted")
  const shell_status: 'commands_observed' | 'no_commands' = cmdCount > 0 ? 'commands_observed' : 'no_commands';

  // 3. Authentication Outcome (strictly separate from lifecycle status & command evidence)
  let auth_outcome: 'accepted' | 'rejected' | 'no_success_recorded' | 'unknown' = 'unknown';
  const hasExplicitAuthSuccess = s.auth_success === true || s.auth_outcome === 'accepted';
  if (hasExplicitAuthSuccess) {
    auth_outcome = 'accepted';
  } else if (cmdCount > 0) {
    // Commands exist but no auth success event was recorded; do not infer one
    auth_outcome = 'no_success_recorded';
  } else if (s.auth_success === false || s.auth_outcome === 'rejected' || credsCount > 0) {
    auth_outcome = 'rejected';
  } else {
    auth_outcome = 'unknown';
  }

  // 4. Combined display status: 'failed' only when auth was rejected and no commands were observed
  const status: 'closed' | 'failed' | 'no_close_recorded' =
    (shell_status === 'no_commands' && auth_outcome === 'rejected') ? 'failed' : lifecycle_status;

  return {
    ...s,
    src_ip: s.attacker_ip || s.src_ip || '',
    src_country: s.country || s.src_country || '',
    command_count: cmdCount,
    commands_executed: cmdCount,
    credentials_tried: credsCount,
    lifecycle_status,
    auth_outcome,
    shell_status,
    status,
    auth_success: hasExplicitAuthSuccess,
    intent_history: s.intent ? [s.intent] : (s.intent_history || []),
    skill_level: typeof s.skill_level === 'number' ? s.skill_level : undefined,
    threat_score: typeof s.threat_score === 'number' ? s.threat_score : undefined,
    tactics: s.tactics || [],
  };
}

// In-flight /stats request per window; only the most recently requested window may update the store.
let statsFetch: { hours: number; promise: Promise<any> } | null = null;
let statsRequestedHours: number | null = null;

let eventBuffer: RealTimeEvent[] = [];
let batchTimeout: ReturnType<typeof setTimeout> | null = null;

export const useDashboardStore = create<DashboardState & DashboardActions>((set, get) => ({
  // State
  sessions: [],
  selectedSession: null,
  sessionError: null,
  commands: [],
  commandsLoaded: false,
  commandsError: null,
  commandsRequestedLimit: 0,
  sessionAuth: [],
  authLoaded: false,
  authError: null,
  threatIntelError: null,
  globalCommands: [],
  globalCommandsLoading: false,
  globalAuth: [],
  globalAuthLoading: false,
  globalAuthError: null,
  authStats: null,
  authStatsLoading: false,
  authStatsError: null,
  threatIntel: null,
  threatIntelItems: [],
  mitreTechniques: [],
  topCommands: [],
  topAttackers: [],
  stats: null,
  statsHours: null,
  statsLoading: false,
  statsError: null,
  sessionsLoading: false,
  sessionsError: null,
  realTimeEvents: [],
  isConnected: false,
  isLiveConnected: false,
  liveEventCount: 0,
  lastLiveEventAt: null,
  liveConnectedAt: null,
  connectionStatus: null,
  filters: defaultFilters,
  timeWindowHours: 87600, // Default to All-Time for full forensic telemetry coverage

  // Actions
  fetchGlobalCommands: async (params) => {
    set({ globalCommandsLoading: true });
    try {
      const data = await api.getCommands(params);
      set({ globalCommands: data || [], globalCommandsLoading: false });
    } catch (e) {
      console.error('Failed to fetch global commands:', e);
      set({ globalCommands: [], globalCommandsLoading: false });
    }
  },

  fetchGlobalAuth: async (params) => {
    set({ globalAuthLoading: true, globalAuthError: null });
    try {
      const data = await api.getAuthAttempts(params);
      set({ globalAuth: data || [], globalAuthLoading: false, globalAuthError: null });
    } catch (e: any) {
      console.error('Failed to fetch global auth:', e);
      set({ globalAuth: [], globalAuthLoading: false, globalAuthError: e?.message || 'Failed to fetch authentication events' });
    }
  },

  fetchAuthStats: async (hours) => {
    set({ authStatsLoading: true, authStatsError: null });
    try {
      const data = await api.getAuthStats(hours);
      set({ authStats: data || null, authStatsLoading: false, authStatsError: null });
    } catch (e: any) {
      console.error('Failed to fetch auth stats:', e);
      set({ authStats: null, authStatsLoading: false, authStatsError: e?.message || 'Failed to fetch authentication statistics' });
    }
  },
  setTimeWindowHours: (hours) => {
    set({ timeWindowHours: hours });
    get().fetchStats(hours);
  },
  fetchSessions: async (params) => {
    set({ sessionsLoading: true, sessionsError: null });
    try {
      const data = await api.getSessions(params);
      const transformed = (data.sessions || []).map(transformSession);
      set({ sessions: transformed, sessionsLoading: false, sessionsError: null });
    } catch (error: any) {
      console.error('Failed to fetch sessions:', error);
      set({ sessions: [], sessionsLoading: false, sessionsError: error?.message || 'Failed to load sessions' });
    }
  },

  fetchSession: async (sessionId) => {
    // Clear the previous case first so its evidence can never show under another session ID
    set({ selectedSession: null, sessionError: null });
    try {
      const session = await api.getSession(sessionId);
      set({ selectedSession: transformSession(session) });
    } catch (error: any) {
      console.error('Failed to fetch session:', error);
      set({ selectedSession: null, sessionError: error?.message || 'Failed to load session' });
    }
  },

  fetchSessionCommands: async (sessionId) => {
    set({ commands: [], commandsLoaded: false, commandsError: null });
    try {
      const data = await api.getSessionCommands(sessionId);
      set({ commands: data.commands || [], commandsLoaded: true, commandsRequestedLimit: data.requested_limit });
    } catch (error: any) {
      console.error('Failed to fetch commands:', error);
      set({ commands: [], commandsLoaded: true, commandsError: error?.message || 'Failed to load command events' });
    }
  },

  fetchSessionAuth: async (sessionId) => {
    set({ sessionAuth: [], authLoaded: false, authError: null });
    try {
      const data = await api.getSessionAuth(sessionId);
      set({ sessionAuth: data.auth_events || [], authLoaded: true });
    } catch (error: any) {
      console.error('Failed to fetch auth:', error);
      set({ sessionAuth: [], authLoaded: true, authError: error?.message || 'Failed to load authentication events' });
    }
  },

  fetchSessionThreatIntel: async (sessionId) => {
    set({ threatIntel: null, threatIntelError: null });
    try {
      const data = await api.getThreatIntel(sessionId);
      set({ threatIntel: data });
    } catch (error: any) {
      console.error('Failed to fetch threat intel:', error);
      set({ threatIntel: null, threatIntelError: error?.message || 'Failed to load threat intelligence summary' });
    }
  },

  searchSessions: async (query: string) => {
    try {
      if (!query || query.trim() === '') {
        await get().fetchSessions();
        return;
      }
      const data = await api.searchSessions(query.trim(), 50);
      set({ sessions: (data || []).map(transformSession) });
    } catch (error) {
      console.error('Failed to search sessions:', error);
    }
  },

  fetchThreatIntelItems: async (params) => {
    try {
      const items = await api.listThreatIntel(params);
      set({ threatIntelItems: items });
    } catch (error) {
      console.error('Failed to fetch threat intel items:', error);
      set({ threatIntelItems: [] });
    }
  },

  fetchMitreTechniques: async () => {
    try {
      const techniques = await api.getMitreTechniques();
      set({ mitreTechniques: techniques });
    } catch (error) {
      console.error('Failed to fetch MITRE techniques:', error);
      set({ mitreTechniques: [] });
    }
  },

  fetchTopCommands: async (hours = 24, limit = 20) => {
    try {
      const top = await api.getTopCommands({ hours, limit });
      set({ topCommands: top });
    } catch (error) {
      console.error('Failed to fetch top commands:', error);
      set({ topCommands: [] });
    }
  },

  fetchTopAttackers: async (hours = 168, limit = 20, sort_by?: string) => {
    try {
      const top = await api.getTopAttackers({ hours, limit, sort_by });
      set({ topAttackers: top });
    } catch (error) {
      console.error('Failed to fetch top attackers:', error);
      set({ topAttackers: [] });
    }
  },

  setSelectedSession: (session) => {
    set({ selectedSession: session });
    if (session) {
      get().fetchSessionCommands(session.session_id);
      get().fetchSessionAuth(session.session_id);
      get().fetchSessionThreatIntel(session.session_id);
    } else {
      set({ commands: [], sessionAuth: [], threatIntel: null });
    }
  },

  fetchStats: async (hours: number = 24) => {
    statsRequestedHours = hours;
    if (statsFetch && statsFetch.hours === hours) return statsFetch.promise;
    set({ statsLoading: true, statsError: null });
    const promise: Promise<any> = (async () => {
      await Promise.resolve(); // let statsFetch be recorded before this request can settle
      try {
        const rawData = await api.getStats(hours);
        const data = (rawData as any)?.stats || (rawData as any)?.data || rawData;
        // A slower answer for a window the user has since left must not replace the current one.
        if (statsRequestedHours === hours) set({ stats: data, statsHours: hours, statsLoading: false, statsError: null });
        return data;
      } catch (error: any) {
        console.error('[CloudDecept] STATS FETCH ERROR:', error);
        if (statsRequestedHours === hours) set({ statsLoading: false, statsError: error?.message || 'Failed to load statistics' });
      } finally {
        if (statsFetch && statsFetch.hours === hours) statsFetch = null;
      }
    })();
    statsFetch = { hours, promise };
    return promise;
  },

  fetchAllTimeStats: async () => {
    return get().fetchStats(24);
  },

  // Unified connection status
  fetchConnectionStatus: async () => {
    try {
      const status = await api.checkConnection();
      set({
        connectionStatus: status,
        isConnected: status.connected,
      });
      return status;
    } catch (error) {
      const status: ConnectionStatus = {
        connected: false,
        status: 'error',
        clickhouse: 'unknown',
        postgres: 'unknown',
        redis: 'unknown',
        timestamp: new Date().toISOString(),
        error: error instanceof Error ? error.message : 'Unknown error',
        lastChecked: Date.now(),
      };
      set({ connectionStatus: status, isConnected: false });
      return status;
    }
  },

  addRealTimeEvent: (event) => {
    // Ignore internal connection events from the backend
    if (event && (event as any).type === "connected") return;
    
    eventBuffer.push(event);
    
    // STRICT RAW BUFFER BOUNDS (Phase 13 Final Validation)
    if (eventBuffer.length > 500) {
      eventBuffer = eventBuffer.slice(-100);
    }
    
    set(state => ({ liveEventCount: state.liveEventCount + 1, lastLiveEventAt: new Date().toISOString() }));
    
    if (!batchTimeout) {
      batchTimeout = setTimeout(() => {
        // Prevent buffer from growing unbounded if interval is delayed
        const toAdd = eventBuffer.slice(-100).reverse(); // take most recent 100, newest first
        set((state) => ({
          realTimeEvents: [...toAdd, ...state.realTimeEvents].slice(0, 100),
        }));
        eventBuffer = [];
        batchTimeout = null;
      }, 500); // 500ms batching interval
    }
  },

  clearRealTimeEvents: () => {
    set({ realTimeEvents: [] });
  },

  setLiveConnected: (connected) => {
    set(connected ? { isLiveConnected: true, liveConnectedAt: new Date().toISOString() } : { isLiveConnected: false });
  },

  setConnected: (connected) => {
    set({ isConnected: connected });
  },

  setFilters: (filters) => {
    set((state) => ({
      filters: { ...state.filters, ...filters },
    }));
    get().fetchSessions({ status: filters.status, intent: filters.intent });
  },

  resetFilters: () => {
    set({ filters: defaultFilters });
    get().fetchSessions();
  },

  // One shared live-stream connection for the whole app (opened by the Header), reconnecting
  // every 15 s after a drop. The status shown everywhere is this connection's real state.
  subscribeToEvents: () => {
    let unsubscribe: (() => void) | null = null;
    let retry: ReturnType<typeof setTimeout> | null = null;
    let stopped = false;
    const connect = () => {
      if (stopped) return;
      try {
        unsubscribe = api.subscribeToEvents(
          (event) => get().addRealTimeEvent(event),
          () => get().setLiveConnected(true),
          () => {
            get().setLiveConnected(false);
            if (!stopped && !retry) retry = setTimeout(() => { retry = null; connect(); }, 15000);
          }
        );
      } catch (error) {
        console.error('Failed to subscribe to events:', error);
      }
    };
    connect();
    return () => {
      stopped = true;
      if (retry) clearTimeout(retry);
      if (unsubscribe) unsubscribe();
      get().setLiveConnected(false);
    };
  },
}));
