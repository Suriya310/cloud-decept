import {
  Session,
  Command,
  AuthEvent,
  SessionSummaryDetail,
  ThreatIntelItem,
  MitreTechniqueCount,
  TopCommand,
  TopAttacker,
  AttackerDetail,
  CommandSummary,
  AdaptiveStrategy,
  Stats,
  AuthStats,
  AIAnalysisResponse,
  ExplorerResponse,
  AnalysisRunsResponse,
  EvidenceIntegrity,
  HighValueResponse,
} from './types';


import { getTechniqueInfo } from './mitre';
import { redirectToLogin } from './AuthContext';

// Must match the backend's maximum for GET /sessions/{id}/commands
export const SESSION_COMMANDS_LIMIT = 5000;

const API_BASE = "/api/backend";
const COLLECTOR_BASE = "/api/collector";
const THREAT_INTEL_BASE = "/api/threat-intel";
const ADAPTIVE_BASE = "/api/adaptive";
const INTENT_BASE = "/api/intent";

async function fetchJson<T>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    cache: 'no-store',
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...options?.headers,
    },
  });

  if (response.status === 401) {
    // Session missing, expired or revoked: send the user to sign in again (G9a).
    redirectToLogin('expired');
  }

  if (!response.ok) {
    const error = await response.text();
    throw new Error(`API Error: ${response.status} - ${error}`);
  }

  return response.json();
}

export const api = {
  // G9: Overview newest external sessions (explorer query, cached up to 15 s server-side)
  overviewRecent: (hours: number, signal?: AbortSignal) =>
    fetchJson<any>(`${API_BASE}/explorer/overview-recent?hours=${encodeURIComponent(String(hours))}`, { signal }),

  // G9: recorded DDE v1 decisions and apply outcomes (read-only)
  deceptionActions: (params: { session_id?: string; limit?: number } = {}, signal?: AbortSignal) => {
    const q = new URLSearchParams();
    if (params.session_id) q.set('session_id', params.session_id);
    q.set('limit', String(params.limit ?? 50));
    return fetchJson<any>(`${API_BASE}/deception/actions?${q}`, { signal });
  },

  // Sessions
  getSessions: (params?: {
    status?: string;
    limit?: number;
    offset?: number;
    hours?: number;
    intent?: string;
    min_skill_level?: number;
    attacker_ip?: string;
    session_id?: string;
    has_commands?: boolean;
    auth_success?: boolean;
  }) => {
    const search = new URLSearchParams();
    if (params?.limit) search.set('limit', params.limit.toString());
    if (params?.offset) search.set('offset', params.offset.toString());
    if (params?.hours) search.set('hours', params.hours.toString());
    if (params?.intent && params.intent !== 'all') search.set('intent', params.intent);
    if (params?.min_skill_level !== undefined) search.set('min_skill_level', params.min_skill_level.toString());
    if (params?.attacker_ip) search.set('attacker_ip', params.attacker_ip);
    if (params?.session_id) search.set('session_id', params.session_id);
    if (params?.has_commands !== undefined) search.set('has_commands', params.has_commands.toString());
    if (params?.auth_success !== undefined) search.set('auth_success', params.auth_success.toString());
    // Backend returns array directly: SessionSummary[]
    return fetchJson<any[]>(`${API_BASE}/sessions?${search}`).then(sessions => ({
      sessions: Array.isArray(sessions) ? sessions : [],
      total: Array.isArray(sessions) ? sessions.length : 0,
    }));
  },

  getSession: (sessionId: string): Promise<Session> =>
    fetchJson<Session>(`${API_BASE}/sessions/${sessionId}`),

  // Errors propagate to the caller: a failed request must never look like "no commands".
  // requested_limit is returned so the page can flag truncation against the session's
  // reconciled command count.
  getSessionCommands: async (sessionId: string): Promise<{ commands: Command[]; requested_limit: number }> => {
    const requested_limit = SESSION_COMMANDS_LIMIT;
    const data = await fetchJson<any>(
      `${API_BASE}/sessions/${encodeURIComponent(sessionId)}/commands?limit=${requested_limit}`
    );
    const list = Array.isArray(data) ? data : (data?.commands || []);
    const commands: Command[] = list.map((c: any, idx: number) => ({
      ...c,
      // Stable identity: event_id, else a deterministic key (never random)
      id: c.event_id || c.id || `${sessionId}-${c.timestamp ?? 'na'}-${idx}`,
      event_id: c.event_id || c.id,
      exit_code: c.exit_code,
      arguments: c.arguments || [],
      mitre_techniques: c.mitre_techniques || [],
    }));
    return { commands, requested_limit };
  },

  getSessionAuth: async (sessionId: string): Promise<{ auth_events: AuthEvent[] }> => {
    const data = await fetchJson<any>(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}/auth`);
    const list = Array.isArray(data) ? data : (data?.auth_events || []);
    const auth_events: AuthEvent[] = list.map((a: any, idx: number) => ({
      ...a,
      id: a.event_id || a.id || `${sessionId}-auth-${a.timestamp ?? 'na'}-${idx}`,
      event_id: a.event_id || a.id,
    }));
    return { auth_events };
  },

  // Session Summary & Threat Analysis
  getSessionSummary: async (sessionId: string): Promise<SessionSummaryDetail> => {
    const data = await fetchJson<any>(`${API_BASE}/sessions/${sessionId}/summary`);
    return {
      session_id: data.session_id,
      summary: data.summary,
      narrative: data.summary,
      primary_objective: data.intent,
      intent: data.intent,
      skill_level: data.skill_level,
      mitre_techniques: data.mitre_techniques || [],
      iocs: data.iocs || [],
      created_at: data.created_at,
    };
  },

  // Returns null when the session simply has no stored summary (HTTP 404); other
  // failures throw so the page can show an error instead of "not analysed".
  // Only stored fields are returned: no severity, confidence, tactic or risk level is invented.
  getThreatIntel: async (sessionId: string): Promise<any> => {
    let summary: SessionSummaryDetail;
    try {
      summary = await api.getSessionSummary(sessionId);
    } catch (e: any) {
      if (String(e?.message || '').includes('API Error: 404')) return null;
      throw e;
    }
    const uniqueTechs = Array.from(new Set(summary.mitre_techniques || []));
    return {
      session_id: summary.session_id,
      timestamp: summary.created_at,
      iocs: summary.iocs || [],
      techniques: uniqueTechs.map((t) => {
        const info = getTechniqueInfo(t);
        return { technique_id: t, name: info.name, tactic: info.tactic };
      }),
      tactic_summary: {},
      summary: {
        ...summary,
        mitre_techniques: uniqueTechs,
        primary_objective: summary.intent,
        narrative: summary.summary,
      },
    };
  },

  getCaseFile: (sessionId: string): Promise<any> =>
    fetchJson<any>(`${API_BASE}/sessions/${sessionId}/case-file`),

  getHighValueIncidents: (hours: number, limit = 8, signal?: AbortSignal): Promise<HighValueResponse> =>
    fetchJson<HighValueResponse>(API_BASE + '/incidents/high-value?hours=' + Math.min(Math.max(1, Math.round(hours)), 87600) + '&limit=' + limit, { signal }),

  getAnalysisRuns: (sessionId: string): Promise<AnalysisRunsResponse> =>
    fetchJson<AnalysisRunsResponse>(API_BASE + '/sessions/' + encodeURIComponent(sessionId) + '/analysis-runs'),

  getEvidenceIntegrity: (sessionId: string): Promise<EvidenceIntegrity> =>
    fetchJson<EvidenceIntegrity>(API_BASE + '/sessions/' + encodeURIComponent(sessionId) + '/evidence-integrity'),

  getAnalysisRoute: (sessionId: string): Promise<any> =>
    fetchJson<any>(`${API_BASE}/sessions/${sessionId}/analysis-route`),

  getBehavioralComplexity: (sessionId: string): Promise<any> =>
    fetchJson<any>(`${API_BASE}/sessions/${sessionId}/behavioral-complexity`),

  getAssessment: (sessionId: string): Promise<any> =>
    fetchJson<any>(`${API_BASE}/sessions/${sessionId}/assessment`),

  // Threat Intel Listing & MITRE
  listThreatIntel: (params?: { limit?: number; severity?: string; ioc_type?: string }): Promise<ThreatIntelItem[]> => {
    const search = new URLSearchParams();
    if (params?.limit) search.set('limit', params.limit.toString());
    if (params?.severity && params.severity !== 'all') search.set('severity', params.severity);
    if (params?.ioc_type && params.ioc_type !== 'all') search.set('ioc_type', params.ioc_type);
    return fetchJson<ThreatIntelItem[]>(`${API_BASE}/threat-intel?${search}`).then((res) => (Array.isArray(res) ? res : []));
  },

  getMitreTechniques: (): Promise<MitreTechniqueCount[]> =>
    fetchJson<MitreTechniqueCount[]>(`${API_BASE}/mitre/techniques`).then((res) => (Array.isArray(res) ? res : [])),

  getMitreTechniqueSessions: (techniqueId: string, limit: number = 15): Promise<any[]> =>
    fetchJson<any[]>(`${API_BASE}/mitre/techniques/${encodeURIComponent(techniqueId)}/sessions?limit=${limit}`).then((res) => (Array.isArray(res) ? res : [])),

  // Global Commands Forensics
  getCommands: (params?: { limit?: number; offset?: number; session_id?: string; command?: string; attacker_ip?: string; intent?: string; hours?: number; include_synthetic?: boolean }): Promise<Command[]> => {
    const search = new URLSearchParams();
    if (params?.limit) search.set("limit", params.limit.toString());
    if (params?.offset) search.set("offset", params.offset.toString());
    if (params?.session_id) search.set("session_id", params.session_id);
    if (params?.command) search.set("command", params.command);
    if (params?.attacker_ip) search.set("attacker_ip", params.attacker_ip);
    if (params?.intent && params.intent !== "all") search.set("intent", params.intent);
    if (params?.hours) search.set("hours", params.hours.toString());
    if (params?.include_synthetic) search.set("include_synthetic", "true");
    return fetchJson<Command[]>(`${API_BASE}/commands?${search}`).then((res) => (Array.isArray(res) ? res : []));
  },

  getCommandSummary: (command: string): Promise<CommandSummary> =>
    fetchJson<CommandSummary>(`${API_BASE}/commands/summary?command=${encodeURIComponent(command)}`),

  // Global Auth Attempts
  getAuthAttempts: (params?: { limit?: number; offset?: number; session_id?: string; username?: string; success?: boolean; hours?: number }): Promise<AuthEvent[]> => {
    const search = new URLSearchParams();
    if (params?.limit) search.set("limit", params.limit.toString());
    if (params?.offset) search.set("offset", params.offset.toString());
    if (params?.session_id) search.set("session_id", params.session_id);
    if (params?.username) search.set("username", params.username);
    if (params?.success !== undefined) search.set("success", params.success.toString());
    if (params?.hours) search.set("hours", params.hours.toString());
    return fetchJson<AuthEvent[]>(`${API_BASE}/auth?${search}`).then((res) => (Array.isArray(res) ? res : []));
  },

  getAuthStats: (hours?: number): Promise<AuthStats> => {
    const search = hours ? `?hours=${hours}` : '';
    return fetchJson<AuthStats>(`${API_BASE}/auth/stats${search}`);
  },

  // Analytics: Top Commands & Attackers
  getTopCommands: (params?: { limit?: number; hours?: number }): Promise<TopCommand[]> => {
    const search = new URLSearchParams();
    if (params?.limit) search.set('limit', params.limit.toString());
    if (params?.hours) search.set('hours', params.hours.toString());
    return fetchJson<TopCommand[]>(`${API_BASE}/commands/top?${search}`).then((res) => (Array.isArray(res) ? res : []));
  },

  getTopAttackers: (params?: { limit?: number; hours?: number; sort_by?: string }): Promise<TopAttacker[]> => {
    const search = new URLSearchParams();
    if (params?.limit) search.set('limit', params.limit.toString());
    if (params?.hours) search.set('hours', params.hours.toString());
    if (params?.sort_by) search.set('sort_by', params.sort_by);
    return fetchJson<TopAttacker[]>(`${API_BASE}/attackers/top?${search}`).then((res) => (Array.isArray(res) ? res : []));
  },

  // Session explorer: server-side filters/sort/paging with an exact total.
  // Throws on HTTP errors (the message carries the backend's 400 detail) so the UI can show them.
  explorerSessions: (params: Record<string, string>, signal?: AbortSignal): Promise<ExplorerResponse> =>
    fetchJson<ExplorerResponse>(`${API_BASE}/explorer/sessions?${new URLSearchParams(params).toString()}`, { signal }),

  explorerExportUrl: (params: Record<string, string>): string => {
    const q = new URLSearchParams(params);
    q.delete('limit');
    q.delete('offset');
    return `${API_BASE}/explorer/sessions/export.csv?${q.toString()}`;
  },

  getAttackerDetail: (attackerIp: string): Promise<AttackerDetail> =>
    fetchJson<AttackerDetail>(`${API_BASE}/attackers/${encodeURIComponent(attackerIp)}`),

  // Search Sessions
  searchSessions: (query: string, limit: number = 50): Promise<Session[]> => {
    const search = new URLSearchParams({ query, limit: limit.toString() });
    return fetchJson<any[]>(`${API_BASE}/search/sessions?${search}`, { method: 'POST' }).then((res) =>
      Array.isArray(res) ? res : []
    );
  },

  // Stats
  getStats: (hours?: number): Promise<Stats> => {
    const search = hours ? `?hours=${hours}` : '';
    return fetchJson<Stats>(`${API_BASE}/stats${search}`);
  },

  // Connection health check
  getHealth: () => api.checkConnection(),
  checkConnection: async () => {
    try {
      const response = await fetch(`${API_BASE}/health`);
      if (response.status === 401) redirectToLogin('expired');
      if (!response.ok) {
        return {
          connected: false,
          status: 'error',
          clickhouse: 'unknown',
          postgres: 'unknown',
          redis: 'unknown',
          timestamp: new Date().toISOString(),
          error: `HTTP ${response.status}`,
          lastChecked: Date.now(),
        };
      }
      const data = await response.json();
      return {
        connected: data.status === 'healthy' || data.status === 'degraded',
        status: data.status,
        clickhouse: data.clickhouse,
        postgres: data.postgres,
        redis: data.redis,
        timestamp: data.timestamp,
        lastChecked: Date.now(),
      };
    } catch (error) {
      return {
        connected: false,
        status: 'error',
        clickhouse: 'unknown',
        postgres: 'unknown',
        redis: 'unknown',
        timestamp: new Date().toISOString(),
        error: error instanceof Error ? error.message : 'Unknown error',
        lastChecked: Date.now(),
      };
    }
  },

  // Adaptive Engine
  getAdaptiveStrategies: (): Promise<Record<string, AdaptiveStrategy>> =>
    fetchJson<Record<string, AdaptiveStrategy>>(`${ADAPTIVE_BASE}/strategies`).catch(() => ({})),

  getAdaptiveSession: (sessionId: string): Promise<any> =>
    // 404 means the engine holds no state for this session; any other failure is surfaced to the caller.
    fetchJson<any>(`${ADAPTIVE_BASE}/session/${encodeURIComponent(sessionId)}`).catch((err) => {
      if (err instanceof Error && /^API Error: 404/.test(err.message)) return null;
      throw err;
    }),

  // Intent Engine
  getIntentHistory: (sessionId: string) =>
    fetchJson<{ intents: any[] }>(`${INTENT_BASE}/sessions/${sessionId}/intents`).catch(() => ({ intents: [] })),

  // Collector
  getCollectorHealth: () =>
    fetchJson<any>(`${COLLECTOR_BASE}/health`),

  // Raw captured passwords for one session: admin only, audited server-side (G9a)
  revealSessionCredentials: (sessionId: string): Promise<{ session_id: string; auth_attempts: AuthEvent[] }> =>
    fetchJson(`/api/credentials/reveal`, { method: 'POST', body: JSON.stringify({ session_id: sessionId }) }),

  // Real-time events (SSE)
  analyzeSessionWithAI: (sessionId: string) => {
    return fetchJson<AIAnalysisResponse>(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}/ai-analysis`, {
      method: 'POST',
    });
  },

  subscribeToEvents: (onEvent: (event: any) => void, onConnected?: () => void, onDisconnected?: () => void) => {

    if (typeof window === 'undefined') return () => {};
    try {
      const eventSource = new EventSource(`${COLLECTOR_BASE}/events/live`);
      eventSource.onopen = () => { if (onConnected) onConnected(); };
      eventSource.onmessage = (event) => {
        try {
          onEvent(JSON.parse(event.data));
        } catch (e) {
          console.error('Failed to parse SSE event:', e);
        }
      };
      eventSource.onerror = () => {
        if (onDisconnected) onDisconnected();
        eventSource.close();
      };
      return () => eventSource.close();
    } catch {
      return () => {};
    }
  },
};