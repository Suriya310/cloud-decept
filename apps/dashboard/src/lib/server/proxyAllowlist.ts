// The only upstream calls the dashboard proxy will forward (G9a).
// Everything else (telemetry ingest, deception decide/apply, analysis
// execute/orchestrate, service DELETEs, the threat-intel service) is refused
// with 404 before any upstream request is made.

export type Service = 'backend' | 'collector' | 'adaptive' | 'intent';

export const SERVICE_URL_ENV: Record<Service, { envs: string[]; fallback: string }> = {
  backend: { envs: ['BACKEND_URL', 'NEXT_PUBLIC_BACKEND_URL'], fallback: 'http://backend-api:8004' },
  collector: { envs: ['COLLECTOR_URL', 'NEXT_PUBLIC_COLLECTOR_URL'], fallback: 'http://event-collector:8000' },
  adaptive: { envs: ['ADAPTIVE_URL', 'NEXT_PUBLIC_ADAPTIVE_URL'], fallback: 'http://adaptive-engine:8002' },
  intent: { envs: ['INTENT_URL', 'NEXT_PUBLIC_INTENT_URL'], fallback: 'http://intent-engine:8001' },
};

// Path parameters: any single segment. The API validates each one (400 on a malformed
// session ID, IP or technique) so the UI can say why; the proxy only guarantees a single
// segment with no traversal, and the method and route shape are still allow-listed.
const SEG = '[^/]{1,128}';
const SID = SEG;
const IP = SEG;
const TECH = SEG;

type Rule = { service: Service; method: 'GET' | 'POST'; path: RegExp; timeoutMs?: number; stream?: boolean };

const r = (service: Service, method: 'GET' | 'POST', path: string, extra: Partial<Rule> = {}): Rule => ({
  service,
  method,
  path: new RegExp(`^${path}$`),
  ...extra,
});

export const ALLOWLIST: Rule[] = [
  // Backend API: reads
  r('backend', 'GET', '/health'),
  r('backend', 'GET', '/stats'),
  r('backend', 'GET', '/sessions'),
  r('backend', 'GET', `/sessions/${SID}`),
  r('backend', 'GET', `/sessions/${SID}/(commands|auth|summary|case-file|analysis-route|behavioral-complexity|assessment|analysis-runs|evidence-integrity)`),
  r('backend', 'GET', '/explorer/sessions'),
  r('backend', 'GET', '/explorer/overview-recent'),
  r('backend', 'GET', '/explorer/sessions/export\\.csv', { stream: true, timeoutMs: 300000 }),
  r('backend', 'GET', '/incidents/high-value'),
  r('backend', 'GET', '/deception/actions'),
  r('backend', 'GET', '/attackers/top'),
  r('backend', 'GET', `/attackers/${IP}`),
  r('backend', 'GET', '/commands'),
  r('backend', 'GET', '/commands/top'),
  r('backend', 'GET', '/commands/summary'),
  r('backend', 'GET', '/auth'),
  r('backend', 'GET', '/auth/stats'),
  r('backend', 'GET', '/threat-intel'),
  r('backend', 'GET', '/mitre/techniques'),
  r('backend', 'GET', `/mitre/techniques/${TECH}/sessions`),
  // Backend API: the two POSTs the UI makes
  r('backend', 'POST', '/search/sessions'),
  // Waits on Gemini retries and the fallback model (worst case ~364 s).
  r('backend', 'POST', `/sessions/${SID}/ai-analysis`, { timeoutMs: 420000 }),
  // Other services: reads only
  r('collector', 'GET', '/health'),
  r('collector', 'GET', '/events/live', { stream: true, timeoutMs: 0 }),
  r('adaptive', 'GET', '/strategies'),
  r('adaptive', 'GET', `/session/${SID}`),
  r('intent', 'GET', `/sessions/${SID}/intents`),
];

// Overridable only so tests can exercise the timeout path quickly.
export const DEFAULT_TIMEOUT_MS = Number(process.env.DASHBOARD_PROXY_TIMEOUT_MS) > 0 ? Number(process.env.DASHBOARD_PROXY_TIMEOUT_MS) : 120000;

export function isService(s: string): s is Service {
  return s === 'backend' || s === 'collector' || s === 'adaptive' || s === 'intent';
}

/** Returns the matching rule, or null if the call is not allowed. `path` is already decoded segment-wise. */
export function matchRule(service: string, method: string, path: string): Rule | null {
  if (!isService(service)) return null;
  if (path.includes('..') || path.includes('//')) return null;
  return ALLOWLIST.find((x) => x.service === service && x.method === method && x.path.test(path)) ?? null;
}
