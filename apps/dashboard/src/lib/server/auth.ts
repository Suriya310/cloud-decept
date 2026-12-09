// Server-only helpers for dashboard authentication (G9a).
// Never import this file from a client component: it reads the service token.
import crypto from 'node:crypto';

export const SESSION_COOKIE = 'cd_session';
export const SERVICE_TOKEN_HEADER = 'X-CD-Service-Token';

export function backendUrl(): string {
  return process.env.BACKEND_URL || process.env.NEXT_PUBLIC_BACKEND_URL || 'http://backend-api:8004';
}

function serviceToken(): string {
  return process.env.DASHBOARD_SERVICE_TOKEN || '';
}

export function authConfigured(): boolean {
  return serviceToken().length >= 32;
}

export type Principal = {
  username: string;
  role: 'viewer' | 'admin';
  expires_at: string;
  idle_expires_at: string;
};

export type AuthCallResult<T> = { ok: true; status: number; data: T } | { ok: false; status: number; detail: string };

/** POST to a /dashboard-auth/* endpoint on the API with the service token. */
export async function callAuthApi<T>(path: string, body: unknown): Promise<AuthCallResult<T>> {
  if (!authConfigured()) {
    return { ok: false, status: 503, detail: 'Dashboard authentication is not configured (DASHBOARD_SERVICE_TOKEN is missing).' };
  }
  try {
    const res = await fetch(`${backendUrl()}/dashboard-auth/${path}`, {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', [SERVICE_TOKEN_HEADER]: serviceToken() },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15000),
    });
    const text = await res.text();
    let parsed: any = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    if (!res.ok) {
      const detail = typeof parsed?.detail === 'string' ? parsed.detail : `Authentication service returned HTTP ${res.status}.`;
      return { ok: false, status: res.status, detail };
    }
    return { ok: true, status: res.status, data: parsed as T };
  } catch {
    return { ok: false, status: 503, detail: 'The authentication service could not be reached.' };
  }
}

// Short cache so the several parallel requests of one page do not each hit PostgreSQL.
// Revocation (logout, disable, password change) therefore takes effect within VALIDATE_CACHE_MS.
const VALIDATE_CACHE_MS = 5000;
const validateCache = new Map<string, { at: number; principal: Principal }>();

function cacheKey(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export async function validateToken(token: string | undefined | null): Promise<AuthCallResult<Principal>> {
  if (!token || token.length > 200) return { ok: false, status: 401, detail: 'Not signed in.' };
  const key = cacheKey(token);
  const hit = validateCache.get(key);
  const now = Date.now();
  if (hit && now - hit.at < VALIDATE_CACHE_MS) return { ok: true, status: 200, data: hit.principal };
  const res = await callAuthApi<Principal>('validate', { token });
  if (res.ok) {
    validateCache.set(key, { at: now, principal: res.data });
    if (validateCache.size > 1000) {
      for (const [k, v] of validateCache) if (now - v.at >= VALIDATE_CACHE_MS) validateCache.delete(k);
    }
  } else {
    validateCache.delete(key);
  }
  return res;
}

export function forgetToken(token: string | undefined | null): void {
  if (token) validateCache.delete(cacheKey(token));
}

/**
 * Cross-site request check for state-changing requests. The session cookie is
 * SameSite=Strict as well; this is the second layer.
 */
export function sameOrigin(req: Request): boolean {
  const site = req.headers.get('sec-fetch-site');
  if (site && site !== 'same-origin' && site !== 'none') return false;
  const origin = req.headers.get('origin');
  const host = req.headers.get('host');
  if (!origin || !host) return false;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

export function cookieOptions(maxAgeSeconds: number) {
  return {
    httpOnly: true,
    secure: true, // browsers treat http://localhost (the SSH tunnel) as a secure context
    sameSite: 'strict' as const,
    path: '/',
    maxAge: Math.max(0, Math.floor(maxAgeSeconds)),
  };
}

// ------------------------------------------------------------------
// Captured-credential masking for proxied API responses
// ------------------------------------------------------------------

// A per-process key: the tag lets an investigator see that two masked
// passwords are equal (and keeps "top passwords" counts meaningful) without
// revealing them. Tags change when the dashboard restarts.
const MASK_KEY = crypto.randomBytes(32);
export const MASK_PREFIX = '••••••••';

export function maskPassword(value: string): string {
  if (!value) return value;
  if (value === MASK_PREFIX) return value;
  const tag = crypto.createHmac('sha256', MASK_KEY).update(value, 'utf8').digest('hex').slice(0, 6);
  return `${MASK_PREFIX} #${tag}`;
}

/** Replace every string under a `password` key, at any depth. */
export function maskCredentials(node: unknown): unknown {
  if (Array.isArray(node)) return node.map(maskCredentials);
  if (node && typeof node === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      out[k] = k.toLowerCase() === 'password' && typeof v === 'string' ? maskPassword(v) : maskCredentials(v);
    }
    return out;
  }
  return node;
}
