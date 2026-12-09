// Authenticated, allow-listed proxy to the internal services (G9a).
// Replaces the open next.config rewrites, which forwarded any method and path.
import http from 'node:http';
import { Readable } from 'node:stream';
import { cookies } from 'next/headers';
import { NextRequest, NextResponse } from 'next/server';
import { SESSION_COOKIE, maskCredentials, sameOrigin, validateToken } from '@/lib/server/auth';
import { DEFAULT_TIMEOUT_MS, SERVICE_URL_ENV, Service, matchRule } from '@/lib/server/proxyAllowlist';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

const PASS_RESPONSE_HEADERS = ['content-type', 'content-disposition', 'cache-control', 'x-total-count', 'x-exported-count'];
const MAX_BODY_BYTES = 64 * 1024;

function json(status: number, detail: string, extra?: Record<string, string>) {
  return NextResponse.json({ detail }, { status, headers: { 'Cache-Control': 'no-store', ...extra } });
}

function serviceBase(service: Service): string {
  const cfg = SERVICE_URL_ENV[service];
  for (const e of cfg.envs) if (process.env[e]) return process.env[e] as string;
  return cfg.fallback;
}

type Upstream = { status: number; headers: http.IncomingHttpHeaders; body: http.IncomingMessage };

function forward(url: URL, method: string, headers: Record<string, string>, body: Buffer | null, timeoutMs: number, signal: AbortSignal): Promise<Upstream> {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers, signal }, (res) =>
      resolve({ status: res.statusCode || 502, headers: res.headers, body: res }),
    );
    if (timeoutMs > 0) {
      req.setTimeout(timeoutMs, () => req.destroy(Object.assign(new Error('upstream timeout'), { code: 'UPSTREAM_TIMEOUT' })));
    }
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function handle(req: NextRequest, ctx: { params: { service: string; path: string[] } }) {
  const method = req.method.toUpperCase();
  const service = ctx.params.service;
  const segments = (ctx.params.path || []).map((s) => decodeURIComponent(s));
  if (segments.some((s) => s.includes('/') || s === '..' || s === '.')) return json(404, 'Not found');
  const path = '/' + segments.join('/');

  const rule = matchRule(service, method, path);
  if (!rule) return json(404, 'Not found');

  if (method !== 'GET' && !sameOrigin(req)) return json(403, 'Cross-site request refused.');

  const auth = await validateToken(cookies().get(SESSION_COOKIE)?.value);
  if (!auth.ok) {
    return json(auth.status === 401 ? 401 : 503, auth.detail);
  }

  let body: Buffer | null = null;
  if (method === 'POST') {
    const buf = Buffer.from(await req.arrayBuffer());
    if (buf.length > MAX_BODY_BYTES) return json(413, 'Request body too large.');
    body = buf.length ? buf : null;
  }

  const target = new URL(serviceBase(rule.service as Service));
  target.pathname = segments.map((s) => encodeURIComponent(s)).join('/').replace(/^/, '/');
  target.search = req.nextUrl.search;

  const headers: Record<string, string> = { accept: req.headers.get('accept') || '*/*' };
  const ct = req.headers.get('content-type');
  if (ct) headers['content-type'] = ct;
  if (body) headers['content-length'] = String(body.length);
  const lastEventId = req.headers.get('last-event-id');
  if (lastEventId) headers['last-event-id'] = lastEventId;

  let upstream: Upstream;
  try {
    upstream = await forward(target, method, headers, body, rule.timeoutMs ?? DEFAULT_TIMEOUT_MS, req.signal);
  } catch (e: any) {
    if (e?.code === 'UPSTREAM_TIMEOUT') return json(504, `The ${service} service did not respond in time.`);
    return json(502, `The ${service} service could not be reached.`);
  }

  const outHeaders = new Headers({ 'Cache-Control': 'no-store' });
  for (const h of PASS_RESPONSE_HEADERS) {
    const v = upstream.headers[h];
    if (typeof v === 'string') outHeaders.set(h, v);
  }
  if (rule.stream && upstream.headers['content-type']?.includes('text/event-stream')) {
    outHeaders.set('X-Accel-Buffering', 'no');
  }

  const contentType = String(upstream.headers['content-type'] || '');
  // Captured passwords never leave the proxy in clear text (raw values: /api/credentials/reveal, admin only).
  if (rule.service === 'backend' && contentType.includes('application/json')) {
    const chunks: Buffer[] = [];
    for await (const c of upstream.body) chunks.push(c as Buffer);
    const text = Buffer.concat(chunks).toString('utf8');
    let payload: string = text;
    try {
      payload = JSON.stringify(maskCredentials(JSON.parse(text)));
    } catch {
      payload = text;
    }
    outHeaders.delete('content-length');
    return new NextResponse(payload, { status: upstream.status, headers: outHeaders });
  }

  return new NextResponse(Readable.toWeb(upstream.body) as unknown as ReadableStream, {
    status: upstream.status,
    headers: outHeaders,
  });
}

export const GET = handle;
export const POST = handle;
export async function PUT() {
  return json(405, 'Method not allowed');
}
export const DELETE = PUT;
export const PATCH = PUT;
