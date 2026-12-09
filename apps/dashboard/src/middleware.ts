// Page protection (G9a). Every page except /login requires a valid server-side
// session. API routes are not matched here: each /api route handler validates
// the session itself (see lib/server/auth.ts).
import { NextRequest, NextResponse } from 'next/server';

const SESSION_COOKIE = 'cd_session';

function loginRedirect(req: NextRequest, reason?: string) {
  const url = req.nextUrl.clone();
  url.pathname = '/login';
  url.search = '';
  const next = req.nextUrl.pathname + req.nextUrl.search;
  if (next && next !== '/') url.searchParams.set('next', next);
  if (reason) url.searchParams.set('reason', reason);
  const res = NextResponse.redirect(url);
  if (req.cookies.get(SESSION_COOKIE)) res.cookies.delete(SESSION_COOKIE);
  return res;
}

export async function middleware(req: NextRequest) {
  const token = req.cookies.get(SESSION_COOKIE)?.value;
  if (!token) return loginRedirect(req);

  const serviceToken = process.env.DASHBOARD_SERVICE_TOKEN || '';
  if (serviceToken.length < 32) {
    return new NextResponse('Dashboard authentication is not configured (DASHBOARD_SERVICE_TOKEN is missing).', {
      status: 503,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }
  const backend = process.env.BACKEND_URL || process.env.NEXT_PUBLIC_BACKEND_URL || 'http://backend-api:8004';
  let res: Response;
  try {
    res = await fetch(`${backend}/dashboard-auth/validate`, {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-CD-Service-Token': serviceToken },
      body: JSON.stringify({ token }),
      signal: AbortSignal.timeout(10000),
    });
  } catch {
    return new NextResponse('The authentication service could not be reached. Try again shortly.', {
      status: 503,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Retry-After': '10' },
    });
  }
  if (res.status === 401) return loginRedirect(req, 'expired');
  if (!res.ok) {
    return new NextResponse(`The authentication service returned HTTP ${res.status}.`, {
      status: 503,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }
  const out = NextResponse.next();
  out.headers.set('Cache-Control', 'no-store');
  return out;
}

export const config = {
  matcher: ['/((?!api/|login|_next/static|_next/image|favicon\\.ico).*)'],
};
