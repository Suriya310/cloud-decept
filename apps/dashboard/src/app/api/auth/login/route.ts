import { NextRequest, NextResponse } from 'next/server';
import { SESSION_COOKIE, callAuthApi, cookieOptions, sameOrigin, Principal } from '@/lib/server/auth';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

export async function POST(req: NextRequest) {
  if (!sameOrigin(req)) return NextResponse.json({ detail: 'Cross-site request refused.' }, { status: 403 });
  let body: any = null;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ detail: 'Invalid request.' }, { status: 400 });
  }
  const username = typeof body?.username === 'string' ? body.username.slice(0, 128) : '';
  const password = typeof body?.password === 'string' ? body.password.slice(0, 1024) : '';
  const res = await callAuthApi<{ token: string; user: Principal }>('login', {
    username,
    password,
    user_agent: (req.headers.get('user-agent') || '').slice(0, 300),
  });
  if (!res.ok) {
    return NextResponse.json({ detail: res.detail }, { status: res.status, headers: { 'Cache-Control': 'no-store' } });
  }
  const maxAge = (new Date(res.data.user.expires_at).getTime() - Date.now()) / 1000;
  const out = NextResponse.json({ user: res.data.user }, { headers: { 'Cache-Control': 'no-store' } });
  out.cookies.set(SESSION_COOKIE, res.data.token, cookieOptions(maxAge));
  return out;
}
