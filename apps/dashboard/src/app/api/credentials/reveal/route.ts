// Raw captured passwords for one session: admin only, audited by the API (G9a).
import { cookies } from 'next/headers';
import { NextRequest, NextResponse } from 'next/server';
import { SESSION_COOKIE, callAuthApi, sameOrigin } from '@/lib/server/auth';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

const SID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export async function POST(req: NextRequest) {
  if (!sameOrigin(req)) return NextResponse.json({ detail: 'Cross-site request refused.' }, { status: 403 });
  let body: any = null;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ detail: 'Invalid request.' }, { status: 400 });
  }
  const sessionId = typeof body?.session_id === 'string' ? body.session_id : '';
  if (!SID.test(sessionId)) return NextResponse.json({ detail: 'Invalid session_id format' }, { status: 400 });
  const token = cookies().get(SESSION_COOKIE)?.value || '';
  // The API re-validates the session and re-reads the role from the database; it never trusts a role from here.
  const res = await callAuthApi<unknown>('credential-reveal', { token, session_id: sessionId });
  if (!res.ok) return NextResponse.json({ detail: res.detail }, { status: res.status, headers: { 'Cache-Control': 'no-store' } });
  return NextResponse.json(res.data, { headers: { 'Cache-Control': 'no-store' } });
}
