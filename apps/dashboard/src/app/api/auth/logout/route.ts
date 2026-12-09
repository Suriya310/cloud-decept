import { cookies } from 'next/headers';
import { NextRequest, NextResponse } from 'next/server';
import { SESSION_COOKIE, callAuthApi, cookieOptions, forgetToken, sameOrigin } from '@/lib/server/auth';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

export async function POST(req: NextRequest) {
  if (!sameOrigin(req)) return NextResponse.json({ detail: 'Cross-site request refused.' }, { status: 403 });
  const token = cookies().get(SESSION_COOKIE)?.value;
  if (token) {
    forgetToken(token);
    await callAuthApi('logout', { token });
  }
  const out = NextResponse.json({ status: 'signed_out' }, { headers: { 'Cache-Control': 'no-store' } });
  out.cookies.set(SESSION_COOKIE, '', cookieOptions(0));
  return out;
}
