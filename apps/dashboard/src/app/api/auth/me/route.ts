import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { SESSION_COOKIE, validateToken } from '@/lib/server/auth';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

export async function GET() {
  const res = await validateToken(cookies().get(SESSION_COOKIE)?.value);
  if (!res.ok) return NextResponse.json({ detail: res.detail }, { status: res.status === 401 ? 401 : 503, headers: { 'Cache-Control': 'no-store' } });
  return NextResponse.json(res.data, { headers: { 'Cache-Control': 'no-store' } });
}
