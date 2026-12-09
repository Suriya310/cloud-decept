'use client';

import { FormEvent, Suspense, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { Shield, Loader2 } from 'lucide-react';

const REASONS: Record<string, string> = {
  expired: 'Your session has ended. Sign in again to continue.',
  signed_out: 'You have signed out.',
};

function safeNext(raw: string | null): string {
  // Only same-site relative paths; never an absolute or protocol-relative URL.
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\') || raw.startsWith('/login')) return '/';
  return raw;
}

function LoginForm() {
  const params = useSearchParams();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reason = params.get('reason');

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
        cache: 'no-store',
      });
      if (res.ok) {
        window.location.assign(safeNext(params.get('next')));
        return;
      }
      const data = await res.json().catch(() => null);
      setError(typeof data?.detail === 'string' ? data.detail : `Sign-in failed (HTTP ${res.status}).`);
      setPassword('');
    } catch {
      setError('The dashboard server could not be reached.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center px-4">
      <form onSubmit={submit} className="w-full max-w-sm card p-6 space-y-5" aria-labelledby="login-title">
        <div className="flex items-center gap-3">
          <Shield className="w-6 h-6 text-cyan-400" aria-hidden="true" />
          <div>
            <h1 id="login-title" className="text-lg font-semibold text-slate-100">CloudDecept</h1>
            <p className="text-xs text-slate-400">Sign in to the investigation dashboard</p>
          </div>
        </div>
        {reason && REASONS[reason] && !error && (
          <p className="text-sm text-slate-300 bg-slate-800/60 border border-slate-700 rounded px-3 py-2" role="status">
            {REASONS[reason]}
          </p>
        )}
        {error && (
          <p className="text-sm text-red-300 bg-red-950/40 border border-red-900 rounded px-3 py-2" role="alert" data-testid="login-error">
            {error}
          </p>
        )}
        <label className="block space-y-1">
          <span className="text-xs text-slate-400">Username</span>
          <input
            name="username"
            autoComplete="username"
            required
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="w-full rounded bg-slate-900 border border-slate-700 px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </label>
        <label className="block space-y-1">
          <span className="text-xs text-slate-400">Password</span>
          <input
            name="password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded bg-slate-900 border border-slate-700 px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </label>
        <button
          type="submit"
          disabled={busy}
          className="w-full flex items-center justify-center gap-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 px-3 py-2 text-sm font-medium text-white"
        >
          {busy && <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />}
          Sign in
        </button>
        <p className="text-[11px] text-slate-500 leading-relaxed">
          Accounts are created by an administrator on the server. After 5 failed attempts an account is locked for 15 minutes.
        </p>
      </form>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={null}>
      <LoginForm />
    </Suspense>
  );
}
