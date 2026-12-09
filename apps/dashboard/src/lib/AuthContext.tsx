'use client';

import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from 'react';

export type DashboardUser = { username: string; role: 'viewer' | 'admin'; expires_at: string; idle_expires_at: string };

type AuthState = {
  user: DashboardUser | null;
  loading: boolean;
  error: string | null;
  signOut: () => Promise<void>;
};

const AuthContext = createContext<AuthState>({ user: null, loading: true, error: null, signOut: async () => {} });

export function redirectToLogin(reason: 'expired' | 'signed_out' = 'expired') {
  if (typeof window === 'undefined') return;
  if (window.location.pathname === '/login') return;
  const next = window.location.pathname + window.location.search;
  const q = new URLSearchParams({ reason });
  if (next && next !== '/') q.set('next', next);
  window.location.assign('/login?' + q.toString());
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<DashboardUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/auth/me', { cache: 'no-store' })
      .then(async (r) => {
        if (cancelled) return;
        if (r.status === 401) return redirectToLogin('expired');
        if (!r.ok) {
          setError(`Could not confirm your sign-in (HTTP ${r.status}).`);
          return;
        }
        setUser(await r.json());
      })
      .catch(() => !cancelled && setError('Could not confirm your sign-in.'))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, []);

  const signOut = useCallback(async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST', cache: 'no-store' });
    } finally {
      window.location.assign('/login?reason=signed_out');
    }
  }, []);

  return <AuthContext.Provider value={{ user, loading, error, signOut }}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  return useContext(AuthContext);
}
