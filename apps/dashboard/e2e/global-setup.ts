import { request, FullConfig } from '@playwright/test';
import fs from 'node:fs';

// Signs in once per role and saves the cookies, so the suite does not trip the login rate limit.
export default async function globalSetup(config: FullConfig) {
  const baseURL = config.projects[0].use.baseURL as string;
  fs.mkdirSync('results', { recursive: true });
  for (const role of ['admin', 'viewer'] as const) {
    const username = role === 'admin' ? 'g9admin' : 'g9viewer';
    const password = process.env[role === 'admin' ? 'E2E_ADMIN_PW' : 'E2E_VIEWER_PW'];
    if (!password) throw new Error(`E2E_${role.toUpperCase()}_PW is not set`);
    const ctx = await request.newContext({ baseURL, extraHTTPHeaders: { Origin: baseURL } });
    const res = await ctx.post('/api/auth/login', { data: { username, password } });
    if (!res.ok()) throw new Error(`login ${username} failed: HTTP ${res.status()} ${await res.text()}`);
    await ctx.storageState({ path: `results/state-${role}.json` });
    await ctx.dispose();
  }
}
