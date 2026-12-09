// G9a authentication and authorization, in the browser.
import { test, expect } from '@playwright/test';
import { ADMIN_STATE, VIEWER_STATE, CASE_50_COMMANDS, settle, pageFetch } from './helpers';

test.describe('signed out', () => {
  test('every page redirects to the sign-in page and keeps the target', async ({ page }) => {
    for (const path of ['/', '/sessions?attacker_ip=1.2.3.4', `/sessions/${CASE_50_COMMANDS}`, '/settings']) {
      await page.goto(path);
      await expect(page).toHaveURL(/\/login/);
      if (path !== '/') expect(new URL(page.url()).searchParams.get('next')).toBe(path);
    }
  });

  test('API calls are refused without a session', async ({ request }) => {
    for (const p of ['/api/backend/stats', '/api/backend/explorer/sessions', '/api/adaptive/strategies', '/api/auth/me']) {
      expect((await request.get(p)).status(), p).toBe(401);
    }
  });

  test('wrong password shows a generic error', async ({ page }) => {
    await page.goto('/login');
    await page.getByLabel('Username').fill('g9viewer-nonexistent');
    await page.getByLabel('Password').fill('not the password');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByTestId('login-error')).toHaveText('Invalid username or password.');
    await expect(page.getByLabel('Password')).toHaveValue('');
  });

  test('sign in returns to the requested page, sign out ends the session', async ({ page, context }) => {
    await page.goto('/sessions?has_commands=true');
    await expect(page).toHaveURL(/\/login/);
    await page.getByLabel('Username').fill('g9viewer');
    await page.getByLabel('Password').fill(process.env.E2E_VIEWER_PW!);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).toHaveURL(/\/sessions\?has_commands=true$/);
    await expect(page.getByTestId('current-user')).toContainText('g9viewer');
    const cookie = (await context.cookies()).find((c) => c.name === 'cd_session')!;
    expect(cookie.httpOnly).toBe(true);
    expect(cookie.secure).toBe(true);
    expect(cookie.sameSite).toBe('Strict');
    expect(await page.evaluate(() => document.cookie)).not.toContain('cd_session');
    await page.getByTestId('sign-out').click();
    await expect(page).toHaveURL(/\/login\?reason=signed_out/);
    await expect(page.getByText('You have signed out.')).toBeVisible();
    // The old cookie value no longer works anywhere
    await context.addCookies([cookie]);
    expect((await pageFetch(page, '/api/backend/stats')).status).toBe(401);
  });

  test('a next= pointing off-site is ignored', async ({ page }) => {
    await page.goto('/login?next=//evil.example/x');
    await page.getByLabel('Username').fill('g9viewer');
    await page.getByLabel('Password').fill(process.env.E2E_VIEWER_PW!);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).toHaveURL(/127\.0\.0\.1:3001\/$/);
    await page.getByTestId('sign-out').click();
  });
});

test.describe('expired or revoked session', () => {
  test('a revoked session sends an open page back to sign-in on its next request', async ({ browser }) => {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await page.goto('/login');
    await page.getByLabel('Username').fill('g9viewer');
    await page.getByLabel('Password').fill(process.env.E2E_VIEWER_PW!);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).toHaveURL(/127\.0\.0\.1:3001\/$/);
    await settle(page);
    // Revoke server-side from a separate client holding a copy of the cookie; this browser keeps its cookie.
    const cookie = (await ctx.cookies()).find((c) => c.name === 'cd_session')!;
    const other = await (await import('@playwright/test')).request.newContext({
      extraHTTPHeaders: { Origin: 'http://127.0.0.1:3001', Cookie: `cd_session=${cookie.value}` },
    });
    const r = await other.post('http://127.0.0.1:3001/api/auth/logout');
    expect(r.ok()).toBeTruthy();
    await other.dispose();
    await page.waitForTimeout(5500); // validation cache window
    // The open page may already have been redirected by its own refresh; either way it must end at sign-in.
    await page.goto('/sessions').catch(() => {});
    await expect(page).toHaveURL(/\/login\?.*reason=expired/);
    await expect(page.getByText('Your session has ended. Sign in again to continue.')).toBeVisible();
    await ctx.close();
  });
});

test.describe('viewer', () => {
  test.use({ storageState: VIEWER_STATE });
  test('passwords are masked and the reveal control is not offered', async ({ page }) => {
    await page.goto(`/sessions/${CASE_50_COMMANDS}`);
    await page.getByRole('button', { name: /^AUTHENTICATION/ }).click();
    await expect(page.getByTestId('reveal-admin-only')).toBeVisible();
    await expect(page.getByTestId('reveal-passwords')).toHaveCount(0);
    await expect(page.locator('td', { hasText: /^•••••••• #[0-9a-f]{6}$/ }).first()).toBeVisible();
    const res = await pageFetch(page, '/api/credentials/reveal', { method: 'POST', body: { session_id: CASE_50_COMMANDS } });
    expect(res.status).toBe(403);
  });

  test('the authentication page has no client-side password toggle', async ({ page }) => {
    await page.goto('/auth');
    await settle(page);
    await expect(page.getByTestId('passwords-masked-note')).toBeVisible();
    await expect(page.getByRole('button', { name: /show passwords/i })).toHaveCount(0);
    await expect(page.locator('main')).toContainText(/•••••••• #[0-9a-f]{6}/, { timeout: 30_000 });
  });
});

test.describe('admin', () => {
  test.use({ storageState: ADMIN_STATE });
  test('reveal shows raw values from the audited endpoint and can be masked again', async ({ page }) => {
    await page.goto(`/sessions/${CASE_50_COMMANDS}`);
    await page.getByRole('button', { name: /^AUTHENTICATION/ }).click();
    const cell = page.locator('td span', { hasText: /^•••••••• #[0-9a-f]{6}$/ }).first();
    await expect(cell).toBeVisible();
    const [resp] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith('/api/credentials/reveal')),
      page.getByTestId('reveal-passwords').click(),
    ]);
    expect(resp.status()).toBe(200);
    await expect(page.getByTestId('reveal-passwords')).toContainText('Mask passwords');
    await expect(page.locator('td span', { hasText: /^•••••••• #/ })).toHaveCount(0);
    await page.getByTestId('reveal-passwords').click();
    await expect(page.locator('td span', { hasText: /^•••••••• #/ }).first()).toBeVisible();
  });

  test('blocked routes stay blocked for admins too', async ({ page }) => {
    await page.goto('/');
    expect((await pageFetch(page, '/api/backend/stats')).status).toBe(200); // the session itself is valid
    expect((await pageFetch(page, `/api/backend/sessions/${CASE_50_COMMANDS}/deception/apply`, { method: 'POST' })).status).toBe(404);
    expect((await pageFetch(page, `/api/backend/sessions/${CASE_50_COMMANDS}/deception/decide`, { method: 'POST' })).status).toBe(404);
    expect((await pageFetch(page, '/api/collector/ingest', { method: 'POST', body: {} })).status).toBe(404);
    expect((await pageFetch(page, `/api/backend/sessions/${CASE_50_COMMANDS}/summary`, { method: 'POST' })).status).toBe(404);
    expect((await pageFetch(page, `/api/adaptive/session/${CASE_50_COMMANDS}`, { method: 'DELETE' })).status).toBe(405);
  });
});
