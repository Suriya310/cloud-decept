import { Page, expect } from '@playwright/test';

export const ADMIN_STATE = 'results/state-admin.json';
export const VIEWER_STATE = 'results/state-viewer.json';

export const ROUTES = [
  '/', '/sessions', '/attackers', '/commands', '/auth', '/threat-intel', '/mitre',
  '/analytics', '/adaptations', '/settings',
];

// Real sessions and sources used by the journeys (read-only).
export const CASE_50_COMMANDS = '2d034c0a16be';
export const CASE_WITH_AI_RUNS = '7dc9eb4962c5';
export const LARGE_SOURCE = '47.84.5.135';
export const SMALL_SOURCE = '106.195.40.123';

/** Parse "25,544"-style numbers. */
export const num = (s: string | null | undefined) => Number(String(s ?? '').replace(/[^0-9]/g, ''));

/** The live-event stream keeps the network busy, so "networkidle" never fires; wait for loaders instead. */
export async function settle(page: Page, ms = 1200) {
  await page.waitForLoadState('domcontentloaded');
  await page.waitForFunction(() => !document.body.innerText.includes('Loading…'), null, { timeout: 30_000 }).catch(() => {});
  await page.waitForTimeout(ms);
}

export function trackErrors(page: Page) {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  return errors;
}

export async function noHorizontalOverflow(page: Page) {
  const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(over, 'page-level horizontal overflow (px)').toBeLessThanOrEqual(1);
}

export async function explorerTotal(page: Page): Promise<number> {
  const summary = page.getByText(/matching sessions \(exact count\)|No sessions match these filters\./).first();
  await expect(summary).toBeVisible();
  const t = await summary.innerText();
  if (/No sessions match/.test(t)) return 0;
  const m = /of\s+([\d,]+)\s+matching/.exec(await summary.evaluate((el) => (el.closest('[aria-live]') as HTMLElement)?.innerText || ''));
  return m ? num(m[1]) : NaN;
}

/**
 * Same-origin fetch from inside the page. Playwright's APIRequestContext does not send
 * Secure cookies over http://127.0.0.1, while a real browser does; this uses the browser.
 */
export async function pageFetch(page: Page, path: string, init?: { method?: string; body?: unknown }) {
  return page.evaluate(async ({ path, init }) => {
    const r = await fetch(path, {
      method: init?.method || 'GET',
      headers: init?.body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
      body: init?.body !== undefined ? JSON.stringify(init.body) : undefined,
      cache: 'no-store',
    });
    const text = await r.text();
    let json: any = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: r.status, json };
  }, { path, init });
}
