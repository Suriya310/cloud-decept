// G9b: click every visible control on every page and record what happened.
// Destructive or chargeable controls are not clicked for real: "Analyse with AI"
// is answered by a mocked 503, and "Sign out" / reveal are covered in auth.spec.ts.
import { test, expect, Page } from '@playwright/test';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { ADMIN_STATE, ROUTES, CASE_50_COMMANDS, LARGE_SOURCE, settle } from './helpers';

test.use({ storageState: ADMIN_STATE });

const PAGES = [...ROUTES, `/sessions/${CASE_50_COMMANDS}`, `/attackers/${LARGE_SOURCE}`];
const SKIP = /^(sign out)$/i;
const results: any[] = [];

async function snapshot(page: Page) {
  const text = await page.locator('main').innerText().catch(() => '');
  // HTML, not just text: map layers, toggles and expanded rows often change markup only.
  const html = await page.locator('main').innerHTML().catch(() => '');
  return { url: page.url(), hash: crypto.createHash('sha1').update(html.replace(/\d{2}:\d{2}:\d{2}/g, '')).digest('hex').slice(0, 10), len: text.length };
}

async function controls(page: Page) {
  return page.evaluate(() => {
    const out: { kind: string; label: string; idx: number; href?: string }[] = [];
    const els = Array.from(document.querySelectorAll('header button, header select, main button, main select, main input[type=checkbox], main [role=button]'));
    const seen = new Map<string, number>();
    els.forEach((el) => {
      const h = el as HTMLElement;
      const r = h.getBoundingClientRect();
      if (!r.width || !r.height || (el as HTMLButtonElement).disabled) return;
      const label = (h.getAttribute('aria-label') || h.innerText || h.getAttribute('title') || (el as HTMLInputElement).name || el.tagName)
        .trim().replace(/\s+/g, ' ').replace(/\d[\d,.]*/g, 'N').slice(0, 60);
      const kind = el.tagName === 'SELECT' ? 'select' : (el as HTMLInputElement).type === 'checkbox' ? 'checkbox' : h.getAttribute('role') === 'button' && el.tagName !== 'BUTTON' ? 'row' : 'button';
      const key = kind + label;
      const n = (seen.get(key) || 0) + 1;
      seen.set(key, n);
      if (kind === 'row' && n > 1) return; // repeated rows: one sample each
      if (n > 1 && /^N$|^$/.test(label)) return;
      out.push({ kind, label, idx: n - 1 });
    });
    // In-page links: one per distinct target pattern (ids and IPs collapsed), so a table of
    // 50 session links is one row, not 50.
    const pats = new Set<string>();
    Array.from(document.querySelectorAll('main a[href]')).forEach((a) => {
      const h = a as HTMLAnchorElement;
      const r = h.getBoundingClientRect();
      if (!r.width || !r.height) return;
      const href = h.getAttribute('href') || '';
      if (!href.startsWith('/') && !href.startsWith('?')) return;
      const pat = href.replace(/[0-9a-f]{12}/gi, ':id').replace(/\d+\.\d+\.\d+\.\d+/g, ':ip').replace(/=[^&]*/g, '=…');
      if (pats.has(pat)) return;
      pats.add(pat);
      out.push({ kind: 'link', label: pat, idx: 0, href });
    });
    return out;
  });
}

for (const path of PAGES) {
  test(`controls on ${path}`, async ({ page }) => {
    test.setTimeout(1_200_000);
    const pageErrors: string[] = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));
    await page.route('**/ai-analysis', (r) => r.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ detail: 'mocked: AI provider unavailable (test)' }) }));
    // Record which API calls each control makes (path without query values, method, status).
    let calls: string[] = [];
    page.on('response', (r) => {
      const u = new URL(r.url());
      if (!u.pathname.startsWith('/api/')) return;
      const q = Array.from(u.searchParams.keys()).sort().join(',');
      calls.push(`${r.request().method()} ${u.pathname.replace(/[0-9a-f]{12}/gi, ':id').replace(/\d+\.\d+\.\d+\.\d+/g, ':ip')}${q ? '?' + q : ''} ${r.status()}`);
    });
    await page.goto(path);
    await settle(page, 2000);
    const list = await controls(page);
    for (const c of list) {
      if (SKIP.test(c.label)) continue;
      // Fresh page for every control, so one control's state (an overlay, a filter) cannot block the next.
      await page.goto(path);
      await settle(page, 1200);
      const before = await snapshot(page);
      calls = [];
      const errCount = pageErrors.length;
      const sel = c.kind === 'select' ? 'select' : c.kind === 'checkbox' ? 'main input[type=checkbox]' : c.kind === 'row' ? 'main [role=button]:not(button)' : 'header button, main button';
      // filter({ visible }) needs Playwright 1.51+; 1.49 ignores it, so use :visible on each selector part.
      const loc = page.locator(sel.split(", ").map((s) => s + ":visible").join(", "));
      let target: any = c.kind === 'link' ? page.locator(`main a[href="${c.href}"]:visible`).first() : null;
      if (target && !(await target.count())) target = null;
      const n = target ? 0 : await loc.count();
      let k = 0;
      for (let i = 0; i < n; i++) {
        const el = loc.nth(i);
        const lab = ((await el.getAttribute('aria-label')) || (await el.innerText().catch(() => '')) || (await el.getAttribute('title')) || (await el.getAttribute('name')) || (c.kind === 'select' ? 'SELECT' : c.kind === 'checkbox' ? 'INPUT' : 'BUTTON'))
          .trim().replace(/\s+/g, ' ').replace(/\d[\d,.]*/g, 'N').slice(0, 60);
        if (lab === c.label) { if (k === c.idx) { target = el; break; } k++; }
      }
      let outcome = 'not present after reload (state-dependent control)';
      let ok = true;
      if (target) {
        try {
          if (c.kind === 'select') {
            const opts = await target.locator('option').evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value));
            const cur = await target.inputValue();
            const next = opts.find((v) => v !== cur);
            if (next !== undefined) await target.selectOption(next);
          } else if (c.kind === 'checkbox') {
            await target.click({ timeout: 5000 });
          } else {
            await target.click({ timeout: 5000 });
          }
          await page.waitForTimeout(1200);
          const after = await snapshot(page);
          outcome = after.url !== before.url ? `navigated to ${new URL(after.url).pathname}${new URL(after.url).search}`
            : after.hash !== before.hash ? 'content changed' : 'no visible change in main';
          if (after.len < 20) { ok = false; outcome += ' (page went blank)'; }
          if (await page.getByText('Application error').count()) { ok = false; outcome += ' (application error)'; }
        } catch (e: any) {
          ok = false;
          outcome = `click failed: ${String(e.message).split('\n')[0].slice(0, 120)}`;
        }
      }
      if (pageErrors.length > errCount) { ok = false; outcome += ` (page error: ${pageErrors[pageErrors.length - 1].slice(0, 100)})`; }
      const endpoints = Array.from(new Set(calls)).slice(0, 12);
      if (endpoints.some((e) => / 5\d\d$/.test(e) && !/ai-analysis/.test(e))) { ok = false; outcome += ' (API 5xx)'; }
      results.push({ page: path, kind: c.kind, label: c.label, outcome, endpoints, ok });
    }
    fs.writeFileSync(`results/buttons-${path.replace(/[^a-z0-9]+/gi, '_')}.json`, JSON.stringify(results.filter((r) => r.page === path), null, 2));
    expect(results.filter((r) => r.page === path && !r.ok), 'controls that failed').toEqual([]);
  });
}

test('every sidebar link opens its page', async ({ page }) => {
  await page.goto('/');
  const links = await page.locator('aside a[href^="/"]').evaluateAll((as) => as.map((a) => [(a as HTMLElement).innerText.trim(), a.getAttribute('href')]));
  const out: any[] = [];
  for (const [label, href] of links) {
    await page.locator(`aside a[href="${href}"]`).first().click();
    await expect.poll(() => new URL(page.url()).pathname).toBe(href);
    await settle(page, 500);
    const h1 = await page.locator('h1').first().innerText().catch(() => '');
    out.push({ page: 'sidebar', kind: 'link', label, outcome: `navigated to ${href}; h1 "${h1}"`, ok: !!h1 });
  }
  fs.writeFileSync('results/buttons-sidebar.json', JSON.stringify(out, null, 2));
  expect(out.filter((r) => !r.ok)).toEqual([]);
});
