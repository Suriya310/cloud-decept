// Edge cases: invalid input, empty and large results, failing or slow backend, partial data, navigation.
import { test, expect, Route } from '@playwright/test';
import { ADMIN_STATE, LARGE_SOURCE, CASE_50_COMMANDS, explorerTotal, settle, trackErrors, pageFetch } from './helpers';

test.use({ storageState: ADMIN_STATE });

test.describe('invalid identifiers', () => {
  test('malformed session ID is rejected and rendered inertly', async ({ page }) => {
    let dialog = false;
    page.on('dialog', async (d) => { dialog = true; await d.dismiss(); });
    await page.goto('/sessions/%3Cscript%3Ealert(1)%3C%2Fscript%3E');
    await expect(page.getByText('INVALID SESSION ID')).toBeVisible();
    await expect(page.getByRole('button', { name: /retry/i })).toHaveCount(0);
    expect(dialog).toBe(false);
  });
  test('unknown session ID', async ({ page }) => {
    await page.goto('/sessions/zzzzzzzzzzzz');
    await expect(page.getByText('SESSION NOT FOUND')).toBeVisible();
  });
  test('invalid and unknown source IPs', async ({ page }) => {
    await page.goto('/attackers/not-an-ip');
    await expect(page.locator('main')).toContainText('"not-an-ip" is not a valid IP address.');
    await page.goto('/attackers/203.0.113.77');
    await expect(page.locator('main')).toContainText(/No sessions are recorded/i);
  });
  test('API rejects injection-style parameters', async ({ page }) => {
    await page.goto('/');
    for (const q of ["attacker_ip=1.1.1.1'%20OR%201=1", 'sort=drop_table', 'limit=100000', 'start_from=yesterday', 'country=CHINA']) {
      const r = await pageFetch(page, `/api/backend/explorer/sessions?${q}`);
      expect(r.status, q).toBe(400);
    }
  });
});

test('empty result set says so', async ({ page }) => {
  await page.goto('/sessions?attacker_ip=203.0.113.77');
  expect(await explorerTotal(page)).toBe(0);
  await expect(page.getByText('No sessions match these filters.').first()).toBeVisible();
  await expect(page.getByTestId('explorer-export')).toHaveClass(/pointer-events-none/);
});

test('large source: paged, never loads everything into the browser', async ({ page }) => {
  const errors = trackErrors(page);
  const t0 = Date.now();
  await page.goto(`/sessions?attacker_ip=${LARGE_SOURCE}&limit=500`);
  const total = await explorerTotal(page);
  expect(total).toBeGreaterThan(20000);
  expect(Date.now() - t0).toBeLessThan(20_000);
  expect(await page.locator('table tbody tr').count()).toBeLessThanOrEqual(500);
  await page.getByRole('button', { name: 'Last' }).click();
  await expect(page.locator('[aria-live]').first()).toContainText(`${total.toLocaleString('en-US')} matching`);
  await expect(page.locator('[aria-live]').first()).toContainText(new RegExp(`–${total.toLocaleString('en-US')} of`));
  expect(errors).toEqual([]);
});

test.describe('backend failures (simulated at the browser)', () => {
  const fail = (status: number, detail: string) => (route: Route) =>
    route.fulfill({ status, contentType: 'application/json', body: JSON.stringify({ detail }) });

  test('backend unavailable: errors and dashes, not zeros', async ({ page }) => {
    const errors = trackErrors(page);
    await page.route('**/api/backend/**', fail(502, 'The backend service could not be reached.'));
    await page.goto('/');
    await settle(page, 3000);
    const header = page.locator('header');
    await expect(header).toContainText(/unreachable|error/i);
    const main = await page.locator('main').innerText();
    expect(main).toMatch(/failed|could not|unavailable|error/i);
    await page.goto('/sessions');
    await expect(page.getByText('Could not load sessions.')).toBeVisible();
    expect(errors).toEqual([]);
  });

  test('slow backend: shows loading, then the data', async ({ page }) => {
    await page.route('**/api/backend/explorer/sessions?**', async (route) => {
      await new Promise((r) => setTimeout(r, 6000));
      await route.continue();
    });
    await page.goto('/sessions');
    await expect(page.locator('[aria-live]').first()).toContainText('Loading…');
    await expect(page.locator('[aria-live]').first()).toContainText('matching sessions', { timeout: 30_000 });
  });

  test('gateway timeout is reported as a failure', async ({ page }) => {
    await page.route('**/api/backend/explorer/sessions?**', fail(504, 'The backend service did not respond in time.'));
    await page.goto('/sessions');
    await expect(page.getByText('Could not load sessions.')).toBeVisible();
    await page.goto(`/sessions/${CASE_50_COMMANDS}`);
    await page.route(`**/api/backend/sessions/${CASE_50_COMMANDS}`, fail(504, 'timeout'));
    await page.reload();
    await expect(page.locator('main')).toContainText(/504|could not|failed|error/i);
  });

  test('failed export stays on the page and says nothing was downloaded', async ({ page }) => {
    await page.route('**/explorer/sessions/export.csv**', fail(500, 'export failed upstream'));
    await page.goto(`/sessions?attacker_ip=${LARGE_SOURCE}&has_commands=true`);
    await explorerTotal(page);
    const before = page.url();
    await page.getByTestId('explorer-export').click();
    await expect(page.getByTestId('export-error')).toContainText('Export failed: HTTP 500 - export failed upstream. Nothing was downloaded.');
    expect(page.url()).toBe(before);
  });

  test('missing fields render as unknown, not as invented values', async ({ page }) => {
    const errors = trackErrors(page);
    await page.route('**/api/backend/explorer/sessions?**', async (route) => {
      const res = await route.fetch();
      const body = await res.json();
      body.items = (body.items || []).slice(0, 3).map((it: any, i: number) => {
        const copy = { ...it };
        delete copy.country; delete copy.attacker_ip; delete copy.skill_level; delete copy.duration_seconds;
        if (i === 1) { delete copy.start_time; delete copy.command_count; }
        return copy;
      });
      await route.fulfill({ response: res, json: body });
    });
    await page.goto('/sessions');
    await expect(page.locator('table tbody tr')).toHaveCount(3);
    const text = await page.locator('table tbody').innerText();
    expect(text).not.toMatch(/undefined|NaN|null|Invalid Date/);
    expect(errors).toEqual([]);
  });
});

test('direct navigation and refresh keep filters and the case', async ({ page }) => {
  await page.goto(`/sessions?attacker_ip=${LARGE_SOURCE}&has_commands=true&sort=start_time&order=asc`);
  const t1 = await explorerTotal(page);
  await page.reload();
  expect(await explorerTotal(page)).toBe(t1);
  await expect(page.getByLabel('Command events')).toHaveValue('true');
  await page.goto(`/sessions/${CASE_50_COMMANDS}`);
  await page.reload();
  await expect(page.locator('[role="button"]', { hasText: 'COMMAND RECORDED' })).toHaveCount(50);
  await page.goBack();
  await expect(page).toHaveURL(/has_commands=true/);
});

test('deception page lists recorded decisions separately from the preview', async ({ page }) => {
  await page.goto('/adaptations');
  const section = page.getByTestId('recorded-deception');
  await expect(section).toBeVisible();
  await expect(section.getByText(/Recorded decisions/)).toBeVisible();
  // Either an honest empty state or a table; never a claim of an environment change without a record.
  await expect(section.getByTestId('recorded-deception-empty').or(section.locator('table'))).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText('PREVIEW ONLY')).toBeVisible();
});

test('overview newest sessions match the explorer total', async ({ page }) => {
  await page.goto('/settings');
  const r = await pageFetch(page, '/api/backend/explorer/overview-recent?hours=87600');
  const e = await pageFetch(page, '/api/backend/explorer/sessions?source=external&sort=start_time&order=desc&limit=8&offset=0');
  expect(r.status).toBe(200);
  expect(r.json.total).toBe(e.json.total);
  expect(r.json.items.map((i: any) => i.session_id)).toEqual(e.json.items.map((i: any) => i.session_id));
});
