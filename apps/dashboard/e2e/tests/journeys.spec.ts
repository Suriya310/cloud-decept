// The six G8 journeys (A-F), automated against real, read-only data.
import { test, expect } from '@playwright/test';
import fs from 'node:fs';
import { ADMIN_STATE, CASE_50_COMMANDS, CASE_WITH_AI_RUNS, LARGE_SOURCE, explorerTotal, num, settle, trackErrors, pageFetch } from './helpers';

test.use({ storageState: ADMIN_STATE });

test('A: source profile -> filter "with commands" -> case file -> back keeps the filter', async ({ page }) => {
  const errors = trackErrors(page);
  await page.goto(`/attackers/${LARGE_SOURCE}`);
  await expect(page.getByText(`All sessions from ${LARGE_SOURCE}`)).toBeVisible();
  const all = await explorerTotal(page);
  expect(all).toBeGreaterThan(20000);
  const api = await pageFetch(page, `/api/backend/explorer/sessions?attacker_ip=${LARGE_SOURCE}&limit=1`);
  expect(all).toBe(api.json.total);
  await page.getByLabel('Command events').selectOption('true');
  await expect(page).toHaveURL(/has_commands=true/);
  await expect.poll(() => explorerTotal(page)).toBeLessThan(all);
  const withCmds = await explorerTotal(page);
  const api2 = await pageFetch(page, `/api/backend/explorer/sessions?attacker_ip=${LARGE_SOURCE}&has_commands=true&limit=1`);
  expect(withCmds).toBe(api2.json.total);
  const filteredUrl = page.url();
  await page.locator('table a[href^="/sessions/"]').first().click();
  await expect(page).toHaveURL(/\/sessions\/[A-Za-z0-9]/);
  await expect(page.getByText(LARGE_SOURCE).first()).toBeVisible();
  await page.getByRole('link', { name: /Back to (source profile|sessions)/ }).first().click();
  await expect(page).toHaveURL(new RegExp('has_commands=true'));
  expect(new URL(page.url()).pathname).toBe(new URL(filteredUrl).pathname);
  expect(errors).toEqual([]);
});

test('B: high-value incident -> case file -> timeline', async ({ page }) => {
  await page.goto('/');
  const investigate = page.getByRole('link', { name: /INVESTIGATE CASE-/ }).first();
  await expect(investigate).toBeVisible({ timeout: 30_000 });
  const href = await investigate.getAttribute('href');
  await investigate.click();
  await expect.poll(() => new URL(page.url()).pathname).toBe(href);
  const tab = page.getByRole('button', { name: /^UNIFIED ATTACK TIMELINE/ });
  await expect(tab).toBeVisible();
  const events = page.locator('[role="button"]', { hasText: /COMMAND RECORDED|CONNECTION ESTABLISHED/ });
  await expect(events.first()).toBeVisible();
  // The rule lists only sessions with recorded commands
  await expect(page.locator('[role="button"]', { hasText: 'COMMAND RECORDED' }).first()).toBeVisible();
});

test('B2: the 50-command case shows every recorded event', async ({ page }) => {
  await page.goto(`/sessions/${CASE_50_COMMANDS}`);
  const cmds = page.locator('[role="button"]', { hasText: 'COMMAND RECORDED' });
  await expect(cmds).toHaveCount(50);
  await expect(page.getByRole('button', { name: /^COMMAND FORENSICS\s*50/ })).toBeVisible();
  // keyboard expand
  await cmds.first().focus();
  await page.keyboard.press('Enter');
  await expect(cmds.first()).toHaveAttribute('aria-expanded', 'true');
});

test('C: header search by session ID -> case -> auth and commands', async ({ page }) => {
  await page.goto('/');
  const box = page.getByRole('searchbox', { name: /search sessions/i }).or(page.getByPlaceholder(/search/i)).first();
  await box.fill(CASE_50_COMMANDS);
  await box.press('Enter');
  await expect(page).toHaveURL(/\/sessions\?search=/);
  await expect.poll(() => explorerTotal(page)).toBe(1);
  await page.locator(`table a[href^="/sessions/${CASE_50_COMMANDS}"]`).first().click();
  await page.getByRole('button', { name: /^AUTHENTICATION/ }).click();
  await expect(page.locator('td', { hasText: /^•••••••• #|^\(none/ }).first()).toBeVisible();
  await page.getByRole('button', { name: /^COMMAND FORENSICS/ }).click();
  await expect(page.getByText('uname -a').first()).toBeVisible();
});

test('D: map country -> explorer count matches', async ({ page }) => {
  await page.goto('/');
  const tile = page.getByRole('button', { name: /^China CN/ });
  await expect(tile).toBeVisible({ timeout: 30_000 });
  const mapCount = num((await tile.innerText()).split(/\s+/).find((t) => /^[\d,]+$/.test(t) && t.length > 1));
  await tile.click();
  await expect(page).toHaveURL(/\/sessions\?country=CN/);
  const total = await explorerTotal(page);
  // The map and the explorer read the same window at nearly the same moment; live ingestion can add a few.
  expect(Math.abs(total - mapCount)).toBeLessThanOrEqual(Math.max(5, Math.round(mapCount * 0.001)));
  await page.locator('table a[href^="/attackers/"]').first().click();
  await expect(page).toHaveURL(/\/attackers\//);
  await expect(page.getByText(/All sessions from/)).toBeVisible();
});

test('E: AI analysis provenance and history', async ({ page }) => {
  await page.goto(`/sessions/${CASE_WITH_AI_RUNS}`);
  await expect(page.getByText('AI analysis history', { exact: true })).toBeVisible({ timeout: 30_000 });
  const body = page.locator('main');
  const runs = (await pageFetch(page, `/api/backend/sessions/${CASE_WITH_AI_RUNS}/analysis-runs`)).json;
  const list = runs.runs || runs.items || [];
  expect(list.length).toBeGreaterThan(0);
  await expect(body).toContainText(`${list.length} recorded runs`);
  for (const r of list) {
    if (r.final_model) await expect(body).toContainText(r.final_model);
  }
  // Expanding a run shows the validation version and hashes
  await page.getByText('ollama / qwen2.5:1.5b').first().click();
  await expect(body).toContainText(/Validation version:\s*fov-v1\.1/);
});

test('F: export the filtered sessions; file rows equal the exact total', async ({ page }) => {
  await page.goto(`/sessions?attacker_ip=${LARGE_SOURCE}`);
  const total = await explorerTotal(page);
  const [download] = await Promise.all([page.waitForEvent('download', { timeout: 120_000 }), page.getByTestId('explorer-export').click()]);
  const path = await download.path();
  const lines = fs.readFileSync(path!, 'utf8').trim().split('\n');
  const ids = new Set(lines.slice(1).map((l) => l.split(',')[0]));
  expect(lines.length - 1).toBe(total);
  expect(ids.size).toBe(total);
});
