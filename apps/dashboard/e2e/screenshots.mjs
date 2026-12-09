// G9e: full-page screenshots of the important pages, for before/after comparison.
// usage (inside the Playwright image): node screenshots.mjs <baseURL> <outDir> [storageState.json]
// Read-only: it only opens pages; it clicks nothing.
import { chromium } from '@playwright/test';
import fs from 'node:fs';

const [base, outDir, state] = process.argv.slice(2);
const PAGES = ['/', '/sessions', '/analytics', '/threat-intel', '/commands', '/mitre', '/adaptations', '/auth', '/attackers'];
const SIZES = [['desktop', 1440, 900], ['phone', 375, 812]];
fs.mkdirSync(outDir, { recursive: true });
const browser = await chromium.launch();
for (const [name, width, height] of SIZES) {
  const ctx = await browser.newContext({ viewport: { width, height }, storageState: state || undefined });
  const page = await ctx.newPage();
  for (const p of PAGES) {
    const t0 = Date.now();
    await page.goto(base + p, { waitUntil: 'domcontentloaded' });
    // The live SSE feed keeps the network busy, so wait for loading text to clear instead of network idle.
    await page.waitForFunction(() => !document.body.innerText.includes('Loading'), null, { timeout: 30000 }).catch(() => {});
    await page.waitForTimeout(1500);
    const ms = Date.now() - t0;
    const file = `${outDir}/${name}${p === '/' ? '_overview' : p.replace(/\//g, '_')}.png`;
    await page.screenshot({ path: file, fullPage: true });
    console.log(`${name} ${p} ${ms}ms -> ${file}`);
  }
  await ctx.close();
}
await browser.close();
