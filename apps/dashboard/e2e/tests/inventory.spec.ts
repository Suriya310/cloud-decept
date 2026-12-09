// Crawls every page and records each visible interactive element (G9b button inventory).
import { test } from '@playwright/test';
import fs from 'node:fs';
import { ADMIN_STATE, ROUTES, settle } from './helpers';

test.use({ storageState: ADMIN_STATE });

const EXTRA = ['/sessions/2d034c0a16be', '/attackers/47.84.5.135'];

test('crawl interactive elements', async ({ page }) => {
  test.setTimeout(600_000);
  const out: any[] = [];
  for (const route of [...ROUTES, ...EXTRA]) {
    await page.goto(route);
    await settle(page, 2500);
    const tabs = route.startsWith('/sessions/') ? ['Timeline', 'Commands', 'Authentication', 'Intelligence', 'Raw'] : [''];
    for (const tab of tabs) {
      if (tab) {
        const b = page.getByRole('button', { name: new RegExp(`^${tab}`, 'i') }).first();
        if (await b.count()) { await b.click().catch(() => {}); await page.waitForTimeout(800); }
      }
      const items = await page.evaluate(() => {
        const sel = 'a[href], button, select, input, textarea, [role="button"], [role="tab"], [tabindex]:not([tabindex="-1"])';
        const seen = new Set<Element>();
        return Array.from(document.querySelectorAll(sel)).filter((el) => {
          if (seen.has(el)) return false; seen.add(el);
          const r = (el as HTMLElement).getBoundingClientRect();
          const st = getComputedStyle(el as HTMLElement);
          return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none';
        }).map((el) => {
          const h = el as HTMLElement;
          const region = h.closest('aside') ? 'sidebar' : h.closest('header') ? 'header' : 'main';
          return {
            region,
            tag: el.tagName.toLowerCase(),
            type: (el as HTMLInputElement).type || el.getAttribute('role') || '',
            label: (h.getAttribute('aria-label') || h.innerText || (el as HTMLInputElement).placeholder || h.getAttribute('title') || (el as HTMLInputElement).name || '').trim().replace(/\s+/g, ' ').slice(0, 80),
            href: el.getAttribute('href') || '',
            testid: h.dataset.testid || '',
            disabled: (el as HTMLButtonElement).disabled || false,
          };
        });
      });
      out.push({ route, tab, items });
    }
  }
  fs.writeFileSync('results/inventory.json', JSON.stringify(out, null, 2));
});
