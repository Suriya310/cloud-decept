// Layout at phone, tablet and desktop widths (G7 checks, now automated and covering every page).
import { test, expect } from '@playwright/test';
import { ADMIN_STATE, ROUTES, CASE_50_COMMANDS, LARGE_SOURCE, noHorizontalOverflow, settle } from './helpers';

test.use({ storageState: ADMIN_STATE });

const PAGES = [...ROUTES, `/sessions/${CASE_50_COMMANDS}`, `/attackers/${LARGE_SOURCE}`];

for (const [name, width, height] of [['phone', 375, 812], ['tablet', 800, 1024], ['desktop', 1440, 900]] as const) {
  test.describe(name, () => {
    test.use({ viewport: { width, height } });
    for (const path of PAGES) {
      test(`${path} has no page-level horizontal overflow`, async ({ page }) => {
        await page.goto(path);
        await settle(page, 1500);
        await noHorizontalOverflow(page);
        if (name !== 'desktop') {
          await expect(page.getByRole('button', { name: /open navigation|menu/i }).first()).toBeVisible();
        }
      });
    }
  });
}

test.describe('phone navigation drawer', () => {
  test.use({ viewport: { width: 375, height: 812 } });
  test('opens, navigates, closes', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /open navigation|menu/i }).first().click();
    await page.locator('aside').getByRole('link', { name: 'Sessions', exact: true }).click();
    await expect(page).toHaveURL(/\/sessions$/);
    await expect(page.locator('aside').getByRole('link', { name: 'Source IPs', exact: true })).not.toBeInViewport();
  });
});
