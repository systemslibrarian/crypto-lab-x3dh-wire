import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { settle } from './gate';

test('a temporary startup failure gives keyboard users a way to retry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    if (sessionStorage.getItem('startup-checked')) return;
    sessionStorage.setItem('startup-checked', '1');
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (...args) => {
      crypto.subtle.digest = digest;
      throw new Error('Test-only transient digest failure');
    };
  });
  await page.goto('.');
  const retry = page.getByRole('button', { name: 'Retry lesson' });
  await expect(page.getByRole('alert')).toContainText('The transcript could not be prepared');
  await expect(retry).toBeFocused();
  await expect(page.getByRole('navigation', { name: 'Protocol step selector' })).toHaveCount(0);
  // The retry card fades in with `rise-in`; axe must measure the settled
  // colours, not a mid-animation blend that exists in no state of the page.
  await settle(page);
  const checks = await new AxeBuilder({ page }).include('#main-content')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(checks.violations).toEqual([]);
  await retry.press('Enter');
  await expect(page.getByRole('navigation', { name: 'Protocol step selector' })).toBeVisible();
});

test('failed key regeneration retires the earlier handshake outcome', async ({ page }) => {
  await page.goto('.');
  await page.locator('[data-step="4"]').click();
  await page.locator('#unlock-experiments').click();
  await expect(page.getByRole('status', { name: 'Live handshake status' })).toContainText('Bob decrypted');
  await page.evaluate(() => {
    const original = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = () => {
      crypto.getRandomValues = original;
      throw new Error('Test-only transient entropy failure');
    };
  });
  await page.locator('#lab-regenerate').press('Enter');
  await expect(page.getByRole('alert')).toContainText('The transcript could not be prepared');
  await expect(page.getByRole('status', { name: 'Live handshake status' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Retry lesson' })).toBeFocused();
});
