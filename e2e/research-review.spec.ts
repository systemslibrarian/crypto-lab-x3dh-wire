import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('research boundary is visible in the rendered lesson', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await expect(page.locator('body')).toContainText('September 19, 2023');
  await expect(page.locator('body')).toContainText('October 2, 2025');
  await expect(page.locator('body')).toContainText('not SPQR');
  const note = page.locator('#research-update');
  await expect(note).toBeVisible();
  await expect(note).toContainText('affected recipients saw a safety-number-change alert');
  await expect(note).toContainText('in that case still showed a match');
  await expect(note).toContainText('binds a session to an identity');
  await expect(note).toContainText('the classroom pin compares the complete offered and trusted X25519 identity keys');
  await expect(note).toContainText('The displayed SHA-256 fingerprints summarize those keys.');
  await expect(note.getByRole('link')).toHaveAttribute('href', /usenixsecurity26\/presentation\/truong$/);
  const scan = await new AxeBuilder({ page }).include('#research-update')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
