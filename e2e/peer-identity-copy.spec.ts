import { expect, test } from '@playwright/test';

test('the introduction distinguishes shared-secret agreement from knowing the peer', async ({ page }) => {
  await page.goto('.');
  const intro = page.getByRole('region', { name: 'Who holds what' });
  await expect(intro).toContainText('In the honest walkthrough both sides derive the same secret');
  await expect(intro).toContainText('offered identity key with an authenticated reference');
});
