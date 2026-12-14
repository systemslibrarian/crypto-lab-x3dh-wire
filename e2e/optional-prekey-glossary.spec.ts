import { expect, test } from '@playwright/test';

test('glossary exposes the public and optional one-time prekey roles', async ({ page }) => {
  await page.goto('./');
  const glossary = page.getByRole('region', { name: 'Who holds what' });
  const oneTimeKey = glossary.getByRole('button', { name: 'OPK', exact: true });
  await oneTimeKey.focus();
  await expect(oneTimeKey).toBeFocused();
  await expect(oneTimeKey).toHaveAccessibleDescription(
    /public half to the server.*assigns it at most once.*when an OPK is available/
  );
  await expect(oneTimeKey.getByRole('tooltip')).toBeVisible();
  const prekey = page.locator('#panel-host').getByRole('button', { name: 'prekey', exact: true });
  await expect(prekey).toHaveAccessibleDescription(/public half.*keeps the private half/);
  await page.locator('[data-step="4"]').press('Enter');
  await expect(page.locator('#prekey-lifecycle')).toContainText('The server removes the public one-time prekey');
  await expect(page.locator('#prekey-lifecycle')).toContainText('Bob keeps the matching private key until');
});
