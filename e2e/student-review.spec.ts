import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('student review: a stable transcript, byte labels and keyboard viewpoint', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('[data-step="2"]').click();
  const bob = page.getByRole('button', { name: "Bob's view" });
  await bob.focus();
  await page.keyboard.press('Enter');
  await expect(bob).toBeFocused();
  await expect(bob).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByRole('button', { name: /^DH1 output: shared DH output, 32 bytes/ })).toBeVisible();

  await page.locator('[data-step="4"]').click();
  const nonce = page.getByRole('button', { name: /^AES-GCM IV: nonce/ });
  const ciphertext = page.getByRole('button', { name: /^Ciphertext: authenticated ciphertext/ });
  const firstNonce = await nonce.getAttribute('data-full');
  const firstCiphertext = await ciphertext.getAttribute('data-full');
  await expect(page.locator('#panel-host')).toContainText('abbreviated teaching view');
  await expect(page.getByRole('group', { name: 'Header: OPK_B id' })).toBeVisible();

  await page.locator('[data-step="3"]').click();
  await expect(page.locator('#panel-host')).toContainText('KM = DH1 ‖ DH2 ‖ DH3 ‖ DH4');
  await page.locator('[data-step="4"]').click();
  await expect(nonce).toHaveAttribute('data-full', firstNonce!);
  await expect(ciphertext).toHaveAttribute('data-full', firstCiphertext!);
  const axe = await new AxeBuilder({ page }).include('#panel-host')
    .withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);

  await page.locator('#unlock-experiments').click();
  await page.locator('[data-scenario="dropOpk"]').click();
  await expect(page.getByRole('group', { name: 'Header: OPK_B id' })).toHaveCount(0);
  await expect(page.locator('#panel-host')).toContainText('Hi Bob');
  await expect(nonce).not.toHaveAttribute('data-full', firstNonce!);
});
