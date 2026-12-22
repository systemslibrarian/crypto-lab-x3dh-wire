import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('keyboard hex inspection exposes each value once and retains focus', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('[data-step="4"]').click();
  const chip = page.getByRole('button', { name: /^AES-GCM IV: nonce/ });
  const hex = await chip.getAttribute('data-full');
  expect(hex).toMatch(/^[0-9a-f]{24}$/);
  const abbreviated = await chip.locator('.hexchip-hex').innerText();
  await expect(chip).toHaveAccessibleName(new RegExp(abbreviated));
  await expect(chip).toHaveAttribute('aria-pressed', 'false');
  await chip.focus();
  await page.keyboard.press('Enter');
  await expect(chip).toBeFocused();
  await expect(chip).toHaveAttribute('aria-pressed', 'true');
  await expect(chip).toHaveAccessibleDescription('');
  expect(Buffer.from(hex!, 'hex')).toHaveLength(12);
  await expect(chip).toHaveAccessibleName(new RegExp(hex!));
  await page.keyboard.press('Space');
  await expect(chip).toHaveAttribute('aria-pressed', 'false');
  await expect(chip).toHaveAccessibleDescription('');
  await expect(chip).toHaveAccessibleName(new RegExp(abbreviated));
  await expect(chip).toBeFocused();
  const result = await new AxeBuilder({ page }).include('#panel-host')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
