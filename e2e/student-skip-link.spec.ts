import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [390, 1280]) {
  test(`the first Tab skips directly to the lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('./');
    await expect(page.getByRole('heading', { name: 'X3DH', exact: true })).toBeVisible();

    const skip = page.getByRole('link', { name: /^Skip to/ });
    await expect(skip).toHaveCount(1);
    await page.keyboard.press('Tab');
    await expect(skip).toBeFocused();
    await expect(skip).toBeInViewport();
    await page.keyboard.press('Enter');
    await expect(page.locator('#app')).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.locator('#app').getByRole('link', { name: /Challenge/ }).first()).toBeFocused();

    if (width === 390) {
      const results = await new AxeBuilder({ page }).include('#app').withTags([
        'wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'
      ]).analyze();
      expect(results.violations).toEqual([]);
    }
  });
}
