import { expect, test } from '@playwright/test';

test('the derivation distinguishes DH bytes, prefixed input and the shared secret', async ({ page }) => {
  await page.goto('./');
  for (const dhCount of [4, 3]) {
    if (dhCount === 3) {
      await page.locator('[data-step="4"]').click();
      await page.locator('#unlock-experiments').click();
      await page.locator('[data-scenario="dropOpk"]').click();
    }
    await page.locator('[data-step="3"]').click();
    const panel = page.locator('.converge2');
    await expect(panel).toContainText(`KM (${dhCount * 32} bytes)`);
    await expect(panel).toContainText(`HKDF input of ${(dhCount + 1) * 32} bytes`);
    const alice = page.getByRole('region', { name: 'Alice derived shared secret' });
    await expect(alice).toHaveText(/^[a-f0-9]{64}$/i);
    await expect(page.getByRole('region', { name: 'Bob derived shared secret' })).toHaveText(await alice.innerText());
  }
});
