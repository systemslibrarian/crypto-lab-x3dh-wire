import { expect, test } from '@playwright/test';

/** A shared program, written into a link in the same way as the panel's own share button does it. */
const SHARED = Buffer.from(JSON.stringify({
  v: 1,
  e: 'x3dh-replace-bundle',
  l: 'python',
  c: 'def recover(oracle) -> bytes:\n    return b"shared"\n',
})).toString('base64url');

/**
 * The exhibits are drawn after the handshake has been computed, and they push the
 * Challenge down. On a slow computer that happens after the browser has followed the
 * link. A link to the Challenge must open at the panel anyway.
 */
for (const [name, hash, status] of [
  ['#challenge', '#challenge', ''],
  ['#student-adversary', '#student-adversary', ''],
  ['#attack-challenge', '#attack-challenge', ''],
  ['a shared program', `#share=${SHARED}`, 'Loaded a shared program'],
  ['a damaged shared program', '#share=damaged', 'This shared link is damaged'],
] as const) {
  test(`a link to ${name} opens at the Challenge when the exhibits are drawn late`, async ({ page }) => {
    // Hold the handshake back until the test lets it go.
    await page.addInitScript(() => {
      const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
      const released = new Promise((resolve) => window.addEventListener('test-draw-exhibits', resolve, { once: true }));
      crypto.subtle.encrypt = async (...args) => {
        document.documentElement.dataset.testWaiting = 'yes';
        await released;
        return encrypt(...args);
      };
    });
    await page.goto(`./${hash}`);
    await expect(page.locator('html')).toHaveAttribute('data-test-waiting', 'yes');
    await expect(page.locator('.cl-hero')).toHaveCount(0);

    await page.evaluate(() => { window.dispatchEvent(new Event('test-draw-exhibits')); });
    await expect(page.locator('.cl-hero')).toHaveCount(1);
    const heading = page.locator('#challenge h2').first();
    await expect(heading).toHaveText('Challenge');
    await expect(heading).toBeInViewport();
    if (status) await expect(page.locator('#student-share-status')).toContainText(status);
  });
}
